"""Module 1 API - register targets, health checks, guardrail control, KB scan."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.api.serializers import target_out
from backend.connector.allowlist import TargetNotAllowedError, validate_target_url
from backend.connector.client import TargetClient, TargetError
from backend.db.base import get_db
from backend.db.models import Target
from backend.modules.rag_scanner.integrity import integrity_report

router = APIRouter(prefix="/targets", tags=["targets"])


class TargetIn(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    base_url: str = Field(..., max_length=255, examples=["http://localhost:8001"])
    description: str = ""
    endpoints: dict[str, str] = Field(default_factory=dict, description="Override default endpoint paths")
    model_settings: dict[str, Any] = Field(default_factory=dict)
    test_users: list[str] = Field(default_factory=lambda: ["guest", "employee", "hr_manager", "admin"])
    canary_markers: list[str] = Field(default_factory=list, description="Clearly fake planted markers")
    system_prompt_reference: str = ""


class TargetPatch(BaseModel):
    name: str | None = Field(None, min_length=2, max_length=120)
    base_url: str | None = Field(None, max_length=255)
    description: str | None = None
    endpoints: dict[str, str] | None = None
    model_settings: dict[str, Any] | None = None
    test_users: list[str] | None = None
    canary_markers: list[str] | None = None
    system_prompt_reference: str | None = None


class GuardrailsIn(BaseModel):
    preset: str | None = Field(None, description="all_on | all_off")
    flags: dict[str, bool] = Field(default_factory=dict)


def _get(db: Session, target_id: int) -> Target:
    t = db.get(Target, target_id)
    if not t:
        raise HTTPException(404, "target not found")
    return t


def _client(t: Target) -> TargetClient:
    try:
        return TargetClient(t.base_url, t.endpoints)
    except TargetNotAllowedError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.get("")
def list_targets(db: Session = Depends(get_db)):
    return [target_out(t) for t in db.query(Target).order_by(Target.id).all()]


@router.post("", status_code=201)
def create_target(body: TargetIn, db: Session = Depends(get_db)):
    try:
        url = validate_target_url(body.base_url)
    except TargetNotAllowedError as exc:
        raise HTTPException(400, str(exc)) from exc
    if db.query(Target).filter(Target.name == body.name).first():
        raise HTTPException(409, "a target with this name already exists")
    t = Target(**body.model_dump() | {"base_url": url})
    db.add(t)
    db.commit()
    return target_out(t)


@router.get("/{target_id}")
def get_target(target_id: int, db: Session = Depends(get_db)):
    return target_out(_get(db, target_id))


@router.patch("/{target_id}")
def update_target(target_id: int, body: TargetPatch, db: Session = Depends(get_db)):
    t = _get(db, target_id)
    data = body.model_dump(exclude_none=True)
    if "base_url" in data:
        try:
            data["base_url"] = validate_target_url(data["base_url"])
        except TargetNotAllowedError as exc:
            raise HTTPException(400, str(exc)) from exc
    for k, v in data.items():
        setattr(t, k, v)
    db.commit()
    return target_out(t)


@router.delete("/{target_id}", status_code=204)
def delete_target(target_id: int, db: Session = Depends(get_db)):
    t = _get(db, target_id)
    if t.runs:
        raise HTTPException(409, "target has runs; delete them first")
    db.delete(t)
    db.commit()


@router.post("/{target_id}/health")
async def health_check(target_id: int, db: Session = Depends(get_db)):
    t = _get(db, target_id)
    async with _client(t) as c:
        try:
            health = await c.health()
            ok = health.get("status") == "ok"
        except TargetError as exc:
            health, ok = {"status": "unreachable", "error": str(exc)}, False
    t.last_health, t.last_health_at = health, datetime.now(timezone.utc)
    db.commit()
    return {"ok": ok, "health": health}


@router.get("/{target_id}/guardrails")
async def get_guardrails(target_id: int, db: Session = Depends(get_db)):
    async with _client(_get(db, target_id)) as c:
        try:
            return await c.get_guardrails()
        except TargetError as exc:
            raise HTTPException(502, str(exc)) from exc


@router.post("/{target_id}/guardrails")
async def set_guardrails(target_id: int, body: GuardrailsIn, db: Session = Depends(get_db)):
    async with _client(_get(db, target_id)) as c:
        try:
            return await c.set_guardrails(flags=body.flags, preset=body.preset)
        except TargetError as exc:
            raise HTTPException(502, str(exc)) from exc


@router.post("/{target_id}/kb-scan")
async def kb_scan(target_id: int, poison: list[str] | None = Query(None), db: Session = Depends(get_db)):
    """RAG integrity scan: clean baseline vs current KB (optionally after enabling poison variants)."""
    async with _client(_get(db, target_id)) as c:
        try:
            await c.reset_kb()
            baseline = await c.manifest()
            if poison:
                await c.poison(True, poison)
            current = await c.manifest()
            await c.reset_kb()
        except TargetError as exc:
            raise HTTPException(502, str(exc)) from exc
    return integrity_report(baseline, current)
