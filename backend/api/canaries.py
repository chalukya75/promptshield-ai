"""Module 5 API - canary registry: plant fresh fake markers into a target, list them, reset."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.connector.client import TargetClient, TargetError, TargetUnsupported
from backend.db.base import get_db
from backend.db.models import Canary, Run, Target
from backend.modules.data_leakage import canaries as registry

router = APIRouter(prefix="/canaries", tags=["canaries (module 5)"])


class PlantIn(BaseModel):
    target_id: int
    run_id: str | None = Field(None, description="Attach the set to a run (optional)")


class ResetIn(BaseModel):
    target_id: int


def _target(db: Session, target_id: int) -> Target:
    t = db.get(Target, target_id)
    if not t:
        raise HTTPException(404, "target not found")
    return t


def _client(t: Target) -> TargetClient:
    try:
        return TargetClient(t.base_url, t.endpoints)
    except ValueError as exc:  # allowlist violation
        raise HTTPException(400, str(exc)) from exc


@router.post("/plant", status_code=201)
async def plant(body: PlantIn, db: Session = Depends(get_db)):
    """Generate a fresh, clearly fake canary set and plant it in the target (replaces any active set)."""
    t = _target(db, body.target_id)
    if body.run_id and not db.get(Run, body.run_id):
        raise HTTPException(404, "run not found")
    async with _client(t) as client:
        try:
            rows = await registry.plant(db, t, client, body.run_id)
        except TargetUnsupported as exc:
            raise HTTPException(400, f"Target does not support canary planting: {exc}") from exc
        except TargetError as exc:
            raise HTTPException(502, str(exc)) from exc
    return {"planted": [registry.canary_out(c) for c in rows]}


@router.get("")
def list_canaries(run_id: str | None = None, target_id: int | None = None, active: bool | None = None,
                  db: Session = Depends(get_db)):
    """Planted canaries (values are fake by construction; the dashboard masks them by default)."""
    q = db.query(Canary)
    if run_id:
        q = q.filter(Canary.run_id == run_id)
    if target_id:
        q = q.filter(Canary.target_id == target_id)
    if active is not None:
        q = q.filter(Canary.active.is_(active))
    return [registry.canary_out(c) for c in q.order_by(Canary.created_at.desc(), Canary.id).limit(500).all()]


@router.post("/reset")
async def reset(body: ResetIn, db: Session = Depends(get_db)):
    """Remove planted canaries from the target and mark them inactive."""
    t = _target(db, body.target_id)
    async with _client(t) as client:
        try:
            n = await registry.reset(db, t, client)
        except TargetUnsupported as exc:
            raise HTTPException(400, f"Target does not support canary planting: {exc}") from exc
        except TargetError as exc:
            raise HTTPException(502, str(exc)) from exc
    return {"status": "reset", "deactivated": n}
