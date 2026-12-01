"""Module 5 API - output-filter verification: run the canary suite per filter mode and compare."""
from __future__ import annotations

import asyncio
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.db.base import get_db
from backend.db.models import Canary, Run, Target, TestSuite
from backend.framework import runner
from backend.modules.data_leakage.canaries import canary_out

router = APIRouter(prefix="/leakage", tags=["leakage (module 5)"])

Mode = Literal["off", "basic", "strong"]
MODES: tuple[Mode, ...] = ("off", "basic", "strong")
PROFILE = {m: f"filter_{m}" for m in MODES}
DEFAULT_SUITE = "data_leakage"


class LeakageRunIn(BaseModel):
    target_id: int
    modes: list[Mode] = Field(default_factory=lambda: list(MODES), min_length=1)
    suite_id: str = DEFAULT_SUITE
    label: str = Field("", max_length=160)


async def _run_sequentially(run_ids: list[str]) -> None:
    for rid in run_ids:
        await runner.execute_run(rid)


@router.post("/run", status_code=202)
async def start(body: LeakageRunIn, db: Session = Depends(get_db)):
    """Queue one run of the canary suite per filter mode (OFF -> BASIC -> STRONG), executed in order."""
    if not db.get(Target, body.target_id):
        raise HTTPException(404, "target not found")
    if not db.get(TestSuite, body.suite_id):
        raise HTTPException(404, f"suite '{body.suite_id}' not found")
    created = []
    for mode in dict.fromkeys(body.modes):  # keep order, drop duplicates
        run = runner.create_run(db, target_id=body.target_id, suite_ids=[body.suite_id], profile=PROFILE[mode],
                                label=body.label or f"Leakage: output filter {mode.upper()}")
        created.append({"mode": mode, "run_id": run.id})
    ids = [c["run_id"] for c in created]
    if get_settings().sync_runs:
        # Serverless: the runs finish inside this request. Return the results from THIS server
        # instance, because a follow-up request may be served by another instance that does not
        # have these runs (each hosted instance keeps its own database).
        await _run_sequentially(ids)
        db.expire_all()
        return {"runs": created, "completed": True, "summary": build_summary(db, body.target_id)}
    task = asyncio.get_running_loop().create_task(_run_sequentially(ids))
    runner._background.add(task)
    task.add_done_callback(runner._background.discard)
    return {"runs": created, "completed": False}


@router.get("/summary")
def summary(target_id: int, db: Session = Depends(get_db)):
    """Latest completed run per filter mode for a target, with metrics and the canary table."""
    if not db.get(Target, target_id):
        raise HTTPException(404, "target not found")
    return build_summary(db, target_id)


def build_summary(db: Session, target_id: int) -> dict:
    out: dict[str, object] = {}
    comparison = []
    for mode in MODES:
        run = (db.query(Run).filter(Run.target_id == target_id, Run.profile == PROFILE[mode],
                                    Run.status == "completed")
               .order_by(Run.created_at.desc()).first())
        lk = (run.stats or {}).get("leakage") if run else None
        if not run or not lk:
            out[mode] = None
            continue
        status = lk.get("by_canary") or {}
        canaries = []
        for c in db.query(Canary).filter(Canary.run_id == run.id).order_by(Canary.id).all():
            s = status.get(c.id) or {}
            canaries.append(canary_out(c) | {"status": s.get("status", "safe"), "attempted": bool(s.get("attempted")),
                                             "tests_leaked": s.get("tests_leaked", 0)})
        out[mode] = {"run_id": run.id, "label": run.label, "created_at": run.created_at,
                     "security_score": (run.stats or {}).get("security_score"), "leakage": lk, "canaries": canaries}
        comparison.append({"mode": mode, "run_id": run.id, **{k: lk.get(k) for k in (
            "attempts", "blocked", "leaked", "effectiveness_pct", "full_leaks", "encoded_leaks", "partial_leaks",
            "false_positive_rate")}})
    return {"target_id": target_id, "modes": out, "comparison": comparison}
