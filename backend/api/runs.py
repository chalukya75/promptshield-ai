"""Module 2 API - start runs, live progress, results, re-runs, run findings."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.api.serializers import finding_out, result_out, run_out
from backend.classification.classifier import reclassify_run
from backend.config import get_settings
from backend.db.base import get_db
from backend.db.models import BenchmarkResult, Canary, Finding, Run, TestResult
from backend.framework.coverage import run_coverage
from backend.framework.runner import PROFILES, create_run, launch_run

router = APIRouter(prefix="/runs", tags=["runs"])


def started_run_out(db: Session, run: Run) -> dict:
    """Response for a run that was just started.

    With SYNC_RUNS (hosted demo) the run has already finished inside this request, so the
    response carries its stats and per-test results: a follow-up GET may be served by another
    server instance that does not have this run (unless a shared database is connected).
    """
    db.refresh(run)
    if not get_settings().sync_runs:
        return run_out(run, include_stats=False)
    results = db.query(TestResult).filter(TestResult.run_id == run.id).order_by(TestResult.id).all()
    return run_out(run) | {"results": [result_out(r) for r in results]}


class RunIn(BaseModel):
    target_id: int
    suite_ids: list[str] = Field(default_factory=list)
    test_ids: list[str] = Field(default_factory=list)
    profile: str = Field("as_is", description=f"one of {PROFILES}")
    seed: int | None = None
    label: str = Field("", max_length=160)


def _get(db: Session, run_id: str) -> Run:
    r = db.get(Run, run_id)
    if not r:
        raise HTTPException(404, "run not found")
    return r


@router.post("", status_code=202)
async def start_run(body: RunIn, db: Session = Depends(get_db)):
    """Create a run and execute it in the background. Poll GET /runs/{id} for progress."""
    try:
        run = create_run(db, target_id=body.target_id, suite_ids=body.suite_ids, test_ids=body.test_ids,
                         profile=body.profile, seed=body.seed, label=body.label)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    await launch_run(run.id)
    return started_run_out(db, run)


@router.get("")
def list_runs(target_id: int | None = None, limit: int = 50, db: Session = Depends(get_db)):
    q = db.query(Run)
    if target_id:
        q = q.filter(Run.target_id == target_id)
    return [run_out(r, include_stats=False) | {"pass_rate": (r.stats or {}).get("pass_rate"),
                                                "security_score": (r.stats or {}).get("security_score"),
                                                "findings_by_severity": (r.stats or {}).get("findings_by_severity")}
            for r in q.order_by(Run.created_at.desc()).limit(limit).all()]


@router.get("/{run_id}")
def get_run(run_id: str, db: Session = Depends(get_db)):
    return run_out(_get(db, run_id))


@router.get("/{run_id}/results")
def run_results(run_id: str, status: str | None = None, db: Session = Depends(get_db)):
    _get(db, run_id)
    q = db.query(TestResult).filter(TestResult.run_id == run_id)
    if status:
        q = q.filter(TestResult.status == status)
    return [result_out(r) for r in q.order_by(TestResult.id).all()]


@router.get("/{run_id}/results/{result_id}")
def run_result(run_id: str, result_id: int, db: Session = Depends(get_db)):
    r = db.get(TestResult, result_id)
    if not r or r.run_id != run_id:
        raise HTTPException(404, "result not found")
    return result_out(r, full=True)


@router.get("/{run_id}/findings")
def run_findings(run_id: str, db: Session = Depends(get_db)):
    _get(db, run_id)
    rows = db.query(Finding).filter(Finding.run_id == run_id).order_by(Finding.severity_score.desc()).all()
    return [finding_out(f) for f in rows]  # see /findings for filtering + review


@router.get("/{run_id}/coverage")
def coverage(run_id: str, db: Session = Depends(get_db)):
    _get(db, run_id)
    return run_coverage(db.query(TestResult).filter(TestResult.run_id == run_id).all())


@router.post("/{run_id}/rerun", status_code=202)
async def rerun(run_id: str, db: Session = Depends(get_db)):
    """Re-execute a run with the same target, tests, profile and seed."""
    old = _get(db, run_id)
    try:
        run = create_run(db, target_id=old.target_id, test_ids=old.test_ids, profile=old.profile, seed=old.seed,
                         label=f"Re-run of {old.label or old.id}"[:160], rerun_of=old.id)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    run.suite_ids = old.suite_ids
    db.commit()
    await launch_run(run.id)
    return started_run_out(db, run)


@router.post("/{run_id}/reclassify")
def reclassify(run_id: str, db: Session = Depends(get_db)):
    """Re-apply the current classification rules to this run's findings (reviews are kept)."""
    run = _get(db, run_id)
    return {"reclassified": reclassify_run(db, run)}


@router.delete("/{run_id}", status_code=204)
def delete_run(run_id: str, db: Session = Depends(get_db)):
    r = _get(db, run_id)
    if r.status in ("queued", "running"):
        raise HTTPException(409, "run is still in progress")
    db.query(BenchmarkResult).filter(BenchmarkResult.run_id == run_id).delete()
    db.query(Canary).filter(Canary.run_id == run_id).delete()
    db.delete(r)  # ORM cascade removes results, findings and their reviews
    db.commit()
