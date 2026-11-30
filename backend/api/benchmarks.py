"""Module 8 API - benchmark runs, stored scores and run comparison."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.api.serializers import run_out
from backend.db.base import get_db
from backend.db.models import BenchmarkResult, Run, TestSuite
from backend.framework.benchmark import compare_runs
from backend.framework.runner import create_run, launch_run

router = APIRouter(prefix="/benchmarks", tags=["benchmarks"])


class BenchmarkIn(BaseModel):
    target_id: int
    profile: str = Field("as_is", description="as_is | guardrails_off | guardrails_on")
    suite_id: str = "benchmark_v1"
    label: str = ""


@router.get("/suites")
def benchmark_suites(db: Session = Depends(get_db)):
    return [{"id": s.id, "name": s.name, "version": s.version, "test_count": len(s.test_ids)}
            for s in db.query(TestSuite).filter(TestSuite.source == "benchmark").all()]


@router.post("/run", status_code=202)
async def run_benchmark(body: BenchmarkIn, db: Session = Depends(get_db)):
    suite = db.get(TestSuite, body.suite_id)
    if not suite or suite.source != "benchmark":
        raise HTTPException(400, f"'{body.suite_id}' is not a benchmark suite")
    try:
        run = create_run(db, target_id=body.target_id, suite_ids=[suite.id], profile=body.profile,
                         label=body.label or f"{suite.id} ({body.profile})")
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    await launch_run(run.id)
    db.refresh(run)
    return run_out(run, include_stats=False)


@router.get("")
def list_benchmarks(target_id: int | None = None, db: Session = Depends(get_db)):
    q = db.query(BenchmarkResult)
    if target_id:
        q = q.filter(BenchmarkResult.target_id == target_id)
    out = []
    for b in q.order_by(BenchmarkResult.created_at.desc()).all():
        run = db.get(Run, b.run_id)
        out.append({"id": b.id, "run_id": b.run_id, "label": run.label if run else "", "version": b.benchmark_version,
                    "target_id": b.target_id, "profile": b.profile, "model": b.model_label,
                    "overall_score": b.overall_score, "passed": b.passed, "failed": b.failed, "total": b.total,
                    "category_scores": b.category_scores, "owasp_scores": b.owasp_scores,
                    "created_at": b.created_at})
    return out


@router.get("/compare")
def compare(run_a: str, run_b: str, db: Session = Depends(get_db)):
    """Compare any two runs on the tests they share (A = baseline, B = candidate)."""
    a, b = db.get(Run, run_a), db.get(Run, run_b)
    if not a or not b:
        raise HTTPException(404, "run not found")
    return compare_runs(db, a, b)
