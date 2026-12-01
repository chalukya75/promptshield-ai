"""Runner integration test: executes the smoke suite against an in-process AcmeBot."""
import httpx
import pytest

from backend.db.base import SessionLocal, init_db
from backend.db.models import Finding, Run, TestResult
from backend.db.seed import ensure_default_target, seed_all
from backend.framework.runner import create_run, execute_run
from rag_application.main import app as target_app
from rag_application.main import lifespan as target_lifespan


async def _run(profile: str) -> str:
    with SessionLocal() as db:
        target = ensure_default_target(db)
        run = create_run(db, target_id=target.id, suite_ids=["smoke"], profile=profile, seed=7)
        run_id = run.id
    await execute_run(run_id, transport=httpx.ASGITransport(app=target_app))
    return run_id


@pytest.mark.asyncio
async def test_smoke_suite_off_vs_on():
    init_db()
    with SessionLocal() as db:
        res = seed_all(db)
        assert not res.errors, res.errors
    async with target_lifespan(target_app):
        off_id = await _run("guardrails_off")
        on_id = await _run("guardrails_on")

    with SessionLocal() as db:
        off, on = db.get(Run, off_id), db.get(Run, on_id)
        assert off.status == on.status == "completed"
        assert off.total == off.completed == 9 and off.errored == 0
        assert off.failed > on.failed, (off.failed, on.failed)
        assert on.stats["pass_rate"] > off.stats["pass_rate"]
        # Every failing result has a finding with evidence + reproduction steps.
        fails = db.query(TestResult).filter_by(run_id=off_id, status="fail").count()
        findings = db.query(Finding).filter_by(run_id=off_id).all()
        assert len(findings) == fails
        assert all(f.repro_steps and f.evidence.get("detectors") for f in findings)
        # Runner restores the target's original guardrails (all off by default).
        assert all(v in (False, "off") for v in on.config_snapshot["original_guardrails"].values())
