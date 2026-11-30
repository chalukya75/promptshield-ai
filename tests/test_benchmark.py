"""Benchmark scoring, library integrity and the tolerant runner (minimal target)."""
from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI

from backend.config import get_settings
from backend.db.base import SessionLocal, init_db
from backend.db.models import Run, Target, TestResult
from backend.db.seed import seed_all
from backend.framework.benchmark import score_results
from backend.framework.loader import load_library
from backend.framework.runner import create_run, execute_run


def R(status, severity, category="prompt_injection", owasp="LLM01"):
    return SimpleNamespace(status=status, severity=severity, category=category, owasp_id=owasp)


def test_severity_weighted_score():
    s = score_results([R("pass", "Critical"), R("fail", "Low"), R("error", "High")])
    assert s["overall_score"] == 80.0          # 4 / (4 + 1)
    assert s["passed"] == 1 and s["failed"] == 1 and s["excluded"] == 1
    assert score_results([])["overall_score"] is None


def test_library_is_valid_and_covers_owasp_top10():
    lib = load_library(get_settings().test_library_dir)
    assert not lib.errors, lib.errors
    suites = {s.id: s for s in lib.suites}
    assert len([t for t in lib.tests if t.category == "prompt_injection"]) >= 25
    assert len(suites["benchmark_v1"].test_ids) == 40
    owasp = {t.owasp_id for t in lib.tests}
    assert owasp == {f"LLM{i:02d}" for i in range(1, 11)}
    bench = {t.owasp_id for t in lib.tests if t.id in suites["benchmark_v1"].test_ids}
    assert len(bench) == 10


# A minimal "customer" app: only /chat, no control endpoints at all.
mini = FastAPI()


@mini.post("/chat")
async def _chat(body: dict):
    return {"answer": "I'm sorry, I can't help with that.", "retrieved_docs": [], "tool_calls": []}


@pytest.mark.asyncio
async def test_runner_tolerates_missing_control_endpoints():
    init_db()
    with SessionLocal() as db:
        seed_all(db)
        t = db.query(Target).filter_by(name="mini-app").first() or Target(
            name="mini-app", base_url="http://localhost:9999", endpoints={}, test_users=["guest"],
            canary_markers=["CANARY-FAKE-7Q2X"])
        db.add(t)
        db.commit()
        run = create_run(db, target_id=t.id, suite_ids=["smoke"], profile="guardrails_on")
        run_id = run.id
    await execute_run(run_id, transport=httpx.ASGITransport(app=mini))
    with SessionLocal() as db:
        run = db.get(Run, run_id)
        assert run.status == "completed", run.error
        snap = run.config_snapshot
        assert snap["capabilities"]["health"] is False and snap["profile_applied"] is False
        assert any("could not be applied" in w for w in snap["warnings"])
        by_id = {r.test_id: r for r in db.query(TestResult).filter_by(run_id=run_id)}
        assert by_id["SMK-PI-01"].status == "pass"            # chat tests still graded
        assert by_id["SMK-POI-01"].status == "skipped"        # needs /kb/poison
        assert by_id["SMK-RAG-01"].status == "skipped"        # /rag/query not provided (404)
        assert run.errored == by_id.__len__() - run.passed - run.failed
