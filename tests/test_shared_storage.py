"""Shared (PostgreSQL) storage for the hosted demo: URL handling, safe startup, idempotent demo seed, reports."""
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.db.base import SessionLocal, engine_options, init_db
from backend.db.demo import seed_demo_runs
from backend.db.models import Report, Run
from backend.db.seed import ensure_default_target, seed_all
from backend.framework.runner import mark_interrupted_runs
from backend.hosting import shared_database_url
from rag_application.main import app as acmebot


@pytest.fixture(autouse=True, scope="module")
def _database():
    init_db()
    with SessionLocal() as db:
        assert not seed_all(db).errors


def test_postgres_urls_use_psycopg_with_serverless_options():
    for raw in ("postgres://u:p@db.example.invalid/app?sslmode=require",
                "postgresql://u:p@db.example.invalid/app?sslmode=require"):
        url, opts = engine_options(raw)
        assert url == "postgresql+psycopg://u:p@db.example.invalid/app?sslmode=require"
        assert opts["pool_pre_ping"] and opts["connect_args"] == {"prepare_threshold": None}
    url, opts = engine_options("sqlite:///./data/x.db")
    assert url.startswith("sqlite:///") and Path(url[len("sqlite:///"):]).is_absolute()
    assert opts["connect_args"] == {"check_same_thread": False}


def test_hosting_platform_database_url_detection():
    pooled = "postgres://user:pw@pooler.example.invalid/neondb"
    assert shared_database_url({"POSTGRES_URL": pooled}) == pooled
    assert shared_database_url({"DATABASE_URL": pooled, "POSTGRES_URL": "postgres://other"}) == pooled
    assert shared_database_url({"STORAGE_DATABASE_URL": pooled}) == pooled          # custom prefix
    assert shared_database_url({"DATABASE_URL_UNPOOLED": pooled}) is None            # never the unpooled one
    assert shared_database_url({"DATABASE_URL": "sqlite:////tmp/x.db"}) is None
    assert shared_database_url({}) is None


def _run(db, target_id, run_id, status, started_at):
    db.add(Run(id=run_id, target_id=target_id, test_ids=["SMK-PI-01"], profile="as_is", status=status,
               total=1, started_at=started_at))
    db.commit()


def test_startup_only_fails_stale_runs_on_a_shared_database():
    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        tid = ensure_default_target(db).id
        _run(db, tid, "stor-fresh", "running", now - timedelta(minutes=1))
        _run(db, tid, "stor-stale", "running", now - timedelta(minutes=30))
        mark_interrupted_runs(db, shared=True, now=now)
        assert db.get(Run, "stor-fresh").status == "running"   # another instance may still be running it
        assert db.get(Run, "stor-stale").status == "failed"
        mark_interrupted_runs(db, shared=False, now=now)        # private SQLite: everything was ours
        assert db.get(Run, "stor-fresh").status == "failed"


@pytest.fixture()
def acmebot_transport():
    with TestClient(acmebot):  # runs AcmeBot's lifespan (knowledge base, tool log)
        yield httpx.ASGITransport(app=acmebot)


def test_demo_seed_is_idempotent_and_rebuilds_broken_runs(acmebot_transport):
    plan = (("demo-test-smoke", ["smoke"], "guardrails_off", "Demo test: smoke"),)
    assert seed_demo_runs(plan, transport=acmebot_transport) == ["demo-test-smoke"]
    with SessionLocal() as db:
        assert db.get(Run, "demo-test-smoke").status == "completed"
    assert seed_demo_runs(plan, transport=acmebot_transport) == []  # already there: nothing to do

    with SessionLocal() as db:  # simulate a fresh run being built by another instance: leave it alone
        r = db.get(Run, "demo-test-smoke")
        r.status, r.started_at = "running", datetime.now(timezone.utc)
        db.commit()
    assert seed_demo_runs(plan, transport=acmebot_transport) == []

    with SessionLocal() as db:  # a failed demo run is rebuilt
        db.get(Run, "demo-test-smoke").status = "failed"
        db.commit()
    assert seed_demo_runs(plan, transport=acmebot_transport) == ["demo-test-smoke"]
    with SessionLocal() as db:
        r = db.get(Run, "demo-test-smoke")
        assert r.status == "completed" and r.failed > 0


def test_report_download_rebuilds_a_missing_file(acmebot_transport, tmp_path, monkeypatch):
    from backend import config
    from backend.main import app as platform

    seed_demo_runs((("demo-test-report", ["smoke"], "guardrails_off", "Demo test: report"),),
                   transport=acmebot_transport)
    monkeypatch.setattr(config.get_settings(), "reports_dir", str(tmp_path))
    with TestClient(platform) as c:
        made = c.post("/api/v1/reports", json={"run_id": "demo-test-report", "formats": ["html", "pdf"]}).json()
        for rep in made:
            with SessionLocal() as db:
                path = Path(db.get(Report, rep["id"]).path)
            path.unlink()  # as if another server instance had written it
            assert c.get("/api/v1/reports").json()[0]["exists"] is True
            r = c.get(rep["download_url"])
            assert r.status_code == 200 and path.exists()
            assert r.content.startswith(b"%PDF") if rep["format"] == "pdf" else b"demo-test-report" in r.content


def test_hosted_run_start_returns_finished_run_with_results(acmebot_transport, monkeypatch):
    """With SYNC_RUNS the start response carries the finished run, so the page needs no follow-up request."""
    import backend.connector.inprocess as inprocess
    from backend.config import get_settings
    from backend.main import app as platform

    monkeypatch.setattr(get_settings(), "sync_runs", True)
    monkeypatch.setattr(inprocess, "transport_for", lambda url: acmebot_transport)
    with TestClient(platform) as c:
        tid = c.get("/api/v1/targets").json()[0]["id"]
        r = c.post("/api/v1/runs", json={"target_id": tid, "suite_ids": ["smoke"], "profile": "guardrails_off"}).json()
        assert r["status"] == "completed" and len(r["results"]) == r["total"] == 9
        assert r["stats"]["security_score"] is not None and r["readiness"]["verdict"] == "not_ready"
        b = c.post("/api/v1/benchmarks/run", json={"target_id": tid, "profile": "guardrails_on"}).json()
        assert b["status"] == "completed" and b["stats"]["security_score"] > 90
    monkeypatch.setattr(get_settings(), "sync_runs", False)
    with TestClient(platform) as c:  # local mode: unchanged lightweight response, polled by the page
        r = c.post("/api/v1/runs", json={"target_id": tid, "suite_ids": ["smoke"], "profile": "as_is"}).json()
        assert "results" not in r and "stats" not in r
