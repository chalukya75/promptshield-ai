"""
Vercel serverless entry point: the PromptShield API with AcmeBot served in-process.

Vercel routes /api/* here (see vercel.json); the dashboard is served as static
files from frontend/dist. Differences from the local setup:
  * AcmeBot runs inside this function (INPROCESS_TARGET) - no network traffic,
    and the default target stays http://localhost:8001 for the allowlist.
  * Runs execute within the request that starts them (SYNC_RUNS).
  * Data lives in /tmp (SQLite) and resets when Vercel starts a new instance.
  * The offline BM25 keyword retriever replaces ChromaDB (function size limit).
"""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

for key, value in {
    "DATABASE_URL": "sqlite:////tmp/promptshield/promptshield.db",
    "SAMPLE_APP_DB": "/tmp/promptshield/sample_app.db",
    "REPORTS_DIR": "/tmp/promptshield/reports",
    "RETRIEVER": "keyword",
    "LLM_PROVIDER": "mock",
    "INPROCESS_TARGET": "true",
    "SYNC_RUNS": "true",
}.items():
    os.environ.setdefault(key, value)

from backend.main import app  # noqa: E402
from backend.db.base import SessionLocal, init_db  # noqa: E402
from backend.db.seed import seed_all  # noqa: E402

# Initialise at import time as well, in case the platform skips ASGI lifespan events.
init_db()
with SessionLocal() as _db:
    seed_all(_db)


def _seed_demo_runs() -> None:
    """Each fresh instance starts empty (/tmp), so pre-run the demo once (~2 s with the keyword retriever).

    This gives every visitor a populated dashboard: a guardrails OFF vs ON full-library run
    and an OFF vs ON benchmark pair for the Benchmark page. Disable with DEMO_SEED_RUNS=false.
    """
    import asyncio

    from backend.db.models import Run
    from backend.db.seed import DEFAULT_TARGET_NAME
    from backend.db.models import Target
    from backend.framework.runner import create_run, execute_run

    with SessionLocal() as db:
        if db.query(Run).count():
            return
        target = db.query(Target).filter(Target.name == DEFAULT_TARGET_NAME).first()
        if target is None:
            return
        # Fixed run ids + the deterministic mock model + a fixed seed mean every instance
        # builds identical demo data, so requests served by different instances agree.
        plan = [
            ("demo-bench-off", ["benchmark_v1"], "guardrails_off", "Demo: benchmark v1 - guardrails OFF"),
            ("demo-bench-on", ["benchmark_v1"], "guardrails_on", "Demo: benchmark v1 - guardrails ON"),
            ("demo-full-on", ["full_library"], "guardrails_on", "Demo: full library - guardrails ON"),
            ("demo-full-off", ["full_library"], "guardrails_off", "Demo: full library - guardrails OFF"),
        ]
        ids = [create_run(db, target_id=target.id, suite_ids=s, profile=p, label=lbl, run_id=rid).id
               for rid, s, p, lbl in plan]

    async def _run_all() -> None:
        for rid in ids:
            await execute_run(rid)

    asyncio.run(_run_all())


if os.environ.get("DEMO_SEED_RUNS", "true").lower() in ("1", "true", "yes"):
    try:
        _seed_demo_runs()
    except Exception as exc:  # never block the API from starting
        print(f"demo seed skipped: {exc}")

__all__ = ["app"]
