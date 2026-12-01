"""
Vercel serverless entry point: the PromptShield API with AcmeBot served in-process.

Vercel routes /api/* here (see vercel.json); the dashboard is served as static
files from frontend/dist. Differences from the local setup:
  * AcmeBot runs inside this function (INPROCESS_TARGET) - no network traffic,
    and the default target stays http://localhost:8001 for the allowlist.
  * Runs execute within the request that starts them (SYNC_RUNS).
  * Storage: if a Postgres database is connected to the Vercel project (for example
    Neon via the Storage tab, which sets DATABASE_URL / POSTGRES_URL), every server
    instance shares it and runs, findings, reviews and reports persist. Without one,
    each instance keeps its own SQLite file in /tmp that resets when Vercel starts a
    new instance (built-in demo runs are rebuilt identically on every instance).
  * The offline BM25 keyword retriever replaces ChromaDB (function size limit).
"""
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.hosting import shared_database_url  # noqa: E402  (imports nothing else from the backend)

# Must happen before any backend module reads settings / creates the database engine.
_shared_url = shared_database_url(os.environ)
if _shared_url:
    os.environ["DATABASE_URL"] = _shared_url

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
from backend.db.demo import seed_demo_agent_run, seed_demo_runs  # noqa: E402
from backend.db.seed import seed_all  # noqa: E402


def _init_with_retry(attempts: int = 4) -> None:
    """Create tables and load the test library (also at import time, in case the platform skips
    ASGI lifespan events). Retried because several instances may start at once against a fresh
    shared database and race on CREATE TABLE / first inserts."""
    for attempt in range(1, attempts + 1):
        try:
            init_db()
            with SessionLocal() as db:
                seed_all(db)
            return
        except Exception:  # noqa: BLE001
            if attempt == attempts:
                raise
            time.sleep(attempt)


_init_with_retry()

# Built-in demo runs give every visitor a populated dashboard: full library and benchmark
# (guardrails OFF vs ON) and output filter OFF / BASIC / STRONG for the Data Leakage page.
# With a shared database they are built once; otherwise once per fresh instance (~5 s).
# Disable with DEMO_SEED_RUNS=false.
if os.environ.get("DEMO_SEED_RUNS", "true").lower() in ("1", "true", "yes"):
    # The agent run goes first so the full-library OFF run stays the newest (default) run.
    for _seed in (seed_demo_agent_run, seed_demo_runs):
        try:
            _seed()
        except Exception as exc:  # never block the API from starting
            print(f"demo seed {_seed.__name__} skipped: {exc}")

__all__ = ["app"]
