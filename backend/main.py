"""
PromptShield AI - platform API (port 8000).

Run:  python -m uvicorn backend.main:app --port 8000 --reload
Docs: http://localhost:8000/docs
"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.api import agents, benchmarks, canaries, findings, leakage, reports, runs, targets, tests_api
from backend.config import get_settings
from backend.db.base import SessionLocal, engine, init_db, is_shared_database
from backend.db.seed import seed_all
from backend.framework.runner import mark_interrupted_runs
from shared.llm import get_provider

settings = get_settings()
log = logging.getLogger("promptshield")


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    with SessionLocal() as db:
        result = seed_all(db)
        if result.errors:
            log.warning("Test library validation errors: %s", result.errors)
        # Runs interrupted by a restart can never finish; mark them failed (with a shared
        # database only stale ones - other server instances may still be running theirs).
        mark_interrupted_runs(db, shared=is_shared_database())
    yield


app = FastAPI(
    title=settings.app_name,
    version="1.0.0",
    description="AI security testing platform for LLM / RAG / agent applications "
                "(safe, simulated tests against controlled targets only).",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

for r in (targets.router, tests_api.router, runs.router, findings.router, benchmarks.router, reports.router,
          canaries.router, leakage.router, agents.router):
    app.include_router(r, prefix=settings.api_prefix)


@app.get(f"{settings.api_prefix}/health", tags=["system"])
def health() -> dict:
    """Platform liveness, configured judge provider and storage kind (no connection details)."""
    return {"status": "ok", "app": settings.app_name, "llm": get_provider().describe(),
            "storage": {"database": engine.dialect.name, "shared": is_shared_database()}}


@app.get(f"{settings.api_prefix}/integrations", tags=["system"])
def integrations() -> list[dict]:
    """Optional third-party red-teaming tools (Garak, PyRIT): installed or not."""
    from backend.integrations import status

    return status()
