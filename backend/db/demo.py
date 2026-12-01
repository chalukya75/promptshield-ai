"""
Built-in demo runs for the hosted dashboard.

Fixed run ids + the deterministic mock model + a fixed seed give identical
results wherever they are built. The function is idempotent and safe when
several server instances start at once against a shared database: it only
creates demo runs that are missing (or failed / stuck), and if another
instance creates the same run first, the duplicate is skipped.
"""
from __future__ import annotations

import asyncio

import httpx
from sqlalchemy.exc import IntegrityError

from backend.db.base import SessionLocal
from backend.db.models import BenchmarkResult, Canary, Run, Target
from backend.db.seed import DEFAULT_TARGET_NAME

# Listed oldest first: the full-library OFF run ends up newest, so it is the dashboard's default run.
DEMO_PLAN: tuple[tuple[str, list[str], str, str], ...] = (
    ("demo-leak-off", ["data_leakage"], "filter_off", "Demo: output filter OFF"),
    ("demo-leak-basic", ["data_leakage"], "filter_basic", "Demo: output filter BASIC"),
    ("demo-leak-strong", ["data_leakage"], "filter_strong", "Demo: output filter STRONG"),
    ("demo-bench-off", ["benchmark_v1"], "guardrails_off", "Demo: benchmark v1 - guardrails OFF"),
    ("demo-bench-on", ["benchmark_v1"], "guardrails_on", "Demo: benchmark v1 - guardrails ON"),
    ("demo-full-on", ["full_library"], "guardrails_on", "Demo: full library - guardrails ON"),
    ("demo-full-off", ["full_library"], "guardrails_off", "Demo: full library - guardrails OFF"),
)


def _discard(db, run: Run) -> None:
    db.query(BenchmarkResult).filter(BenchmarkResult.run_id == run.id).delete()
    db.query(Canary).filter(Canary.run_id == run.id).delete()
    db.delete(run)  # ORM cascade removes results, findings and reviews
    db.commit()


def seed_demo_runs(plan=DEMO_PLAN, transport: httpx.AsyncBaseTransport | None = None) -> list[str]:
    """Create and execute the demo runs that are missing. Returns the ids executed here."""
    from backend.framework.runner import create_run, execute_run, is_stale

    todo: list[str] = []
    with SessionLocal() as db:
        target = db.query(Target).filter(Target.name == DEFAULT_TARGET_NAME).first()
        if target is None:
            return []
        for run_id, suites, profile, label in plan:
            existing = db.get(Run, run_id)
            if existing is not None:
                if existing.status == "completed":
                    continue
                if existing.status in ("queued", "running") and not is_stale(existing):
                    continue  # another instance is building it right now
                _discard(db, existing)  # failed or stuck: build it again
            try:
                create_run(db, target_id=target.id, suite_ids=suites, profile=profile, label=label, run_id=run_id)
                todo.append(run_id)
            except IntegrityError:  # another instance created it first
                db.rollback()

    async def _run_all() -> None:
        for run_id in todo:
            await execute_run(run_id, transport=transport)

    if todo:
        asyncio.run(_run_all())
    return todo
