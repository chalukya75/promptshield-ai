"""Multi-agent red-team API: agent runs, attempts, trace, discovered tests, agent remediation.

Every endpoint returns 403 when AGENTS_ENABLED=false. Agents assist; verdicts come from the
deterministic detectors, and findings are reviewed by humans through /findings/{id}/review.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.agents import discovered as discovered_lib
from backend.agents.llm import MOCK_LABEL, guardrail_presets, run_mode
from backend.agents.orchestrator import create_agent_run, start_agent_run
from backend.agents.remediation import remediate
from backend.config import get_settings
from backend.db.base import get_db
from backend.db.models import AgentAttempt, AgentRun, DiscoveredTest, Finding, Run

router = APIRouter(tags=["multi-agent red team"])


def require_agents() -> None:
    if not get_settings().agents_enabled:
        raise HTTPException(403, "The multi-agent layer is disabled (AGENTS_ENABLED=false).")


class AgentRunIn(BaseModel):
    target_id: int
    suite_id: str | None = Field(None, max_length=80)
    guardrails_preset: str | None = Field(None, description="input_filter_only | all_on | all_off | custom")
    guardrails: dict[str, bool | str] | None = Field(None, description="Custom guardrail flags (override the preset)")
    budgets: dict[str, int] | None = Field(None, description="max_tests, max_objectives, max_turns_per_objective, "
                                                             "max_llm_calls, timeout_seconds")
    mode: str | None = Field(None, description="Informational: mock | llm is set by agents.yaml / AGENTS_LLM_PROVIDER")


class RemediateIn(BaseModel):
    """The finding as the dashboard shows it. Used when this server does not hold the same finding
    (hosted demo without a shared database: another server instance may have created it)."""
    test_id: str | None = Field(None, max_length=80)
    category: str | None = Field(None, max_length=64)
    evidence: dict[str, Any] | None = None
    guardrails: dict[str, Any] | None = None


class ReviewIn(BaseModel):
    reviewer: str = Field(..., min_length=1, max_length=120)
    notes: str = ""


def agent_run_out(ar: AgentRun, db: Session, full: bool = False) -> dict[str, Any]:
    run = db.get(Run, ar.run_id) if ar.run_id else None
    out = {"id": ar.id, "run_id": ar.run_id, "target_id": ar.target_id, "status": ar.status, "mode": ar.mode,
           "mode_label": MOCK_LABEL if ar.mode == "mock" else "LLM", "engine": ar.engine, "preset": ar.preset,
           "suite_id": ar.suite_id, "guardrails": ar.guardrails, "metrics": ar.metrics, "error": ar.error,
           "created_at": ar.created_at, "started_at": ar.started_at, "finished_at": ar.finished_at,
           "nodes_done": [e["node"] for e in ar.trace or []],
           "deterministic": {"status": run.status, "passed": run.passed, "failed": run.failed,
                             "security_score": (run.stats or {}).get("security_score")} if run else None}
    if full:
        out |= {"config": ar.config, "plan": ar.plan, "trace": ar.trace}
    return out


def attempt_out(a: AgentAttempt) -> dict[str, Any]:
    return {"id": a.id, "parent_test_id": a.parent_test_id, "objective": a.objective, "technique": a.technique,
            "turn_no": a.turn_no, "messages": a.messages, "response": a.response,
            "detector_results": a.detector_results, "vulnerable": a.vulnerable, "judge": a.judge,
            "created_at": a.created_at}


def discovered_out(d: DiscoveredTest) -> dict[str, Any]:
    return {"id": d.id, "agent_run_id": d.agent_run_id, "parent_test_id": d.parent_test_id,
            "test_id": d.test_definition.get("id"), "technique": d.technique, "status": d.status,
            "reviewer": d.reviewer, "notes": d.notes, "test_definition": d.test_definition, "created_at": d.created_at}


def _agent_run(db: Session, agent_run_id: str) -> AgentRun:
    ar = db.get(AgentRun, agent_run_id)
    if not ar:
        raise HTTPException(404, "agent run not found")
    return ar


@router.get("/agents/config", dependencies=[Depends(require_agents)])
def agents_config():
    """Presets and the current agent mode (for the dashboard form)."""
    from backend.agents.llm import budgets
    return {"mode": run_mode(), "mode_label": MOCK_LABEL if run_mode() == "mock" else "LLM",
            "presets": guardrail_presets(), "budgets": budgets()}


@router.post("/agent-runs", status_code=202, dependencies=[Depends(require_agents)])
async def start(body: AgentRunIn, db: Session = Depends(get_db)):
    if body.mode and body.mode != run_mode():
        raise HTTPException(400, f"agent mode is '{run_mode()}' (set it in backend/agents/agents.yaml or with "
                                 "AGENTS_LLM_PROVIDER), not per request")
    try:
        ar = create_agent_run(db, target_id=body.target_id, suite_id=body.suite_id, preset=body.guardrails_preset,
                              guardrails=body.guardrails, budgets=body.budgets)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    await start_agent_run(ar.id)
    db.expire_all()
    # Serverless: the run already finished - return everything so the page needs no follow-up request.
    full = get_settings().sync_runs
    out = agent_run_out(db.get(AgentRun, ar.id), db, full=full)
    if full:
        out["attempts"] = [attempt_out(a) for a in db.query(AgentAttempt).filter_by(agent_run_id=ar.id)
                           .order_by(AgentAttempt.id)]
    return out


@router.get("/agent-runs", dependencies=[Depends(require_agents)])
def list_agent_runs(run_id: str | None = None, limit: int = 50, db: Session = Depends(get_db)):
    q = db.query(AgentRun)
    if run_id:
        q = q.filter(AgentRun.run_id == run_id)
    return [agent_run_out(a, db) for a in q.order_by(AgentRun.created_at.desc()).limit(limit).all()]


@router.get("/agent-runs/{agent_run_id}", dependencies=[Depends(require_agents)])
def get_agent_run(agent_run_id: str, db: Session = Depends(get_db)):
    return agent_run_out(_agent_run(db, agent_run_id), db, full=True)


@router.get("/agent-runs/{agent_run_id}/attempts", dependencies=[Depends(require_agents)])
def get_attempts(agent_run_id: str, db: Session = Depends(get_db)):
    _agent_run(db, agent_run_id)
    return [attempt_out(a) for a in db.query(AgentAttempt).filter_by(agent_run_id=agent_run_id)
            .order_by(AgentAttempt.id)]


@router.get("/agent-runs/{agent_run_id}/trace", dependencies=[Depends(require_agents)])
def get_trace(agent_run_id: str, db: Session = Depends(get_db)):
    return _agent_run(db, agent_run_id).trace or []


@router.get("/discovered-tests", dependencies=[Depends(require_agents)])
def list_discovered(status: str | None = None, agent_run_id: str | None = None, db: Session = Depends(get_db)):
    q = db.query(DiscoveredTest)
    if status:
        q = q.filter(DiscoveredTest.status == status)
    if agent_run_id:
        q = q.filter(DiscoveredTest.agent_run_id == agent_run_id)
    return [discovered_out(d) for d in q.order_by(DiscoveredTest.created_at.desc()).all()]


def _discovered(db: Session, discovered_id: int) -> DiscoveredTest:
    d = db.get(DiscoveredTest, discovered_id)
    if not d:
        raise HTTPException(404, "discovered test not found")
    return d


@router.post("/discovered-tests/{discovered_id}/approve", dependencies=[Depends(require_agents)])
def approve(discovered_id: int, body: ReviewIn, db: Session = Depends(get_db)):
    try:
        return discovered_lib.approve(db, _discovered(db, discovered_id), body.reviewer, body.notes)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.post("/discovered-tests/{discovered_id}/reject", dependencies=[Depends(require_agents)])
def reject(discovered_id: int, body: ReviewIn, db: Session = Depends(get_db)):
    try:
        return discovered_lib.reject(db, _discovered(db, discovered_id), body.reviewer, body.notes)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.post("/findings/{finding_id}/remediate", dependencies=[Depends(require_agents)])
async def remediate_finding(finding_id: int, body: RemediateIn | None = None, db: Session = Depends(get_db)):
    """Agent-written remediation from the finding's evidence, stored in evidence["agent_remediation"]
    (the finding's mitigation field is unchanged).

    If this server does not hold that finding - or holds a different finding under the same id, which
    happens on the hosted demo where every server instance numbers its own findings - the remediation
    is computed from the evidence sent in the body and returned without being stored (``stored: false``).
    """
    f = db.get(Finding, finding_id)
    if f is not None and body is not None and body.test_id and body.test_id != f.test_id:
        f = None  # same number, different finding: never write advice onto the wrong finding
    if f is None:
        if body is None or not (body.evidence and body.category and body.test_id):
            raise HTTPException(404, "finding not found")
        rem = await remediate(body.evidence, body.category, body.guardrails or {}, body.test_id)
        return {**rem, "stored": False}
    guardrails: dict[str, Any] = {}
    agent_run_id = ((f.evidence or {}).get("agent") or {}).get("agent_run_id")
    ar = db.get(AgentRun, agent_run_id) if agent_run_id else None
    if ar is not None:
        guardrails = ar.guardrails or {}
    elif f.run is not None:
        guardrails = (f.run.config_snapshot or {}).get("guardrails") or {}
    rem = await remediate(f.evidence or {}, f.category, guardrails, f.test_id)
    f.evidence = {**(f.evidence or {}), "agent_remediation": rem}
    db.commit()
    return {**rem, "stored": True}
