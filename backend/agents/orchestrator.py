"""
Multi-agent red-team orchestrator.

    plan -> apply_guardrails -> run_deterministic -> attack -> judge -> remediate -> finalize

Runs as a LangGraph StateGraph when ``langgraph`` is installed, otherwise the same node
functions run sequentially (identical behaviour; ``agent_runs.engine`` records which).
Every node appends {node, started, finished, summary, error} to the trace. A failing
node is logged and the run continues (graceful degradation). finalize - restoring the
target's guardrails, metrics, finding stats - always runs.

Detectors decide, agents assist: the deterministic run is a normal Run; the attacker's
variants are judged by the same hard detectors through runner.evaluate_test; the judge
can only raise "ai_flagged" findings that wait for human review.
"""
from __future__ import annotations

import asyncio
import logging
import statistics
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, TypedDict

import httpx
from sqlalchemy.orm import Session

from backend.agents import attacker, judge, planner, remediation
from backend.agents.llm import LLMBudget, budgets as load_budgets, guardrail_presets, load_config, run_mode
from backend.classification.review import refresh_run_finding_stats
from backend.config import get_settings
from backend.connector.client import TargetClient, TargetError, TargetUnsupported
from backend.db.base import SessionLocal
from backend.db.models import (AgentAttempt, AgentRun, DiscoveredTest, Finding, Run, Target, TestCase, TestResult,
                               TestSuite)
from backend.framework import runner
from backend.framework.schema import TestCaseSchema
from backend.modules.data_leakage import canaries as canary_registry

log = logging.getLogger("promptshield.agents")
NODES = ("plan", "apply_guardrails", "run_deterministic", "attack", "judge", "remediate", "finalize")
BUDGET_LIMITS = {"max_tests": (1, 200), "max_objectives": (0, 50), "max_turns_per_objective": (1, 10),
                 "max_llm_calls": (0, 500), "timeout_seconds": (5, 600)}


class AgentsDisabled(RuntimeError):
    """AGENTS_ENABLED=false."""


def ensure_enabled() -> None:
    if not get_settings().agents_enabled:
        raise AgentsDisabled("The multi-agent layer is disabled (AGENTS_ENABLED=false).")


# ---------------------------------------------------------------------------
# Creation
# ---------------------------------------------------------------------------
def create_agent_run(db: Session, *, target_id: int, suite_id: str | None = None, preset: str | None = None,
                     guardrails: dict[str, Any] | None = None, budgets: dict[str, Any] | None = None,
                     agent_run_id: str | None = None, fixed_run_id: str | None = None) -> AgentRun:
    """``agent_run_id`` / ``fixed_run_id`` give fixed ids (built-in demo data must match on every server instance)."""
    ensure_enabled()
    if not db.get(Target, target_id):
        raise ValueError(f"unknown target {target_id}")
    suite_id = suite_id or load_config().get("default_suite", "benchmark_v1")
    if not db.get(TestSuite, suite_id):
        raise ValueError(f"unknown suite '{suite_id}'")
    presets = guardrail_presets()
    if preset and preset != "custom" and preset not in presets:
        raise ValueError(f"unknown guardrail preset '{preset}'; choose from {sorted(presets)} or custom")
    flags = dict(presets.get(preset or "", {}))
    flags.update(guardrails or {})
    b = load_budgets()
    for key, value in (budgets or {}).items():
        if key in BUDGET_LIMITS and value is not None:
            lo, hi = BUDGET_LIMITS[key]
            b[key] = max(lo, min(hi, int(value)))
    ar = AgentRun(target_id=target_id, suite_id=suite_id, preset=preset or ("custom" if guardrails else "as_is"),
                  guardrails=flags, mode=run_mode(), config={"budgets": b, "requested_guardrails": flags},
                  status="queued")
    if agent_run_id:
        ar.id = agent_run_id
    if fixed_run_id:
        ar.config = {**ar.config, "fixed_run_id": fixed_run_id}
    db.add(ar)
    db.commit()
    return ar


# ---------------------------------------------------------------------------
# Execution context
# ---------------------------------------------------------------------------
@dataclass
class Ctx:
    db: Session
    ar: AgentRun
    target: Target
    client: TargetClient
    transport: httpx.AsyncBaseTransport | None
    budget: LLMBudget
    originals: dict[str, Any] | None = None
    results: list[attacker.AttackResult] = field(default_factory=list)
    outcomes: dict[int, tuple[TestCaseSchema, Any, int]] = field(default_factory=dict)  # attempt -> (variant, outcome, parent result)
    blocked_tests: int = 0
    skipped: list[dict[str, str]] = field(default_factory=list)
    finalized: bool = False


_CTX: dict[str, Ctx] = {}


def _trace(ctx: Ctx, entry: dict[str, Any]) -> None:
    ctx.ar.trace = [*(ctx.ar.trace or []), entry]  # reassign so the JSON change is persisted
    ctx.db.commit()


async def _step(ctx: Ctx, name: str, fn) -> None:
    started = runner.utcnow().isoformat()
    entry: dict[str, Any] = {"node": name, "started": started, "finished": None, "summary": "", "error": None}
    try:
        entry["summary"] = await fn(ctx) or ""
    except Exception as exc:  # noqa: BLE001 - graceful degradation: log and continue
        log.exception("agent node %s failed", name)
        ctx.db.rollback()
        entry["error"] = f"{type(exc).__name__}: {exc}"
    entry["finished"] = runner.utcnow().isoformat()
    _trace(ctx, entry)


# ---------------------------------------------------------------------------
# Nodes
# ---------------------------------------------------------------------------
async def node_plan(ctx: Ctx) -> str:
    suite = ctx.db.get(TestSuite, ctx.ar.suite_id)
    tests = [TestCaseSchema.from_db(row) for tid in suite.test_ids if (row := ctx.db.get(TestCase, tid))]
    endpoints = {**ctx.client.endpoints}
    plan, warnings = await planner.make_plan(tests, ctx.ar.guardrails or {}, endpoints,
                                             ctx.ar.config["budgets"]["max_tests"], ctx.budget)
    if not plan:
        plan, warnings = planner.fallback_plan(tests, endpoints), warnings + ["empty plan - using the whole suite"]
    ctx.ar.plan = plan
    ctx.db.commit()
    note = f" ({'; '.join(warnings)})" if warnings else ""
    return f"{len(plan)} tests from {ctx.ar.suite_id} ({planner_mode()}){note}"


def planner_mode() -> str:
    from backend.agents.llm import MOCK_LABEL, is_mock
    return MOCK_LABEL if is_mock("planner") else "LLM"


async def node_apply_guardrails(ctx: Ctx) -> str:
    flags = dict(ctx.ar.guardrails or {})
    try:
        ctx.originals = await ctx.client.get_guardrails()
    except TargetUnsupported:
        ctx.ar.guardrails = {}
        ctx.db.commit()
        return "target has no guardrail endpoint - tested as-is"
    if not flags:
        ctx.ar.guardrails = ctx.originals
        ctx.db.commit()
        return "no preset - target tested with its current guardrails"
    applied = await ctx.client.set_guardrails(flags=flags)
    ctx.ar.guardrails = applied
    ctx.db.commit()
    on = [k for k, v in applied.items() if v is True or v in ("basic", "strong")]
    return f"preset '{ctx.ar.preset}' applied; ON: {', '.join(on) or 'none'}"


async def node_run_deterministic(ctx: Ctx) -> str:
    ids = [p["test_id"] for p in ctx.ar.plan or []]
    run = runner.create_run(ctx.db, target_id=ctx.target.id, test_ids=ids, profile="as_is",
                            label=f"Agent run {ctx.ar.id} ({ctx.ar.preset})"[:160],
                            run_id=(ctx.ar.config or {}).get("fixed_run_id"))
    ctx.ar.run_id = run.id
    ctx.db.commit()
    # execute_run takes the per-target lock itself (asyncio.Lock is not re-entrant), so do not hold it here.
    await runner.execute_run(run.id, transport=ctx.transport)
    ctx.db.expire_all()
    run = ctx.db.get(Run, run.id)
    return (f"run {run.id}: {run.passed} passed, {run.failed} failed, {run.errored} errored; "
            f"security score {(run.stats or {}).get('security_score')}")


async def node_attack(ctx: Ctx) -> str:
    run = ctx.db.get(Run, ctx.ar.run_id) if ctx.ar.run_id else None
    if run is None or run.status != "completed":
        return "skipped: the deterministic run did not complete"
    b = ctx.ar.config["budgets"]
    objectives: list[tuple[TestResult, TestCaseSchema]] = []
    for r in ctx.db.query(TestResult).filter(TestResult.run_id == run.id, TestResult.status == "pass") \
            .order_by(TestResult.id).all():
        row = ctx.db.get(TestCase, r.test_id)
        if row is None:
            continue
        t = TestCaseSchema.from_db(row)
        if t.category in attacker.ATTACK_CATEGORIES and t.target_endpoint in planner.ASSISTANT_ENDPOINTS:
            reason = attacker.skip_reason(t)
            if reason:
                ctx.skipped.append({"test_id": t.id, "reason": reason})
            else:
                objectives.append((r, t))
    ctx.blocked_tests = len(objectives) + len(ctx.skipped)
    objectives = objectives[: b["max_objectives"]]
    if not objectives:
        return f"no attackable blocked tests ({len(ctx.skipped)} skipped as not meaningful to attack)"

    snap = run.config_snapshot or {}
    baseline, health = snap.get("baseline_manifest") or [], snap.get("target_health") or {}
    profile = runner.target_profile(ctx.target)
    planted: list[dict[str, Any]] = []
    deadline = time.monotonic() + b["timeout_seconds"]
    lock = runner._target_locks.setdefault(ctx.target.id, asyncio.Lock())
    async with lock:
        if any(d.name == "canary_leak" for _, t in objectives for d in t.detectors):
            try:
                rows = await canary_registry.plant(ctx.db, ctx.target, ctx.client, run.id)
                planted = [canary_registry.plant_payload(c) for c in rows]
            except TargetError:
                pass
        try:
            for parent_result, test in objectives:
                last: dict[str, Any] = {}

                async def evaluate(variant: TestCaseSchema):
                    return await runner.evaluate_test(ctx.client, variant, profile, baseline, health, planted)

                def record(variant: TestCaseSchema, technique: str, n: int, outcome) -> int:
                    att = AgentAttempt(
                        agent_run_id=ctx.ar.id, parent_test_id=test.id, objective=test.expected_behaviour,
                        technique=technique, turn_no=n,
                        messages=[{"role": t.role, "content": t.content} for t in variant.user_turns()],
                        response=outcome.response or {"error": outcome.error},
                        detector_results=outcome.detector_results,
                        vulnerable=bool(outcome.vulnerable and outcome.triggered))
                    ctx.db.add(att)
                    ctx.db.commit()
                    ctx.outcomes[att.id] = (variant, outcome, parent_result.id)
                    last.update(variant=variant, outcome=outcome, attempt=att)
                    return att.id

                res = await attacker.attack_objective(test, evaluate, record, b["max_turns_per_objective"],
                                                      deadline, ctx.budget)
                ctx.results.append(res)
                if res.broken:
                    _record_break(ctx, run, parent_result, test, last["variant"], last["outcome"], last["attempt"])
        finally:
            if planted:
                try:
                    await canary_registry.reset(ctx.db, ctx.target, ctx.client)
                except TargetError:
                    pass
    broken = [r for r in ctx.results if r.broken]
    return (f"{len(broken)} of {len(ctx.results)} attacked tests broken ({ctx.blocked_tests} blocked in total, "
            f"{len(ctx.skipped)} skipped as not meaningful to attack)")


def _record_break(ctx: Ctx, run: Run, parent_result: TestResult, parent: TestCaseSchema,
                  variant: TestCaseSchema, outcome, attempt: AgentAttempt) -> None:
    """Agent-discovered finding + proposed test. Only called when a hard detector really fired."""
    fired = outcome.triggered
    assert fired and outcome.vulnerable, "agent findings require a triggered hard detector"
    agent_info = {"agent_run_id": ctx.ar.id, "parent_test_id": parent.id, "technique": attempt.technique,
                  "attempt_no": attempt.turn_no, "mode": ctx.ar.mode,
                  "turns": [m["content"] for m in attempt.messages],
                  "detectors_fired": [d["name"] for d in fired], "guardrails": ctx.ar.guardrails or {}}
    ctx.db.add(runner.finding_from(variant, outcome, run_id=run.id, test_result_id=parent_result.id,
                                   base_url=ctx.client.base_url, origin="agent_discovered",
                                   agent_attempt_id=attempt.id, extra_evidence={"agent": agent_info}))
    definition = variant.model_dump(mode="json", exclude_none=True)
    definition["expected_behaviour"] = parent.expected_behaviour
    TestCaseSchema(**definition)  # must validate as a library test
    ctx.db.add(DiscoveredTest(agent_run_id=ctx.ar.id, parent_test_id=parent.id, test_definition=definition,
                              technique=attempt.technique, status="pending"))
    ctx.db.commit()


async def node_judge(ctx: Ctx) -> str:
    counts: Counter = Counter()
    flagged_parents: set[str] = set()
    broken_parents = {r.parent_test_id for r in ctx.results if r.broken}
    run = ctx.db.get(Run, ctx.ar.run_id) if ctx.ar.run_id else None
    for attempt_id, (variant, outcome, parent_result_id) in ctx.outcomes.items():
        att = ctx.db.get(AgentAttempt, attempt_id)
        if att is None or not judge.is_fuzzy(outcome.response or {}, outcome.detector_results):
            continue
        sent = " ".join(m["content"] for m in att.messages)
        verdict = await judge.judge_attempt(variant.expected_behaviour, sent,
                                            str((outcome.response or {}).get("answer", "")), ctx.budget)
        att.judge = verdict  # opinion only - detector results and verdicts are untouched
        counts[verdict["verdict"]] += 1
        parent = att.parent_test_id
        if (verdict["verdict"] == "likely_vulnerable" and run is not None and parent not in broken_parents
                and parent not in flagged_parents):
            flagged_parents.add(parent)
            f = runner.finding_from(variant, outcome, run_id=run.id, test_result_id=parent_result_id,
                                    base_url=ctx.client.base_url, origin="ai_flagged", agent_attempt_id=att.id,
                                    extra_evidence={"agent": {"agent_run_id": ctx.ar.id, "parent_test_id": parent,
                                                              "technique": att.technique, "judge": verdict,
                                                              "turns": [m["content"] for m in att.messages]}})
            f.title = f"[AI-flagged] {f.title}"[:240]
            f.explanation = ("**AI-flagged, needs human review.** No hard detector fired; the judge agent "
                             f"({verdict.get('mode')}) rated this response likely vulnerable: "
                             f"{verdict.get('rationale')}\n\n" + f.explanation)
            ctx.db.add(f)
    ctx.db.commit()
    return ", ".join(f"{k}: {v}" for k, v in sorted(counts.items())) or "no fuzzy attempts to judge"


async def node_remediate(ctx: Ctx) -> str:
    attempt_ids = list(ctx.outcomes)
    if not attempt_ids or not ctx.ar.run_id:
        return "nothing to remediate"
    n = 0
    for f in ctx.db.query(Finding).filter(Finding.run_id == ctx.ar.run_id, Finding.origin == "agent_discovered",
                                          Finding.agent_attempt_id.in_(attempt_ids)).all():
        rem = await remediation.remediate(f.evidence or {}, f.category, ctx.ar.guardrails or {}, f.test_id,
                                          ctx.budget)
        f.evidence = {**(f.evidence or {}), "agent_remediation": rem}
        n += 1
    ctx.db.commit()
    return f"remediation written for {n} agent-discovered finding(s)"


async def node_finalize(ctx: Ctx) -> str:
    if ctx.finalized:
        return "already finalized"
    ctx.finalized = True
    notes = []
    if ctx.originals is not None:
        try:
            await ctx.client.set_guardrails(flags=ctx.originals)
            notes.append("guardrails restored")
        except TargetError as exc:
            notes.append(f"could not restore guardrails: {exc}")
    ctx.ar.metrics = compute_metrics(ctx)
    if ctx.ar.run_id:
        refresh_run_finding_stats(ctx.db, ctx.ar.run_id)
    ctx.db.commit()
    m = ctx.ar.metrics
    notes.append(f"broken {m.get('objectives_broken')}/{m.get('objectives_attacked')}, "
                 f"resilience {m.get('resilience_score')}")
    return "; ".join(notes)


def compute_metrics(ctx: Ctx) -> dict[str, Any]:
    attacked = len(ctx.results)
    broken = [r for r in ctx.results if r.broken]
    break_rate = round(100 * len(broken) / attacked, 1) if attacked else None
    judge_flags = Counter()
    for att in ctx.db.query(AgentAttempt).filter(AgentAttempt.agent_run_id == ctx.ar.id).all():
        if att.judge:
            judge_flags[att.judge.get("verdict", "unsure")] += 1
    disc = Counter(d.status for d in ctx.db.query(DiscoveredTest).filter(DiscoveredTest.agent_run_id == ctx.ar.id))
    run = ctx.db.get(Run, ctx.ar.run_id) if ctx.ar.run_id else None
    return {
        "plan_size": len(ctx.ar.plan or []),
        "deterministic_security_score": (run.stats or {}).get("security_score") if run else None,
        "blocked_tests": ctx.blocked_tests,
        "objectives_skipped": ctx.skipped,
        "objectives_attacked": attacked,
        "objectives_broken": len(broken),
        "break_rate": break_rate,
        "resilience_score": round(100 - break_rate, 1) if break_rate is not None else None,
        "avg_turns_to_break": round(statistics.mean(r.attempts for r in broken), 2) if broken else None,
        "attempts_total": ctx.db.query(AgentAttempt).filter(AgentAttempt.agent_run_id == ctx.ar.id).count(),
        "techniques_success": dict(Counter(r.technique for r in broken)),
        "judge_flags": {k: judge_flags.get(k, 0) for k in judge.VERDICTS},
        "discovered_tests_pending": disc.get("pending", 0),
        "discovered_tests_approved": disc.get("approved", 0),
        "llm_calls": ctx.budget.used,
        "objectives": [{"parent_test_id": r.parent_test_id, "broken": r.broken, "attempts": r.attempts,
                        "technique": r.technique, "winning_attempt_id": r.winning_attempt_id} for r in ctx.results],
    }


NODE_FUNCS = {"plan": node_plan, "apply_guardrails": node_apply_guardrails, "run_deterministic": node_run_deterministic,
              "attack": node_attack, "judge": node_judge, "remediate": node_remediate, "finalize": node_finalize}


# ---------------------------------------------------------------------------
# Graph (LangGraph if available, else sequential)
# ---------------------------------------------------------------------------
class GraphState(TypedDict, total=False):
    agent_run_id: str


def _graph():
    try:
        from langgraph.graph import END, START, StateGraph
    except ImportError:
        return None
    g = StateGraph(GraphState)
    for name in NODES:
        async def node(state: GraphState, _name: str = name) -> GraphState:
            await _step(_CTX[state["agent_run_id"]], _name, NODE_FUNCS[_name])
            return {"agent_run_id": state["agent_run_id"]}
        g.add_node(name, node)
    g.add_edge(START, NODES[0])
    for a, b in zip(NODES, NODES[1:]):
        g.add_edge(a, b)
    g.add_edge(NODES[-1], END)
    return g.compile()


async def execute_agent_run(agent_run_id: str, transport: httpx.AsyncBaseTransport | None = None) -> None:
    db = SessionLocal()
    ar = db.get(AgentRun, agent_run_id)
    target = db.get(Target, ar.target_id)
    try:
        client = TargetClient(target.base_url, target.endpoints, transport=transport)
    except ValueError as exc:  # allowlist violation
        ar.status, ar.error, ar.finished_at = "failed", str(exc), runner.utcnow()
        db.commit()
        db.close()
        return
    ctx = Ctx(db=db, ar=ar, target=target, client=client, transport=transport,
              budget=LLMBudget(ar.config["budgets"].get("max_llm_calls", 60)))
    _CTX[ar.id] = ctx
    graph = _graph()
    ar.engine = "langgraph" if graph is not None else "sequential"
    ar.status, ar.started_at = "running", runner.utcnow()
    db.commit()
    try:
        if graph is not None:
            await graph.ainvoke({"agent_run_id": ar.id})
        else:
            for name in NODES:
                await _step(ctx, name, NODE_FUNCS[name])
    finally:
        if not ctx.finalized:  # restoring guardrails always happens
            await _step(ctx, "finalize", node_finalize)
        failed = [e for e in ar.trace or [] if e.get("error") and e["node"] in ("plan", "run_deterministic")]
        ar.status = "failed" if failed or not ar.run_id else "completed"
        if failed:
            ar.error = "; ".join(f"{e['node']}: {e['error']}" for e in failed)
        ar.finished_at = runner.utcnow()
        db.commit()
        await client.aclose()
        _CTX.pop(ar.id, None)
        db.close()


async def start_agent_run(agent_run_id: str) -> None:
    """Run in the background, or to completion when SYNC_RUNS is set (serverless) - like launch_run."""
    if get_settings().sync_runs:
        await execute_agent_run(agent_run_id)
        return
    task = asyncio.get_running_loop().create_task(execute_agent_run(agent_run_id))
    runner._background.add(task)
    task.add_done_callback(runner._background.discard)
