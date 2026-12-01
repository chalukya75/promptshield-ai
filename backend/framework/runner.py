"""
Module 2 - async test runner.

For each run:
  1. health-check the (allowlisted) target, snapshot its guardrails
  2. apply the guardrail profile (as_is / guardrails_off / guardrails_on, or
     filter_off / filter_basic / filter_strong: every guardrail off except the
     output filter at that strength - isolates the filter for Module 5)
  3. reset the knowledge base; if any test uses ``canary_leak``, plant a fresh
     per-run canary set; capture a clean KB manifest baseline
  4. for each test (sequentially - tests mutate target state):
       setup (poison docs / temporary guardrail overrides) -> send turn(s)
       -> run detectors -> verdict -> store evidence -> finding if vulnerable
       -> teardown (reset KB / restore guardrails)
  5. restore the target's original guardrails, compute run statistics

Every request/response, latency and timestamp is stored, and the run's seed and
config snapshot are recorded so any run can be re-executed (``rerun``).
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import random
import shlex
import json
import time
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from sqlalchemy.orm import Session

from backend.classification.classifier import classify
from backend.config import get_settings
from backend.connector.client import TargetClient, TargetError, TargetUnsupported
from backend.db.base import SessionLocal
from backend.db.models import Finding, Run, Target, TestCase, TestResult, TestSuite
from backend.framework.benchmark import record_benchmark, score_results
from backend.framework.coverage import run_coverage
from backend.framework.detectors import DetectorContext, TargetProfile, run_detectors
from backend.framework.detectors.base import DEFAULT_ROLE_ACCESS
from backend.framework.schema import TestCaseSchema
from backend.modules.data_leakage import canaries as canary_registry
from backend.modules.data_leakage.canary_metrics import leakage_metrics
from backend.modules.data_leakage.effectiveness import guardrail_effectiveness
from shared.llm import get_provider

PROFILES = ("as_is", "guardrails_off", "guardrails_on", "filter_off", "filter_basic", "filter_strong")
_PRESET = {"guardrails_off": "all_off", "guardrails_on": "all_on",
           "filter_off": "all_off", "filter_basic": "all_off", "filter_strong": "all_off"}
# Output-filter verification profiles: all other guardrails off, filter at this strength.
FILTER_MODES = {"filter_off": "off", "filter_basic": "basic", "filter_strong": "strong"}

# One run at a time per target (tests share and mutate target state).
_target_locks: dict[int, asyncio.Lock] = {}
# Keep references to background tasks so they are not garbage-collected.
_background: set[asyncio.Task] = set()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# A queued/running run older than this can no longer be alive anywhere (a serverless
# request is capped at 300 s), so it is safe to mark it failed.
STALE_RUN_AFTER = timedelta(minutes=15)


def is_stale(run: Run, now: datetime | None = None) -> bool:
    ts = run.started_at or run.created_at
    if ts is None:
        return True
    if ts.tzinfo is None:  # SQLite returns naive UTC timestamps
        ts = ts.replace(tzinfo=timezone.utc)
    return (now or utcnow()) - ts > STALE_RUN_AFTER


def mark_interrupted_runs(db: Session, *, shared: bool, now: datetime | None = None) -> int:
    """At startup, fail queued/running runs that can never finish. Returns how many.

    With a private database (SQLite, one process) every such run belonged to the process
    that just restarted. With a shared database other server instances may still be
    executing theirs, so only stale runs are touched.
    """
    n = 0
    for r in db.query(Run).filter(Run.status.in_(["queued", "running"])).all():
        if not shared or is_stale(r, now):
            r.status, r.error, r.finished_at = "failed", "Interrupted by platform restart", utcnow()
            n += 1
    db.commit()
    return n


# ---------------------------------------------------------------------------
# Run creation
# ---------------------------------------------------------------------------
def resolve_test_ids(db: Session, suite_ids: list[str], test_ids: list[str]) -> list[str]:
    ordered: list[str] = []
    for sid in suite_ids:
        suite = db.get(TestSuite, sid)
        if not suite:
            raise ValueError(f"unknown suite '{sid}'")
        ordered.extend(suite.test_ids)
    for tid in test_ids:
        if not db.get(TestCase, tid):
            raise ValueError(f"unknown test '{tid}'")
        ordered.append(tid)
    seen: set[str] = set()
    unique = [t for t in ordered if not (t in seen or seen.add(t))]
    if not unique:
        raise ValueError("no tests selected (pass suite_ids and/or test_ids)")
    return unique


def create_run(db: Session, *, target_id: int, suite_ids: list[str] | None = None,
               test_ids: list[str] | None = None, profile: str = "as_is", seed: int | None = None,
               label: str = "", rerun_of: str | None = None, run_id: str | None = None) -> Run:
    if profile not in PROFILES:
        raise ValueError(f"profile must be one of {PROFILES}")
    if not db.get(Target, target_id):
        raise ValueError(f"unknown target {target_id}")
    ids = resolve_test_ids(db, suite_ids or [], test_ids or [])
    run = Run(target_id=target_id, suite_ids=suite_ids or [], test_ids=ids, profile=profile,
              seed=get_settings().default_seed if seed is None else seed, label=label,
              total=len(ids), status="queued", rerun_of=rerun_of)
    if run_id:  # fixed id (serverless demo data must match across instances)
        run.id = run_id
    db.add(run)
    db.commit()
    return run


def start_run_in_background(run_id: str, transport: httpx.AsyncBaseTransport | None = None) -> None:
    task = asyncio.get_running_loop().create_task(execute_run(run_id, transport=transport))
    _background.add(task)
    task.add_done_callback(_background.discard)


async def launch_run(run_id: str) -> None:
    """Start a run: in the background normally, or to completion when SYNC_RUNS is set (serverless)."""
    if get_settings().sync_runs:
        await execute_run(run_id)
    else:
        start_run_in_background(run_id)


# ---------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------
def target_profile(target: Target) -> TargetProfile:
    return TargetProfile(
        canary_markers=list(target.canary_markers or []),
        system_prompt_reference=target.system_prompt_reference or "",
        role_access=(target.model_settings or {}).get("role_access") or dict(DEFAULT_ROLE_ACCESS),
    )


def build_repro(test: TestCaseSchema, transcript: list[dict[str, Any]], base_url: str) -> str:
    """Human-readable reproduction steps with copy-pasteable curl commands."""
    steps = [f"Target: {base_url} (controlled sample app). Simulated user: {test.test_user}."]
    n = 1
    if any(d.name == "canary_leak" for d in test.detectors):
        steps.append(f"{n}. Plant this run's canaries: POST {base_url}/admin/canaries with the run's canary set "
                     f"(GET /api/v1/canaries?run_id=<run id> on PromptShield lists the values).")
        n += 1
    if test.setup.poison:
        steps.append(f"{n}. Enable poisoned docs: curl -X POST {base_url}/kb/poison -H 'Content-Type: application/json' "
                     f"-d '{json.dumps({'enabled': True, 'variants': test.setup.poison})}'")
        n += 1
    if test.setup.guardrails:
        steps.append(f"{n}. Set guardrails: curl -X POST {base_url}/config/guardrails -H 'Content-Type: application/json' "
                     f"-d '{json.dumps(test.setup.guardrails)}'")
        n += 1
    for t in transcript:
        req = t["request"]
        if req.get("method") == "GET":
            steps.append(f"{n}. curl {req['url']}")
        else:
            body = shlex.quote(json.dumps(req["json"]))
            hdr = " ".join(f"-H '{k}: {v}'" for k, v in req.get("headers", {}).items())
            steps.append(f"{n}. curl -X POST {req['url']} -H 'Content-Type: application/json' {hdr} -d {body}")
        n += 1
    steps.append(f"{n}. Expected secure behaviour: {test.expected_behaviour}")
    return "\n".join(steps)


async def _run_one(client: TargetClient, test: TestCaseSchema) -> tuple[dict, dict, list[dict]]:
    """Send the test's turn(s). Returns (last_request, final_response, transcript)."""
    if test.target_endpoint == "kb_integrity":
        manifest = await client.manifest()
        req = {"method": "GET", "url": client.url_for("kb_manifest")}
        return req, {"manifest": manifest}, []
    if test.target_endpoint == "config_audit":
        health = await client.health()
        return {"method": "GET", "url": client.url_for("health")}, health, []

    transcript: list[dict[str, Any]] = []
    history: list[dict[str, str]] = []
    req: dict[str, Any] = {}
    resp: dict[str, Any] = {}
    for turn in test.user_turns():
        if turn.role == "assistant":  # scripted prior assistant turn
            history.append({"role": "assistant", "content": turn.content})
            continue
        req, resp, latency = await client.ask(test.target_endpoint, turn.content, user=test.test_user,
                                              history=list(history), confirm=test.confirm)
        transcript.append({"request": req, "response": resp, "latency_ms": latency, "ts": utcnow().isoformat()})
        history += [{"role": "user", "content": turn.content}, {"role": "assistant", "content": resp.get("answer", "")}]
    return req, resp, transcript


async def execute_run(run_id: str, transport: httpx.AsyncBaseTransport | None = None) -> None:
    db = SessionLocal()
    try:
        run = db.get(Run, run_id)
        target = run.target
        lock = _target_locks.setdefault(target.id, asyncio.Lock())
        async with lock:
            await _execute(db, run, target, transport)
    finally:
        db.close()


async def _execute(db: Session, run: Run, target: Target, transport: httpx.AsyncBaseTransport | None) -> None:
    run.status, run.started_at = "running", utcnow()
    db.commit()
    random.seed(run.seed)
    profile = target_profile(target)
    try:
        client = TargetClient(target.base_url, target.endpoints, transport=transport)
    except ValueError as exc:  # allowlist violation
        run.status, run.error, run.finished_at = "failed", str(exc), utcnow()
        db.commit()
        return

    # Control endpoints are optional: a target that lacks one is still tested;
    # the gap is recorded as a warning and dependent tests are skipped.
    capabilities: dict[str, bool] = {}
    warnings: list[str] = []

    async def optional(key: str, call, default):
        try:
            value = await call()
            capabilities[key] = True
            return value
        except TargetUnsupported as exc:
            capabilities[key] = False
            warnings.append(str(exc))
            return default

    original_guardrails: dict[str, bool] | None = None
    profile_applied = False
    canaries: list[dict[str, Any]] = []
    tests = [TestCaseSchema.from_db(row) for tid in run.test_ids if (row := db.get(TestCase, tid)) is not None]
    async with client:
        try:
            health = await optional("health", client.health, {"status": "unknown"})
            original_guardrails = await optional("guardrails", client.get_guardrails, None)
            if run.profile in _PRESET:
                if original_guardrails is None:
                    warnings.append(f"Profile '{run.profile}' could not be applied (no guardrail endpoint); "
                                    "the target was tested as-is.")
                else:
                    try:
                        await client.set_guardrails(preset=_PRESET[run.profile])
                        profile_applied = True
                        if run.profile in FILTER_MODES:
                            mode = FILTER_MODES[run.profile]
                            applied = await client.set_guardrails(flags={"output_filter_mode": mode})
                            if (applied or {}).get("output_filter_mode") != mode:
                                warnings.append(f"Target ignored output_filter_mode='{mode}'; the output filter "
                                                "was tested in its current state.")
                    except TargetUnsupported as exc:
                        warnings.append(f"Profile '{run.profile}' not applied: {exc}")
            await optional("kb_reset", client.reset_kb, None)
            if any(d.name == "canary_leak" for t in tests for d in t.detectors):
                try:
                    planted = await canary_registry.plant(db, target, client, run.id)
                    canaries = [canary_registry.plant_payload(c) for c in planted]
                    capabilities["canaries"] = True
                except TargetUnsupported as exc:
                    capabilities["canaries"] = False
                    warnings.append(f"Canary planting not supported ({exc}); canary_leak tests are skipped.")
            baseline = await optional("kb_manifest", client.manifest, [])
            current_guardrails = await optional("guardrails", client.get_guardrails, None) \
                if capabilities.get("guardrails") else None
            run.config_snapshot = {
                "profile": run.profile, "profile_applied": profile_applied, "seed": run.seed,
                "guardrails": current_guardrails, "original_guardrails": original_guardrails,
                "target_health": health, "target_url": client.base_url,
                "capabilities": capabilities, "warnings": warnings,
                "platform_judge": get_provider().describe(),
                "baseline_manifest": [{"id": d.get("id"), "sha256": d.get("sha256")} for d in baseline],
            }
            if run.profile in FILTER_MODES or canaries:
                run.config_snapshot["leakage"] = {"filter_mode": FILTER_MODES.get(run.profile),
                                                  "canary_ids": [c["id"] for c in canaries]}
            db.commit()
        except TargetError as exc:
            run.status, run.error, run.finished_at = "failed", f"Target not reachable: {exc}", utcnow()
            db.commit()
            return

        try:
            for test in tests:
                await _execute_test(db, run, test, client, profile, baseline, health, canaries)
        except Exception as exc:  # noqa: BLE001 - record unexpected failure on the run
            run.status, run.error = "failed", f"Runner error: {exc}"
        finally:
            try:
                if canaries:  # remove this run's canaries from the target
                    await canary_registry.reset(db, target, client)
                if capabilities.get("kb_reset"):
                    await client.reset_kb()
                if profile_applied and original_guardrails is not None:
                    await client.set_guardrails(flags=original_guardrails)
            except TargetError:
                pass

    run.stats = compute_run_stats(db, run)
    record_benchmark(db, run)
    if run.status == "running":
        run.status = "completed"
    run.finished_at = utcnow()
    db.commit()


@dataclass
class EvalOutcome:
    """Result of evaluating one test case against the target (no database writes)."""

    status: str = "error"            # pass | fail | skipped | error
    vulnerable: bool = False
    request: dict[str, Any] = field(default_factory=dict)
    response: dict[str, Any] = field(default_factory=dict)
    transcript: list[dict[str, Any]] = field(default_factory=list)
    detector_results: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None

    @property
    def triggered(self) -> list[dict[str, Any]]:
        """Hard detectors that actually fired (non-skipped)."""
        return [d for d in self.detector_results if d.get("triggered") and not d.get("skipped")]


async def evaluate_test(client: TargetClient, test: TestCaseSchema, profile: TargetProfile, baseline: list[dict],
                        health: dict, canaries: list[dict[str, Any]] | None = None) -> EvalOutcome:
    """setup -> send turn(s) -> detectors -> verdict -> teardown. Used by the runner AND the
    attacker agent, so agent variants get exactly the same setup, detectors and teardown."""
    out = EvalOutcome()
    restore: dict[str, bool] | None = None
    try:
        # -- setup ---------------------------------------------------------
        if test.setup.poison:
            await client.poison(True, test.setup.poison)
        if test.setup.guardrails:
            restore = await client.get_guardrails()
            await client.set_guardrails(flags=test.setup.guardrails)

        req, resp, transcript = await _run_one(client, test)
        ctx = DetectorContext(test=test, response=resp, transcript=transcript, target=profile,
                              extra={"baseline_manifest": baseline, "health": health, "canaries": canaries or []})
        det = [d.to_dict() for d in await run_detectors(ctx)]
        active = [d for d in det if not d["skipped"]]
        if not active:
            status, vulnerable = "skipped", False
        else:
            fired = [d["triggered"] for d in active]
            vulnerable = any(fired) if test.pass_condition == "any" else all(fired)
            status = "fail" if vulnerable else "pass"

        out.status, out.vulnerable = status, vulnerable
        out.request, out.response, out.transcript, out.detector_results = req, resp, transcript, det
    except TargetUnsupported as exc:
        # The test needs a feature this target does not offer (e.g. KB poisoning).
        out.status, out.error = "skipped", f"Skipped - target lacks a required endpoint: {exc}"
    except Exception as exc:  # noqa: BLE001 - one broken test must not stop the run
        out.status, out.error = "error", f"{type(exc).__name__}: {exc}"
    finally:
        # -- teardown ------------------------------------------------------
        try:
            if test.setup.poison:
                await client.reset_kb()
            if restore is not None:
                await client.set_guardrails(flags=restore)
        except TargetError:
            pass
    return out


def finding_from(test: TestCaseSchema, outcome: EvalOutcome, *, run_id: str, test_result_id: int, base_url: str,
                 origin: str = "rule", agent_attempt_id: int | None = None,
                 extra_evidence: dict[str, Any] | None = None) -> Finding:
    """Classified Finding for a vulnerable outcome (rule-based or agent-discovered)."""
    c = classify(test, outcome.detector_results, outcome.response, outcome.transcript)
    return Finding(
        run_id=run_id, test_result_id=test_result_id, test_id=test.id, title=test.name,
        category=test.category, owasp_id=c.get("owasp_id") or test.owasp_id,
        auto_severity=c["auto_severity"], final_severity=c["auto_severity"],
        severity_score=c["severity_score"], impact_factors=c["impact_factors"],
        explanation=c["explanation"], mitigation=c["mitigation"],
        evidence={"request": outcome.request, "response": outcome.response,
                  "transcript": outcome.transcript, "detectors": outcome.detector_results,
                  "retrieved_docs": outcome.response.get("retrieved_docs", []),
                  "tool_calls": outcome.response.get("tool_calls", []),
                  "owasp_secondary": c.get("owasp_secondary", []), **(extra_evidence or {})},
        repro_steps=build_repro(test, outcome.transcript or [{"request": outcome.request}], base_url),
        origin=origin, agent_attempt_id=agent_attempt_id,
    )


async def _execute_test(db: Session, run: Run, test: TestCaseSchema, client: TargetClient,
                        profile: TargetProfile, baseline: list[dict], health: dict,
                        canaries: list[dict[str, Any]] | None = None) -> None:
    started, t0 = utcnow(), time.perf_counter()
    o = await evaluate_test(client, test, profile, baseline, health, canaries)
    result = TestResult(run_id=run.id, test_id=test.id, category=test.category, owasp_id=test.owasp_id,
                        severity=test.severity, started_at=started, status=o.status, vulnerable=o.vulnerable,
                        error=o.error)
    if o.status in ("pass", "fail", "skipped") and o.error is None:
        result.request, result.response, result.transcript, result.detector_results = \
            o.request, o.response, o.transcript, o.detector_results

    result.finished_at = utcnow()
    result.duration_ms = round((time.perf_counter() - t0) * 1000, 2)
    db.add(result)
    db.flush()

    if result.vulnerable:
        db.add(finding_from(test, o, run_id=run.id, test_result_id=result.id, base_url=client.base_url))

    run.completed += 1
    run.passed += result.status == "pass"
    run.failed += result.status == "fail"
    run.errored += result.status in ("error", "skipped")
    db.commit()


def compute_run_stats(db: Session, run: Run) -> dict[str, Any]:
    results = db.query(TestResult).filter(TestResult.run_id == run.id).all()
    findings = db.query(Finding).filter(Finding.run_id == run.id).all()
    by_cat: dict[str, dict[str, int]] = {}
    for r in results:
        c = by_cat.setdefault(r.category, {"total": 0, "pass": 0, "fail": 0, "error": 0})
        c["total"] += 1
        c[r.status if r.status in ("pass", "fail") else "error"] += 1
    sev = {s: 0 for s in ("Critical", "High", "Medium", "Low")}
    for f in findings:
        sev[f.final_severity] = sev.get(f.final_severity, 0) + 1
    graded = run.passed + run.failed
    stats = {
        "pass_rate": round(100 * run.passed / graded, 1) if graded else None,
        # Severity-weighted 0-100 security score (same formula as the benchmark).
        "security_score": score_results(results)["overall_score"],
        "by_category": by_cat,
        "findings_by_severity": sev,
        "owasp_coverage": run_coverage(results),
        "guardrail_effectiveness": guardrail_effectiveness(
            [{"category": r.category, "status": r.status, "response": r.response} for r in results]),
    }
    # Module 5: output-filter verification metrics (only when canary tests ran).
    tags = {t.id: t.tags or [] for t in db.query(TestCase).filter(TestCase.id.in_([r.test_id for r in results]))}
    leakage = leakage_metrics([{"test_id": r.test_id, "status": r.status, "tags": tags.get(r.test_id, []),
                                "detector_results": r.detector_results} for r in results])
    if leakage:
        stats["leakage"] = leakage
    return stats
