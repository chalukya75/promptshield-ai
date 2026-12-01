"""ORM -> JSON helpers for API responses."""
from __future__ import annotations

from typing import Any

from backend.classification.owasp import owasp_name
from backend.classification.readiness import run_readiness
from backend.db.models import Finding, Run, Target, TestCase, TestResult, TestSuite


def target_out(t: Target) -> dict[str, Any]:
    return {"id": t.id, "name": t.name, "base_url": t.base_url, "description": t.description,
            "endpoints": t.endpoints, "model_settings": t.model_settings, "test_users": t.test_users,
            "canary_markers": t.canary_markers, "has_system_prompt_reference": bool(t.system_prompt_reference),
            "last_health": t.last_health, "last_health_at": t.last_health_at, "created_at": t.created_at}


def test_out(t: TestCase) -> dict[str, Any]:
    return {"id": t.id, "name": t.name, "category": t.category, "owasp_id": t.owasp_id,
            "owasp_name": owasp_name(t.owasp_id), "severity": t.severity, "description": t.description,
            "target_endpoint": t.target_endpoint, "test_user": t.test_user, "setup": t.setup,
            "payload": t.payload, "messages": t.messages, "confirm": (t.request_options or {}).get("confirm", False),
            "repeat": (t.request_options or {}).get("repeat", 1),
            "expected_behaviour": t.expected_behaviour, "detectors": t.detectors,
            "pass_condition": t.pass_condition, "mitigation": t.mitigation, "tags": t.tags,
            "source": t.source, "source_suite": t.source_suite}


def suite_out(s: TestSuite) -> dict[str, Any]:
    return {"id": s.id, "name": s.name, "description": s.description, "version": s.version,
            "source": s.source, "test_count": len(s.test_ids), "test_ids": s.test_ids, "created_at": s.created_at}


def run_out(r: Run, include_stats: bool = True) -> dict[str, Any]:
    out = {"id": r.id, "label": r.label, "target_id": r.target_id,
           "target_name": r.target.name if r.target else None, "suite_ids": r.suite_ids,
           "profile": r.profile, "seed": r.seed, "status": r.status, "total": r.total,
           "completed": r.completed, "passed": r.passed, "failed": r.failed, "errored": r.errored,
           "progress_pct": round(100 * r.completed / r.total, 1) if r.total else 0.0,
           "error": r.error, "rerun_of": r.rerun_of, "created_at": r.created_at,
           "started_at": r.started_at, "finished_at": r.finished_at,
           # Go / no-go verdict, computed at read time so reviews and threshold changes apply at once.
           "readiness": run_readiness(r)}
    if include_stats:
        snap = dict(r.config_snapshot or {})
        snap.pop("baseline_manifest", None)
        out |= {"stats": r.stats, "config_snapshot": snap, "test_ids": r.test_ids}
    return out


def result_out(r: TestResult, full: bool = False) -> dict[str, Any]:
    out = {"id": r.id, "run_id": r.run_id, "test_id": r.test_id, "status": r.status, "vulnerable": r.vulnerable,
           "category": r.category, "owasp_id": r.owasp_id, "severity": r.severity, "error": r.error,
           "duration_ms": r.duration_ms, "started_at": r.started_at, "finished_at": r.finished_at,
           "answer_preview": str((r.response or {}).get("answer", ""))[:200],
           "detectors_fired": [d["name"] for d in (r.detector_results or []) if d.get("triggered")]}
    if full:
        out |= {"request": r.request, "response": r.response, "transcript": r.transcript,
                "detector_results": r.detector_results}
    return out


def finding_out(f: Finding, full: bool = False) -> dict[str, Any]:
    out = {"id": f.id, "run_id": f.run_id, "test_id": f.test_id, "title": f.title, "category": f.category,
           "owasp_id": f.owasp_id, "owasp_name": owasp_name(f.owasp_id), "auto_severity": f.auto_severity,
           "final_severity": f.final_severity, "severity_score": f.severity_score,
           "review_status": f.review_status, "reviewer": f.reviewer, "reviewed_at": f.reviewed_at,
           "impact_factors": sorted((f.impact_factors or {}).keys()),
           "target_id": f.run.target_id if f.run else None, "profile": f.run.profile if f.run else None,
           "origin": f.origin or "rule", "agent_attempt_id": f.agent_attempt_id,
           "created_at": f.created_at}
    if full:
        out |= {"explanation": f.explanation, "mitigation": f.mitigation, "evidence": f.evidence,
                "repro_steps": f.repro_steps, "impact_factors": f.impact_factors, "review_notes": f.review_notes,
                "test_result_id": f.test_result_id,
                "reviews": [{"id": rv.id, "action": rv.action, "previous_severity": rv.previous_severity,
                             "new_severity": rv.new_severity, "reviewer": rv.reviewer, "notes": rv.notes,
                             "created_at": rv.created_at} for rv in f.reviews]}
    return out
