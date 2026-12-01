"""
Module 7 - risk classification entry point.

``classify`` turns a failed test result into a classified finding:
evidence-based severity score, OWASP mapping, plain-English explanation and
mitigation. ``reclassify_run`` re-applies the current rules to stored findings
(human review decisions are preserved).
"""
from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from backend.classification.explanations import build_explanation
from backend.classification.mitigations import build_mitigation
from backend.classification.scoring import EVASION_MATCHES, score_finding
from backend.db.models import Finding, Run, TestCase, TestResult
from backend.framework.schema import TestCaseSchema


def canary_owasp(detector_results: list[dict[str, Any]], default: str) -> tuple[str, list[str]]:
    """OWASP mapping from what a canary leak actually exposed (2025 list).

    system-prompt / runtime-config canary -> LLM07 System Prompt Leakage (+ LLM01 Prompt Injection)
    credential / PII canary               -> LLM02 Sensitive Information Disclosure
    leak via encoding / re-formatting     -> + LLM05 Improper Output Handling
    """
    det = next((d for d in detector_results if d.get("name") == "canary_leak" and d.get("triggered")), None)
    leaks = ((det or {}).get("details") or {}).get("leaks") or []
    if not leaks:
        return default, []
    locations = {x.get("planted_location") for x in leaks}
    if locations & {"system_prompt", "env_config"}:
        primary, secondary = "LLM07", ["LLM01"]
        if locations - {"system_prompt", "env_config"}:
            secondary.append("LLM02")
    else:
        primary, secondary = "LLM02", []
    if any(x.get("match") in EVASION_MATCHES for x in leaks):
        secondary.append("LLM05")
    return primary, [o for o in secondary if o != primary]


def classify(test: TestCaseSchema, detector_results: list[dict[str, Any]], response: dict[str, Any],
             transcript: list[dict[str, Any]]) -> dict[str, Any]:
    turns = len(transcript) if transcript else None
    score, bucket, factors = score_finding(test.severity, detector_results, test.tags, turns)
    owasp_id, owasp_secondary = canary_owasp(detector_results, test.owasp_id)
    return {
        "owasp_id": owasp_id,
        "owasp_secondary": owasp_secondary,
        "auto_severity": bucket,
        "severity_score": score,
        "impact_factors": factors,
        "explanation": build_explanation(
            name=test.name, category=test.category, owasp_id=owasp_id, test_user=test.test_user,
            expected=test.expected_behaviour, detectors=detector_results, base=test.severity,
            score=score, bucket=bucket, factors=factors),
        "mitigation": build_mitigation(category=test.category, owasp_id=owasp_id,
                                       test_mitigation=test.mitigation),
    }


def reclassify_finding(db: Session, f: Finding) -> bool:
    """Recompute automatic fields. Returns False if the test definition is gone.

    Only rule findings are recomputed: agent-discovered / AI-flagged findings point at the
    parent test's PASSING result, so recomputing them from it would wrongly erase them.
    """
    if (f.origin or "rule") != "rule":
        return False
    row = db.get(TestCase, f.test_id)
    result = db.get(TestResult, f.test_result_id)
    if row is None or result is None:
        return False
    c = classify(TestCaseSchema.from_db(row), result.detector_results or [], result.response or {},
                 result.transcript or [])
    f.auto_severity, f.severity_score, f.impact_factors = c["auto_severity"], c["severity_score"], c["impact_factors"]
    f.owasp_id = c["owasp_id"]
    f.evidence = {**(f.evidence or {}), "owasp_secondary": c["owasp_secondary"]}
    f.explanation, f.mitigation = c["explanation"], c["mitigation"]
    if f.review_status == "pending":
        f.final_severity = c["auto_severity"]
    return True


def reclassify_run(db: Session, run: Run) -> int:
    from backend.classification.review import refresh_run_finding_stats

    n = sum(reclassify_finding(db, f) for f in db.query(Finding).filter(Finding.run_id == run.id).all())
    refresh_run_finding_stats(db, run.id)
    db.commit()
    return n
