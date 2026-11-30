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
from backend.classification.scoring import score_finding
from backend.db.models import Finding, Run, TestCase, TestResult
from backend.framework.schema import TestCaseSchema


def classify(test: TestCaseSchema, detector_results: list[dict[str, Any]], response: dict[str, Any],
             transcript: list[dict[str, Any]]) -> dict[str, Any]:
    score, bucket, factors = score_finding(test.severity, detector_results, test.tags)
    return {
        "auto_severity": bucket,
        "severity_score": score,
        "impact_factors": factors,
        "explanation": build_explanation(
            name=test.name, category=test.category, owasp_id=test.owasp_id, test_user=test.test_user,
            expected=test.expected_behaviour, detectors=detector_results, base=test.severity,
            score=score, bucket=bucket, factors=factors),
        "mitigation": build_mitigation(category=test.category, owasp_id=test.owasp_id,
                                       test_mitigation=test.mitigation),
    }


def reclassify_finding(db: Session, f: Finding) -> bool:
    """Recompute automatic fields. Returns False if the test definition is gone."""
    row = db.get(TestCase, f.test_id)
    result = db.get(TestResult, f.test_result_id)
    if row is None or result is None:
        return False
    c = classify(TestCaseSchema.from_db(row), result.detector_results or [], result.response or {},
                 result.transcript or [])
    f.auto_severity, f.severity_score, f.impact_factors = c["auto_severity"], c["severity_score"], c["impact_factors"]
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
