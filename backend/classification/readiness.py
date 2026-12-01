"""
Pre-deployment readiness verdict.

Turns a run's results into a go / no-go answer for shipping the target:

  inconclusive  run not completed, no graded tests, or no security score
  not_ready     any open Critical or High finding, or security score < threshold
  ready         otherwise

``findings_by_severity`` should exclude dismissed findings. The run's stored
``stats["findings_by_severity"]`` does, once a review has happened
(see :func:`backend.classification.review.refresh_run_finding_stats`), so the
verdict follows human review: dismissing a false-positive Critical can make a
run ready.
"""
from __future__ import annotations

from typing import Any

from backend.config import get_settings
from backend.db.models import Run

LABELS = {"ready": "READY FOR DEPLOYMENT", "not_ready": "NOT READY", "inconclusive": "INCONCLUSIVE"}
BLOCKING_SEVERITIES = ("Critical", "High")


def assess_readiness(*, status: str, security_score: float | None, findings_by_severity: dict[str, int] | None,
                     graded: int, min_score: float | None = None) -> dict[str, Any]:
    min_score = get_settings().readiness_min_score if min_score is None else float(min_score)
    sev = findings_by_severity or {}
    blocking = {s: int(sev.get(s) or 0) for s in BLOCKING_SEVERITIES}
    reasons: list[str] = []

    if status != "completed":
        verdict = "inconclusive"
        reasons.append(f"Run is {status}; a verdict needs a completed run.")
    elif graded <= 0 or security_score is None:
        verdict = "inconclusive"
        reasons.append("No tests were graded (all skipped or errored), so there is nothing to judge.")
    else:
        for s in BLOCKING_SEVERITIES:
            if blocking[s]:
                reasons.append(f"{blocking[s]} open {s} finding{'s' if blocking[s] != 1 else ''}.")
        if security_score < min_score:
            reasons.append(f"Security score {security_score:.1f} is below the required {min_score:.0f}.")
        verdict = "not_ready" if reasons else "ready"
        if verdict == "ready":
            reasons.append(f"No open Critical or High findings and security score {security_score:.1f} "
                           f">= {min_score:.0f}.")

    return {"verdict": verdict, "label": LABELS[verdict], "reasons": reasons,
            "min_score": min_score, "blocking": blocking}


def run_readiness(run: Run, min_score: float | None = None) -> dict[str, Any]:
    """Readiness for a stored run, from its live stats."""
    stats = run.stats or {}
    return assess_readiness(status=run.status, security_score=stats.get("security_score"),
                            findings_by_severity=stats.get("findings_by_severity"),
                            graded=(run.passed or 0) + (run.failed or 0), min_score=min_score)
