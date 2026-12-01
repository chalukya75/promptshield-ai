"""
Module 7 - human-in-the-loop review.

Security analysts confirm, modify or dismiss each automatically classified
finding (or reopen it). Every action is written to the ``reviews`` audit table,
and the run's severity statistics are refreshed so dashboards and reports
always use the *final* (human-reviewed) severity.

  confirm  -> review_status "confirmed", final severity unchanged
  modify   -> review_status "modified",  final severity = reviewer's choice (required)
  dismiss  -> review_status "dismissed", excluded from risk counts (notes required)
  reopen   -> review_status "pending",   final severity reset to the auto severity
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.db.models import Finding, Review, Run
from backend.framework.schema import SEVERITIES

ACTIONS = {"confirm": "confirmed", "modify": "modified", "dismiss": "dismissed", "reopen": "pending"}


class ReviewError(ValueError):
    """Invalid review request (unknown action, missing severity/notes, ...)."""


def apply_review(db: Session, finding: Finding, *, action: str, reviewer: str, notes: str = "",
                 severity: str | None = None) -> Finding:
    action = (action or "").strip().lower()
    if action not in ACTIONS:
        raise ReviewError(f"action must be one of {sorted(ACTIONS)}")
    reviewer = (reviewer or "").strip()
    if not reviewer:
        raise ReviewError("reviewer is required")
    notes = (notes or "").strip()
    previous = finding.final_severity

    if action == "modify":
        sev = (severity or "").strip().capitalize()
        if sev not in SEVERITIES:
            raise ReviewError(f"modify requires 'severity' to be one of {list(SEVERITIES)}")
        new = sev
    elif action == "dismiss":
        if not notes:
            raise ReviewError("dismiss requires 'notes' explaining why (e.g. false positive, accepted risk)")
        new = previous
    elif action == "reopen":
        new = finding.auto_severity
    else:  # confirm
        new = severity.strip().capitalize() if severity else previous
        if new not in SEVERITIES:
            raise ReviewError(f"severity must be one of {list(SEVERITIES)}")

    finding.final_severity = new
    finding.review_status = ACTIONS[action]
    finding.reviewer = None if action == "reopen" else reviewer
    finding.review_notes = notes or None
    finding.reviewed_at = None if action == "reopen" else datetime.now(timezone.utc)
    db.add(Review(finding_id=finding.id, action=action, previous_severity=previous, new_severity=new,
                  reviewer=reviewer, notes=notes))
    db.flush()
    refresh_run_finding_stats(db, finding.run_id)
    db.commit()
    return finding


def finding_summary(findings: list[Finding]) -> dict[str, Any]:
    """Live counts; dismissed findings are excluded from risk (severity/OWASP/category) counts, and so
    are AI-flagged findings no human has confirmed yet (detectors decide, agents assist)."""
    unconfirmed_ai = [f for f in findings if (f.origin or "rule") == "ai_flagged" and f.review_status == "pending"]
    active = [f for f in findings if f.review_status != "dismissed" and f not in unconfirmed_ai]
    sev = {s: 0 for s in SEVERITIES}
    sev.update(Counter(f.final_severity for f in active))
    return {
        "total": len(findings),
        "active": len(active),
        "by_severity": sev,
        "by_review_status": {s: 0 for s in ("pending", "confirmed", "modified", "dismissed")}
        | dict(Counter(f.review_status for f in findings)),
        "by_owasp": dict(sorted(Counter(f.owasp_id for f in active).items())),
        "by_category": dict(sorted(Counter(f.category for f in active).items())),
        "ai_flagged_unconfirmed": len(unconfirmed_ai),
        "reviewed_pct": round(100 * sum(f.review_status != "pending" for f in findings) / len(findings), 1)
        if findings else None,
    }


def refresh_run_finding_stats(db: Session, run_id: str) -> None:
    run = db.get(Run, run_id)
    if run is None:
        return
    s = finding_summary(db.query(Finding).filter(Finding.run_id == run_id).all())
    stats = dict(run.stats or {})
    stats["findings_by_severity"] = s["by_severity"]
    stats["findings_by_review_status"] = s["by_review_status"]
    run.stats = stats  # reassign so SQLAlchemy persists the JSON change
