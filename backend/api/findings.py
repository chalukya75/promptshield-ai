"""Module 7 API - findings list/detail, live summary and human-in-the-loop review."""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.api.serializers import finding_out, test_out
from backend.classification.review import ReviewError, apply_review, finding_summary
from backend.db.base import get_db
from backend.db.models import Finding, Run, TestCase

router = APIRouter(prefix="/findings", tags=["findings & review"])

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
FINDING_NOT_FOUND = "finding not found (it may have been deleted, or it was lost when the temporary hosted demo reset)"


class ReviewIn(BaseModel):
    action: Literal["confirm", "modify", "dismiss", "reopen"]
    reviewer: str = Field(..., min_length=1, max_length=120, examples=["analyst@acme-test.example"])
    notes: str = ""
    severity: str | None = Field(None, description="Required for 'modify': Critical | High | Medium | Low")


class BulkReviewIn(BaseModel):
    finding_ids: list[int] = Field(..., min_length=1)
    action: Literal["confirm", "dismiss", "reopen"]
    reviewer: str = Field(..., min_length=1, max_length=120)
    notes: str = ""


def _filtered(db: Session, run_id: str | None, target_id: int | None, severity: str | None, owasp_id: str | None,
              category: str | None, review_status: str | None):
    q = db.query(Finding)
    if run_id:
        q = q.filter(Finding.run_id == run_id)
    if target_id:
        q = q.join(Run, Run.id == Finding.run_id).filter(Run.target_id == target_id)
    if severity:
        q = q.filter(Finding.final_severity == severity.capitalize())
    if owasp_id:
        q = q.filter(Finding.owasp_id == owasp_id.upper())
    if category:
        q = q.filter(Finding.category == category)
    if review_status:
        q = q.filter(Finding.review_status == review_status)
    return q


@router.get("")
def list_findings(run_id: str | None = None, target_id: int | None = None, severity: str | None = None,
                  owasp_id: str | None = None, category: str | None = None, review_status: str | None = None,
                  sort: Literal["score", "severity", "newest", "oldest"] = "score",
                  limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                  db: Session = Depends(get_db)):
    if run_id and db.get(Run, run_id) is None:
        # On the hosted demo each server instance has its own database, so a run created on one
        # instance can be missing on another. Say so instead of returning an empty list.
        raise HTTPException(404, f"run {run_id} not found (it may have been deleted, or it was lost when the temporary hosted demo reset)")
    rows = _filtered(db, run_id, target_id, severity, owasp_id, category, review_status).all()
    # Summary for the same run/target, computed in the same request so the counts always match the list.
    run_summary = finding_summary(_filtered(db, run_id, target_id, None, None, None, None).all())
    if sort == "score":
        rows.sort(key=lambda f: (-f.severity_score, f.id))
    elif sort == "severity":
        rows.sort(key=lambda f: (SEVERITY_ORDER.get(f.final_severity, 9), -f.severity_score))
    elif sort == "newest":
        rows.sort(key=lambda f: f.created_at, reverse=True)
    else:
        rows.sort(key=lambda f: f.created_at)
    return {"total": len(rows), "items": [finding_out(f) for f in rows[offset: offset + limit]],
            "summary": run_summary}


@router.get("/summary")
def summary(run_id: str | None = None, target_id: int | None = None, db: Session = Depends(get_db)):
    """Live counts by final severity / review status / OWASP / category (dismissed excluded from risk)."""
    return finding_summary(_filtered(db, run_id, target_id, None, None, None, None).all())


@router.get("/{finding_id}")
def get_finding(finding_id: int, db: Session = Depends(get_db)):
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(404, FINDING_NOT_FOUND)
    test = db.get(TestCase, f.test_id)
    run = db.get(Run, f.run_id)
    return finding_out(f, full=True) | {
        "test": test_out(test) if test else None,
        "run": {"id": run.id, "label": run.label, "profile": run.profile, "target_id": run.target_id,
                "target_name": run.target.name if run.target else None} if run else None,
    }


@router.post("/{finding_id}/review")
def review(finding_id: int, body: ReviewIn, db: Session = Depends(get_db)):
    """Human review: confirm, modify (with severity), dismiss (with notes) or reopen a finding."""
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(404, FINDING_NOT_FOUND)
    try:
        apply_review(db, f, action=body.action, reviewer=body.reviewer, notes=body.notes, severity=body.severity)
    except ReviewError as exc:
        raise HTTPException(400, str(exc)) from exc
    return finding_out(f, full=True)


@router.post("/review-bulk")
def review_bulk(body: BulkReviewIn, db: Session = Depends(get_db)):
    """Apply the same review action to several findings (e.g. confirm all Critical findings)."""
    done, errors = [], []
    for fid in body.finding_ids:
        f = db.get(Finding, fid)
        if not f:
            errors.append({"id": fid, "error": "not found"})
            continue
        try:
            apply_review(db, f, action=body.action, reviewer=body.reviewer, notes=body.notes)
            done.append(fid)
        except ReviewError as exc:
            errors.append({"id": fid, "error": str(exc)})
    return {"reviewed": done, "errors": errors}
