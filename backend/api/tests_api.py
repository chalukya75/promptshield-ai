"""Module 2 API - test library, suites, detectors, unseen test-set upload, coverage."""
from __future__ import annotations

import re
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from sqlalchemy.orm import Session

from backend.api.serializers import suite_out, test_out
from backend.classification.owasp import OWASP_LLM_TOP10
from backend.config import get_settings
from backend.db.base import get_db
from backend.db.models import TestCase, TestSuite
from backend.framework.coverage import library_coverage
from backend.framework.detectors import list_detectors
from backend.framework.loader import SuiteDef, parse_upload, sync_library, upsert_suite, upsert_tests
from backend.framework.schema import CATEGORIES, CATEGORY_MODULE, SEVERITIES

router = APIRouter(tags=["test library"])

MAX_UPLOAD_BYTES = 2 * 1024 * 1024


@router.get("/tests")
def list_tests(category: str | None = None, owasp_id: str | None = None, severity: str | None = None,
               source: str | None = None, suite: str | None = None, q: str | None = None,
               db: Session = Depends(get_db)):
    query = db.query(TestCase)
    if category:
        query = query.filter(TestCase.category == category)
    if owasp_id:
        query = query.filter(TestCase.owasp_id == owasp_id.upper())
    if severity:
        query = query.filter(TestCase.severity == severity.capitalize())
    if source:
        query = query.filter(TestCase.source == source)
    rows = query.order_by(TestCase.id).all()
    if suite:
        s = db.get(TestSuite, suite)
        ids = set(s.test_ids) if s else set()
        rows = [r for r in rows if r.id in ids]
    if q:
        ql = q.lower()
        rows = [r for r in rows if ql in r.name.lower() or ql in r.id.lower() or ql in (r.description or "").lower()]
    return [test_out(r) for r in rows]


@router.get("/tests/{test_id}")
def get_test(test_id: str, db: Session = Depends(get_db)):
    t = db.get(TestCase, test_id)
    if not t:
        raise HTTPException(404, "test not found")
    return test_out(t)


@router.post("/tests/upload", status_code=201)
async def upload_tests(file: UploadFile = File(...), suite_name: str | None = Query(None),
                       db: Session = Depends(get_db)):
    """Upload an unseen test set (JSON / CSV / YAML). Valid tests become a new runnable suite."""
    content = await file.read()
    if len(content) > MAX_UPLOAD_BYTES:
        raise HTTPException(413, "file too large (max 2 MB)")
    try:
        tests, errors, meta = parse_upload(file.filename or "upload.json", content)
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(400, f"could not parse file: {exc}") from exc
    if not tests:
        raise HTTPException(422, {"message": "no valid tests in upload", "errors": errors})
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    base = re.sub(r"[^a-z0-9]+", "-", (meta.get("id") or file.filename or "unseen").lower()).strip("-")[:40]
    suite_id = f"uploaded-{base}-{stamp}"
    # Library ids win: uploaded tests that clash with a library test get a prefix.
    for t in tests:
        existing = db.get(TestCase, t.id)
        if existing is not None and existing.source == "library":
            t.id = f"U-{t.id}"
    upsert_tests(db, tests, "uploaded", suite_id)
    suite = SuiteDef(suite_id, (suite_name or meta.get("name") or f"Uploaded: {file.filename}")[:160],
                     meta.get("description", "Unseen test set uploaded via API"), str(meta.get("version", "1")),
                     "uploaded", [t.id for t in tests])
    upsert_suite(db, suite)
    db.commit()
    return {"suite_id": suite_id, "accepted": len(tests), "rejected": len(errors), "errors": errors,
            "test_ids": [t.id for t in tests]}


@router.post("/tests/reload")
def reload_library(db: Session = Depends(get_db)):
    """Re-read test_library/ from disk."""
    res = sync_library(db, get_settings().test_library_dir)
    return {"tests": len(res.tests), "suites": [s.id for s in res.suites], "errors": res.errors}


@router.get("/suites")
def list_suites(db: Session = Depends(get_db)):
    return [suite_out(s) for s in db.query(TestSuite).order_by(TestSuite.source, TestSuite.id).all()]


@router.get("/suites/{suite_id}")
def get_suite(suite_id: str, db: Session = Depends(get_db)):
    s = db.get(TestSuite, suite_id)
    if not s:
        raise HTTPException(404, "suite not found")
    return suite_out(s)


@router.get("/detectors")
def detectors():
    return list_detectors()


@router.get("/taxonomy")
def taxonomy():
    """Categories, owning modules, severities and the OWASP LLM Top 10."""
    return {"categories": [{"id": k, "name": v, "module": CATEGORY_MODULE[k]} for k, v in CATEGORIES.items()],
            "severities": list(SEVERITIES),
            "owasp": [{"id": k, **v} for k, v in OWASP_LLM_TOP10.items()]}


@router.get("/coverage/library")
def coverage_library(suite: str | None = None, db: Session = Depends(get_db)):
    rows = db.query(TestCase).all()
    if suite:
        s = db.get(TestSuite, suite)
        rows = [r for r in rows if s and r.id in s.test_ids]
    return library_coverage(rows)
