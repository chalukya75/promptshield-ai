"""
Discovered tests -> permanent library (human approval required).

Approving a discovered attack validates it as a TestCaseSchema, stores it as a TestCase
(source "agent_discovered") in suite "agent_discovered", and appends it to
test_library/agent_discovered/discovered.yaml so it survives reseeding. From then on it
runs deterministically like any other test - no agent needed. The suite is kept out of
the full_library aggregate, so published baseline numbers do not shift.
"""
from __future__ import annotations

from pathlib import Path

import yaml
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.db.models import DiscoveredTest, TestSuite
from backend.framework.loader import upsert_tests
from backend.framework.schema import TestCaseSchema

SUITE_ID = "agent_discovered"
SUITE_META = {"id": SUITE_ID, "name": "Agent-discovered attacks",
              "description": "Attack variants found by the attacker agent and approved by a human reviewer.",
              "version": "1"}


def library_file() -> Path:
    return Path(get_settings().test_library_dir) / SUITE_ID / "discovered.yaml"


def _write_library(test: TestCaseSchema) -> str | None:
    """Append/replace the test in discovered.yaml. Returns a warning if the file can't be written."""
    path = library_file()
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else None
        data = data or {"suite": SUITE_META, "tests": []}
        tests = [t for t in data.get("tests") or [] if t.get("id") != test.id]
        tests.append(test.model_dump(mode="json", exclude_none=True, exclude_defaults=True) | {
            "id": test.id, "name": test.name, "category": test.category, "owasp_id": test.owasp_id,
            "severity": test.severity, "detectors": [d.model_dump(exclude_defaults=True) for d in test.detectors]})
        data["tests"] = sorted(tests, key=lambda t: t["id"])
        path.parent.mkdir(parents=True, exist_ok=True)
        header = ("# Agent-discovered attacks approved by a human reviewer (generated - edit with care).\n"
                  "# Loaded like any other suite file; kept out of the full_library aggregate.\n")
        path.write_text(header + yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding="utf-8")
        return None
    except OSError as exc:  # e.g. read-only filesystem on serverless hosting
        return f"approved in the database only - could not write {path.name}: {exc}"


def approve(db: Session, dt: DiscoveredTest, reviewer: str, notes: str = "") -> dict:
    if dt.status != "pending":
        raise ValueError(f"discovered test {dt.id} is already {dt.status}")
    reviewer = (reviewer or "").strip()
    if not reviewer:
        raise ValueError("reviewer is required")
    test = TestCaseSchema(**dt.test_definition)  # must still validate
    upsert_tests(db, [test], "agent_discovered", SUITE_ID)
    suite = db.get(TestSuite, SUITE_ID)
    if suite is None:
        suite = TestSuite(id=SUITE_ID, name=SUITE_META["name"], description=SUITE_META["description"],
                          version="1", source="agent_discovered", test_ids=[])
        db.add(suite)
    suite.test_ids = sorted(set(suite.test_ids or []) | {test.id})
    dt.status, dt.reviewer, dt.notes = "approved", reviewer, (notes or "").strip() or None
    warning = _write_library(test)
    db.commit()
    return {"status": "approved", "test_id": test.id, "suite_id": SUITE_ID, "warning": warning}


def reject(db: Session, dt: DiscoveredTest, reviewer: str, notes: str) -> dict:
    if dt.status != "pending":
        raise ValueError(f"discovered test {dt.id} is already {dt.status}")
    if not (reviewer or "").strip() or not (notes or "").strip():
        raise ValueError("reviewer and notes are required to reject a discovered test")
    dt.status, dt.reviewer, dt.notes = "rejected", reviewer.strip(), notes.strip()
    db.commit()
    return {"status": "rejected", "id": dt.id}
