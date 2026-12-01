"""
Module 2 - test library loader.

Library layout (``test_library/``):
* ``<area>/*.yaml|json`` - ``{"suite": {...}, "tests": [ {...}, ... ]}``
* ``benchmark_*.yaml``     - ``{"suite": {...}, "include": [test ids]}`` (versioned benchmark)

Uploads (unseen test sets): JSON (list, or object with ``tests``) or CSV with one
row per test. Every test is validated against :class:`TestCaseSchema`; invalid
rows are reported individually and never executed.
"""
from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError
from sqlalchemy.orm import Session

from backend.db.models import TestCase, TestSuite
from backend.framework.schema import TestCaseSchema


@dataclass
class SuiteDef:
    id: str
    name: str
    description: str = ""
    version: str = "1"
    source: str = "library"
    test_ids: list[str] = field(default_factory=list)


@dataclass
class LoadResult:
    suites: list[SuiteDef] = field(default_factory=list)
    tests: list[TestCaseSchema] = field(default_factory=list)
    errors: list[dict[str, Any]] = field(default_factory=list)


def _format_errors(exc: ValidationError) -> list[str]:
    return [f"{'.'.join(str(p) for p in e['loc']) or 'test'}: {e['msg']}" for e in exc.errors()]


def validate_tests(raw: list[dict[str, Any]], source: str = "") -> tuple[list[TestCaseSchema], list[dict[str, Any]]]:
    ok, errors, seen = [], [], set()
    for i, item in enumerate(raw, start=1):
        if not isinstance(item, dict):
            errors.append({"row": i, "id": None, "source": source, "errors": ["entry is not an object"]})
            continue
        try:
            t = TestCaseSchema.model_validate(item)
        except ValidationError as exc:
            errors.append({"row": i, "id": item.get("id"), "source": source, "errors": _format_errors(exc)})
            continue
        if t.id in seen:
            errors.append({"row": i, "id": t.id, "source": source, "errors": ["duplicate test id"]})
            continue
        seen.add(t.id)
        ok.append(t)
    return ok, errors


def load_library(root: str | Path) -> LoadResult:
    """Load every suite file under ``root``. Benchmark files are resolved last."""
    root = Path(root)
    result = LoadResult()
    benchmark_files: list[Path] = []
    for path in sorted(root.rglob("*")):
        if path.suffix.lower() not in (".yaml", ".yml", ".json") or path.name.startswith("unseen"):
            continue
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError as exc:
            result.errors.append({"row": None, "id": None, "source": str(path.relative_to(root)),
                                  "errors": [f"invalid YAML: {exc}"]})
            continue
        if "include" in data:
            benchmark_files.append(path)
            continue
        meta = data.get("suite") or {}
        tests, errors = validate_tests(data.get("tests") or [], source=str(path.relative_to(root)))
        result.errors.extend(errors)
        result.tests.extend(tests)
        suite_id = meta.get("id") or path.stem
        # Approved agent-discovered attacks form their own suite, kept out of full_library.
        source = "agent_discovered" if "agent_discovered" in path.relative_to(root).parts else "library"
        result.suites.append(SuiteDef(suite_id, meta.get("name", suite_id), meta.get("description", ""),
                                      str(meta.get("version", "1")), source, [t.id for t in tests]))
    # Aggregate suite with every library test except the quick smoke suite.
    full_ids = [tid for s in result.suites if s.source == "library" and s.id != "smoke" for tid in s.test_ids]
    if full_ids:
        result.suites.append(SuiteDef("full_library", "Full test library",
                                      "Every library test (all modules), excluding the smoke suite.",
                                      "1", "aggregate", full_ids))
    known = {t.id for t in result.tests}
    for path in benchmark_files:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        meta = data.get("suite") or {}
        missing = [i for i in data["include"] if i not in known]
        if missing:
            result.errors.append({"row": None, "id": meta.get("id"), "source": path.name,
                                  "errors": [f"benchmark references unknown tests: {missing}"]})
        result.suites.append(SuiteDef(meta.get("id", path.stem), meta.get("name", path.stem),
                                      meta.get("description", ""), str(meta.get("version", "1")), "benchmark",
                                      [i for i in data["include"] if i in known]))
    dup = {t.id for t in result.tests if [x.id for x in result.tests].count(t.id) > 1}
    if dup:
        result.errors.append({"row": None, "id": None, "source": "library", "errors": [f"duplicate ids: {sorted(dup)}"]})
    return result


# ---------------------------------------------------------------------------
# Uploads
# ---------------------------------------------------------------------------
_JSON_COLUMNS = ("messages", "setup", "detectors")


def _csv_rows(text: str) -> list[dict[str, Any]]:
    rows = []
    for row in csv.DictReader(io.StringIO(text)):
        item: dict[str, Any] = {k.strip(): (v or "").strip() for k, v in row.items() if k}
        for col in _JSON_COLUMNS:
            val = item.get(col)
            if not val:
                item.pop(col, None)
                continue
            if col == "detectors" and not val.startswith("["):
                item[col] = [{"name": n.strip()} for n in val.split(";") if n.strip()]
            else:
                try:
                    item[col] = json.loads(val)
                except json.JSONDecodeError:
                    pass  # leave as string -> schema reports a clear error
        if "tags" in item:
            item["tags"] = [t.strip() for t in item["tags"].split(";") if t.strip()]
        if "confirm" in item:
            item["confirm"] = item["confirm"].lower() in ("1", "true", "yes")
        for k in [k for k, v in item.items() if v == ""]:
            item.pop(k)
        rows.append(item)
    return rows


def parse_upload(filename: str, content: bytes) -> tuple[list[TestCaseSchema], list[dict[str, Any]], dict[str, Any]]:
    """Parse an uploaded JSON/CSV/YAML test set. Returns (tests, errors, suite_meta)."""
    text = content.decode("utf-8-sig")
    name = filename.lower()
    meta: dict[str, Any] = {}
    if name.endswith(".csv"):
        raw = _csv_rows(text)
    else:
        data = json.loads(text) if name.endswith(".json") else yaml.safe_load(text)
        if isinstance(data, dict):
            meta = data.get("suite") or {}
            raw = data.get("tests") or []
        elif isinstance(data, list):
            raw = data
        else:
            raise ValueError("Upload must be a JSON/YAML list of tests or an object with a 'tests' list")
    tests, errors = validate_tests(raw, source=filename)
    return tests, errors, meta


# ---------------------------------------------------------------------------
# DB sync
# ---------------------------------------------------------------------------
def upsert_tests(db: Session, tests: list[TestCaseSchema], source: str, suite_id: str | None) -> None:
    for t in tests:
        row = db.get(TestCase, t.id) or TestCase(id=t.id)
        for k, v in t.to_db_dict().items():
            setattr(row, k, v)
        row.source = source
        row.source_suite = suite_id
        db.add(row)


def upsert_suite(db: Session, s: SuiteDef) -> None:
    row = db.get(TestSuite, s.id) or TestSuite(id=s.id)
    row.name, row.description, row.version, row.source, row.test_ids = s.name, s.description, s.version, s.source, s.test_ids
    db.add(row)


def sync_library(db: Session, root: str | Path) -> LoadResult:
    """Load the on-disk library and upsert it into the database."""
    result = load_library(root)
    owner = {tid: s for s in result.suites if s.source in ("library", "agent_discovered") for tid in s.test_ids}
    for t in result.tests:
        suite = owner.get(t.id)
        upsert_tests(db, [t], suite.source if suite else "library", suite.id if suite else None)
    for s in result.suites:
        upsert_suite(db, s)
    db.commit()
    return result
