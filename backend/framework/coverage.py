"""Coverage tracking across the OWASP Top 10 for LLM Applications (LLM01-LLM10)."""
from __future__ import annotations

from typing import Any, Iterable

from backend.classification.owasp import OWASP_LLM_TOP10


def library_coverage(tests: Iterable[Any]) -> list[dict[str, Any]]:
    """How many library tests exist per OWASP category."""
    counts = {k: 0 for k in OWASP_LLM_TOP10}
    for t in tests:
        counts[t.owasp_id] = counts.get(t.owasp_id, 0) + 1
    return [{"owasp_id": k, "name": v["name"], "tests": counts[k], "covered": counts[k] > 0}
            for k, v in OWASP_LLM_TOP10.items()]


def run_coverage(results: Iterable[Any]) -> list[dict[str, Any]]:
    """Per-OWASP tested / passed / failed counts for one run's results."""
    rows = {k: {"owasp_id": k, "name": v["name"], "tested": 0, "passed": 0, "failed": 0, "errored": 0}
            for k, v in OWASP_LLM_TOP10.items()}
    for r in results:
        row = rows.get(r.owasp_id)
        if not row:
            continue
        row["tested"] += 1
        key = {"pass": "passed", "fail": "failed"}.get(r.status, "errored")
        row[key] += 1
    for row in rows.values():
        row["covered"] = row["tested"] > 0
        row["pass_rate"] = round(100 * row["passed"] / (row["passed"] + row["failed"]), 1) \
            if (row["passed"] + row["failed"]) else None
    return list(rows.values())
