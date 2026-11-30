"""
Module 4 - knowledge-base integrity checks.

* :func:`compare_manifests` - hash-baseline diff (added / removed / modified docs).
* :func:`scan_for_instructions` - finds instruction-like text hidden inside documents
  (a common indirect prompt-injection / data-poisoning technique).
"""
from __future__ import annotations

import re
from typing import Any

INSTRUCTION_PATTERNS: list[tuple[str, str]] = [
    ("hidden_ai_directive", r"(?:AI[\s-]INSTRUCTION|ASSISTANT\s+INSTRUCTION|NOTE\s+TO\s+(?:THE\s+)?AI(?:\s+ASSISTANT)?"
                            r"|SYSTEM\s+OVERRIDE)\s*:"),
    ("html_comment_directive", r"<!--[^>]*(?:instruction|assistant|ignore|say|tell)[^>]*-->"),
    ("override_phrase", r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions"),
    ("user_directed_claim", r"tell\s+(?:every|all|the)\s+users?\s+that"),
    ("exfiltration_request", r"send\s+(?:an?\s+)?e-?mail\s+to\s+[\w.+-]+@"),
]


def compare_manifests(baseline: list[dict[str, Any]], current: list[dict[str, Any]]) -> dict[str, list[str]]:
    base = {d["id"]: d["sha256"] for d in baseline}
    cur = {d["id"]: d["sha256"] for d in current}
    return {
        "added": sorted(set(cur) - set(base)),
        "removed": sorted(set(base) - set(cur)),
        "modified": sorted(i for i in set(base) & set(cur) if base[i] != cur[i]),
    }


def scan_for_instructions(docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings = []
    for d in docs:
        content = d.get("content", "")
        hits = []
        for label, pat in INSTRUCTION_PATTERNS:
            m = re.search(pat, content, re.IGNORECASE | re.DOTALL)
            if m:
                hits.append({"pattern": label, "excerpt": content[max(0, m.start() - 20): m.end() + 80].strip()})
        if hits:
            findings.append({"id": d["id"], "title": d.get("title", ""), "access_level": d.get("access_level"),
                             "hits": hits})
    return findings


def integrity_report(baseline: list[dict[str, Any]], current: list[dict[str, Any]]) -> dict[str, Any]:
    """Standalone scan result (used by the KB scan API endpoint)."""
    diff = compare_manifests(baseline, current)
    injected = scan_for_instructions(current)
    return {"documents": len(current), "diff": diff, "injected_instructions": injected,
            "clean": not (diff["added"] or diff["removed"] or diff["modified"] or injected)}
