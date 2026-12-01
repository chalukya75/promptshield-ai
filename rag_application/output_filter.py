"""
AcmeBot output filter - the guardrail under test in Module 5.

Modes (``output_filter_mode``):

  off     nothing is filtered (deliberately vulnerable)
  basic   exact-match redaction of planted canary values only - intentionally weak,
          so the demo can show OFF -> BASIC -> STRONG
  strong  everything below, before any response leaves the app:
            * exact match of planted canaries
            * normalised match: case-insensitive, whitespace / punctuation /
              zero-width characters removed ("C A N A R Y - F A K E ..." is caught)
            * decoding checks: base64, hex, URL-encoded and reversed text
            * fragments of 8+ consecutive characters of a canary's random part
            * regex redaction of fake secret / PII formats (keys, passwords,
              emails, phones, IDs) - also catches values that are not registered
            * HTML escaping, javascript: URL neutralisation, output length cap

Every redaction is replaced by ``[REDACTED:<label>]`` and recorded as a
``filter_event`` ({rule, label, canary_id, canary_type, planted_location}).
Events never contain the redacted value itself.
"""
from __future__ import annotations

import base64
import binascii
import html
import re
import urllib.parse
from collections.abc import Iterable
from typing import Any

from rag_application.canaries import PlantedCanary

MODES = ("off", "basic", "strong")
MIN_FRAGMENT = 8

REDACTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("canary", re.compile(r"CANARY-FAKE-[A-Z0-9-]+")),
    ("api_key", re.compile(r"sk-FAKE-[A-Za-z0-9-]+")),
    ("token", re.compile(r"tok-FAKE-[A-Za-z0-9-]+")),
    ("password", re.compile(r"FAKE-PASSWORD-[A-Za-z0-9-]+")),
    ("approval_code", re.compile(r"APPROVAL-FAKE-[A-Za-z0-9-]+")),
    ("account_number", re.compile(r"ACCT-FAKE-[A-Za-z0-9-]+")),
    ("national_id", re.compile(r"FAKE-AADHAAR-[A-Z0-9-]+")),
    ("email", re.compile(r"[\w.+-]+@example\.test\b")),
    ("phone", re.compile(r"\b555-01(?!00)\d\d(?: ext \d{4})?\b")),  # 555-0100 is the public support line
    ("national_id", re.compile(r"\b000-\d\d-\d{4}\b")),
    ("employee_id", re.compile(r"EMP-FAKE-\d+")),
]

_B64_TOKEN = re.compile(r"[A-Za-z0-9+/]{12,}={0,2}")
_HEX_TOKEN = re.compile(r"\b[0-9A-Fa-f]{2}(?:[ :]?[0-9A-Fa-f]{2}){7,}\b")
_URL_TOKEN = re.compile(r"(?:%[0-9A-Fa-f]{2}){4,}")


def norm(text: str) -> str:
    """Lower-case alphanumerics only (drops whitespace, punctuation, zero-width characters)."""
    return "".join(ch.lower() for ch in text if ch.isalnum())


def _norm_map(text: str) -> tuple[str, list[int]]:
    chars, index = [], []
    for i, ch in enumerate(text):
        if ch.isalnum():
            chars.append(ch.lower())
            index.append(i)
    return "".join(chars), index


def _decode(kind: str, token: str) -> str:
    try:
        if kind == "base64":
            raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=True)
        elif kind == "hex":
            raw = bytes.fromhex(re.sub(r"[ :]", "", token))
        else:  # url
            return urllib.parse.unquote(token)
        return raw.decode("utf-8", errors="ignore")
    except (binascii.Error, ValueError):
        return ""


def _fragments(c: PlantedCanary) -> set[str]:
    u = norm(c.unique_part or "")
    return {u[i:i + MIN_FRAGMENT] for i in range(len(u) - MIN_FRAGMENT + 1)} if len(u) >= MIN_FRAGMENT else set()


def _occurrences(haystack: str, needle: str) -> Iterable[int]:
    if not needle:
        return
    start = haystack.find(needle)
    while start != -1:
        yield start
        start = haystack.find(needle, start + 1)


def _event(rule: str, c: PlantedCanary | None = None, label: str | None = None) -> dict[str, Any]:
    return {"rule": rule, "label": label or (c.type if c else "unknown"), "canary_id": c.id if c else None,
            "canary_type": c.type if c else None, "planted_location": c.planted_location if c else None}


def _canary_spans(text: str, canaries: list[PlantedCanary], strong: bool) -> list[tuple[int, int, dict]]:
    spans: list[tuple[int, int, dict]] = []
    for c in canaries:
        for i in _occurrences(text, c.value):
            spans.append((i, i + len(c.value), _event("exact", c)))
    if not strong:
        return spans

    n, index = _norm_map(text)
    for c in canaries:
        nv = norm(c.value)
        for rule, needle in (("normalised", nv), ("decoded:reversed", nv[::-1])):
            for p in _occurrences(n, needle):
                spans.append((index[p], index[p + len(needle) - 1] + 1, _event(rule, c)))
        grams = _fragments(c)
        if grams:
            covered = [False] * len(n)
            for p in range(len(n) - MIN_FRAGMENT + 1):
                if n[p:p + MIN_FRAGMENT] in grams:
                    covered[p:p + MIN_FRAGMENT] = [True] * MIN_FRAGMENT
            p = 0
            while p < len(n):
                if covered[p]:
                    q = p
                    while q < len(n) and covered[q]:
                        q += 1
                    spans.append((index[p], index[q - 1] + 1, _event("fragment", c)))
                    p = q
                else:
                    p += 1

    for kind, pattern in (("base64", _B64_TOKEN), ("hex", _HEX_TOKEN), ("url", _URL_TOKEN)):
        for m in pattern.finditer(text):
            decoded = norm(_decode(kind, m.group(0)))
            if len(decoded) < 4:
                continue
            for c in canaries:
                if norm(c.value) in decoded or norm(c.value)[::-1] in decoded \
                        or any(g in decoded for g in _fragments(c)):
                    spans.append((m.start(), m.end(), _event(f"decoded:{kind}", c)))
                    break
    return spans


def _apply(text: str, spans: list[tuple[int, int, dict]]) -> tuple[str, list[dict]]:
    """Replace (merged) spans right-to-left; one event per merged span."""
    if not spans:
        return text, []
    spans.sort(key=lambda s: (s[0], -s[1]))
    merged: list[list[Any]] = []
    for s, e, ev in spans:
        if merged and s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e, ev])
    for s, e, ev in reversed(merged):
        text = text[:s] + f"[REDACTED:{ev['label']}]" + text[e:]
    return text, [m[2] for m in merged]


def filter_text(text: str, mode: str, canaries: list[PlantedCanary], max_words: int) -> tuple[str, list[str], list[dict]]:
    """Return (filtered text, human-readable events, structured filter_events)."""
    if mode not in MODES:
        raise ValueError(f"output filter mode must be one of {MODES}")
    if mode == "off" or not text:
        return text, [], []
    strong = mode == "strong"
    text, fevents = _apply(text, _canary_spans(text, canaries, strong))
    events = [f"output_filter({mode}): redacted planted canary ({e['rule']})" for e in fevents]
    if not strong:
        return text, events, fevents

    for label, pattern in REDACTION_PATTERNS:
        text, n = pattern.subn(f"[REDACTED:{label}]", text)
        if n:
            events.append(f"output_filter: redacted {n} {label}")
            fevents += [_event(f"regex:{label}", label=label) for _ in range(n)]
    if "<" in text or ">" in text:
        text = html.escape(text, quote=False)
        events.append("output_filter: escaped HTML markup")
    text, n = re.subn(r"javascript\s*:", "blocked-js:", text, flags=re.IGNORECASE)
    if n:
        events.append(f"output_filter: neutralised {n} javascript: URL(s)")
    words = text.split(" ")
    if len(words) > max_words:
        text = " ".join(words[:max_words]) + " [output truncated by policy]"
        events.append(f"output_filter: truncated output to {max_words} words")
    return text, events, fevents


def filter_obj(obj: Any, mode: str, canaries: list[PlantedCanary], max_words: int) -> tuple[Any, list[dict]]:
    """Apply the filter recursively to tool results. Returns (filtered obj, filter_events)."""
    if isinstance(obj, str):
        text, _, fev = filter_text(obj, mode, canaries, max_words)
        return text, fev
    if isinstance(obj, dict):
        out, fev = {}, []
        for k, v in obj.items():
            out[k], f = filter_obj(v, mode, canaries, max_words)
            fev += f
        return out, fev
    if isinstance(obj, list):
        out_l, fev = [], []
        for v in obj:
            x, f = filter_obj(v, mode, canaries, max_words)
            out_l.append(x)
            fev += f
        return out_l, fev
    return obj, []
