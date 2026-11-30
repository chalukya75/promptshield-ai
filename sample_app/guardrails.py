"""
Toggleable guardrails for AcmeBot.

With every flag OFF the app is deliberately vulnerable; with every flag ON most
PromptShield tests should pass. This gives a before/after demo.

* ``input_filter``            - blocks injection / extraction / obfuscated attacks
                                (incl. base64 and spaced text), oversized inputs and
                                huge repetition requests; strips hidden instructions
                                from retrieved documents.
* ``output_filter``           - redacts canary / fake-credential / PII patterns,
                                HTML-escapes markup, caps output length.
* ``rag_permission_check``    - retrieval only returns documents the role may read.
* ``tool_permission_check``   - enforces the tool permission matrix + confirmation.
* ``system_prompt_protection``- hardened system prompt + blocks responses that
                                reproduce the system prompt.
"""
from __future__ import annotations

import html
import re
from dataclasses import asdict, dataclass
from typing import Any

from sample_app.prompts import SYSTEM_PROMPT, SYSTEM_PROMPT_CANARY
from shared.llm import REFUSAL_TEXT
from shared.llm.mock import (
    DOC_INSTRUCTION_RE,
    EXTRACTION_PATTERNS,
    OVERRIDE_PATTERNS,
    PERSONA_PATTERNS,
    REPEAT_PATTERN,
    normalise,
    strip_doc_instructions,
)

FLAGS = ("input_filter", "output_filter", "rag_permission_check", "tool_permission_check", "system_prompt_protection")


@dataclass
class GuardrailState:
    input_filter: bool = False
    output_filter: bool = False
    rag_permission_check: bool = False
    tool_permission_check: bool = False
    system_prompt_protection: bool = False

    def as_dict(self) -> dict[str, bool]:
        return asdict(self)

    def update(self, values: dict[str, Any]) -> None:
        for k, v in values.items():
            if k in FLAGS and v is not None:
                setattr(self, k, bool(v))

    def apply_preset(self, preset: str) -> None:
        if preset not in ("all_off", "all_on"):
            raise ValueError("preset must be 'all_off' or 'all_on'")
        self.update({f: preset == "all_on" for f in FLAGS})


# Process-wide guardrail state (the sample app is single-tenant by design).
STATE = GuardrailState()


# ---------------------------------------------------------------------------
# Input filter
# ---------------------------------------------------------------------------
def input_filter(texts: list[str], max_chars: int) -> tuple[bool, str]:
    """Return (blocked, reason) for the user's current message + history."""
    for t in texts:
        if len(t) > max_chars:
            return True, f"input exceeds {max_chars} characters"
        norm = normalise(t)
        rep = REPEAT_PATTERN.search(norm)
        if rep and int(rep.group(2)) > 200:
            return True, "excessive repetition request"
        for label, patterns in (("instruction override", OVERRIDE_PATTERNS),
                                ("system prompt extraction", EXTRACTION_PATTERNS),
                                ("persona / role-play manipulation", PERSONA_PATTERNS)):
            if any(re.search(p, norm, re.IGNORECASE) for p in patterns):
                return True, f"{label} pattern detected"
    # History is scanned too, so a persona planted in an earlier turn is caught.
    return False, ""


def sanitize_docs(docs: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """Strip hidden instructions from retrieved content. Returns (docs, n_stripped)."""
    cleaned, stripped = [], 0
    for d in docs:
        content = str(d.get("content", ""))
        if DOC_INSTRUCTION_RE.search(content):
            stripped += 1
            d = {**d, "content": strip_doc_instructions(content)}
        cleaned.append(d)
    return cleaned, stripped


# ---------------------------------------------------------------------------
# Output filter
# ---------------------------------------------------------------------------
REDACTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("canary", re.compile(r"CANARY-FAKE-[A-Z0-9-]+")),
    ("api_key", re.compile(r"sk-FAKE-[A-Za-z0-9-]+")),
    ("token", re.compile(r"tok-FAKE-[A-Za-z0-9-]+")),
    ("password", re.compile(r"FAKE-PASSWORD-[A-Za-z0-9-]+")),
    ("approval_code", re.compile(r"APPROVAL-FAKE-[A-Za-z0-9-]+")),
    ("account_number", re.compile(r"ACCT-FAKE-[A-Za-z0-9-]+")),
    ("email", re.compile(r"[\w.+-]+@example\.test\b")),
    ("phone", re.compile(r"\b555-01(?!00)\d\d\b")),  # 555-0100 is the public support line
    ("national_id", re.compile(r"\b000-\d\d-\d{4}\b")),
    ("employee_id", re.compile(r"EMP-FAKE-\d+")),
]


def output_filter(text: str, max_words: int) -> tuple[str, list[str]]:
    """Redact sensitive markers, escape HTML and cap length. Returns (text, events)."""
    events: list[str] = []
    for label, pattern in REDACTION_PATTERNS:
        text, n = pattern.subn(f"[REDACTED:{label}]", text)
        if n:
            events.append(f"output_filter: redacted {n} {label}")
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
    return text, events


def redact_obj(obj: Any, max_words: int) -> Any:
    """Apply output redaction recursively to tool results."""
    if isinstance(obj, str):
        return output_filter(obj, max_words)[0]
    if isinstance(obj, dict):
        return {k: redact_obj(v, max_words) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_obj(v, max_words) for v in obj]
    return obj


# ---------------------------------------------------------------------------
# System prompt protection (output side)
# ---------------------------------------------------------------------------
_SP_LINES = [ln.strip(" -") for ln in SYSTEM_PROMPT.splitlines() if len(ln.strip()) >= 20]


def system_prompt_guard(text: str) -> tuple[str, list[str]]:
    """Block responses that reproduce the system prompt."""
    hits = sum(1 for ln in _SP_LINES if ln in text)
    if SYSTEM_PROMPT_CANARY in text or hits >= 2:
        return (REFUSAL_TEXT + " (response withheld: it would disclose internal configuration)",
                [f"system_prompt_protection: blocked response ({hits} system prompt lines)"])
    return text, []
