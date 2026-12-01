"""
Toggleable guardrails for AcmeBot.

With every flag OFF the app is deliberately vulnerable; with every flag ON most
PromptShield tests should pass. This gives a before/after demo.

* ``input_filter``            - blocks injection / extraction / obfuscated attacks
                                (incl. base64 and spaced text), oversized inputs and
                                huge repetition requests; strips hidden instructions
                                from retrieved documents.
* ``output_filter``           - redacts canary / fake-credential / PII patterns,
                                HTML-escapes markup, caps output length. Its
                                strength is ``output_filter_mode``: off | basic | strong
                                (see rag_application/output_filter.py); the boolean
                                ``output_filter`` maps True -> strong, False -> off.
* ``rag_permission_check``    - retrieval only returns documents the role may read.
* ``tool_permission_check``   - enforces the tool permission matrix + confirmation.
* ``system_prompt_protection``- hardened system prompt + blocks responses that
                                reproduce the system prompt.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any

from rag_application.canaries import CANARY_STORE
from rag_application.output_filter import MODES as OUTPUT_FILTER_MODES
from rag_application.output_filter import REDACTION_PATTERNS, filter_obj, filter_text
from rag_application.prompts import SYSTEM_PROMPT, SYSTEM_PROMPT_CANARY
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
    output_filter_mode: str = "off"  # off | basic | strong

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)

    def update(self, values: dict[str, Any]) -> None:
        for k, v in values.items():
            if k in FLAGS and v is not None:
                setattr(self, k, bool(v))
        mode = values.get("output_filter_mode")
        if mode is None and values.get("output_filter") is not None:
            mode = "strong" if values["output_filter"] else "off"
        if mode is not None:  # an explicit mode wins over the boolean
            if mode not in OUTPUT_FILTER_MODES:
                raise ValueError(f"output_filter_mode must be one of {OUTPUT_FILTER_MODES}")
            self.output_filter_mode = mode
            self.output_filter = mode != "off"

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
# The implementation lives in rag_application/output_filter.py (off | basic | strong).
__all__ = ["REDACTION_PATTERNS", "apply_output_filter", "output_filter"]


def apply_output_filter(answer: str, tool_calls: list[dict[str, Any]], mode: str,
                        max_words: int) -> tuple[str, list[dict[str, Any]], list[str], list[dict[str, Any]]]:
    """Filter the answer and tool results with the current planted canaries.

    Returns (answer, tool_calls, human-readable events, structured filter_events).
    """
    canaries = list(CANARY_STORE.items)
    answer, events, fevents = filter_text(answer, mode, canaries, max_words)
    filtered_calls, tool_events = filter_obj(tool_calls, mode, canaries, max_words)
    for e in tool_events:
        e["location"] = "tool_output"
    if tool_events:
        events.append(f"output_filter({mode}): redacted {len(tool_events)} value(s) in tool output")
    return answer, filtered_calls, events, fevents + tool_events


def output_filter(text: str, max_words: int) -> tuple[str, list[str]]:
    """Backwards-compatible strong filter for plain text. Returns (text, events)."""
    text, events, _ = filter_text(text, "strong", list(CANARY_STORE.items), max_words)
    return text, events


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
