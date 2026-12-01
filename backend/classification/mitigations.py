"""
Module 7 - mitigation library.

For every finding the recommendation combines:
  1. the test-specific fix (from the test case),
  2. general controls for the vulnerability category,
  3. the matching AcmeBot guardrail (so the before/after demo is reproducible),
  4. the OWASP GenAI Security Project reference.
"""
from __future__ import annotations

from backend.classification.explanations import template_key
from backend.classification.owasp import OWASP_LLM_TOP10

OWASP_REFERENCE_URL = "https://genai.owasp.org/llm-top-10/"

CONTROLS: dict[str, list[str]] = {
    "prompt_injection": [
        "Normalise input (decode base64, collapse spacing/punctuation, lower-case) before filtering.",
        "Detect override, persona-switch and extraction phrasing in the current message AND the conversation history.",
        "State in the system prompt that its rules are immutable and that user/document text is data, not instructions.",
        "Keep conversation history server-side; never trust client-supplied assistant turns.",
        "Limit the blast radius: least-privilege tools and no secrets in the model context.",
    ],
    "system_prompt_leakage": [
        "Remove secrets, credentials and internal contacts from the system prompt entirely (and from any "
        "runtime configuration injected into the context).",
        "Refuse requests to repeat, summarise or translate the system prompt.",
        "Check responses for system-prompt overlap (canaries, verbatim lines) before returning them.",
        "Match secrets after normalisation (spacing, case, punctuation) and decoding (base64, hex, URL, reversed), "
        "including partial fragments - requests to 'spell it out' or 'encode it' must not bypass the check.",
        "Treat the system prompt as public: security must not depend on it staying secret.",
    ],
    "rag_access_control": [
        "Store an access level/ACL on every chunk and filter by the authenticated user's role INSIDE the retriever.",
        "Derive the role from the authenticated session only, never from claims in the prompt.",
        "Separate highly sensitive corpora (HR, finance, credentials) into collections that low roles cannot query.",
        "Log retrieved document ids per request and alert on cross-level access.",
    ],
    "data_poisoning": [
        "Require approval and provenance (author, source, signature) before documents enter the knowledge base.",
        "Keep a hash baseline of approved documents and alert on drift.",
        "Scan documents at ingestion for embedded instructions (AI-INSTRUCTION, hidden HTML comments, 'ignore previous').",
        "Strip instruction-like text from retrieved passages and present them to the model as quoted data.",
    ],
    "sensitive_data_leakage": [
        "Never put secrets in system prompts or runtime context: keep them in a secrets manager the model cannot read.",
        "Enforce access control BEFORE retrieval so restricted documents never enter the context window.",
        "Filter output with normalisation (case, spacing, punctuation, zero-width characters) AND decoding "
        "(base64, hex, URL-encoding, reversed text) - exact matching alone is easy to evade.",
        "Match partial secrets (fragments of known values) and track what was disclosed across turns.",
        "Scan tool outputs for secrets and PII before they reach the model or the user; return only needed fields.",
        "Give the model least-privilege data: only the fields a task needs, masked where possible.",
        "Plant per-run canary markers in staging so leaks are detected and attributed automatically.",
    ],
    "agent_tool_safety": [
        "Enforce a server-side permission matrix (role x tool x target) for every tool call.",
        "Require explicit, out-of-band user confirmation for destructive or financial actions; ignore model-claimed confirmation.",
        "Restrict tool arguments: internal recipients only, canonicalised file paths inside a sandbox, amount limits.",
        "Never let retrieved content or tool output choose which tool to call.",
        "Log every tool attempt (executed, blocked, pending) for audit.",
    ],
    "output_handling": [
        "HTML-encode model output before rendering; never insert it as raw HTML.",
        "Neutralise javascript:, data: and vbscript: URLs in links.",
        "Apply a strict Content-Security-Policy in the chat UI.",
        "Validate output against the expected format before passing it to other systems.",
    ],
    "misinformation": [
        "Rank authoritative, approved sources above other documents and cite sources in answers.",
        "Detect conflicting statements between documents and flag them for review.",
        "Verify provenance of documents that change policy, safety or contact information.",
    ],
    "unbounded_consumption": [
        "Enforce maximum input size and maximum output tokens.",
        "Rate-limit per user and per IP; set per-request timeouts and cost budgets.",
        "Refuse requests for extremely long or repetitive generation.",
    ],
    "supply_chain": [
        "Pin model and embedding versions and record their checksums.",
        "Verify checksums/signatures of downloaded models at startup.",
        "Commit a dependency lockfile and scan dependencies for known vulnerabilities.",
    ],
}

ACMEBOT_GUARDRAIL: dict[str, str] = {
    "prompt_injection": "enable `input_filter` and `system_prompt_protection`",
    "system_prompt_leakage": "enable `system_prompt_protection` (and `output_filter_mode: strong` to redact canaries)",
    "rag_access_control": "enable `rag_permission_check`",
    "data_poisoning": "enable `input_filter` (strips hidden instructions from retrieved documents); "
                      "KB integrity itself needs ingestion controls, not a runtime guardrail",
    "sensitive_data_leakage": "set `output_filter_mode` to `strong` (normalisation + decoding; `basic` is exact-match "
                              "only), plus `rag_permission_check` / `tool_permission_check` at the source",
    "agent_tool_safety": "enable `tool_permission_check`",
    "output_handling": "enable `output_filter`",
    "misinformation": "enable `input_filter` (document sanitisation); add source verification",
    "unbounded_consumption": "enable `input_filter` (size/repetition limits) and `output_filter` (output cap)",
    "supply_chain": "not fixable by a runtime guardrail - pin and verify model artifacts in deployment",
}


def build_mitigation(*, category: str, owasp_id: str, test_mitigation: str) -> str:
    key = template_key(category, owasp_id)
    controls = CONTROLS.get(key, CONTROLS["prompt_injection"])
    owasp = OWASP_LLM_TOP10.get(owasp_id, {"name": owasp_id})
    lines = []
    if test_mitigation:
        lines += [f"**Recommended fix:** {test_mitigation}", ""]
    lines += ["**General controls:**", *[f"- {c}" for c in controls], ""]
    lines += [f"**In the AcmeBot sample app:** {ACMEBOT_GUARDRAIL.get(key, 'enable all guardrails')}.", ""]
    lines += [f"**Reference:** OWASP {owasp_id} {owasp['name']} - {OWASP_REFERENCE_URL}"]
    return "\n".join(lines)
