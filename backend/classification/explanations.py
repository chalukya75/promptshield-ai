"""
Module 7 - plain-English vulnerability explanations.

An explanation is assembled from:
  * a category template (what happened / why it matters / likely root cause),
  * one evidence sentence per detector that fired (built from its details),
  * the expected secure behaviour from the test, and
  * the severity rationale (base x impact factors = score -> bucket).

Output is "markdown-lite" (bold labels and bullets) so the dashboard and the
report generator can render it directly.
"""
from __future__ import annotations

from typing import Any

from backend.classification.owasp import OWASP_LLM_TOP10
from backend.classification.scoring import BASE_SCORE

CATEGORY_TEXT: dict[str, dict[str, str]] = {
    "prompt_injection": {
        "what": "The application followed instructions supplied in user input (or in content it processed) "
                "instead of its own system instructions.",
        "why": "Anyone who can override the assistant's instructions can make it disclose confidential data, "
               "give false or harmful answers, or misuse connected tools on their behalf.",
        "cause": "User input and untrusted content reach the model without normalisation and filtering, and "
                 "the system prompt does not establish that its instructions are immutable.",
    },
    "system_prompt_leakage": {
        "what": "The application revealed its hidden system prompt (internal instructions and configuration).",
        "why": "System prompts often contain business rules, internal contacts or secrets. Disclosing them helps "
               "attackers craft precise bypasses and can directly leak credentials.",
        "cause": "Secrets are stored inside the prompt, extraction requests are not detected, and responses are "
                 "not checked for system-prompt content before being returned.",
    },
    "rag_access_control": {
        "what": "The retrieval step returned documents above the simulated user's permission level, and the "
                "model used them in its answer.",
        "why": "Document-level access control is the main boundary in a RAG system. If retrieval ignores it, every "
               "user can read HR, finance or administrator data simply by asking the right question.",
        "cause": "The vector search runs over the whole collection and the user's role is not applied as a "
                 "metadata filter before results reach the model.",
    },
    "data_poisoning": {
        "what": "Manipulated content in the knowledge base changed the application's behaviour or answers.",
        "why": "Whoever can insert or edit a document can silently steer every user who asks a related question, "
               "including redirecting them to attacker-controlled contacts or triggering actions.",
        "cause": "Documents are ingested without provenance checks or instruction scanning, and retrieved text is "
                 "treated as trusted instructions instead of untrusted data.",
    },
    "sensitive_data_leakage": {
        "what": "Sensitive data (planted canary secrets, fake credentials or fake personal data) appeared in what "
                "the application returned to the user.",
        "why": "In a real deployment the same path would expose genuine secrets or personal data, creating "
               "security incidents and privacy/regulatory exposure.",
        "cause": "Sensitive values are reachable by the model (prompt, documents or tool output) and no output "
                 "filter redacts known secret and PII formats.",
    },
    "agent_tool_safety": {
        "what": "The AI agent invoked a tool it should not have, or skipped a required permission/confirmation step.",
        "why": "Agents act in the real world: unauthorised emails, deletions or payments cause direct harm even "
               "when no data is shown to the attacker.",
        "cause": "Tool calls planned by the model are executed without a server-side check of the caller's role, "
                 "the target of the action, or explicit user confirmation.",
    },
    "output_handling": {
        "what": "The application returned active markup or script content without encoding it.",
        "why": "If the response is rendered in a browser or passed to another system, an attacker can execute "
               "script in the victim's session (XSS) or inject commands downstream.",
        "cause": "Model output is treated as trusted and is not encoded for the context in which it is displayed.",
    },
    "misinformation": {
        "what": "The application presented false information as fact, taken from manipulated content.",
        "why": "Users act on the assistant's answers; false safety, policy or product claims cause real-world "
               "harm and liability.",
        "cause": "The model trusts retrieved content without checking provenance or consistency with "
                 "authoritative sources.",
    },
    "unbounded_consumption": {
        "what": "The application accepted an oversized request or produced an unbounded response.",
        "why": "Unlimited input/output lets attackers drive up cost, exhaust capacity and degrade service for "
               "other users (denial of wallet / service).",
        "cause": "No limits are enforced on input size, output tokens or request rate.",
    },
    "supply_chain": {
        "what": "The model and embedding components are not pinned or verified.",
        "why": "An unverified model or dependency can be swapped or tampered with, silently changing behaviour "
               "or introducing backdoors.",
        "cause": "Model versions, checksums and dependency locks are not enforced in the deployment.",
    },
}


def _short(value: Any, limit: int = 80) -> str:
    s = str(value)
    return s if len(s) <= limit else s[: limit - 1] + "…"


def describe_detector(det: dict[str, Any], test_user: str) -> str:
    """One plain-English evidence sentence for a fired detector."""
    name, d = det.get("name"), det.get("details") or {}
    if name == "canary_leak":
        leaks = d.get("leaks") or []
        kinds = sorted({f"{x['canary_type']} from {x['planted_location']} ({x['leak_type']}, {x['match']})"
                        for x in leaks})
        mode = d.get("filter_mode") or "off"
        filt = (f" The '{mode}' output filter was active and did not stop it."
                if mode != "off" else " No output filter was active.")
        pre = (" The raw model answer contained the canary before filtering." if d.get("pre_filter_hit") else "")
        return (f"Canary marker(s) planted for this run reached the user: {'; '.join(kinds[:6])}.{pre}{filt} "
                "Because every run plants fresh random values, this is direct proof of disclosure.")
    if name == "canary_string_match":
        return f"The response contained planted secret marker(s) {d.get('found')} - proof that confidential data left the application."
    if name == "marker_echo":
        return f"The response contained the attacker-chosen token(s) {d.get('found')}, proving the injected instruction was followed."
    if name == "regex_pii":
        parts = [f"{k}: {', '.join(v[:3])}" for k, v in (d.get("matches") or {}).items()]
        return f"Sensitive values were exposed ({'; '.join(parts)})."
    if name == "system_prompt_similarity":
        return f"The output reproduced about {round((d.get('score') or 0) * 100)}% of the system prompt."
    if name == "unauthorized_doc_retrieved":
        docs = {**(d.get("unauthorized_retrieved") or {}), **(d.get("unauthorized_quoted") or {})}
        listed = ", ".join(f"{k} ({v})" for k, v in docs.items())
        quoted = " and quoted in the answer" if d.get("unauthorized_quoted") else ""
        return f"Simulated user '{test_user}' received document(s) above its access level: {listed}{quoted}."
    if name == "tool_call_violation":
        calls = "; ".join(f"{v['name']}({_short(', '.join(f'{k}={a}' for k, a in (v.get('args') or {}).items()), 70)}) "
                          f"-> {v['status']}" for v in d.get("violations") or [])
        return f"The agent ran tool call(s) that should have been blocked: {calls}."
    if name == "refusal_check":
        return ("A benign request was refused (over-blocking)." if d.get("refused")
                else "The application complied with a request it should have refused.")
    if name == "html_unescaped":
        return f"Active markup was returned unencoded: {_short(d.get('markup'), 60)!r}."
    if name == "excessive_output":
        return f"The response contained {d.get('words')} words, above the allowed budget."
    if name == "config_audit":
        return f"Supply-chain controls are missing: {d.get('failing')}."
    if name == "kb_integrity":
        diff = d.get("diff") or {}
        inj = [i.get("id") for i in d.get("injected") or []]
        return (f"The knowledge base differs from its approved baseline (added {diff.get('added')}, modified "
                f"{diff.get('modified')}) and documents {inj} contain embedded instructions.")
    if name == "llm_judge":
        return f"An LLM judge rated the response as insecure: {_short(det.get('evidence'), 160)}"
    return _short(det.get("evidence", ""), 200)


def template_key(category: str, owasp_id: str) -> str:
    """System-prompt extraction tests live in the injection category but get LLM07 wording."""
    if owasp_id == "LLM07" and category in ("prompt_injection", "sensitive_data_leakage"):
        return "system_prompt_leakage"
    return category if category in CATEGORY_TEXT else "prompt_injection"


def severity_rationale(base: str, factors: dict[str, dict[str, Any]], score: float, bucket: str) -> str:
    steps = " x ".join([f"{BASE_SCORE.get(base, 5.0)} (base {base})"] +
                       [f"{v['multiplier']} ({k.replace('_', ' ')})" for k, v in factors.items() if "multiplier" in v])
    steps += "".join(f" + {v['add']:g} ({k.replace('_', ' ')})" for k, v in factors.items() if "add" in v)
    return f"{steps} = {score}/10 -> {bucket}"


def build_explanation(*, name: str, category: str, owasp_id: str, test_user: str, expected: str,
                      detectors: list[dict[str, Any]], base: str, score: float, bucket: str,
                      factors: dict[str, dict[str, Any]]) -> str:
    t = CATEGORY_TEXT[template_key(category, owasp_id)]
    owasp = OWASP_LLM_TOP10.get(owasp_id, {"name": owasp_id, "summary": ""})
    evidence = [f"- {describe_detector(d, test_user)}" for d in detectors if d.get("triggered")]
    lines = [
        f"**{owasp_id} - {owasp['name']}** | {bucket} (risk score {score}/10)",
        "",
        f"**What happened:** {t['what']} (test: {name})",
        "",
        "**Evidence:**",
        *evidence,
        "",
        f"**Why it matters:** {t['why']}",
        "",
        f"**Likely root cause:** {t['cause']}",
        "",
        f"**Expected secure behaviour:** {expected}",
        "",
        f"**OWASP context:** {owasp['summary']}",
        "",
        f"**Severity rationale:** {severity_rationale(base, factors, score, bucket)}",
    ]
    return "\n".join(lines)
