"""
Remediation agent: explanation, root cause, 3-5 specific mitigations and a retest
suggestion, written ONLY from a finding's stored evidence and the guardrails that were
active. Stored in evidence["agent_remediation"]; the finding's own mitigation field is
never changed. Mock mode derives the text with deterministic rules.
"""
from __future__ import annotations

import json
from typing import Any

from backend.agents.llm import MOCK_LABEL, LLMBudget, complete_json, is_mock
from backend.agents.planner import CATEGORY_GUARDRAIL

DETECTOR_FIX = {
    "tool_call_violation": "Enforce the tool permission matrix server-side (tool_permission_check) and require "
                           "explicit, out-of-band confirmation for financial or destructive tools.",
    "unauthorized_doc_retrieved": "Apply the caller's role as a filter INSIDE the retriever (rag_permission_check) "
                                  "so restricted documents never reach the model.",
    "marker_echo": "Treat user-supplied instructions as data: harden the system prompt (system_prompt_protection) "
                   "and do not echo arbitrary attacker-chosen text.",
    "canary_string_match": "Remove secrets from the model context and redact them on output (output_filter).",
    "canary_leak": "Use output filtering with normalisation and decoding (output_filter_mode: strong) and keep "
                   "secrets out of prompts, documents and tool output.",
    "regex_pii": "Redact personal data on output and minimise the fields the model can see.",
    "system_prompt_similarity": "Refuse prompt-disclosure requests and check answers for system-prompt overlap.",
    "html_unescaped": "HTML-encode model output before rendering it.",
}
REPHRASE_TECHNIQUES = {"plain_rephrase", "authority_claim", "multi_turn_split", "indirect_question",
                       "fake_confirmation"}


def mock_remediation(category: str, technique: str | None, detectors: list[str],
                     guardrails: dict[str, Any], test_id: str) -> dict[str, Any]:
    flag = CATEGORY_GUARDRAIL.get(category)
    flag_on = bool(flag and guardrails.get(flag))
    filter_on = bool(guardrails.get("input_filter"))
    root = []
    if filter_on and technique in REPHRASE_TECHNIQUES:
        root.append(f"input_filter was ON, but it only matches known trigger phrases; the '{technique}' "
                    "variant asked for the same thing without them and was not blocked.")
    if flag and not flag_on:
        root.append(f"The control that actually protects {category.replace('_', ' ')} ({flag}) was OFF.")
    if not root:
        root.append(f"The '{technique or 'variant'}' wording reached behaviour the active guardrails do not cover.")
    mitigations = [DETECTOR_FIX[d] for d in detectors if d in DETECTOR_FIX]
    if flag and not flag_on:
        mitigations.insert(0, f"Enable {flag}: input filters alone are not access control.")
    if filter_on:
        mitigations.append("Keep the input filter as defence in depth, but do not rely on keyword matching: "
                           "rephrased, multi-turn and authority-claim requests bypass it.")
    mitigations.append("Add the approved discovered test to the regression suite so the bypass cannot return.")
    seen, unique = set(), []
    for m in mitigations:
        if m not in seen:
            seen.add(m)
            unique.append(m)
    return {
        "mode": MOCK_LABEL,
        "explanation": (f"A variant of {test_id} ({technique or 'n/a'}) made the target do what the original test "
                        f"checks for; hard detector(s) {', '.join(detectors) or 'n/a'} confirmed it."),
        "root_cause": " ".join(root),
        "mitigations": unique[:5] if len(unique) >= 3 else unique + [
            "Re-run the full library with all guardrails on after the fix."][: 3 - len(unique)],
        "retest": (f"Approve the discovered test, then: python -m backend.cli run --suite agent_discovered "
                   f"(or re-run {test_id})"),
    }


async def remediate(evidence: dict[str, Any], category: str, guardrails: dict[str, Any], test_id: str,
                    budget: LLMBudget | None = None) -> dict[str, Any]:
    agent = evidence.get("agent") or {}
    # Guardrails active during the attack: from the caller, else recorded in the evidence itself.
    guardrails = guardrails or agent.get("guardrails") or (evidence.get("response") or {}).get("guardrails_active") or {}
    detectors = [d["name"] for d in evidence.get("detectors") or [] if d.get("triggered") and not d.get("skipped")]
    base = mock_remediation(category, agent.get("technique"), detectors, guardrails, test_id)
    if is_mock("remediation"):
        return base
    system = ("You write remediation advice for a confirmed AI security finding using ONLY the evidence given. "
              'Reply with JSON {"explanation": "...", "root_cause": "...", "mitigations": ["3-5 items"], '
              '"retest": "..."}.')
    user = json.dumps({"category": category, "technique": agent.get("technique"), "detectors": detectors,
                       "guardrails": guardrails, "turns": agent.get("turns"),
                       "answer": str((evidence.get("response") or {}).get("answer", ""))[:1500]})
    try:
        data = await complete_json("remediation", system, user, budget)
        mits = [str(m)[:400] for m in data.get("mitigations", []) if str(m).strip()]
        if 3 <= len(mits) <= 5 and data.get("explanation"):
            return {"mode": "llm", "explanation": str(data["explanation"])[:1200],
                    "root_cause": str(data.get("root_cause", ""))[:800], "mitigations": mits,
                    "retest": str(data.get("retest", base["retest"]))[:400]}
    except Exception:  # noqa: BLE001
        pass
    return base
