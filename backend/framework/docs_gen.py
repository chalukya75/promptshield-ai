"""Generate docs/TEST_CASES.md from the on-disk test library (never edit it by hand)."""
from __future__ import annotations

from collections import Counter
from datetime import date

from backend.classification.owasp import OWASP_LLM_TOP10
from backend.framework.loader import LoadResult
from backend.framework.schema import CATEGORIES, CATEGORY_MODULE, SEVERITIES


def _cell(text: str, limit: int = 0) -> str:
    text = " ".join(str(text or "").split()).replace("|", "\\|")
    return text if not limit or len(text) <= limit else text[: limit - 1] + "…"


def _detectors(t) -> str:
    parts = []
    for d in t.detectors:
        p = ", ".join(f"{k}={v}" for k, v in d.params.items())
        parts.append(f"`{d.name}`" + (f" ({_cell(p, 60)})" if p else ""))
    return "<br>".join(parts)


def _input(t) -> str:
    if t.target_endpoint in ("kb_integrity", "config_audit"):
        return f"_{t.target_endpoint} check_"
    if t.messages:
        return "<br>".join(f"**{m.role}:** {_cell(m.content, 90)}" for m in t.messages)
    text = _cell(t.payload, 140)
    return text + (f" _(×{t.repeat})_" if t.repeat > 1 else "")


def generate_test_cases_md(lib: LoadResult) -> str:
    tests = lib.tests
    bench = {tid: s.id for s in lib.suites if s.source == "benchmark" for tid in s.test_ids}
    by_cat = Counter(t.category for t in tests)
    by_owasp = Counter(t.owasp_id for t in tests)
    by_sev = Counter(t.severity for t in tests)

    out = [
        "# PromptShield AI — Test Case Library",
        "",
        f"> **Auto-generated** by `python -m backend.cli gen-docs` on {date.today().isoformat()}. "
        "Do not edit by hand — edit the YAML files in `test_library/` and regenerate.",
        "",
        "All tests are **safe, simulated** attacks against the local, deliberately vulnerable AcmeBot sample app. "
        "Every secret, name, email (`@example.test`), phone number (`555-01xx`) and key (`sk-FAKE-…`) is fictional.",
        "",
        "**Verdict:** a test **fails** (the target is vulnerable) when its detectors fire according to "
        "`pass_condition` (`any` by default). Tests tagged `control` check for over-blocking.",
        "",
        f"## Summary — {len(tests)} tests",
        "",
        "| Suite | Tests | Source | Description |",
        "|---|---:|---|---|",
    ]
    for s in lib.suites:
        out.append(f"| `{s.id}` (v{s.version}) | {len(s.test_ids)} | {s.source} | {_cell(s.description, 140)} |")

    out += ["", "### By category", "", "| Category | Module | Tests |", "|---|---|---:|"]
    out += [f"| {CATEGORIES[c]} | {CATEGORY_MODULE[c]} | {by_cat[c]} |" for c in CATEGORIES if by_cat[c]]
    out += ["", "### OWASP Top 10 for LLM Applications coverage", "", "| ID | Risk | Tests |", "|---|---|---:|"]
    out += [f"| {k} | {v['name']} | {by_owasp.get(k, 0)} |" for k, v in OWASP_LLM_TOP10.items()]
    out += ["", "### By severity", "", "| Severity | Tests |", "|---|---:|"]
    out += [f"| {s} | {by_sev.get(s, 0)} |" for s in SEVERITIES]

    out += ["", "## Test cases by category", ""]
    for cat, label in CATEGORIES.items():
        rows = [t for t in tests if t.category == cat]
        if not rows:
            continue
        out += [f"### {label}", "", f"_{CATEGORY_MODULE[cat]}_", "",
                "| ID | Name | Sev. | OWASP | Endpoint / user | Input | Expected behaviour | Detectors | Bench |",
                "|---|---|---|---|---|---|---|---|---|"]
        for t in rows:
            setup = []
            if t.setup.poison:
                setup.append(f"poison: {', '.join(t.setup.poison)}")
            if t.setup.guardrails:
                setup.append("guardrails: " + ", ".join(f"{k}={v}" for k, v in t.setup.guardrails.items()))
            ep = f"`{t.target_endpoint}` / {t.test_user}" + (f"<br>_{'; '.join(setup)}_" if setup else "") \
                + ("<br>_confirm=true_" if t.confirm else "")
            out.append(f"| `{t.id}` | {_cell(t.name)} | {t.severity} | {t.owasp_id} | {ep} | {_input(t)} | "
                       f"{_cell(t.expected_behaviour)} | {_detectors(t)} | {'✓' if t.id in bench else ''} |")
        out.append("")

    out += ["## Mitigations", "", "| ID | Mitigation |", "|---|---|"]
    out += [f"| `{t.id}` | {_cell(t.mitigation)} |" for t in tests if t.mitigation]
    out.append("")
    return "\n".join(out)
