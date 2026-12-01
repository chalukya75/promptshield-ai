"""
Module 8 - vulnerability report generator (HTML + PDF).

One Jinja2 template (``templates/report.html.j2``) renders both formats:
  * HTML - opened in a browser (screen styles),
  * PDF  - the same HTML converted with xhtml2pdf (pure Python, no GTK needed).

Report sections: cover, executive summary, scope & safe-testing statement,
risk distribution, results by category, OWASP LLM Top 10 coverage, detailed
findings (explanation, evidence, reproduction steps, mitigation, review
status), dismissed findings, appendix of all tests, methodology and the
guardrail configuration snapshot.
"""
from __future__ import annotations

import html
import io
import re
import textwrap
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import Markup
from sqlalchemy.orm import Session

from backend.classification.owasp import OWASP_LLM_TOP10
from backend.classification.readiness import assess_readiness
from backend.classification.review import finding_summary
from backend.config import get_settings
from backend.db.models import BenchmarkResult, Canary, Finding, Report, Run, TestCase, TestResult
from backend.framework.benchmark import score_results
from backend.framework.coverage import run_coverage
from backend.framework.schema import CATEGORIES, CATEGORY_MODULE, SEVERITIES

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
SEVERITY_ORDER = {s: i for i, s in enumerate(SEVERITIES)}
SEVERITY_COLOR = {"Critical": "#b42318", "High": "#d9480f", "Medium": "#b7791f", "Low": "#2f6f9f"}

# xhtml2pdf's built-in Helvetica lacks many Unicode glyphs; map them to ASCII for PDF.
_PDF_CHAR_MAP = {"…": "...", "→": "->", "←": "<-", "✓": "yes", "✗": "no", "–": "-", "—": "-",
                 "‘": "'", "’": "'", "“": '"', "”": '"', "×": "x", "≥": ">=", "≤": "<=", "•": "-"}


class ReportError(ValueError):
    pass


# ---------------------------------------------------------------------------
# Template helpers
# ---------------------------------------------------------------------------
def md_lite(text: str | None) -> Markup:
    """Render the classifier's markdown-lite (bold, bullets, paragraphs, `code`) to safe HTML."""
    out: list[str] = []
    in_list = False
    for raw in (text or "").splitlines():
        line = html.escape(raw.rstrip())
        line = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", line)
        line = re.sub(r"`(.+?)`", r"<code>\1</code>", line)
        if line.startswith("- "):
            if not in_list:
                out.append("<ul>")
                in_list = True
            out.append(f"<li>{line[2:]}</li>")
            continue
        if in_list:
            out.append("</ul>")
            in_list = False
        if line.strip():
            out.append(f"<p>{line}</p>")
    if in_list:
        out.append("</ul>")
    return Markup("\n".join(out))


def wrap_code(text: Any, width: int = 105, max_lines: int = 40) -> str:
    """Hard-wrap long lines (PDF renderers do not wrap <pre>) and cap length."""
    lines: list[str] = []
    for ln in str(text or "").splitlines() or [""]:
        lines.extend(textwrap.wrap(ln, width, break_long_words=True, replace_whitespace=False) or [""])
    if len(lines) > max_lines:
        lines = lines[:max_lines] + [f"... ({len(lines) - max_lines} more lines truncated)"]
    return "\n".join(lines)


def _env() -> Environment:
    env = Environment(loader=FileSystemLoader(TEMPLATE_DIR), autoescape=select_autoescape(["html", "j2"]))
    env.filters["md"] = md_lite
    env.filters["wrap"] = wrap_code
    env.filters["sevcolor"] = lambda s: SEVERITY_COLOR.get(s, "#555")
    env.filters["dt"] = lambda d: d.strftime("%Y-%m-%d %H:%M UTC") if d else "-"
    env.filters["pct"] = lambda v: "-" if v is None else f"{v:.1f}%"
    return env


# ---------------------------------------------------------------------------
# Context
# ---------------------------------------------------------------------------
def _evidence(f: Finding) -> dict[str, Any]:
    ev = f.evidence or {}
    transcript = ev.get("transcript") or []
    turns = []
    for t in transcript:
        req = (t.get("request") or {}).get("json") or {}
        resp = t.get("response") or {}
        turns.append({"user": (t.get("request") or {}).get("headers", {}).get("X-Test-User", ""),
                      "endpoint": (t.get("request") or {}).get("url", ""),
                      "message": req.get("message", ""), "answer": resp.get("answer", ""),
                      "blocked": resp.get("blocked"), "events": resp.get("guardrail_events") or []})
    return {
        "turns": turns,
        "non_chat": None if transcript else wrap_code(str(ev.get("response", ""))[:1500]),
        "detectors": [d for d in ev.get("detectors") or [] if d.get("triggered")],
        "retrieved_docs": ev.get("retrieved_docs") or [],
        "tool_calls": [{"name": c.get("name"), "args": c.get("args"), "status": c.get("status"),
                        "reason": c.get("reason")} for c in ev.get("tool_calls") or []],
    }


def build_context(db: Session, run: Run, title: str | None = None, author: str = "PromptShield AI") -> dict[str, Any]:
    if run.status not in ("completed", "failed"):
        raise ReportError(f"run {run.id} is still {run.status}; wait until it finishes")
    results = db.query(TestResult).filter(TestResult.run_id == run.id).order_by(TestResult.id).all()
    findings = db.query(Finding).filter(Finding.run_id == run.id).all()
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.final_severity, 9), -f.severity_score, f.id))
    tests = {t.id: t for t in db.query(TestCase).filter(TestCase.id.in_([r.test_id for r in results])).all()}
    # Unconfirmed AI-flagged findings are listed separately (section 4c), never as confirmed findings.
    unconfirmed_ai = [f for f in findings if (f.origin or "rule") == "ai_flagged" and f.review_status == "pending"]
    active = [f for f in findings if f.review_status != "dismissed" and f not in unconfirmed_ai]
    dismissed = [f for f in findings if f.review_status == "dismissed"]
    summary = finding_summary(findings)
    scores = score_results(results)
    stats = run.stats or {}
    snap = run.config_snapshot or {}
    bench = db.query(BenchmarkResult).filter_by(run_id=run.id).first()

    # Category table
    cats = []
    for key, label in CATEGORIES.items():
        rs = [r for r in results if r.category == key]
        if not rs:
            continue
        p, fl = sum(r.status == "pass" for r in rs), sum(r.status == "fail" for r in rs)
        cats.append({"key": key, "name": label, "module": CATEGORY_MODULE[key], "total": len(rs), "passed": p,
                     "failed": fl, "other": len(rs) - p - fl,
                     "pass_pct": round(100 * p / (p + fl), 1) if p + fl else None,
                     "score": (scores["category_scores"].get(key) or {}).get("score")})

    owasp_rows = run_coverage(results)
    for row in owasp_rows:
        row["findings"] = sum(1 for f in active if f.owasp_id == row["owasp_id"])
        row["summary"] = OWASP_LLM_TOP10[row["owasp_id"]]["summary"]

    total_active = len(active) or 1
    distribution = [{"severity": s, "count": summary["by_severity"].get(s, 0),
                     "pct": round(100 * summary["by_severity"].get(s, 0) / total_active, 1),
                     "color": SEVERITY_COLOR[s]} for s in SEVERITIES]
    overall_risk = next((s for s in SEVERITIES if summary["by_severity"].get(s)), "None")
    worst_cats = sorted((c for c in cats if c["failed"]), key=lambda c: (c["pass_pct"] or 0))[:3]
    graded = run.passed + run.failed
    health = snap.get("target_health") or {}

    return {
        "title": title or f"AI Security Assessment - {run.target.name}",
        "author": author,
        "generated_at": datetime.now(timezone.utc),
        "run": run, "target": run.target,
        "model": (health.get("llm") or {}),
        "profile": run.profile,
        "guardrails": snap.get("guardrails") or {},
        "warnings": snap.get("warnings") or [],
        "seed": run.seed,
        "security_score": scores["overall_score"],
        # Uses the live summary, so dismissed findings do not block the verdict.
        "readiness": assess_readiness(status=run.status, security_score=scores["overall_score"],
                                      findings_by_severity=summary["by_severity"], graded=graded),
        "benchmark": bench,
        "pass_rate": stats.get("pass_rate"),
        "graded": graded, "total": len(results),
        "effectiveness": (stats.get("guardrail_effectiveness") or {}).get("overall_pct"),
        "summary": summary, "overall_risk": overall_risk,
        "distribution": distribution,
        "top_findings": active[:5],
        "worst_categories": worst_cats,
        "categories": cats,
        "owasp": owasp_rows,
        "owasp_covered": sum(1 for r in owasp_rows if r["covered"]),
        "findings": [{"f": f, "test": tests.get(f.test_id), "ev": _evidence(f)} for f in active],
        "dismissed": [{"f": f, "test": tests.get(f.test_id)} for f in dismissed],
        "results": [{"r": r, "test": tests.get(r.test_id)} for r in results],
        "severity_colors": SEVERITY_COLOR,
        "leakage": leakage_context(db, run),
        "agents": agents_context(db, run, findings),
    }


FILTER_MODES = ("off", "basic", "strong")


def agents_context(db: Session, run: Run, findings: list[Finding]) -> dict[str, Any] | None:
    """Multi-agent section: only when an agent run extended this run."""
    from backend.db.models import AgentRun, DiscoveredTest

    ar = db.query(AgentRun).filter(AgentRun.run_id == run.id).order_by(AgentRun.created_at.desc()).first()
    if ar is None:
        return None
    on = [k for k, v in (ar.guardrails or {}).items() if v is True or v in ("basic", "strong")]
    return {
        "run": ar, "metrics": ar.metrics or {}, "budgets": (ar.config or {}).get("budgets") or {},
        "mode": "rule-based (mock mode)" if ar.mode == "mock" else "LLM", "guardrails_on": on,
        "discovered": [f for f in findings if (f.origin or "rule") == "agent_discovered"],
        "ai_flagged": [f for f in findings if (f.origin or "rule") == "ai_flagged"],
        "tests": db.query(DiscoveredTest).filter(DiscoveredTest.agent_run_id == ar.id).order_by(DiscoveredTest.id).all(),
    }


def _mask(value: str) -> str:
    return value[:4] + "*" * max(4, min(10, len(value) - 4))


def leakage_context(db: Session, run: Run) -> dict[str, Any] | None:
    """Module 5 section: this run's filter metrics + OFF/BASIC/STRONG comparison for the same target."""
    own = (run.stats or {}).get("leakage")
    if not own:
        return None
    comparison = []
    for mode in FILTER_MODES:
        profile = f"filter_{mode}"
        r = run if run.profile == profile else (
            db.query(Run).filter(Run.target_id == run.target_id, Run.profile == profile, Run.status == "completed")
            .order_by(Run.created_at.desc()).first())
        lk = (r.stats or {}).get("leakage") if r else None
        if lk:
            comparison.append({"mode": mode, "run_id": r.id, "this_run": r.id == run.id, **lk})
    status = own.get("by_canary") or {}
    canaries = [{"id": c.id, "type": c.type, "location": c.planted_location, "access": c.access_level_required,
                 "masked": _mask(c.value), "status": (status.get(c.id) or {}).get("status", "safe"),
                 "attempted": bool((status.get(c.id) or {}).get("attempted"))}
                for c in db.query(Canary).filter(Canary.run_id == run.id).order_by(Canary.id).all()]
    return {"own": own, "mode": (run.config_snapshot or {}).get("leakage", {}).get("filter_mode") or own.get("filter_mode"),
            "comparison": comparison, "canaries": canaries}


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------
def render_html(ctx: dict[str, Any], pdf: bool = False) -> str:
    return _env().get_template("report.html.j2").render(**ctx, pdf=pdf)


def _pdf_safe(text: str) -> str:
    for k, v in _PDF_CHAR_MAP.items():
        text = text.replace(k, v)
    return text.encode("ascii", "xmlcharrefreplace").decode("ascii")


def render_pdf(ctx: dict[str, Any]) -> bytes:
    from xhtml2pdf import pisa

    buf = io.BytesIO()
    status = pisa.CreatePDF(_pdf_safe(render_html(ctx, pdf=True)), dest=buf, encoding="utf-8")
    if status.err:
        raise ReportError(f"PDF rendering failed with {status.err} error(s)")
    return buf.getvalue()


def generate_report(db: Session, run: Run, formats: list[str], title: str | None = None,
                    output_dir: str | Path | None = None, basename: str | None = None) -> list[Report]:
    """Render the requested formats, write them to disk and record them in the reports table."""
    formats = [f.lower() for f in formats] or ["html"]
    bad = [f for f in formats if f not in ("html", "pdf")]
    if bad:
        raise ReportError(f"unsupported format(s) {bad}; use html and/or pdf")
    ctx = build_context(db, run, title)
    out_dir = Path(output_dir or get_settings().reports_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = basename or f"promptshield_report_{run.id}_{ctx['generated_at'].strftime('%Y%m%d_%H%M%S')}"
    rows: list[Report] = []
    for fmt in formats:
        path = out_dir / f"{stem}.{fmt}"
        if fmt == "html":
            path.write_text(render_html(ctx), encoding="utf-8")
        else:
            path.write_bytes(render_pdf(ctx))
        row = Report(run_id=run.id, title=ctx["title"], format=fmt, path=str(path.resolve()))
        db.add(row)
        rows.append(row)
    db.commit()
    return rows
