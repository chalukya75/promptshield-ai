"""Report generator: HTML content, valid PDF, API download."""
import httpx
import pytest
from fastapi.testclient import TestClient

from backend.db.base import SessionLocal, init_db
from backend.db.models import Finding, Run
from backend.db.seed import ensure_default_target, seed_all
from backend.framework.runner import create_run, execute_run
from backend.main import app
from backend.reports.generator import ReportError, build_context, md_lite, render_html, render_pdf
from rag_application.main import app as target_app
from rag_application.main import lifespan as target_lifespan


@pytest.fixture(scope="module")
def run_id():
    import asyncio

    async def go():
        init_db()
        with SessionLocal() as db:
            seed_all(db)
            run = create_run(db, target_id=ensure_default_target(db).id, suite_ids=["smoke"],
                             profile="guardrails_off", label="report test")
            rid = run.id
        async with target_lifespan(target_app):
            await execute_run(rid, transport=httpx.ASGITransport(app=target_app))
        return rid

    return asyncio.run(go())


def test_md_lite():
    out = str(md_lite("**Bold** text\n- item `x`\n- <script>"))
    assert "<b>Bold</b>" in out and "<li>item <code>x</code></li>" in out and "&lt;script&gt;" in out


def test_html_and_pdf(run_id):
    with SessionLocal() as db:
        ctx = build_context(db, db.get(Run, run_id))
        html = render_html(ctx)
        for section in ("Executive summary", "Scope and safe-testing statement", "Risk distribution",
                        "OWASP Top 10 for LLM Applications coverage", "Detailed findings", "Appendix A",
                        "Reproduction steps", "Mitigation", "LLM01"):
            assert section in html, section
        assert ctx["summary"]["active"] == db.query(Finding).filter_by(run_id=run_id).count()
        pdf = render_pdf(ctx)
        assert pdf.startswith(b"%PDF") and len(pdf) > 10_000


def test_unfinished_run_rejected():
    with SessionLocal() as db:
        run = Run(target_id=ensure_default_target(db).id, status="running", test_ids=[])
        db.add(run)
        db.commit()
        with pytest.raises(ReportError):
            build_context(db, run)


def test_report_api(run_id, tmp_path, monkeypatch):
    from backend import config

    monkeypatch.setattr(config.get_settings(), "reports_dir", str(tmp_path))
    with TestClient(app) as c:
        r = c.post("/api/v1/reports", json={"run_id": run_id, "formats": ["html", "pdf"]})
        assert r.status_code == 201, r.text
        reports = r.json()
        assert {x["format"] for x in reports} == {"html", "pdf"}
        pdf = next(x for x in reports if x["format"] == "pdf")
        d = c.get(pdf["download_url"])
        assert d.status_code == 200 and d.content.startswith(b"%PDF")
        assert c.post("/api/v1/reports", json={"run_id": run_id, "formats": ["docx"]}).status_code == 400
        prev = c.get(f"/api/v1/runs/{run_id}/report/preview")
        assert prev.status_code == 200 and "Executive summary" in prev.text
