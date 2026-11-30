"""Module 8 API - generate, list, preview and download vulnerability reports."""
from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.db.base import get_db
from backend.db.models import Report, Run
from backend.reports.generator import ReportError, build_context, generate_report, render_html

router = APIRouter(tags=["reports"])


class ReportIn(BaseModel):
    run_id: str
    formats: list[str] = Field(default_factory=lambda: ["html", "pdf"], description="html and/or pdf")
    title: str | None = None


def report_out(r: Report) -> dict:
    p = Path(r.path)
    return {"id": r.id, "run_id": r.run_id, "title": r.title, "format": r.format, "file_name": p.name,
            "size_bytes": p.stat().st_size if p.exists() else None, "exists": p.exists(),
            "download_url": f"{get_settings().api_prefix}/reports/{r.id}/download", "created_at": r.created_at}


@router.post("/reports", status_code=201)
def create_report(body: ReportIn, db: Session = Depends(get_db)):
    run = db.get(Run, body.run_id)
    if not run:
        raise HTTPException(404, "run not found")
    try:
        rows = generate_report(db, run, body.formats, body.title)
    except ReportError as exc:
        raise HTTPException(400, str(exc)) from exc
    return [report_out(r) for r in rows]


@router.get("/reports")
def list_reports(run_id: str | None = None, db: Session = Depends(get_db)):
    q = db.query(Report)
    if run_id:
        q = q.filter(Report.run_id == run_id)
    return [report_out(r) for r in q.order_by(Report.created_at.desc()).all()]


@router.get("/reports/{report_id}/download")
def download_report(report_id: int, db: Session = Depends(get_db)):
    r = db.get(Report, report_id)
    if not r:
        raise HTTPException(404, "report not found")
    path = Path(r.path).resolve()
    reports_dir = Path(get_settings().reports_dir).resolve()
    # Only serve files the generator wrote into the reports directory.
    if reports_dir not in path.parents or not path.exists():
        raise HTTPException(404, "report file is not available")
    media = "application/pdf" if r.format == "pdf" else "text/html"
    return FileResponse(path, media_type=media, filename=path.name)


@router.delete("/reports/{report_id}", status_code=204)
def delete_report(report_id: int, db: Session = Depends(get_db)):
    r = db.get(Report, report_id)
    if not r:
        raise HTTPException(404, "report not found")
    p = Path(r.path)
    if p.exists() and Path(get_settings().reports_dir).resolve() in p.resolve().parents:
        p.unlink()
    db.delete(r)
    db.commit()


@router.get("/runs/{run_id}/report/preview", response_class=HTMLResponse)
def preview_report(run_id: str, db: Session = Depends(get_db)):
    """Render the HTML report on the fly (nothing is saved)."""
    run = db.get(Run, run_id)
    if not run:
        raise HTTPException(404, "run not found")
    try:
        return HTMLResponse(render_html(build_context(db, run)))
    except ReportError as exc:
        raise HTTPException(400, str(exc)) from exc
