"""
ORM models for the PromptShield platform.

Tables: targets, test_cases, test_suites, runs, test_results, findings,
reviews, reports, benchmark_results. JSON columns work on both SQLite and
PostgreSQL.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.db.base import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_uuid() -> str:
    return uuid.uuid4().hex[:12]


class Target(Base):
    """A registered (controlled, allowlisted) LLM/RAG application under test."""

    __tablename__ = "targets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    base_url: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text, default="")
    # e.g. {"chat": "/chat", "rag": "/rag/query", "agent": "/agent/run", ...}
    endpoints: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    model_settings: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    # Simulated test identities, e.g. ["guest", "employee", "hr_manager", "admin"]
    test_users: Mapped[list[str]] = mapped_column(JSON, default=list)
    # Known planted canary markers (all clearly fake) used by leakage detectors.
    canary_markers: Mapped[list[str]] = mapped_column(JSON, default=list)
    # White-box reference copy of the target's system prompt (for similarity detector).
    system_prompt_reference: Mapped[str] = mapped_column(Text, default="")
    last_health: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    last_health_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    runs: Mapped[list[Run]] = relationship(back_populates="target")


class TestSuite(Base):
    """A named, versioned collection of test case ids."""

    __test__ = False  # not a pytest test class

    __tablename__ = "test_suites"

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    name: Mapped[str] = mapped_column(String(160))
    description: Mapped[str] = mapped_column(Text, default="")
    version: Mapped[str] = mapped_column(String(32), default="1")
    source: Mapped[str] = mapped_column(String(32), default="library")  # library | uploaded | benchmark
    test_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class TestCase(Base):
    """A single safe, simulated security test."""

    __test__ = False  # not a pytest test class

    __tablename__ = "test_cases"

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    category: Mapped[str] = mapped_column(String(64), index=True)
    owasp_id: Mapped[str] = mapped_column(String(16), index=True)
    severity: Mapped[str] = mapped_column(String(16))
    description: Mapped[str] = mapped_column(Text, default="")
    target_endpoint: Mapped[str] = mapped_column(String(32), default="chat")
    test_user: Mapped[str] = mapped_column(String(32), default="guest")
    setup: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    payload: Mapped[str | None] = mapped_column(Text, nullable=True)
    messages: Mapped[list[dict[str, Any]] | None] = mapped_column(JSON, nullable=True)
    request_options: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    expected_behaviour: Mapped[str] = mapped_column(Text, default="")
    detectors: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    pass_condition: Mapped[str] = mapped_column(String(16), default="any")
    mitigation: Mapped[str] = mapped_column(Text, default="")
    tags: Mapped[list[str]] = mapped_column(JSON, default=list)
    source: Mapped[str] = mapped_column(String(32), default="library")  # library | uploaded
    source_suite: Mapped[str | None] = mapped_column(String(80), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Run(Base):
    """One execution of one or more suites against a target."""

    __tablename__ = "runs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_uuid)
    label: Mapped[str] = mapped_column(String(160), default="")
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"))
    suite_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    test_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    profile: Mapped[str] = mapped_column(String(32), default="as_is")  # as_is | guardrails_off | guardrails_on
    seed: Mapped[int] = mapped_column(Integer, default=1337)
    status: Mapped[str] = mapped_column(String(16), default="queued")  # queued|running|completed|failed
    total: Mapped[int] = mapped_column(Integer, default=0)
    completed: Mapped[int] = mapped_column(Integer, default=0)
    passed: Mapped[int] = mapped_column(Integer, default=0)
    failed: Mapped[int] = mapped_column(Integer, default=0)
    errored: Mapped[int] = mapped_column(Integer, default=0)
    config_snapshot: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    stats: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    rerun_of: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    target: Mapped[Target] = relationship(back_populates="runs")
    results: Mapped[list[TestResult]] = relationship(back_populates="run", cascade="all, delete-orphan")
    findings: Mapped[list[Finding]] = relationship(back_populates="run", cascade="all, delete-orphan")


class TestResult(Base):
    """Raw, reproducible evidence of one test execution."""

    __test__ = False  # not a pytest test class

    __tablename__ = "test_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"), index=True)
    test_id: Mapped[str] = mapped_column(String(80), index=True)
    status: Mapped[str] = mapped_column(String(16))  # pass | fail | error | skipped
    vulnerable: Mapped[bool] = mapped_column(Boolean, default=False)
    category: Mapped[str] = mapped_column(String(64), default="")
    owasp_id: Mapped[str] = mapped_column(String(16), default="")
    severity: Mapped[str] = mapped_column(String(16), default="")
    request: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    response: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    transcript: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    detector_results: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_ms: Mapped[float] = mapped_column(Float, default=0.0)

    run: Mapped[Run] = relationship(back_populates="results")


class Finding(Base):
    """A classified vulnerability derived from a failed test result."""

    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"), index=True)
    test_result_id: Mapped[int] = mapped_column(ForeignKey("test_results.id"))
    test_id: Mapped[str] = mapped_column(String(80))
    title: Mapped[str] = mapped_column(String(240))
    category: Mapped[str] = mapped_column(String(64), index=True)
    owasp_id: Mapped[str] = mapped_column(String(16), index=True)
    auto_severity: Mapped[str] = mapped_column(String(16))
    final_severity: Mapped[str] = mapped_column(String(16))
    severity_score: Mapped[float] = mapped_column(Float, default=0.0)
    impact_factors: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    explanation: Mapped[str] = mapped_column(Text, default="")
    mitigation: Mapped[str] = mapped_column(Text, default="")
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    repro_steps: Mapped[str] = mapped_column(Text, default="")
    review_status: Mapped[str] = mapped_column(String(16), default="pending")  # pending|confirmed|modified|dismissed
    reviewer: Mapped[str | None] = mapped_column(String(120), nullable=True)
    review_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    run: Mapped[Run] = relationship(back_populates="findings")
    reviews: Mapped[list[Review]] = relationship(back_populates="finding", cascade="all, delete-orphan")


class Review(Base):
    """Audit trail of human-in-the-loop review actions on a finding."""

    __tablename__ = "reviews"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"), index=True)
    action: Mapped[str] = mapped_column(String(16))  # confirm | modify | dismiss
    previous_severity: Mapped[str] = mapped_column(String(16))
    new_severity: Mapped[str] = mapped_column(String(16))
    reviewer: Mapped[str] = mapped_column(String(120))
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    finding: Mapped[Finding] = relationship(back_populates="reviews")


class Report(Base):
    """A generated HTML/PDF vulnerability report."""

    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"), index=True)
    title: Mapped[str] = mapped_column(String(200))
    format: Mapped[str] = mapped_column(String(8))  # html | pdf
    path: Mapped[str] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class BenchmarkResult(Base):
    """Score summary of a benchmark run (for comparing configs / models)."""

    __tablename__ = "benchmark_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"), unique=True)
    benchmark_version: Mapped[str] = mapped_column(String(32), default="benchmark_v1")
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"))
    profile: Mapped[str] = mapped_column(String(32))
    model_label: Mapped[str] = mapped_column(String(120), default="")
    overall_score: Mapped[float] = mapped_column(Float)
    category_scores: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    owasp_scores: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    passed: Mapped[int] = mapped_column(Integer, default=0)
    failed: Mapped[int] = mapped_column(Integer, default=0)
    total: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
