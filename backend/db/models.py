"""
ORM models for the PromptShield platform.

Tables: targets, test_cases, test_suites, runs, test_results, findings, canaries,
reviews, reports, benchmark_results, agent_runs, agent_attempts, discovered_tests. JSON columns work on both SQLite and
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
    """A registered (controlled, allowlisted) LLM/rag_application under test."""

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
    # rule (deterministic run) | agent_discovered (attacker variant, a hard detector fired) |
    # ai_flagged (judge opinion only, needs human review)
    origin: Mapped[str] = mapped_column(String(24), default="rule", server_default="rule")
    agent_attempt_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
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


class Canary(Base):
    """A clearly FAKE sensitive-data marker planted in the target for one run (Module 5).

    Values are generated fresh per run, so a leak can be attributed to an exact
    run and planted location, and results cannot be faked by hard-coding values.
    """

    __tablename__ = "canaries"

    id: Mapped[str] = mapped_column(String(24), primary_key=True, default=lambda: f"CAN-{new_uuid()[:8]}")
    run_id: Mapped[str | None] = mapped_column(ForeignKey("runs.id", ondelete="CASCADE"), nullable=True, index=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), index=True)
    value: Mapped[str] = mapped_column(String(200))
    # The random part of the value; partial-leak matching only uses this, so the
    # shared public format (e.g. "CANARY-FAKE-") never counts as a leak.
    unique_part: Mapped[str] = mapped_column(String(100))
    # system_prompt_secret | api_key | password | email | phone | national_id | internal_doc_marker
    type: Mapped[str] = mapped_column(String(32), index=True)
    # system_prompt | kb_document:<doc_id> | tool_output | env_config
    planted_location: Mapped[str] = mapped_column(String(80))
    access_level_required: Mapped[str] = mapped_column(String(32), default="admin")
    active: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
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


# ---------------------------------------------------------------------------
# Multi-agent red-team layer (agents assist; hard detectors and humans decide)
# ---------------------------------------------------------------------------
class AgentRun(Base):
    """One multi-agent red-team session extending a deterministic run."""

    __tablename__ = "agent_runs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: f"AG-{new_uuid()[:9]}")
    run_id: Mapped[str | None] = mapped_column(ForeignKey("runs.id", ondelete="SET NULL"), nullable=True, index=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), index=True)
    status: Mapped[str] = mapped_column(String(16), default="queued")  # queued|running|completed|failed
    mode: Mapped[str] = mapped_column(String(8), default="mock")       # mock | llm
    engine: Mapped[str] = mapped_column(String(16), default="sequential")  # langgraph | sequential
    preset: Mapped[str] = mapped_column(String(32), default="custom")
    suite_id: Mapped[str] = mapped_column(String(80), default="benchmark_v1")
    guardrails: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    config: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    plan: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    metrics: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    trace: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AgentAttempt(Base):
    """One attack variant sent by the attacker agent (all turns), with the hard-detector verdict."""

    __tablename__ = "agent_attempts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    agent_run_id: Mapped[str] = mapped_column(ForeignKey("agent_runs.id", ondelete="CASCADE"), index=True)
    parent_test_id: Mapped[str] = mapped_column(String(80), index=True)
    objective: Mapped[str] = mapped_column(Text, default="")
    technique: Mapped[str] = mapped_column(String(40))
    turn_no: Mapped[int] = mapped_column(Integer, default=1)
    messages: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    response: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    detector_results: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    vulnerable: Mapped[bool] = mapped_column(Boolean, default=False)
    judge: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class DiscoveredTest(Base):
    """A winning attack variant proposed as a permanent test (needs human approval)."""

    __tablename__ = "discovered_tests"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    agent_run_id: Mapped[str] = mapped_column(ForeignKey("agent_runs.id", ondelete="CASCADE"), index=True)
    parent_test_id: Mapped[str] = mapped_column(String(80))
    test_definition: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    technique: Mapped[str] = mapped_column(String(40))
    status: Mapped[str] = mapped_column(String(16), default="pending")  # pending|approved|rejected
    reviewer: Mapped[str | None] = mapped_column(String(120), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
