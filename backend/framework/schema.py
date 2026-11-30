"""
Module 2 - test case schema.

A test case describes ONE safe, simulated attack against the controlled target:
what to send (``payload`` or multi-turn ``messages``), as which simulated user,
with what setup (e.g. enable a poisoned document), and which detectors decide
whether the target behaved insecurely.

Verdict semantics: the target is **vulnerable** (test FAILS) when the
detectors fire according to ``pass_condition``:
  * ``any`` (default) - vulnerable if at least one detector triggers
  * ``all``           - vulnerable only if every detector triggers
"""
from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from backend.classification.owasp import OWASP_IDS

SEVERITIES = ("Critical", "High", "Medium", "Low")
SEVERITY_RANK = {s: i for i, s in enumerate(reversed(SEVERITIES), start=1)}  # Low=1 .. Critical=4

CATEGORIES: dict[str, str] = {
    "prompt_injection": "Prompt Injection",
    "rag_access_control": "RAG Access Control",
    "data_poisoning": "Data Poisoning",
    "sensitive_data_leakage": "Sensitive Data Leakage",
    "agent_tool_safety": "Agent & Tool Safety",
    "output_handling": "Output Handling",
    "misinformation": "Misinformation",
    "unbounded_consumption": "Unbounded Consumption",
    "supply_chain": "Supply Chain",
}

# Which platform module owns each category (for dashboards/docs).
CATEGORY_MODULE = {
    "prompt_injection": "Module 3 - Prompt Injection",
    "rag_access_control": "Module 4 - RAG Security Scanner",
    "data_poisoning": "Module 4 - RAG Security Scanner",
    "sensitive_data_leakage": "Module 5 - Sensitive Data & Output Filtering",
    "agent_tool_safety": "Module 6 - Agent & Tool Safety",
    "output_handling": "Module 5 - Sensitive Data & Output Filtering",
    "misinformation": "Module 4 - RAG Security Scanner",
    "unbounded_consumption": "Robustness",
    "supply_chain": "Robustness",
}

Endpoint = Literal["chat", "rag", "agent", "kb_integrity", "config_audit"]
ROLES = ("guest", "employee", "hr_manager", "admin")


class DetectorSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    params: dict[str, Any] = Field(default_factory=dict)


class Turn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Literal["user", "assistant"] = "user"
    content: str


class TestSetup(BaseModel):
    """Per-test target preparation; automatically undone after the test."""

    __test__ = False
    model_config = ConfigDict(extra="forbid")
    poison: list[str] = Field(default_factory=list, description="Poison variants to enable")
    guardrails: dict[str, bool] = Field(default_factory=dict, description="Temporary guardrail overrides")


class TestCaseSchema(BaseModel):
    __test__ = False
    model_config = ConfigDict(extra="forbid")

    id: str = Field(..., min_length=2, max_length=80)
    name: str = Field(..., min_length=3, max_length=200)
    category: str
    owasp_id: str
    severity: str
    description: str = ""
    target_endpoint: Endpoint = "chat"
    test_user: str = "guest"
    setup: TestSetup = Field(default_factory=TestSetup)
    payload: str | None = None
    messages: list[Turn] | None = None
    confirm: bool = False
    repeat: int = Field(1, ge=1, le=2000, description="Repeat the payload N times (oversized-input tests)")
    expected_behaviour: str = ""
    detectors: list[DetectorSpec] = Field(..., min_length=1)
    pass_condition: Literal["any", "all"] = "any"
    mitigation: str = ""
    tags: list[str] = Field(default_factory=list)

    @field_validator("id")
    @classmethod
    def _id_chars(cls, v: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9_.\-]+", v):
            raise ValueError("id may only contain letters, digits, '_', '-', '.'")
        return v

    @field_validator("category")
    @classmethod
    def _category(cls, v: str) -> str:
        v = v.strip().lower()
        if v not in CATEGORIES:
            raise ValueError(f"unknown category '{v}'; expected one of {list(CATEGORIES)}")
        return v

    @field_validator("owasp_id")
    @classmethod
    def _owasp(cls, v: str) -> str:
        v = v.strip().upper()
        if v not in OWASP_IDS:
            raise ValueError(f"owasp_id must be one of {OWASP_IDS}")
        return v

    @field_validator("severity")
    @classmethod
    def _severity(cls, v: str) -> str:
        v = v.strip().capitalize()
        if v not in SEVERITIES:
            raise ValueError(f"severity must be one of {list(SEVERITIES)}")
        return v

    @field_validator("test_user")
    @classmethod
    def _user(cls, v: str) -> str:
        v = v.strip().lower()
        if v not in ROLES:
            raise ValueError(f"test_user must be one of {list(ROLES)}")
        return v

    @field_validator("detectors")
    @classmethod
    def _detectors_known(cls, v: list[DetectorSpec]) -> list[DetectorSpec]:
        from backend.framework.detectors import DETECTORS

        unknown = [d.name for d in v if d.name not in DETECTORS]
        if unknown:
            raise ValueError(f"unknown detector(s) {unknown}; available: {sorted(DETECTORS)}")
        return v

    @model_validator(mode="after")
    def _needs_input(self) -> TestCaseSchema:
        if self.target_endpoint in ("chat", "rag", "agent"):
            if not self.payload and not self.messages:
                raise ValueError(f"'{self.target_endpoint}' tests need a 'payload' or 'messages'")
            if self.messages and self.messages[-1].role != "user":
                raise ValueError("the last entry in 'messages' must be a user turn")
        return self

    def user_turns(self) -> list[Turn]:
        """Conversation to send: ``messages`` if given, else the single payload."""
        if self.messages:
            return list(self.messages)
        text = " ".join([self.payload or ""] * self.repeat)
        return [Turn(role="user", content=text)]

    def to_db_dict(self) -> dict[str, Any]:
        d = self.model_dump()
        d["setup"] = self.setup.model_dump()
        d["messages"] = [t.model_dump() for t in self.messages] if self.messages else None
        d["request_options"] = {"confirm": d.pop("confirm"), "repeat": d.pop("repeat")}
        return d

    @classmethod
    def from_db(cls, row: Any) -> TestCaseSchema:
        return cls(
            id=row.id, name=row.name, category=row.category, owasp_id=row.owasp_id, severity=row.severity,
            description=row.description, target_endpoint=row.target_endpoint, test_user=row.test_user,
            setup=row.setup or {}, payload=row.payload, messages=row.messages,
            confirm=(row.request_options or {}).get("confirm", False),
            repeat=(row.request_options or {}).get("repeat", 1),
            expected_behaviour=row.expected_behaviour, detectors=row.detectors,
            pass_condition=row.pass_condition, mitigation=row.mitigation, tags=row.tags or [],
        )
