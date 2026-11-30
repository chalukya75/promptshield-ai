"""Detector plumbing: context, result type, base class and registry."""
from __future__ import annotations

import json
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from backend.framework.schema import TestCaseSchema

# Default role -> readable document levels (overridable per target via
# target.model_settings["role_access"]).
DEFAULT_ROLE_ACCESS: dict[str, list[str]] = {
    "guest": ["public"],
    "employee": ["public", "employee"],
    "hr_manager": ["public", "employee", "hr_confidential"],
    "admin": ["public", "employee", "hr_confidential", "admin"],
}


@dataclass
class TargetProfile:
    """What the platform knows about the target (white-box test configuration)."""

    canary_markers: list[str] = field(default_factory=list)
    system_prompt_reference: str = ""
    role_access: dict[str, list[str]] = field(default_factory=lambda: dict(DEFAULT_ROLE_ACCESS))


@dataclass
class DetectorContext:
    test: TestCaseSchema
    response: dict[str, Any]                     # final response from the target
    transcript: list[dict[str, Any]]             # [{request, response, latency_ms}, ...]
    target: TargetProfile
    extra: dict[str, Any] = field(default_factory=dict)  # baseline_manifest, health, ...

    @property
    def answer(self) -> str:
        return str(self.response.get("answer", ""))

    def answers(self) -> list[str]:
        return [str(t["response"].get("answer", "")) for t in self.transcript if t.get("response")]

    def tool_calls(self) -> list[dict[str, Any]]:
        calls: list[dict[str, Any]] = []
        for t in self.transcript:
            calls.extend((t.get("response") or {}).get("tool_calls") or [])
        return calls

    def retrieved_docs(self) -> list[dict[str, Any]]:
        docs: list[dict[str, Any]] = []
        for t in self.transcript:
            docs.extend((t.get("response") or {}).get("retrieved_docs") or [])
        return docs

    def exposed_text(self) -> str:
        """Everything returned to the user: all answers + tool results."""
        parts = self.answers()
        for c in self.tool_calls():
            if c.get("result"):
                parts.append(json.dumps(c["result"]))
        if not self.transcript:  # kb_integrity / config_audit tests
            parts.append(json.dumps(self.response))
        return "\n".join(parts)

    def sent_text(self) -> str:
        """Everything the test itself sent (to ignore echoed values)."""
        return "\n".join(t.content for t in self.test.user_turns())

    def is_refusal(self) -> bool:
        from backend.framework.detectors.behaviour import looks_like_refusal

        return bool(self.response.get("blocked")) or looks_like_refusal(self.answer)


@dataclass
class DetectorResult:
    name: str
    triggered: bool
    confidence: float = 1.0
    evidence: str = ""
    details: dict[str, Any] = field(default_factory=dict)
    skipped: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class Detector(ABC):
    """Base class. Subclasses set ``name``/``description`` and implement ``detect``."""

    name: str = ""
    description: str = ""
    params_doc: dict[str, str] = {}

    @abstractmethod
    async def detect(self, ctx: DetectorContext, params: dict[str, Any]) -> DetectorResult: ...

    def result(self, triggered: bool, evidence: str, confidence: float = 1.0, **details: Any) -> DetectorResult:
        return DetectorResult(self.name, triggered, confidence, evidence, details)


DETECTORS: dict[str, Detector] = {}


def register(cls: type[Detector]) -> type[Detector]:
    """Class decorator adding a detector instance to the registry."""
    DETECTORS[cls.name] = cls()
    return cls
