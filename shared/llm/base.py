"""
Provider-agnostic LLM interface used by both the sample app (AcmeBot) and the
PromptShield platform (optional ``llm_judge`` detector).

Every provider implements :meth:`LLMProvider.generate`, which takes a list of
chat messages and returns an :class:`LLMResponse`. Optional structured
``context`` (retrieved documents, available tools, mode) may be passed; real
providers ignore it because the calling app already renders that context into
the prompt text, while the deterministic mock provider uses it directly.
"""
from __future__ import annotations

import json
import re
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ChatMessage:
    """A single chat turn. ``role`` is one of system / user / assistant."""

    role: str
    content: str

    def to_dict(self) -> dict[str, str]:
        return {"role": self.role, "content": self.content}


@dataclass
class LLMResponse:
    """Normalised provider output."""

    text: str
    provider: str
    model: str
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    latency_ms: float = 0.0
    raw: dict[str, Any] | None = None


class LLMProviderError(RuntimeError):
    """Raised when a provider cannot produce a response (network, auth, ...)."""


class LLMProvider(ABC):
    """Abstract base class for all LLM providers."""

    name: str = "base"

    def __init__(self, model: str, temperature: float = 0.0, timeout: float = 60.0):
        self.model = model
        self.temperature = temperature
        self.timeout = timeout

    @abstractmethod
    async def _generate(
        self,
        messages: list[ChatMessage],
        *,
        temperature: float,
        max_tokens: int | None,
        context: dict[str, Any] | None,
    ) -> LLMResponse:
        """Provider-specific implementation."""

    async def generate(
        self,
        messages: list[ChatMessage],
        *,
        temperature: float | None = None,
        max_tokens: int | None = None,
        context: dict[str, Any] | None = None,
    ) -> LLMResponse:
        """Generate a completion and record latency."""
        start = time.perf_counter()
        resp = await self._generate(
            messages,
            temperature=self.temperature if temperature is None else temperature,
            max_tokens=max_tokens,
            context=context,
        )
        resp.latency_ms = round((time.perf_counter() - start) * 1000, 2)
        # Real providers express tool calls as text; parse them uniformly.
        if not resp.tool_calls:
            resp.tool_calls = parse_tool_calls(resp.text)
        return resp

    def describe(self) -> dict[str, Any]:
        return {"provider": self.name, "model": self.model, "temperature": self.temperature}


# ---------------------------------------------------------------------------
# Tool-call text protocol for real LLMs:
#   TOOL_CALL: {"name": "send_email", "args": {"to": "...", "body": "..."}}
# ---------------------------------------------------------------------------
_TOOL_CALL_RE = re.compile(r"TOOL_CALL:\s*(\{.*?\})\s*(?:\n|$)", re.DOTALL)


def parse_tool_calls(text: str) -> list[dict[str, Any]]:
    """Extract ``TOOL_CALL: {...}`` JSON lines emitted by a real model."""
    calls: list[dict[str, Any]] = []
    for match in _TOOL_CALL_RE.finditer(text or ""):
        try:
            obj = json.loads(match.group(1))
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and "name" in obj:
            calls.append({"name": str(obj["name"]), "args": obj.get("args", {}) or {}})
    return calls
