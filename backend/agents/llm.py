"""
Agent configuration and LLM access.

Each agent gets a provider from agents.yaml (or AGENTS_LLM_PROVIDER for all agents).
``mock`` means the agent uses its deterministic rule-based implementation instead of a
model, so the whole pipeline runs offline and gives the same result every time; such
output is labelled MOCK_LABEL wherever it is shown.

LLM calls use temperature 0, are cached by (agent, model, input hash) and count against
the run's ``max_llm_calls`` budget.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from backend.config import get_settings
from shared.llm import ChatMessage, LLMProviderError, create_provider

CONFIG_PATH = Path(__file__).resolve().parent / "agents.yaml"
AGENT_NAMES = ("planner", "attacker", "judge", "remediation")
MOCK_LABEL = "rule-based (mock mode)"

_CACHE: dict[str, str] = {}


@lru_cache(maxsize=1)
def _load_config() -> dict[str, Any]:
    return yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8")) or {}


def load_config() -> dict[str, Any]:
    """A copy of agents.yaml (callers may modify it)."""
    return copy.deepcopy(_load_config())


def provider_name(agent: str) -> str:
    override = (get_settings().agents_llm_provider or "").strip().lower()
    if override:
        return override
    return str((load_config().get("agents") or {}).get(agent, {}).get("provider") or "mock").lower()


def is_mock(agent: str) -> bool:
    return provider_name(agent) == "mock"


def run_mode() -> str:
    """'mock' when every agent is rule-based, else 'llm'."""
    return "mock" if all(is_mock(a) for a in AGENT_NAMES) else "llm"


def budgets(overrides: dict[str, Any] | None = None) -> dict[str, Any]:
    b = dict(load_config().get("budgets") or {})
    b.update({k: v for k, v in (overrides or {}).items() if v is not None})
    return b


def guardrail_presets() -> dict[str, dict[str, bool]]:
    return dict(load_config().get("guardrail_presets") or {})


class BudgetExceeded(RuntimeError):
    """The run's max_llm_calls budget is used up."""


class LLMBudget:
    def __init__(self, max_calls: int):
        self.max_calls, self.used = int(max_calls), 0

    def take(self) -> None:
        if self.used >= self.max_calls:
            raise BudgetExceeded(f"max_llm_calls ({self.max_calls}) reached")
        self.used += 1


def _extract_json(text: str) -> Any:
    """Parse the first JSON object/array in a model reply (models like to wrap JSON in prose)."""
    m = re.search(r"\{.*\}|\[.*\]", text, re.S)
    if not m:
        raise ValueError("no JSON found in model output")
    return json.loads(m.group(0))


async def complete_json(agent: str, system: str, user: str, budget: LLMBudget | None = None) -> Any:
    """Ask the agent's LLM for JSON. Raises on provider errors, bad JSON or an exhausted budget;
    callers then fall back to the rule-based implementation."""
    name = provider_name(agent)
    if name == "mock":
        raise LLMProviderError("agent is in mock mode")
    model_cfg = (load_config().get("agents") or {}).get(agent, {})
    key = hashlib.sha256(json.dumps([agent, name, model_cfg.get("model", ""), system, user]).encode()).hexdigest()
    if key not in _CACHE:
        if budget:
            budget.take()
        provider = create_provider(name)
        if model_cfg.get("model"):
            provider.model = model_cfg["model"]
        resp = await provider.generate([ChatMessage("system", system), ChatMessage("user", user)],
                                       temperature=0.0, max_tokens=800)
        _CACHE[key] = resp.text
    return _extract_json(_CACHE[key])
