"""Select an LLM provider from environment / ``.env`` settings."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

from .base import LLMProvider, LLMProviderError
from .mock import MockProvider
from .remote import GroqProvider, OllamaProvider, OpenAICompatibleProvider


class LLMSettings(BaseSettings):
    """LLM-related settings shared by the sample app and the platform."""

    model_config = SettingsConfigDict(env_file=Path(__file__).resolve().parents[2] / ".env", extra="ignore")

    llm_provider: str = "mock"
    llm_model: str = ""
    llm_temperature: float = 0.0
    llm_timeout_seconds: float = 60.0

    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.1:8b"
    groq_api_key: str = ""
    groq_model: str = "llama-3.1-8b-instant"
    openai_api_key: str = ""
    openai_base_url: str = "https://api.openai.com/v1"
    openai_model: str = "gpt-4o-mini"


SUPPORTED_PROVIDERS = ("mock", "ollama", "groq", "openai")


def create_provider(name: str | None = None, settings: LLMSettings | None = None) -> LLMProvider:
    """Build a provider by name (defaults to ``LLM_PROVIDER``)."""
    s = settings or LLMSettings()
    provider = (name or s.llm_provider or "mock").strip().lower()
    t, to = s.llm_temperature, s.llm_timeout_seconds
    if provider == "mock":
        return MockProvider(s.llm_model or "mock-vulnerable-v1", t, to)
    if provider == "ollama":
        return OllamaProvider(s.llm_model or s.ollama_model, s.ollama_base_url, t, max(to, 120.0))
    if provider == "groq":
        return GroqProvider(s.llm_model or s.groq_model, s.groq_api_key, t, to)
    if provider == "openai":
        return OpenAICompatibleProvider(s.llm_model or s.openai_model, s.openai_api_key, s.openai_base_url, t, to)
    raise LLMProviderError(f"Unknown LLM_PROVIDER '{provider}'. Supported: {', '.join(SUPPORTED_PROVIDERS)}")


@lru_cache(maxsize=1)
def get_provider() -> LLMProvider:
    """Process-wide provider singleton."""
    return create_provider()
