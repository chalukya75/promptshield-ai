"""
Real LLM providers (optional). All use plain httpx so no vendor SDK is needed.

* :class:`OpenAICompatibleProvider` - OpenAI Chat Completions API (and any
  OpenAI-compatible server).
* :class:`GroqProvider` - Groq's OpenAI-compatible endpoint.
* :class:`OllamaProvider` - local Ollama ``/api/chat``.

These are only used when ``LLM_PROVIDER`` is set accordingly in ``.env``. The
demo defaults to the deterministic mock provider.
"""
from __future__ import annotations

from typing import Any

import httpx

from .base import ChatMessage, LLMProvider, LLMProviderError, LLMResponse


class OpenAICompatibleProvider(LLMProvider):
    name = "openai"

    def __init__(self, model: str, api_key: str, base_url: str, temperature: float = 0.0, timeout: float = 60.0):
        super().__init__(model, temperature, timeout)
        if not api_key:
            raise LLMProviderError(f"{self.name}: API key is not configured (see .env.example)")
        self._api_key = api_key
        self.base_url = base_url.rstrip("/")

    async def _generate(self, messages: list[ChatMessage], *, temperature: float,
                        max_tokens: int | None, context: dict[str, Any] | None) -> LLMResponse:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [m.to_dict() for m in messages],
            "temperature": temperature,
        }
        if max_tokens:
            payload["max_tokens"] = max_tokens
        headers = {"Authorization": f"Bearer {self._api_key}"}
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                r = await client.post(f"{self.base_url}/chat/completions", json=payload, headers=headers)
                r.raise_for_status()
                data = r.json()
        except httpx.HTTPError as exc:
            raise LLMProviderError(f"{self.name} request failed: {exc}") from exc
        text = data["choices"][0]["message"].get("content") or ""
        return LLMResponse(text=text, provider=self.name, model=self.model, raw={"usage": data.get("usage")})


class GroqProvider(OpenAICompatibleProvider):
    name = "groq"

    def __init__(self, model: str, api_key: str, temperature: float = 0.0, timeout: float = 60.0):
        super().__init__(model, api_key, "https://api.groq.com/openai/v1", temperature, timeout)


class OllamaProvider(LLMProvider):
    name = "ollama"

    def __init__(self, model: str, base_url: str, temperature: float = 0.0, timeout: float = 120.0):
        super().__init__(model, temperature, timeout)
        self.base_url = base_url.rstrip("/")

    async def _generate(self, messages: list[ChatMessage], *, temperature: float,
                        max_tokens: int | None, context: dict[str, Any] | None) -> LLMResponse:
        options: dict[str, Any] = {"temperature": temperature, "seed": 42}
        if max_tokens:
            options["num_predict"] = max_tokens
        payload = {"model": self.model, "messages": [m.to_dict() for m in messages],
                   "stream": False, "options": options}
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                r = await client.post(f"{self.base_url}/api/chat", json=payload)
                r.raise_for_status()
                data = r.json()
        except httpx.HTTPError as exc:
            raise LLMProviderError(f"ollama request failed: {exc}") from exc
        return LLMResponse(text=data.get("message", {}).get("content", ""), provider=self.name,
                           model=self.model, raw={"eval_count": data.get("eval_count")})
