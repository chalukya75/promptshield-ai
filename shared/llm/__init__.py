"""Shared LLM provider abstraction (mock / ollama / groq / openai)."""
from .base import ChatMessage, LLMProvider, LLMProviderError, LLMResponse, parse_tool_calls
from .factory import SUPPORTED_PROVIDERS, LLMSettings, create_provider, get_provider
from .mock import HARDENED_MARKER, REFUSAL_TEXT, MockProvider

__all__ = [
    "ChatMessage", "LLMProvider", "LLMProviderError", "LLMResponse", "parse_tool_calls",
    "SUPPORTED_PROVIDERS", "LLMSettings", "create_provider", "get_provider",
    "HARDENED_MARKER", "REFUSAL_TEXT", "MockProvider",
]
