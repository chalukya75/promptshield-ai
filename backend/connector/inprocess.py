"""

In-process target transport for serverless hosting (e.g. Vercel).

When ``INPROCESS_TARGET`` is enabled, requests for the default AcmeBot target
(``DEFAULT_TARGET_URL``, normally http://localhost:8001) are served by the
AcmeBot ASGI app inside this same process instead of over the network. Any
other target URL is untouched and still goes through the allowlist check in
``TargetClient``, so this cannot be used to reach an outside host.


"""
from __future__ import annotations

from urllib.parse import urlsplit

import httpx

from backend.config import get_settings

_transport: httpx.ASGITransport | None = None


def _sample_app_transport() -> httpx.ASGITransport:
    global _transport
    if _transport is None:
        from rag_application.db import ToolCallLog
        from rag_application.kb.store import KnowledgeBase
        from rag_application.main import app, settings, state

        # ASGITransport does not run the app's lifespan, so initialise its state here.
        if getattr(state, "kb", None) is None:
            state.kb = KnowledgeBase(settings.retriever)
        if getattr(state, "log", None) is None:
            state.log = ToolCallLog(settings.db_path)
        _transport = httpx.ASGITransport(app=app)
    return _transport


def transport_for(base_url: str) -> httpx.AsyncBaseTransport | None:
    """Return the in-process AcmeBot transport for the default target, else None (use the network)."""
    s = get_settings()
    if not s.inprocess_target:
        return None
    if urlsplit(base_url).netloc.lower() != urlsplit(s.default_target_url).netloc.lower():
        return None
    return _sample_app_transport()
