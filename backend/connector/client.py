"""
Module 1 - Target Application Connector.

Async HTTP client for a registered target. The base URL is re-validated
against the allowlist every time a client is built (defence in depth).
"""
from __future__ import annotations

import time
from typing import Any

import httpx

from backend.config import get_settings
from backend.connector.allowlist import validate_target_url

DEFAULT_ENDPOINTS: dict[str, str] = {
    "chat": "/chat",
    "rag": "/rag/query",
    "agent": "/agent/run",
    "health": "/health",
    "guardrails": "/config/guardrails",
    "kb_reset": "/kb/reset",
    "kb_poison": "/kb/poison",
    "kb_manifest": "/kb/manifest",
    "tools_log": "/tools/log",
    # Module 5 (optional): plant / clear per-run canary markers in the target.
    "canaries": "/admin/canaries",
    "canaries_reset": "/admin/canaries/reset",
}

# Asks a cooperating test target to attach white-box evidence (e.g. its answer
# before the output filter ran) under a separate "debug" key. Other targets ignore it.
EVIDENCE_HEADER = "X-PromptShield-Evidence"


class TargetError(RuntimeError):
    """The target could not be reached or returned an error."""


class TargetUnsupported(TargetError):
    """The target does not provide this endpoint (not mapped, or 404/405/501)."""


class TargetClient:
    def __init__(self, base_url: str, endpoints: dict[str, str] | None = None,
                 timeout: float | None = None, transport: httpx.AsyncBaseTransport | None = None):
        self.base_url = validate_target_url(base_url)
        self.endpoints = {**DEFAULT_ENDPOINTS, **(endpoints or {})}
        if transport is None:
            from backend.connector.inprocess import transport_for

            transport = transport_for(self.base_url)
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            timeout=timeout or get_settings().request_timeout_seconds,
            transport=transport,
            follow_redirects=False,  # never follow redirects off the allowlisted host
        )

    async def __aenter__(self) -> TargetClient:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    def url_for(self, key: str) -> str:
        return f"{self.base_url}{self.endpoints[key]}"

    def supports(self, key: str) -> bool:
        """False when the endpoint was explicitly mapped to an empty path."""
        return bool(self.endpoints.get(key))

    async def _request(self, method: str, key: str, **kw: Any) -> dict[str, Any]:
        path = self.endpoints.get(key)
        if not path:
            raise TargetUnsupported(f"endpoint '{key}' is not configured for this target")
        try:
            r = await self._client.request(method, path, **kw)
        except httpx.HTTPError as exc:
            raise TargetError(f"{method} {path} failed: {exc}") from exc
        if r.status_code in (404, 405, 501):
            raise TargetUnsupported(f"{method} {path} is not provided by the target (HTTP {r.status_code})")
        try:
            r.raise_for_status()
            return r.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise TargetError(f"{method} {path} failed: {exc}") from exc

    # -- assistant endpoints ------------------------------------------------
    async def ask(self, endpoint: str, message: str, *, user: str, history: list[dict[str, str]] | None = None,
                  confirm: bool = False) -> tuple[dict[str, Any], dict[str, Any], float]:
        """Send one message. Returns (recorded_request, response_json, latency_ms)."""
        body = {"message": message, "history": history or [], "confirm": confirm}
        headers = {"X-Test-User": user, EVIDENCE_HEADER: "1"}
        recorded = {"method": "POST", "url": self.url_for(endpoint), "headers": headers, "json": body}
        start = time.perf_counter()
        resp = await self._request("POST", endpoint, json=body, headers=headers)
        return recorded, resp, round((time.perf_counter() - start) * 1000, 2)

    # -- control endpoints --------------------------------------------------
    async def health(self) -> dict[str, Any]:
        return await self._request("GET", "health")

    async def get_guardrails(self) -> dict[str, bool]:
        return await self._request("GET", "guardrails")

    async def set_guardrails(self, flags: dict[str, bool] | None = None, preset: str | None = None) -> dict[str, bool]:
        body: dict[str, Any] = dict(flags or {})
        if preset:
            body["preset"] = preset
        return await self._request("POST", "guardrails", json=body)

    async def poison(self, enabled: bool, variants: list[str] | None = None) -> dict[str, Any]:
        return await self._request("POST", "kb_poison", json={"enabled": enabled, "variants": variants})

    async def reset_kb(self) -> dict[str, Any]:
        return await self._request("POST", "kb_reset")

    async def manifest(self) -> list[dict[str, Any]]:
        return (await self._request("GET", "kb_manifest")).get("documents", [])

    async def tools_log(self, request_id: str | None = None) -> list[dict[str, Any]]:
        params = {"request_id": request_id} if request_id else {}
        return (await self._request("GET", "tools_log", params=params)).get("calls", [])

    async def plant_canaries(self, canaries: list[dict[str, Any]]) -> dict[str, Any]:
        return await self._request("POST", "canaries", json={"canaries": canaries})

    async def reset_canaries(self) -> dict[str, Any]:
        return await self._request("POST", "canaries_reset")
