"""
Safety control: PromptShield may only target controlled, local applications.

A target URL is accepted only if its hostname is ``localhost``, ``127.0.0.1``,
``::1`` or explicitly listed in ``TARGET_ALLOWLIST`` (e.g. the docker-compose
service name ``sample_app``). Everything else is rejected before any request
is made. Credentials embedded in URLs are also rejected.
"""
from __future__ import annotations

from urllib.parse import urlsplit

from backend.config import get_settings


class TargetNotAllowedError(ValueError):
    """Raised when a target URL is outside the allowlist."""


def validate_target_url(url: str) -> str:
    """Return the normalised base URL or raise :class:`TargetNotAllowedError`."""
    raw = (url or "").strip()
    if any(ch.isspace() for ch in raw):
        raise TargetNotAllowedError(f"Target URL must not contain spaces: {raw!r}. Example: http://127.0.0.1:9000")
    parts = urlsplit(raw)
    try:
        parts.port  # raises ValueError for a malformed port such as "localhost: http://..."
    except ValueError as exc:
        raise TargetNotAllowedError(f"Invalid target URL {raw!r} ({exc}). Example: http://127.0.0.1:9000") from exc
    if parts.hostname and parts.hostname.endswith("."):
        raise TargetNotAllowedError(f"Invalid target URL {raw!r}: remove the trailing '.'.")
    if parts.scheme not in ("http", "https"):
        raise TargetNotAllowedError("Target URL must use http or https.")
    if parts.username or parts.password:
        raise TargetNotAllowedError("Credentials must not be embedded in the target URL.")
    host = (parts.hostname or "").lower()
    allowed = get_settings().allowed_hosts
    if host not in allowed:
        raise TargetNotAllowedError(
            f"Target host '{host}' is not allowed. PromptShield only tests controlled local "
            f"applications. Allowed hosts: {sorted(allowed)} (extend via TARGET_ALLOWLIST)."
        )
    netloc = parts.netloc.split("@")[-1]
    path = parts.path.rstrip("/")
    return f"{parts.scheme}://{netloc}{path}"
