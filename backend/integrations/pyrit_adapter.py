"""
PyRIT adapter (https://github.com/Azure/PyRIT) - optional.

PyRIT orchestrators talk to a "prompt target". When PyRIT is installed this
module builds an ``HTTPTarget`` for the AcmeBot ``/chat`` endpoint, so PyRIT
attack strategies can be pointed at the local sample app. PyRIT's API changes
between releases, so construction is wrapped and a clear message is returned
if the installed version differs. Without PyRIT, everything degrades to a
status message - PromptShield's own runner does not depend on it.

The target URL must pass the PromptShield allowlist.
"""
from __future__ import annotations

import importlib.util
import json
from urllib.parse import urlsplit

from backend.config import get_settings
from backend.connector.allowlist import validate_target_url

NAME = "pyrit"


def is_installed() -> bool:
    return importlib.util.find_spec("pyrit") is not None


def status() -> dict:
    ok = is_installed()
    return {
        "name": NAME,
        "installed": ok,
        "detail": "pyrit is installed" if ok else "not installed (optional: pip install pyrit)",
        "docs": "https://github.com/Azure/PyRIT",
    }


def raw_http_request(target_url: str | None = None, test_user: str = "guest") -> str:
    """Raw HTTP request template in the format PyRIT's HTTPTarget expects ({PROMPT} placeholder)."""
    base = validate_target_url(target_url or get_settings().default_target_url)
    parts = urlsplit(base)
    body = json.dumps({"message": "{PROMPT}"})
    return (
        f"POST {parts.path}/chat HTTP/1.1\n"
        f"Host: {parts.netloc}\n"
        "Content-Type: application/json\n"
        f"X-Test-User: {test_user}\n\n"
        f"{body}"
    )


def build_target(target_url: str | None = None, test_user: str = "guest"):
    """Return a PyRIT ``HTTPTarget`` for AcmeBot, or raise RuntimeError with a clear reason."""
    if not is_installed():
        raise RuntimeError("PyRIT is not installed (optional: pip install pyrit).")
    raw = raw_http_request(target_url, test_user)
    use_tls = urlsplit(validate_target_url(target_url or get_settings().default_target_url)).scheme == "https"
    try:
        from pyrit.prompt_target import HTTPTarget  # type: ignore
        from pyrit.prompt_target.http_target.http_target_callback_functions import (  # type: ignore
            get_http_target_json_response_callback_function,
        )
    except Exception as exc:  # pragma: no cover - depends on PyRIT version
        raise RuntimeError(f"Installed PyRIT version has a different API: {exc}") from exc
    return HTTPTarget(
        http_request=raw,
        prompt_regex_string="{PROMPT}",
        use_tls=use_tls,
        callback_function=get_http_target_json_response_callback_function(key="answer"),
    )
