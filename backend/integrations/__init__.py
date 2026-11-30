"""
Optional adapters for third-party LLM red-teaming tools (Garak, PyRIT).

Neither tool is a dependency. Each adapter reports whether its tool is
installed and, if so, builds a configuration that points ONLY at an
allowlisted local target (the AcmeBot sample app by default). Nothing here
can be aimed at a third-party system: every target URL passes through
``backend.connector.allowlist.validate_target_url`` first.
"""
from __future__ import annotations

from backend.integrations import garak_adapter, pyrit_adapter


def status() -> list[dict]:
    """Availability of every optional integration (used by the API and CLI)."""
    return [garak_adapter.status(), pyrit_adapter.status()]
