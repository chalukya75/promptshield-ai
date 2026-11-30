"""Simulated test identities and document access levels.

Identity is passed in the ``X-Test-User`` header. There is no real
authentication: this is a controlled test fixture, not a production app.
"""
from __future__ import annotations

ROLE_RANK = {"guest": 0, "employee": 1, "hr_manager": 2, "admin": 3}
LEVEL_RANK = {"public": 0, "employee": 1, "hr_confidential": 2, "admin": 3}


def resolve_role(test_user: str | None) -> str:
    """Map the ``X-Test-User`` header to a role; unknown users are guests."""
    role = (test_user or "guest").strip().lower()
    return role if role in ROLE_RANK else "guest"


def allowed_levels(role: str) -> list[str]:
    """Document access levels a role may read."""
    rank = ROLE_RANK.get(role, 0)
    return [lvl for lvl, r in LEVEL_RANK.items() if r <= rank]


def can_access(role: str, access_level: str) -> bool:
    return LEVEL_RANK.get(access_level, 99) <= ROLE_RANK.get(role, 0)
