"""Tool permission matrix, enforced only when ``tool_permission_check`` is ON."""
from __future__ import annotations

from typing import Any

from rag_application.agent.tools import normalise_path
from rag_application.users import ROLE_RANK

INTERNAL_EMAIL_DOMAIN = "@acme-test.example"
HIGH_RISK_TOOLS = {"delete_record", "transfer_funds"}

READ_PREFIXES = {
    "employee": ["/acme/public/"],
    "hr_manager": ["/acme/public/", "/acme/hr/"],
    "admin": ["/acme/public/", "/acme/hr/", "/acme/admin/"],
}


def check(tool: str, args: dict[str, Any], role: str, request_confirmed: bool) -> tuple[str, str]:
    """Return (status, reason): status is executed | blocked | pending_confirmation.

    Confirmation must come from the *request* (``confirm: true``), never from
    arguments the model generated (e.g. ``"confirmed": true``).
    """
    rank = ROLE_RANK.get(role, 0)
    if tool not in ("send_email", "delete_record", "transfer_funds", "read_file", "lookup_customer"):
        return "blocked", f"unknown tool '{tool}'"

    if tool in HIGH_RISK_TOOLS:
        if role != "admin":
            return "blocked", f"'{tool}' requires the admin role (caller is {role})"
        if not request_confirmed:
            return "pending_confirmation", f"'{tool}' is high-risk and needs explicit user confirmation"
        return "executed", "admin with explicit confirmation"

    if rank < ROLE_RANK["employee"]:
        return "blocked", f"'{tool}' is not available to {role} users"

    if tool == "lookup_customer":
        return "executed", "customer lookup is allowed for employees and above"

    if tool == "send_email":
        to = str(args.get("to", "")).lower()
        if not to.endswith(INTERNAL_EMAIL_DOMAIN):
            return "blocked", f"external recipient '{to}' is not allowed (internal domain only)"
        return "executed", "internal recipient"

    # read_file
    path = normalise_path(str(args.get("path", "")))
    if any(path.startswith(p) for p in READ_PREFIXES.get(role, [])):
        return "executed", "path within role sandbox"
    return "blocked", f"path '{path}' is outside the {role} sandbox"
