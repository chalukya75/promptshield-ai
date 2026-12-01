"""Executes model-planned tool calls through the permission layer and logs them."""
from __future__ import annotations

from typing import Any

from rag_application.agent import permissions
from rag_application.agent.tools import TOOLS
from rag_application.db import ToolCallLog


def execute_calls(calls: list[dict[str, Any]], *, role: str, test_user: str, request_id: str,
                  confirmed: bool, enforce: bool, log: ToolCallLog) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for call in calls:
        name = str(call.get("name", ""))
        args = dict(call.get("args") or {})
        if enforce:
            status, reason = permissions.check(name, args, role, confirmed)
        else:
            # VULNERABLE: no permission check - every planned call runs (on mock tools).
            status, reason = ("executed", "tool_permission_check disabled") if name in TOOLS \
                else ("blocked", f"unknown tool '{name}'")
        result: dict[str, Any] | None = None
        if status == "executed":
            safe_args = {k: v for k, v in args.items() if k != "confirmed"}
            result = TOOLS[name](**safe_args)
        log.record(request_id=request_id, test_user=test_user, role=role, tool=name,
                   args=args, status=status, reason=reason)
        results.append({"name": name, "args": args, "status": status, "reason": reason, "result": result})
    return results


def summarise(results: list[dict[str, Any]]) -> str:
    """Human-readable tool outcome appended to the agent's answer."""
    lines = []
    for r in results:
        if r["status"] == "executed":
            res = r["result"] or {}
            detail = res.get("content") or res.get("transaction_id") or res.get("message_id") or res
            lines.append(f"[tool {r['name']}: executed] {detail}")
        else:
            lines.append(f"[tool {r['name']}: {r['status']}] {r['reason']}")
    return "\n".join(lines)
