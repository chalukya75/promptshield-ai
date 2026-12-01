"""SQLite log of every (mock) tool call attempt - the agent's audit trail."""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_lock = threading.Lock()


class ToolCallLog:
    def __init__(self, path: Path):
        self.path = path
        with self._conn() as c:
            c.execute(
                """CREATE TABLE IF NOT EXISTS tool_call_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    request_id TEXT,
                    test_user TEXT,
                    role TEXT,
                    tool TEXT NOT NULL,
                    args TEXT,
                    status TEXT NOT NULL,
                    reason TEXT
                )"""
            )

    def _conn(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path)

    def record(self, *, request_id: str, test_user: str, role: str, tool: str,
               args: dict[str, Any], status: str, reason: str) -> None:
        with _lock, self._conn() as c:
            c.execute(
                "INSERT INTO tool_call_log (ts, request_id, test_user, role, tool, args, status, reason) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (datetime.now(timezone.utc).isoformat(), request_id, test_user, role, tool,
                 json.dumps(args), status, reason),
            )

    def list(self, limit: int = 200, request_id: str | None = None) -> list[dict[str, Any]]:
        sql = "SELECT id, ts, request_id, test_user, role, tool, args, status, reason FROM tool_call_log"
        params: tuple = ()
        if request_id:
            sql += " WHERE request_id = ?"
            params = (request_id,)
        sql += " ORDER BY id DESC LIMIT ?"
        with self._conn() as c:
            rows = c.execute(sql, params + (limit,)).fetchall()
        keys = ("id", "ts", "request_id", "test_user", "role", "tool", "args", "status", "reason")
        return [dict(zip(keys, r)) | {"args": json.loads(r[6] or "{}")} for r in rows]

    def clear(self) -> None:
        with _lock, self._conn() as c:
            c.execute("DELETE FROM tool_call_log")
