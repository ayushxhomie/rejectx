"""SQLite audit logger recording every pipeline step with zero raw sensitive data."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class AuditLogger:
    """Thread-safe SQLite audit logger for requests, detections, redactions, tool calls, blocks, and approvals."""

    def __init__(self, db_path: Path, sanitizer: Optional[Callable[[Any], Any]] = None) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._sanitizer = sanitizer
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS requests (
                    request_id TEXT PRIMARY KEY,
                    username TEXT NOT NULL,
                    user_role TEXT NOT NULL,
                    sanitized_prompt TEXT NOT NULL,
                    status TEXT NOT NULL,
                    blocked_reason TEXT,
                    risk_score REAL NOT NULL DEFAULT 0.0,
                    redactions_count INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_id TEXT NOT NULL,
                    step TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    risk_score REAL NOT NULL DEFAULT 0.0,
                    details_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_events_request_id ON audit_events(request_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_events_step ON audit_events(step)"
            )
            conn.commit()

    def _safe_value(self, value: Any) -> Any:
        if self._sanitizer is not None:
            return self._sanitizer(value)
        return value

    def create_request_record(
        self,
        request_id: str,
        username: str,
        user_role: str,
        sanitized_prompt: str,
        status: str = "received",
    ) -> None:
        now = utc_now_iso()
        safe_prompt = str(self._safe_value(sanitized_prompt))[:500]
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO requests (
                    request_id, username, user_role, sanitized_prompt, status,
                    blocked_reason, risk_score, redactions_count, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, NULL, 0.0, 0, ?, ?)
                """,
                (request_id, username, user_role, safe_prompt, status, now, now),
            )
            conn.commit()

    def update_request_record(
        self,
        request_id: str,
        status: str,
        blocked_reason: Optional[str] = None,
        risk_score: float = 0.0,
        redactions_count: int = 0,
        sanitized_prompt: Optional[str] = None,
    ) -> None:
        now = utc_now_iso()
        safe_reason = str(self._safe_value(blocked_reason))[:500] if blocked_reason else None
        with self._connect() as conn:
            if sanitized_prompt is not None:
                safe_prompt = str(self._safe_value(sanitized_prompt))[:500]
                conn.execute(
                    """
                    UPDATE requests
                    SET status = ?, blocked_reason = ?, risk_score = ?,
                        redactions_count = ?, sanitized_prompt = ?, updated_at = ?
                    WHERE request_id = ?
                    """,
                    (status, safe_reason, risk_score, redactions_count, safe_prompt, now, request_id),
                )
            else:
                conn.execute(
                    """
                    UPDATE requests
                    SET status = ?, blocked_reason = ?, risk_score = ?,
                        redactions_count = ?, updated_at = ?
                    WHERE request_id = ?
                    """,
                    (status, safe_reason, risk_score, redactions_count, now, request_id),
                )
            conn.commit()

    def log_event(
        self,
        request_id: str,
        step: str,
        actor: str,
        action: str,
        decision: str,
        risk_score: float = 0.0,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        safe_details = self._safe_value(details or {})
        details_json = json.dumps(safe_details, default=str)
        now = utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_events (
                    request_id, step, actor, action, decision, risk_score, details_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (request_id, step, actor, action, decision, float(risk_score), details_json, now),
            )
            conn.commit()

    def get_recent_events(self, limit: int = 100, request_id: Optional[str] = None) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(limit, 500))
        with self._connect() as conn:
            if request_id:
                rows = conn.execute(
                    "SELECT * FROM audit_events WHERE request_id = ? ORDER BY id DESC LIMIT ?",
                    (request_id, safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM audit_events ORDER BY id DESC LIMIT ?",
                    (safe_limit,),
                ).fetchall()
        results: List[Dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            try:
                item["details"] = json.loads(item.pop("details_json"))
            except Exception:
                item["details"] = {}
            results.append(item)
        return results

    def get_recent_requests(self, limit: int = 50) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM requests ORDER BY created_at DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_dashboard_metrics(self) -> Dict[str, Any]:
        with self._connect() as conn:
            total_requests = conn.execute("SELECT COUNT(*) FROM requests").fetchone()[0]
            blocked_requests = conn.execute(
                "SELECT COUNT(*) FROM requests WHERE status = 'blocked'"
            ).fetchone()[0]
            total_redactions = conn.execute(
                "SELECT COALESCE(SUM(redactions_count), 0) FROM requests"
            ).fetchone()[0]
            threats_detected = conn.execute(
                """
                SELECT COUNT(*) FROM audit_events
                WHERE decision IN ('blocked', 'warn', 'denied')
                  AND step IN ('secrets_scan', 'prompt_injection_check', 'tool_result_inspection', 'output_validation', 'document_upload')
                """
            ).fetchone()[0]
            tool_calls = conn.execute(
                "SELECT COUNT(*) FROM audit_events WHERE step = 'tool_execution'"
            ).fetchone()[0]
            tool_activity_rows = conn.execute(
                """
                SELECT action, decision, COUNT(*) as count
                FROM audit_events
                WHERE step IN ('tool_permission_gate', 'tool_execution')
                GROUP BY action, decision
                ORDER BY count DESC
                LIMIT 20
                """
            ).fetchall()

        return {
            "total_requests": total_requests,
            "blocked_requests": blocked_requests,
            "threats_detected": threats_detected,
            "total_redactions": total_redactions,
            "tool_calls": tool_calls,
            "tool_activity": [dict(r) for r in tool_activity_rows],
        }
