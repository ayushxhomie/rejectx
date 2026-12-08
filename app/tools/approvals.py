"""Human-in-the-loop approval manager stored in SQLite.

Security properties:
- Bound to exact (tool_name, canonical arguments) via SHA-256 hash.
- Single-use: atomic transition from 'approved' -> 'used' prevents replay attacks.
- Time-limited: expires automatically after approval_ttl_seconds.
- Separation of duties: only an authenticated user with role 'approver' can decide;
  never the agent, LLM, or requester.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def compute_action_hash(tool_name: str, arguments: Dict[str, Any]) -> str:
    canonical = json.dumps({"tool_name": tool_name, "arguments": arguments}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ApprovalError(Exception):
    """Raised when an approval operation violates policy (unauthorized, expired, replayed, tampered)."""


class ApprovalManager:
    def __init__(
        self,
        db_path: Path,
        ttl_seconds: int = 300,
        sanitizer: Optional[Callable[[Any], Any]] = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.ttl_seconds = ttl_seconds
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
                CREATE TABLE IF NOT EXISTS approvals (
                    approval_id TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    arguments_json TEXT NOT NULL,
                    arguments_summary TEXT NOT NULL,
                    action_hash TEXT NOT NULL,
                    requested_by TEXT NOT NULL,
                    requester_role TEXT NOT NULL,
                    status TEXT NOT NULL,
                    approved_by TEXT,
                    decision_reason TEXT,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    decided_at TEXT,
                    used_at TEXT
                )
                """
            )
            conn.commit()

    def create_approval(
        self,
        request_id: str,
        tool_name: str,
        arguments: Dict[str, Any],
        requested_by: str,
        requester_role: str,
    ) -> Dict[str, Any]:
        approval_id = f"apr_{uuid.uuid4().hex[:12]}"
        now = _utc_now()
        expires = now + timedelta(seconds=self.ttl_seconds)

        safe_args = self._sanitizer(arguments) if self._sanitizer else arguments
        action_hash = compute_action_hash(tool_name, safe_args)
        args_json = json.dumps(safe_args, sort_keys=True)
        summary = json.dumps(safe_args, sort_keys=True)[:300]

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO approvals (
                    approval_id, request_id, tool_name, arguments_json, arguments_summary,
                    action_hash, requested_by, requester_role, status, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
                """,
                (
                    approval_id,
                    request_id,
                    tool_name,
                    args_json,
                    summary,
                    action_hash,
                    requested_by,
                    requester_role,
                    now.isoformat(),
                    expires.isoformat(),
                ),
            )
            conn.commit()

        return self.get_approval(approval_id)  # type: ignore[return-value]

    def get_approval(self, approval_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
        if not row:
            return None
        record = dict(row)
        record = self._sync_expiry(record)
        return record

    def _sync_expiry(self, record: Dict[str, Any]) -> Dict[str, Any]:
        if record["status"] in {"pending", "approved"}:
            expires_at = datetime.fromisoformat(record["expires_at"])
            if _utc_now() > expires_at:
                with self._connect() as conn:
                    conn.execute(
                        "UPDATE approvals SET status = 'expired' WHERE approval_id = ? AND status IN ('pending', 'approved')",
                        (record["approval_id"],),
                    )
                    conn.commit()
                record["status"] = "expired"
        return record

    def decide(
        self,
        approval_id: str,
        decision: str,
        approver_username: str,
        approver_role: str,
        reason: str = "",
    ) -> Dict[str, Any]:
        # Strict separation of duties: ONLY an authenticated 'approver' can approve/reject
        if approver_role.lower().strip() != "approver":
            raise ApprovalError("Only an authenticated approver may approve or reject risky actions.")

        normalized_decision = decision.lower().strip()
        if normalized_decision not in {"approve", "reject"}:
            raise ApprovalError("Decision must be 'approve' or 'reject'.")

        record = self.get_approval(approval_id)
        if not record:
            raise ApprovalError("Approval request not found.")
        if record["status"] == "expired":
            raise ApprovalError("Approval request has expired.")
        if record["status"] != "pending":
            raise ApprovalError(f"Approval request is already '{record['status']}' and cannot be changed.")

        new_status = "approved" if normalized_decision == "approve" else "rejected"
        safe_reason = str(self._sanitizer(reason) if self._sanitizer else reason)[:500]
        now_iso = _utc_now().isoformat()

        with self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE approvals
                SET status = ?, approved_by = ?, decision_reason = ?, decided_at = ?
                WHERE approval_id = ? AND status = 'pending'
                """,
                (new_status, approver_username, safe_reason, now_iso, approval_id),
            )
            conn.commit()
            if cursor.rowcount != 1:
                raise ApprovalError("Approval state changed concurrently; operation denied.")

        return self.get_approval(approval_id)  # type: ignore[return-value]

    def consume_for_execution(
        self,
        approval_id: str,
        expected_tool_name: Optional[str] = None,
        expected_arguments: Optional[Dict[str, Any]] = None,
    ) -> Tuple[str, Dict[str, Any], Dict[str, Any]]:
        """
        Verify and atomically consume an approved action (single-use, non-expired, hash-bound).
        Returns (tool_name, arguments, approval_record).
        """
        record = self.get_approval(approval_id)
        if not record:
            raise ApprovalError("Approval request not found.")
        if record["status"] == "expired":
            raise ApprovalError("Approval has expired.")
        if record["status"] == "used":
            raise ApprovalError("Approval has already been used (replay blocked).")
        if record["status"] == "rejected":
            raise ApprovalError("Approval was rejected.")
        if record["status"] != "approved":
            raise ApprovalError(f"Approval is not approved (current status: {record['status']}).")

        stored_tool = record["tool_name"]
        stored_args = json.loads(record["arguments_json"])

        # Verify exact tool & argument binding via SHA-256 hash
        check_tool = expected_tool_name if expected_tool_name is not None else stored_tool
        check_args = expected_arguments if expected_arguments is not None else stored_args
        actual_hash = compute_action_hash(check_tool, check_args)
        if actual_hash != record["action_hash"]:
            raise ApprovalError("Tool or arguments do not match the approved action hash.")

        # Atomic single-use transition prevents replay attacks
        now_iso = _utc_now().isoformat()
        with self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE approvals
                SET status = 'used', used_at = ?
                WHERE approval_id = ? AND status = 'approved'
                """,
                (now_iso, approval_id),
            )
            conn.commit()
            if cursor.rowcount != 1:
                raise ApprovalError("Approval was already consumed (replay blocked).")

        updated = self.get_approval(approval_id)
        return stored_tool, stored_args, updated or record

    def list_approvals(self, limit: int = 50) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM approvals ORDER BY created_at DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
        return [self._sync_expiry(dict(row)) for row in rows]

    def count_pending(self) -> int:
        # Refresh expired ones first
        for item in self.list_approvals(limit=200):
            _ = item
        with self._connect() as conn:
            return conn.execute("SELECT COUNT(*) FROM approvals WHERE status = 'pending'").fetchone()[0]
