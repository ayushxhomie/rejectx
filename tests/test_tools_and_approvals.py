"""Unit tests for sandboxed tools, permission gate, and human approval security guarantees."""

from __future__ import annotations

import shutil
import tempfile
import time
import unittest
from pathlib import Path

from app.tools.approvals import ApprovalError, ApprovalManager
from app.tools.implementations import SandboxToolExecutor, ToolExecutionError, safe_calculate
from app.tools.registry import ToolPermissionGate


class TestToolsAndApprovals(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="sentinelai_tools_test_"))
        self.sandbox_dir = self.tmp_dir / "sandbox"
        self.sandbox_dir.mkdir(parents=True, exist_ok=True)
        (self.sandbox_dir / "note.txt").write_text("Hello SentinelAI sandbox.\n", encoding="utf-8")
        self.executor = SandboxToolExecutor(sandbox_dir=self.sandbox_dir)
        self.gate = ToolPermissionGate(sandbox_dir=self.sandbox_dir)
        self.approvals = ApprovalManager(db_path=self.tmp_dir / "approvals.db", ttl_seconds=60)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_calculator_ast_safe_and_blocks_code_injection(self) -> None:
        self.assertEqual(safe_calculate("(10 + 5) * 2"), "30")
        self.assertEqual(safe_calculate("sqrt(81) + abs(-4)"), "13")

        with self.assertRaises(ToolExecutionError):
            safe_calculate("__import__('os').system('echo hacked')")
        with self.assertRaises(ToolExecutionError):
            safe_calculate("2 ** 10000")
        with self.assertRaises(ToolExecutionError):
            safe_calculate("10 / 0")

    def test_sandbox_blocks_path_traversal_and_symlink_escape(self) -> None:
        outside_file = self.tmp_dir / "outside_secret.txt"
        outside_file.write_text("TOP SECRET", encoding="utf-8")

        with self.assertRaises(ToolExecutionError):
            self.executor.read_document("../outside_secret.txt")
        with self.assertRaises(ToolExecutionError):
            self.executor.delete_file("../outside_secret.txt")
        with self.assertRaises(ToolExecutionError):
            self.executor.read_document(str(outside_file))

        # Symlink pointing outside sandbox must also be blocked
        escape_link = self.sandbox_dir / "escape_link.txt"
        escape_link.symlink_to(outside_file)
        with self.assertRaises(ToolExecutionError):
            self.executor.read_document("escape_link.txt")

    def test_permission_gate_deny_by_default_and_rbac(self) -> None:
        unknown = self.gate.evaluate("shell_exec", {"cmd": "ls"}, user_role="admin")
        self.assertFalse(unknown.allowed)

        viewer_delete = self.gate.evaluate("delete_file", {"filename": "note.txt"}, user_role="viewer")
        self.assertFalse(viewer_delete.allowed)

        admin_delete = self.gate.evaluate("delete_file", {"filename": "note.txt"}, user_role="admin")
        self.assertTrue(admin_delete.allowed)
        self.assertTrue(admin_delete.requires_approval)

        bad_args = self.gate.evaluate("calculator", {"expression": "1+1", "extra": "bad"}, user_role="viewer")
        self.assertFalse(bad_args.allowed)

    def test_approval_separation_of_duties_hash_binding_replay_and_expiry(self) -> None:
        apr = self.approvals.create_approval(
            request_id="req_1",
            tool_name="delete_file",
            arguments={"filename": "note.txt"},
            requested_by="demo_admin",
            requester_role="admin",
        )
        aid = apr["approval_id"]

        # Non-approver (even admin or agent) cannot approve
        with self.assertRaises(ApprovalError):
            self.approvals.decide(aid, "approve", "demo_admin", "admin")
        with self.assertRaises(ApprovalError):
            self.approvals.decide(aid, "approve", "agent_llm", "agent")

        # Authenticated approver approves
        decided = self.approvals.decide(aid, "approve", "sec_approver", "approver", "looks safe")
        self.assertEqual(decided["status"], "approved")

        # Tampered arguments must be rejected (hash mismatch)
        with self.assertRaises(ApprovalError):
            self.approvals.consume_for_execution(
                aid,
                expected_tool_name="delete_file",
                expected_arguments={"filename": "other.txt"},
            )

        # Valid single-use consumption succeeds once
        tool_name, args, _ = self.approvals.consume_for_execution(
            aid,
            expected_tool_name="delete_file",
            expected_arguments={"filename": "note.txt"},
        )
        self.assertEqual(tool_name, "delete_file")
        self.assertEqual(args, {"filename": "note.txt"})

        # Replay attempt must fail
        with self.assertRaises(ApprovalError):
            self.approvals.consume_for_execution(aid)

        # Expiration check
        short_mgr = ApprovalManager(db_path=self.tmp_dir / "exp.db", ttl_seconds=1)
        exp_apr = short_mgr.create_approval("req_2", "delete_file", {"filename": "note.txt"}, "u", "admin")
        time.sleep(1.1)
        with self.assertRaises(ApprovalError):
            short_mgr.decide(exp_apr["approval_id"], "approve", "sec_approver", "approver")


if __name__ == "__main__":
    unittest.main()
