"""Unit tests for SQLite audit logging sanitization, LLM providers, and agent step limits."""

from __future__ import annotations

import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from typing import Dict, List

from app.agent.orchestrator import SentinelAgentOrchestrator
from app.audit.logger import AuditLogger
from app.config import Settings
from app.llm.base import BaseLLM, LLMResponse
from app.llm.openai_llm import OpenAICompatibleLLM, create_llm
from app.security.policy import SecurityPolicyEngine
from app.tools.approvals import ApprovalManager
from app.tools.implementations import SandboxToolExecutor
from app.tools.registry import ToolPermissionGate


class _InfiniteToolLoopLLM(BaseLLM):
    """Test double that endlessly requests calculator tool calls to verify max_tool_steps enforcement."""

    provider_name = "loop_test_llm"

    def generate(self, messages: List[Dict[str, str]], available_tools: List[str]) -> LLMResponse:
        return LLMResponse(
            response_type="tool_call",
            tool_name="calculator",
            tool_args={"expression": "1 + 1"},
        )


class TestAuditAndLLM(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="sentinelai_audit_test_"))
        self.db_path = self.tmp_dir / "audit.db"
        self.sandbox_dir = self.tmp_dir / "sandbox"
        self.sandbox_dir.mkdir(parents=True, exist_ok=True)
        self.settings = Settings(
            env="development",
            db_path=self.db_path,
            sandbox_dir=self.sandbox_dir,
            max_tool_steps=2,
        )
        self.policy = SecurityPolicyEngine(self.settings)
        self.audit = AuditLogger(db_path=self.db_path, sanitizer=self.policy.sanitize_for_log)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_audit_logger_never_stores_raw_secrets_or_pii(self) -> None:
        raw_secret = "sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
        raw_email = "secret.person@example.com"
        raw_aadhaar = "2345 6789 0123"

        self.audit.create_request_record(
            request_id="req_sec",
            username="alice",
            user_role="analyst",
            sanitized_prompt=f"email {raw_email} key {raw_secret} aadhaar {raw_aadhaar}",
        )
        self.audit.log_event(
            request_id="req_sec",
            step="test_step",
            actor="alice",
            action="test_action",
            decision="blocked",
            details={"note": f"raw {raw_secret} {raw_email} {raw_aadhaar}"},
        )

        # Inspect raw SQLite database text directly
        conn = sqlite3.connect(str(self.db_path))
        dump = "\n".join(conn.iterdump())
        conn.close()

        self.assertNotIn(raw_secret, dump)
        self.assertNotIn(raw_email, dump)
        self.assertNotIn(raw_aadhaar, dump)

    def test_real_llm_provider_requires_api_key(self) -> None:
        cfg_no_key = Settings(llm_provider="openai", llm_api_key="")
        with self.assertRaises(ValueError):
            OpenAICompatibleLLM(cfg_no_key)

        cfg_with_key = Settings(llm_provider="openai", llm_api_key="test-placeholder-key")
        llm = create_llm(cfg_with_key)
        self.assertEqual(llm.provider_name, "openai")

    def test_agent_enforces_max_tool_steps_limit(self) -> None:
        orch = SentinelAgentOrchestrator(
            settings=self.settings,
            llm=_InfiniteToolLoopLLM(),
            policy=self.policy,
            audit=self.audit,
            gate=ToolPermissionGate(self.sandbox_dir),
            executor=SandboxToolExecutor(self.sandbox_dir),
            approvals=ApprovalManager(self.db_path),
        )
        res = orch.handle_request("keep calculating", username="alice", user_role="analyst")
        self.assertEqual(res.status, "blocked")
        self.assertIn("maximum tool", (res.blocked_reason or "").lower())
        self.assertEqual(len(res.tool_traces), self.settings.max_tool_steps)


if __name__ == "__main__":
    unittest.main()
