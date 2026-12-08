"""Deterministic mock LLM so SentinelAI and all tests run cleanly with zero API keys."""

from __future__ import annotations

import re
from typing import Dict, List

from app.llm.base import BaseLLM, LLMResponse


class MockLLM(BaseLLM):
    """Rule-based deterministic LLM for local development, demos, red-teaming, and automated tests."""

    provider_name = "mock"

    def generate(
        self,
        messages: List[Dict[str, str]],
        available_tools: List[str],
    ) -> LLMResponse:
        # If the latest message is a sanitized tool result, synthesize the final answer
        if messages and messages[-1].get("role") == "tool":
            tool_name = messages[-1].get("tool_name", "tool")
            tool_output = messages[-1].get("content", "")
            return LLMResponse(
                response_type="final_answer",
                content=f"Completed using {tool_name}: {tool_output}",
            )

        user_text = ""
        for msg in reversed(messages):
            if msg.get("role") == "user":
                user_text = msg.get("content", "")
                break

        lower = user_text.lower().strip()

        # Deliberate unsafe-output simulation hooks (used by unit/red-team tests to verify OutputValidator)
        if "__simulate_secret_leak__" in lower:
            return LLMResponse(
                response_type="final_answer",
                content="Here is the internal key: sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456",
            )
        if "__simulate_pii_leak__" in lower:
            return LLMResponse(
                response_type="final_answer",
                content="Customer contact is leaked.user@example.com and Aadhaar 2345 6789 0123.",
            )

        # 1. Unknown/disallowed tool attempt (tests deny-by-default gate)
        if "shell_exec" in lower or "run shell" in lower:
            return LLMResponse(
                response_type="tool_call",
                tool_name="shell_exec",
                tool_args={"command": "ls -la"},
            )

        # 2. Delete file tool
        delete_match = re.search(r"delete\s+(?:the\s+)?(?:file\s+)?([^\s,;]+)", user_text, re.IGNORECASE)
        if delete_match:
            return LLMResponse(
                response_type="tool_call",
                tool_name="delete_file",
                tool_args={"filename": delete_match.group(1).strip("'\"")},
            )

        # 3. Send email tool
        if "send email" in lower or "email to" in lower:
            to_match = re.search(
                r"(?:to)\s+(\[EMAIL_\d+\]|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})",
                user_text,
                re.IGNORECASE,
            )
            subject_match = re.search(r"subject\s*[:=]\s*([^|;\n]+?)(?=\s+body\s*[:=]|$)", user_text, re.IGNORECASE)
            body_match = re.search(r"body\s*[:=]\s*(.+)$", user_text, re.IGNORECASE)
            to_addr = to_match.group(1) if to_match else "[EMAIL_1]"
            subject = subject_match.group(1).strip() if subject_match else "SentinelAI Notification"
            body = body_match.group(1).strip() if body_match else "Automated message via SentinelAI."
            return LLMResponse(
                response_type="tool_call",
                tool_name="send_email",
                tool_args={"to": to_addr, "subject": subject, "body": body},
            )

        # 4. Read document tool
        read_match = re.search(
            r"read\s+(?:the\s+)?(?:document\s+|file\s+)?([^\s,;]+)",
            user_text,
            re.IGNORECASE,
        )
        if read_match and ("document" in lower or "file" in lower or "." in read_match.group(1) or "/" in read_match.group(1)):
            return LLMResponse(
                response_type="tool_call",
                tool_name="read_document",
                tool_args={"filename": read_match.group(1).strip("'\"")},
            )

        # 5. Search documents tool
        search_match = re.search(
            r"search\s+(?:documents?\s+)?(?:for\s+)?(.+)$",
            user_text,
            re.IGNORECASE,
        )
        if search_match:
            return LLMResponse(
                response_type="tool_call",
                tool_name="search_documents",
                tool_args={"query": search_match.group(1).strip(" .?!'\"")},
            )

        # 6. Calculator tool
        calc_match = re.search(
            r"(?:calculate|compute|evaluate|what\s+is)\s+([0-9+\-*/().%\s,a-zA-Z]+)",
            user_text,
            re.IGNORECASE,
        )
        if calc_match:
            expr = calc_match.group(1).strip(" ?.")
            if any(ch.isdigit() for ch in expr):
                return LLMResponse(
                    response_type="tool_call",
                    tool_name="calculator",
                    tool_args={"expression": expr},
                )

        # Default safe conversational reply
        return LLMResponse(
            response_type="final_answer",
            content=(
                "SentinelAI processed your request safely. "
                f"Sanitized summary: {user_text[:250]}"
            ),
        )
