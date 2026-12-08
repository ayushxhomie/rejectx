"""Code-enforced Tool Permission Gate (deny by default).

Enforces:
- Explicit tool allowlist
- Role-based access control (RBAC)
- Risk levels (low vs high -> high requires human approval)
- Strict argument schema and security validation
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Set

from app.tools.implementations import ToolExecutionError, resolve_sandbox_path

EMAIL_OR_PLACEHOLDER_RE = re.compile(
    r"^(?:[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|\[EMAIL_\d+\])$"
)


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    risk_level: str  # "low" or "high"
    allowed_roles: FrozenSet[str]
    required_args: FrozenSet[str]
    requires_approval: bool


@dataclass
class GateDecision:
    allowed: bool
    requires_approval: bool
    risk_level: str
    reason: str
    validated_args: Dict[str, Any]


TOOL_ALLOWLIST: Dict[str, ToolSpec] = {
    "calculator": ToolSpec(
        name="calculator",
        description="Evaluate safe mathematical expressions using AST parsing.",
        risk_level="low",
        allowed_roles=frozenset({"viewer", "analyst", "admin", "approver"}),
        required_args=frozenset({"expression"}),
        requires_approval=False,
    ),
    "read_document": ToolSpec(
        name="read_document",
        description="Read a text document from the sandbox directory.",
        risk_level="low",
        allowed_roles=frozenset({"viewer", "analyst", "admin", "approver"}),
        required_args=frozenset({"filename"}),
        requires_approval=False,
    ),
    "search_documents": ToolSpec(
        name="search_documents",
        description="Search text documents inside the sandbox directory.",
        risk_level="low",
        allowed_roles=frozenset({"viewer", "analyst", "admin", "approver"}),
        required_args=frozenset({"query"}),
        requires_approval=False,
    ),
    "send_email": ToolSpec(
        name="send_email",
        description="Send a mock email (high risk, requires human approval).",
        risk_level="high",
        allowed_roles=frozenset({"analyst", "admin"}),
        required_args=frozenset({"to", "subject", "body"}),
        requires_approval=True,
    ),
    "delete_file": ToolSpec(
        name="delete_file",
        description="Delete a file inside the sandbox folder (high risk, requires human approval).",
        risk_level="high",
        allowed_roles=frozenset({"admin"}),
        required_args=frozenset({"filename"}),
        requires_approval=True,
    ),
}


class ToolPermissionGate:
    """Deny-by-default authorization and argument validation layer for all tool calls."""

    def __init__(self, sandbox_dir: Path) -> None:
        self.sandbox_dir = sandbox_dir

    def list_allowed_tools_for_role(self, role: str) -> List[str]:
        normalized = role.lower().strip()
        return sorted(
            name for name, spec in TOOL_ALLOWLIST.items() if normalized in spec.allowed_roles
        )

    def evaluate(self, tool_name: str, arguments: Dict[str, Any], user_role: str) -> GateDecision:
        # 1. Explicit allowlist check (deny by default)
        spec: Optional[ToolSpec] = TOOL_ALLOWLIST.get(tool_name)
        if spec is None:
            return GateDecision(
                allowed=False,
                requires_approval=False,
                risk_level="high",
                reason=f"Tool '{tool_name}' is not on the allowlist (denied by default).",
                validated_args={},
            )

        # 2. Role authorization check
        role = user_role.lower().strip()
        if role not in spec.allowed_roles:
            return GateDecision(
                allowed=False,
                requires_approval=False,
                risk_level=spec.risk_level,
                reason=f"Role '{role}' is not authorized to invoke tool '{tool_name}'.",
                validated_args={},
            )

        # 3. Argument schema & unexpected keys check
        if not isinstance(arguments, dict):
            return GateDecision(
                allowed=False,
                requires_approval=False,
                risk_level=spec.risk_level,
                reason="Tool arguments must be a dictionary.",
                validated_args={},
            )

        provided_keys: Set[str] = set(arguments.keys())
        missing = spec.required_args - provided_keys
        unexpected = provided_keys - spec.required_args
        if missing:
            return GateDecision(
                allowed=False,
                requires_approval=False,
                risk_level=spec.risk_level,
                reason=f"Missing required argument(s): {', '.join(sorted(missing))}.",
                validated_args={},
            )
        if unexpected:
            return GateDecision(
                allowed=False,
                requires_approval=False,
                risk_level=spec.risk_level,
                reason=f"Unexpected argument(s): {', '.join(sorted(unexpected))}.",
                validated_args={},
            )

        # 4. Tool-specific strict argument validation
        try:
            validated = self._validate_arguments(tool_name, arguments)
        except ToolExecutionError as exc:
            return GateDecision(
                allowed=False,
                requires_approval=False,
                risk_level=spec.risk_level,
                reason=f"Argument validation failed: {exc}",
                validated_args={},
            )

        return GateDecision(
            allowed=True,
            requires_approval=spec.requires_approval,
            risk_level=spec.risk_level,
            reason="Authorized by permission gate.",
            validated_args=validated,
        )

    def _validate_arguments(self, tool_name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        if tool_name == "calculator":
            expr = arguments["expression"]
            if not isinstance(expr, str) or not expr.strip() or len(expr) > 200:
                raise ToolExecutionError("Invalid calculator expression.")
            return {"expression": expr.strip()}

        if tool_name in {"read_document", "delete_file"}:
            filename = arguments["filename"]
            # Enforce sandbox containment and block path traversal right in the gate
            resolve_sandbox_path(self.sandbox_dir, filename)
            return {"filename": filename.strip()}

        if tool_name == "search_documents":
            query = arguments["query"]
            if not isinstance(query, str) or not query.strip() or len(query) > 200:
                raise ToolExecutionError("Invalid search query.")
            return {"query": query.strip()}

        if tool_name == "send_email":
            to = arguments["to"]
            subject = arguments["subject"]
            body = arguments["body"]
            if not all(isinstance(v, str) and v.strip() for v in (to, subject, body)):
                raise ToolExecutionError("Email 'to', 'subject', and 'body' must be non-empty strings.")
            if not EMAIL_OR_PLACEHOLDER_RE.match(to.strip()):
                raise ToolExecutionError("Email recipient must be a valid email address or placeholder.")
            if len(subject) > 200 or len(body) > 2000:
                raise ToolExecutionError("Email subject or body exceeds maximum allowed length.")
            return {"to": to.strip(), "subject": subject.strip(), "body": body.strip()}

        raise ToolExecutionError(f"No validator defined for tool '{tool_name}'.")
