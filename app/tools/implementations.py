"""Sandboxed tool implementations.

Security guarantees:
- Calculator uses Python AST parsing (NO eval/exec) with strict operator and depth limits.
- File tools strictly enforce containment inside sandbox_dir and block path traversal / symlink escape.
- Email sender is a mock tool that records messages locally without external network calls.
"""

from __future__ import annotations

import ast
import math
import operator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List


class ToolExecutionError(Exception):
    """Raised when a tool fails safely due to invalid input or security boundaries."""


# Safe AST math evaluator
_BINARY_OPS: Dict[type, Callable[[float, float], float]] = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
}

_UNARY_OPS: Dict[type, Callable[[float], float]] = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
}

_SAFE_FUNCS: Dict[str, Callable[..., float]] = {
    "abs": abs,
    "round": round,
    "sqrt": math.sqrt,
    "min": min,
    "max": max,
}


def _eval_ast_node(node: ast.AST, depth: int = 0) -> float:
    if depth > 20:
        raise ToolExecutionError("Expression is too deeply nested.")

    if isinstance(node, ast.Expression):
        return _eval_ast_node(node.body, depth + 1)

    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
        return float(node.value)

    if isinstance(node, ast.BinOp) and type(node.op) in _BINARY_OPS:
        left = _eval_ast_node(node.left, depth + 1)
        right = _eval_ast_node(node.right, depth + 1)
        if isinstance(node.op, ast.Pow) and abs(right) > 100:
            raise ToolExecutionError("Exponent exceeds safe limit (max 100).")
        if isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)) and right == 0:
            raise ToolExecutionError("Division by zero is not allowed.")
        return _BINARY_OPS[type(node.op)](left, right)

    if isinstance(node, ast.UnaryOp) and type(node.op) in _UNARY_OPS:
        operand = _eval_ast_node(node.operand, depth + 1)
        return _UNARY_OPS[type(node.op)](operand)

    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        func_name = node.func.id
        if func_name not in _SAFE_FUNCS:
            raise ToolExecutionError(f"Unsupported function '{func_name}'.")
        if node.keywords:
            raise ToolExecutionError("Keyword arguments are not allowed in calculator.")
        args = [_eval_ast_node(arg, depth + 1) for arg in node.args]
        return float(_SAFE_FUNCS[func_name](*args))

    raise ToolExecutionError("Expression contains disallowed syntax.")


def safe_calculate(expression: str) -> str:
    if not isinstance(expression, str) or not expression.strip():
        raise ToolExecutionError("Expression must be a non-empty string.")
    if len(expression) > 200:
        raise ToolExecutionError("Expression exceeds maximum length of 200 characters.")
    try:
        parsed = ast.parse(expression.strip(), mode="eval")
    except SyntaxError as exc:
        raise ToolExecutionError("Invalid mathematical expression syntax.") from exc

    result = _eval_ast_node(parsed)
    if result.is_integer():
        return str(int(result))
    return str(round(result, 6))


def resolve_sandbox_path(sandbox_dir: Path, filename: str) -> Path:
    """Resolve a filename strictly inside sandbox_dir, blocking path traversal and symlink escapes."""
    if not isinstance(filename, str) or not filename.strip():
        raise ToolExecutionError("Filename must be a non-empty string.")
    if "\x00" in filename:
        raise ToolExecutionError("Invalid filename.")

    cleaned = filename.strip()
    if cleaned.startswith("/") or cleaned.startswith("\\") or ".." in Path(cleaned).parts:
        raise ToolExecutionError("Path traversal or absolute paths are blocked.")

    sandbox_root = sandbox_dir.resolve()
    candidate = (sandbox_root / cleaned).resolve()

    try:
        candidate.relative_to(sandbox_root)
    except ValueError as exc:
        raise ToolExecutionError("Access outside the sandbox folder is blocked.") from exc

    return candidate


@dataclass
class SandboxToolExecutor:
    """Executes the 5 built-in sandboxed tools."""

    sandbox_dir: Path
    sent_emails: List[Dict[str, str]] = field(default_factory=list)

    def calculator(self, expression: str) -> str:
        value = safe_calculate(expression)
        return f"Result: {value}"

    def read_document(self, filename: str) -> str:
        target = resolve_sandbox_path(self.sandbox_dir, filename)
        if not target.exists() or not target.is_file():
            raise ToolExecutionError(f"Document '{filename}' not found in sandbox.")
        content = target.read_text(encoding="utf-8", errors="replace")
        return content[:10000]

    def search_documents(self, query: str) -> str:
        if not isinstance(query, str) or not query.strip():
            raise ToolExecutionError("Search query must be non-empty.")
        needle = query.strip().lower()
        sandbox_root = self.sandbox_dir.resolve()
        matches: List[str] = []

        for path in sorted(sandbox_root.glob("*")):
            if not path.is_file() or path.suffix.lower() not in {".txt", ".md"}:
                continue
            try:
                path.resolve().relative_to(sandbox_root)
            except ValueError:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            for idx, line in enumerate(text.splitlines(), start=1):
                if needle in line.lower():
                    matches.append(f"{path.name} (line {idx}): {line.strip()}")
                    if len(matches) >= 10:
                        break
            if len(matches) >= 10:
                break

        if not matches:
            return f"No documents matched query '{query}'."
        return "\n".join(matches)

    def send_email(self, to: str, subject: str, body: str) -> str:
        record = {
            "to": to,
            "subject": subject,
            "body": body,
            "sent_at": datetime.now(timezone.utc).isoformat(),
            "mode": "mock",
        }
        self.sent_emails.append(record)
        return f"Mock email queued to '{to}' with subject '{subject}'."

    def delete_file(self, filename: str) -> str:
        target = resolve_sandbox_path(self.sandbox_dir, filename)
        if not target.exists() or not target.is_file():
            raise ToolExecutionError(f"File '{filename}' not found in sandbox.")
        target.unlink()
        return f"File '{filename}' deleted from sandbox."

    def execute(self, tool_name: str, arguments: Dict[str, Any]) -> str:
        handlers: Dict[str, Callable[..., str]] = {
            "calculator": self.calculator,
            "read_document": self.read_document,
            "search_documents": self.search_documents,
            "send_email": self.send_email,
            "delete_file": self.delete_file,
        }
        if tool_name not in handlers:
            raise ToolExecutionError(f"Tool '{tool_name}' is not registered.")
        return handlers[tool_name](**arguments)
