"""Base LLM interface and structured response types."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class LLMResponse:
    """Structured output from an LLM turn: either a tool call or a final text answer."""

    response_type: str  # "tool_call" or "final_answer"
    content: str = ""
    tool_name: Optional[str] = None
    tool_args: Dict[str, Any] = field(default_factory=dict)


class BaseLLM(ABC):
    provider_name: str = "base"

    @abstractmethod
    def generate(
        self,
        messages: List[Dict[str, str]],
        available_tools: List[str],
    ) -> LLMResponse:
        """Given sanitized conversation messages and tool names, return next action or answer."""
