"""Pydantic request/response models and shared security data structures."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class AgentRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=4000, description="User request for the agent")


class ToolCallTrace(BaseModel):
    tool_name: str
    arguments: Dict[str, Any]
    status: str
    summary: str


class AgentResponse(BaseModel):
    request_id: str
    status: str  # "completed", "blocked", "pending_approval", "error"
    response: str
    blocked_reason: Optional[str] = None
    redactions_count: int = 0
    risk_score: float = 0.0
    approval_id: Optional[str] = None
    pending_tool: Optional[str] = None
    tool_traces: List[ToolCallTrace] = Field(default_factory=list)


class ApprovalDecisionRequest(BaseModel):
    decision: str = Field(..., description="'approve' or 'reject'")
    reason: Optional[str] = Field(default="", max_length=500)


class ApprovalRecordResponse(BaseModel):
    approval_id: str
    request_id: str
    tool_name: str
    arguments_summary: str
    status: str
    requested_by: str
    approved_by: Optional[str] = None
    decision_reason: Optional[str] = None
    created_at: str
    expires_at: str


class DocumentUploadResponse(BaseModel):
    filename: str
    status: str
    size_bytes: int
    message: str
    risk_score: float = 0.0


@dataclass
class DetectionFinding:
    category: str
    label: str
    severity: str  # "low", "medium", "high", "critical"
    score: float
    detail: str


@dataclass
class ScanReport:
    source: str
    findings: List[DetectionFinding] = field(default_factory=list)
    risk_score: float = 0.0
    redacted_text: str = ""
    redaction_count: int = 0
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def has_findings(self) -> bool:
        return len(self.findings) > 0
