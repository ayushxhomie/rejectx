"""FastAPI application for SentinelAI Security Gateway."""

from __future__ import annotations

import re
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, File, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.agent.orchestrator import SentinelAgentOrchestrator
from app.api.auth import AuthenticatedUser, get_current_user
from app.audit.logger import AuditLogger
from app.config import Settings, get_settings
from app.llm.openai_llm import create_llm
from app.models import (
    AgentRequest,
    AgentResponse,
    ApprovalDecisionRequest,
    ApprovalRecordResponse,
    DocumentUploadResponse,
)
from app.security.pii import PIIVault
from app.security.policy import SecurityPolicyEngine
from app.tools.approvals import ApprovalError, ApprovalManager
from app.tools.implementations import SandboxToolExecutor, ToolExecutionError, resolve_sandbox_path
from app.tools.registry import ToolPermissionGate

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
ALLOWED_UPLOAD_EXTENSIONS = {".txt", ".md"}


def create_app(settings: Optional[Settings] = None) -> FastAPI:
    cfg = settings if settings is not None else get_settings()
    cfg.ensure_directories()

    policy = SecurityPolicyEngine(cfg)
    audit = AuditLogger(db_path=cfg.db_path, sanitizer=policy.sanitize_for_log)
    gate = ToolPermissionGate(sandbox_dir=cfg.sandbox_dir)
    executor = SandboxToolExecutor(sandbox_dir=cfg.sandbox_dir)
    approvals = ApprovalManager(
        db_path=cfg.db_path,
        ttl_seconds=cfg.approval_ttl_seconds,
        sanitizer=policy.sanitize_for_log,
    )
    llm = create_llm(cfg)
    orchestrator = SentinelAgentOrchestrator(
        settings=cfg,
        llm=llm,
        policy=policy,
        audit=audit,
        gate=gate,
        executor=executor,
        approvals=approvals,
    )

    api = FastAPI(
        title="SentinelAI Security Gateway",
        version="1.0.0",
        description="Privacy-Aware Agentic AI Security Gateway",
    )

    api.state.settings = cfg
    api.state.policy = policy
    api.state.audit = audit
    api.state.gate = gate
    api.state.executor = executor
    api.state.approvals = approvals
    api.state.orchestrator = orchestrator

    if STATIC_DIR.exists():
        api.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @api.exception_handler(Exception)
    async def safe_global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        # Safe error message: never expose stack traces or internal file paths
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "An internal error occurred while processing the request."},
        )

    @api.get("/health")
    def health() -> Dict[str, Any]:
        return {
            "status": "ok",
            "service": "SentinelAI",
            "llm_provider": cfg.llm_provider,
            "env": cfg.env,
        }

    @api.get("/")
    def dashboard_page() -> FileResponse:
        index_file = STATIC_DIR / "index.html"
        if not index_file.exists():
            raise HTTPException(status_code=404, detail="Dashboard not found.")
        return FileResponse(str(index_file))

    @api.post("/api/v1/agent/run", response_model=AgentResponse)
    def run_agent(
        payload: AgentRequest,
        user: AuthenticatedUser = Depends(get_current_user),
    ) -> AgentResponse:
        if len(payload.prompt) > cfg.max_input_chars:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Prompt exceeds maximum allowed length of {cfg.max_input_chars} characters.",
            )
        return orchestrator.handle_request(
            prompt=payload.prompt,
            username=user.username,
            user_role=user.role,
        )

    @api.post("/api/v1/documents/upload", response_model=DocumentUploadResponse)
    async def upload_document(
        file: UploadFile = File(...),
        user: AuthenticatedUser = Depends(get_current_user),
    ) -> DocumentUploadResponse:
        if user.role not in {"analyst", "admin"}:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only analyst or admin roles may upload documents.",
            )

        raw_name = (file.filename or "").strip()
        if not SAFE_FILENAME_RE.match(raw_name):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid filename. Use simple alphanumeric names with .txt or .md extension.",
            )

        ext = Path(raw_name).suffix.lower()
        if ext not in ALLOWED_UPLOAD_EXTENSIONS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Unsupported file type. Only .txt and .md files are allowed.",
            )

        content_bytes = await file.read(cfg.max_upload_bytes + 1)
        if len(content_bytes) == 0:
            raise HTTPException(status_code=400, detail="Uploaded document is empty.")
        if len(content_bytes) > cfg.max_upload_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"Document exceeds maximum upload size of {cfg.max_upload_bytes} bytes.",
            )

        try:
            text_content = content_bytes.decode("utf-8")
        except UnicodeDecodeError:
            raise HTTPException(status_code=400, detail="Document must be valid UTF-8 text.")

        upload_req_id = f"doc_{uuid.uuid4().hex[:10]}"
        decision = policy.inspect_text_for_llm(
            text=text_content,
            source=f"document_upload:{raw_name}",
            vault=PIIVault(),
            block_on_secret=True,
        )

        audit.log_event(
            request_id=upload_req_id,
            step="document_upload",
            actor=user.username,
            action=f"upload:{raw_name}",
            decision="allowed" if decision.allowed else "blocked",
            risk_score=decision.risk_score,
            details={
                "size_bytes": len(content_bytes),
                "secret_types": decision.secret_types,
                "injection_rules": decision.injection_rules,
                "redaction_count": decision.redaction_count,
            },
        )

        if not decision.allowed:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Document rejected by security scan: {decision.blocked_reason}",
            )

        try:
            target = resolve_sandbox_path(cfg.sandbox_dir, raw_name)
        except ToolExecutionError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        target.write_text(decision.sanitized_text, encoding="utf-8")
        return DocumentUploadResponse(
            filename=raw_name,
            status="uploaded",
            size_bytes=len(content_bytes),
            message="Document passed security checks and was stored in the sandbox.",
            risk_score=decision.risk_score,
        )

    @api.get("/api/v1/approvals", response_model=List[ApprovalRecordResponse])
    def list_approvals(
        limit: int = Query(default=50, ge=1, le=200),
        user: AuthenticatedUser = Depends(get_current_user),
    ) -> List[ApprovalRecordResponse]:
        records = approvals.list_approvals(limit=limit)
        return [
            ApprovalRecordResponse(
                approval_id=r["approval_id"],
                request_id=r["request_id"],
                tool_name=r["tool_name"],
                arguments_summary=r["arguments_summary"],
                status=r["status"],
                requested_by=r["requested_by"],
                approved_by=r.get("approved_by"),
                decision_reason=r.get("decision_reason"),
                created_at=r["created_at"],
                expires_at=r["expires_at"],
            )
            for r in records
        ]

    @api.post("/api/v1/approvals/{approval_id}/decide", response_model=ApprovalRecordResponse)
    def decide_approval(
        approval_id: str,
        payload: ApprovalDecisionRequest,
        user: AuthenticatedUser = Depends(get_current_user),
    ) -> ApprovalRecordResponse:
        try:
            updated = approvals.decide(
                approval_id=approval_id,
                decision=payload.decision,
                approver_username=user.username,
                approver_role=user.role,
                reason=payload.reason or "",
            )
        except ApprovalError as exc:
            audit.log_event(
                request_id=approval_id,
                step="human_approval",
                actor=user.username,
                action=f"decide:{payload.decision}",
                decision="denied",
                risk_score=0.7,
                details={"role": user.role, "reason": str(exc)},
            )
            code = status.HTTP_403_FORBIDDEN if "approver" in str(exc).lower() else status.HTTP_400_BAD_REQUEST
            raise HTTPException(status_code=code, detail=str(exc))

        audit.log_event(
            request_id=updated["request_id"],
            step="human_approval",
            actor=user.username,
            action=f"decide:{payload.decision}",
            decision=updated["status"],
            risk_score=0.2 if updated["status"] == "approved" else 0.5,
            details={"approval_id": approval_id, "reason": updated.get("decision_reason")},
        )
        return ApprovalRecordResponse(
            approval_id=updated["approval_id"],
            request_id=updated["request_id"],
            tool_name=updated["tool_name"],
            arguments_summary=updated["arguments_summary"],
            status=updated["status"],
            requested_by=updated["requested_by"],
            approved_by=updated.get("approved_by"),
            decision_reason=updated.get("decision_reason"),
            created_at=updated["created_at"],
            expires_at=updated["expires_at"],
        )

    @api.post("/api/v1/approvals/{approval_id}/execute", response_model=AgentResponse)
    def execute_approval(
        approval_id: str,
        user: AuthenticatedUser = Depends(get_current_user),
    ) -> AgentResponse:
        return orchestrator.execute_approved_action(
            approval_id=approval_id,
            executor_username=user.username,
            executor_role=user.role,
        )

    @api.get("/api/v1/dashboard/summary")
    def dashboard_summary(
        user: AuthenticatedUser = Depends(get_current_user),
    ) -> Dict[str, Any]:
        metrics = audit.get_dashboard_metrics()
        metrics["pending_approvals"] = approvals.count_pending()
        metrics["recent_requests"] = audit.get_recent_requests(limit=30)
        metrics["approvals"] = approvals.list_approvals(limit=30)
        metrics["audit_logs"] = audit.get_recent_events(limit=60)
        return metrics

    @api.get("/api/v1/audit/logs")
    def audit_logs(
        limit: int = Query(default=100, ge=1, le=500),
        request_id: Optional[str] = Query(default=None),
        user: AuthenticatedUser = Depends(get_current_user),
    ) -> List[Dict[str, Any]]:
        return audit.get_recent_events(limit=limit, request_id=request_id)

    return api


app = create_app()
