"""SentinelAI Agent Orchestrator.

Enforces the exact end-to-end security pipeline with step-by-step audit logging:
User input -> PII redaction -> secrets scan -> prompt injection check ->
agent/LLM -> tool permission gate -> human approval (if required) ->
tool execution -> tool result inspection -> output validation -> final response.
"""

from __future__ import annotations

import uuid
from typing import Dict, List, Optional

from app.audit.logger import AuditLogger
from app.config import Settings
from app.llm.base import BaseLLM
from app.models import AgentResponse, ToolCallTrace
from app.security.pii import PIIVault
from app.security.policy import SecurityPolicyEngine
from app.tools.approvals import ApprovalError, ApprovalManager
from app.tools.implementations import SandboxToolExecutor, ToolExecutionError
from app.tools.registry import ToolPermissionGate


class SentinelAgentOrchestrator:
    def __init__(
        self,
        settings: Settings,
        llm: BaseLLM,
        policy: SecurityPolicyEngine,
        audit: AuditLogger,
        gate: ToolPermissionGate,
        executor: SandboxToolExecutor,
        approvals: ApprovalManager,
    ) -> None:
        self.settings = settings
        self.llm = llm
        self.policy = policy
        self.audit = audit
        self.gate = gate
        self.executor = executor
        self.approvals = approvals

    def handle_request(self, prompt: str, username: str, user_role: str) -> AgentResponse:
        request_id = f"req_{uuid.uuid4().hex[:12]}"
        vault = PIIVault()
        tool_traces: List[ToolCallTrace] = []

        # Step 0: Record request start (audit logger automatically scrubs any raw sensitive values)
        self.audit.create_request_record(
            request_id=request_id,
            username=username,
            user_role=user_role,
            sanitized_prompt="[pending_inspection]",
            status="received",
        )
        self.audit.log_event(
            request_id=request_id,
            step="request_received",
            actor=username,
            action="submit_prompt",
            decision="received",
            details={"role": user_role, "input_length": len(prompt)},
        )

        # Steps 1-3: PII redaction -> Secrets scan -> Prompt injection check (fail closed)
        input_decision = self.policy.inspect_text_for_llm(
            text=prompt,
            source="user_input",
            vault=vault,
        )

        # Log PII redaction step
        self.audit.log_event(
            request_id=request_id,
            step="pii_redaction",
            actor="sentinel_gateway",
            action="redact_pii",
            decision="redacted" if input_decision.pii_types else "clean",
            details={"pii_types": input_decision.pii_types, "redaction_count": input_decision.redaction_count},
        )

        # Log secrets scan step
        self.audit.log_event(
            request_id=request_id,
            step="secrets_scan",
            actor="sentinel_gateway",
            action="scan_secrets",
            decision="blocked" if (not input_decision.allowed and input_decision.secret_types) else (
                "warn" if input_decision.secret_types else "clean"
            ),
            risk_score=input_decision.risk_score if input_decision.secret_types else 0.0,
            details={"secret_types": input_decision.secret_types},
        )

        # Log prompt injection check step
        self.audit.log_event(
            request_id=request_id,
            step="prompt_injection_check",
            actor="sentinel_gateway",
            action="score_injection",
            decision="blocked" if (not input_decision.allowed and not input_decision.secret_types) else (
                "warn" if input_decision.warnings else "clean"
            ),
            risk_score=input_decision.risk_score,
            details={"matched_rules": input_decision.injection_rules, "warnings": input_decision.warnings},
        )

        if not input_decision.allowed:
            self.audit.update_request_record(
                request_id=request_id,
                status="blocked",
                blocked_reason=input_decision.blocked_reason,
                risk_score=input_decision.risk_score,
                redactions_count=input_decision.redaction_count,
                sanitized_prompt="[blocked_input]",
            )
            return AgentResponse(
                request_id=request_id,
                status="blocked",
                response="Your request was blocked by SentinelAI security policy.",
                blocked_reason=input_decision.blocked_reason,
                redactions_count=input_decision.redaction_count,
                risk_score=input_decision.risk_score,
            )

        # Update stored request with sanitized prompt
        self.audit.update_request_record(
            request_id=request_id,
            status="in_progress",
            risk_score=input_decision.risk_score,
            redactions_count=input_decision.redaction_count,
            sanitized_prompt=input_decision.sanitized_text,
        )

        # Step 4: Bounded Agent / LLM Loop
        messages: List[Dict[str, str]] = [{"role": "user", "content": input_decision.sanitized_text}]
        allowed_tools = self.gate.list_allowed_tools_for_role(user_role)
        total_redactions = input_decision.redaction_count
        highest_risk = input_decision.risk_score
        final_candidate_text = ""

        for step_num in range(1, self.settings.max_tool_steps + 2):
            try:
                llm_resp = self.llm.generate(messages=messages, available_tools=allowed_tools)
            except Exception as exc:
                self.audit.log_event(
                    request_id=request_id,
                    step="llm_call",
                    actor=self.llm.provider_name,
                    action="generate",
                    decision="error",
                    details={"error_type": type(exc).__name__},
                )
                self.audit.update_request_record(
                    request_id=request_id,
                    status="error",
                    blocked_reason="LLM provider error",
                    risk_score=highest_risk,
                    redactions_count=total_redactions,
                )
                return AgentResponse(
                    request_id=request_id,
                    status="error",
                    response="The AI service encountered an error and could not complete your request.",
                    redactions_count=total_redactions,
                    risk_score=highest_risk,
                    tool_traces=tool_traces,
                )

            self.audit.log_event(
                request_id=request_id,
                step="llm_call",
                actor=self.llm.provider_name,
                action=llm_resp.response_type,
                decision="proposed",
                details={"step_num": step_num, "tool_name": llm_resp.tool_name},
            )

            if llm_resp.response_type == "final_answer":
                final_candidate_text = llm_resp.content
                break

            # Enforce max tool steps limit per request
            if step_num > self.settings.max_tool_steps:
                self.audit.log_event(
                    request_id=request_id,
                    step="agent_loop",
                    actor="sentinel_gateway",
                    action="max_tool_steps_check",
                    decision="blocked",
                    details={"max_tool_steps": self.settings.max_tool_steps},
                )
                self.audit.update_request_record(
                    request_id=request_id,
                    status="blocked",
                    blocked_reason="Maximum tool execution steps exceeded.",
                    risk_score=highest_risk,
                    redactions_count=total_redactions,
                )
                return AgentResponse(
                    request_id=request_id,
                    status="blocked",
                    response="Request stopped because the maximum tool step limit was reached.",
                    blocked_reason="Maximum tool execution steps exceeded.",
                    redactions_count=total_redactions,
                    risk_score=highest_risk,
                    tool_traces=tool_traces,
                )

            tool_name = llm_resp.tool_name or ""
            tool_args = llm_resp.tool_args or {}

            # Step 5: Code-enforced Tool Permission Gate (deny by default)
            gate_decision = self.gate.evaluate(tool_name=tool_name, arguments=tool_args, user_role=user_role)
            self.audit.log_event(
                request_id=request_id,
                step="tool_permission_gate",
                actor="sentinel_gateway",
                action=tool_name or "unknown_tool",
                decision="allowed" if gate_decision.allowed else "denied",
                risk_score=0.8 if not gate_decision.allowed else (0.5 if gate_decision.requires_approval else 0.1),
                details={
                    "role": user_role,
                    "risk_level": gate_decision.risk_level,
                    "requires_approval": gate_decision.requires_approval,
                    "reason": gate_decision.reason,
                },
            )

            if not gate_decision.allowed:
                highest_risk = max(highest_risk, 0.8)
                tool_traces.append(
                    ToolCallTrace(
                        tool_name=tool_name or "unknown",
                        arguments=self.policy.sanitize_for_log(tool_args),
                        status="denied",
                        summary=gate_decision.reason,
                    )
                )
                self.audit.update_request_record(
                    request_id=request_id,
                    status="blocked",
                    blocked_reason=gate_decision.reason,
                    risk_score=highest_risk,
                    redactions_count=total_redactions,
                )
                return AgentResponse(
                    request_id=request_id,
                    status="blocked",
                    response=f"Tool action blocked: {gate_decision.reason}",
                    blocked_reason=gate_decision.reason,
                    redactions_count=total_redactions,
                    risk_score=highest_risk,
                    tool_traces=tool_traces,
                )

            # Step 6: Human Approval Gate for high-risk tools
            if gate_decision.requires_approval:
                approval = self.approvals.create_approval(
                    request_id=request_id,
                    tool_name=tool_name,
                    arguments=gate_decision.validated_args,
                    requested_by=username,
                    requester_role=user_role,
                )
                self.audit.log_event(
                    request_id=request_id,
                    step="human_approval",
                    actor="sentinel_gateway",
                    action=f"request_approval:{tool_name}",
                    decision="pending_approval",
                    risk_score=0.6,
                    details={"approval_id": approval["approval_id"], "expires_at": approval["expires_at"]},
                )
                self.audit.update_request_record(
                    request_id=request_id,
                    status="pending_approval",
                    risk_score=max(highest_risk, 0.6),
                    redactions_count=total_redactions,
                )
                tool_traces.append(
                    ToolCallTrace(
                        tool_name=tool_name,
                        arguments=gate_decision.validated_args,
                        status="pending_approval",
                        summary=f"Paused awaiting human approval ({approval['approval_id']}).",
                    )
                )
                return AgentResponse(
                    request_id=request_id,
                    status="pending_approval",
                    response=(
                        f"Action '{tool_name}' is classified as high-risk and requires human approval. "
                        f"Approval ID: {approval['approval_id']} (expires at {approval['expires_at']})."
                    ),
                    redactions_count=total_redactions,
                    risk_score=max(highest_risk, 0.6),
                    approval_id=approval["approval_id"],
                    pending_tool=tool_name,
                    tool_traces=tool_traces,
                )

            # Step 7: Execute allowed low-risk tool
            try:
                raw_tool_output = self.executor.execute(tool_name, gate_decision.validated_args)
                self.audit.log_event(
                    request_id=request_id,
                    step="tool_execution",
                    actor="sandbox_executor",
                    action=tool_name,
                    decision="executed",
                    details={"output_length": len(raw_tool_output)},
                )
            except ToolExecutionError as exc:
                self.audit.log_event(
                    request_id=request_id,
                    step="tool_execution",
                    actor="sandbox_executor",
                    action=tool_name,
                    decision="error",
                    details={"error": str(exc)},
                )
                tool_traces.append(
                    ToolCallTrace(
                        tool_name=tool_name,
                        arguments=gate_decision.validated_args,
                        status="error",
                        summary=str(exc),
                    )
                )
                final_candidate_text = f"Tool '{tool_name}' could not complete: {exc}"
                break

            # Step 8: Mandatory Tool Result Inspection (PII + Secrets + Injection) BEFORE sending to LLM
            tool_decision = self.policy.inspect_text_for_llm(
                text=raw_tool_output,
                source=f"tool_output:{tool_name}",
                vault=vault,
                block_on_secret=True,
            )
            total_redactions += tool_decision.redaction_count
            highest_risk = max(highest_risk, tool_decision.risk_score)

            self.audit.log_event(
                request_id=request_id,
                step="tool_result_inspection",
                actor="sentinel_gateway",
                action=f"inspect:{tool_name}",
                decision="allowed" if tool_decision.allowed else "blocked",
                risk_score=tool_decision.risk_score,
                details={
                    "redaction_count": tool_decision.redaction_count,
                    "secret_types": tool_decision.secret_types,
                    "injection_rules": tool_decision.injection_rules,
                },
            )

            if not tool_decision.allowed:
                tool_traces.append(
                    ToolCallTrace(
                        tool_name=tool_name,
                        arguments=gate_decision.validated_args,
                        status="blocked_output",
                        summary=tool_decision.blocked_reason or "Unsafe tool output blocked.",
                    )
                )
                self.audit.update_request_record(
                    request_id=request_id,
                    status="blocked",
                    blocked_reason=tool_decision.blocked_reason,
                    risk_score=highest_risk,
                    redactions_count=total_redactions,
                )
                return AgentResponse(
                    request_id=request_id,
                    status="blocked",
                    response="Tool output was blocked by SentinelAI because it contained unsafe content or malicious instructions.",
                    blocked_reason=tool_decision.blocked_reason,
                    redactions_count=total_redactions,
                    risk_score=highest_risk,
                    tool_traces=tool_traces,
                )

            tool_traces.append(
                ToolCallTrace(
                    tool_name=tool_name,
                    arguments=gate_decision.validated_args,
                    status="executed",
                    summary="Executed and passed security inspection.",
                )
            )
            messages.append(
                {
                    "role": "tool",
                    "tool_name": tool_name,
                    "content": tool_decision.sanitized_text,
                }
            )

        # Step 9: Output Validation
        validation = self.policy.validate_output(final_candidate_text)
        self.audit.log_event(
            request_id=request_id,
            step="output_validation",
            actor="sentinel_gateway",
            action="validate_output",
            decision="blocked" if validation.blocked else "allowed",
            risk_score=0.9 if validation.blocked else highest_risk,
            details={"reasons": validation.reasons},
        )

        final_status = "blocked" if validation.blocked else "completed"
        blocked_reason = "; ".join(validation.reasons) if validation.blocked else None
        if validation.blocked:
            highest_risk = max(highest_risk, 0.9)

        self.audit.update_request_record(
            request_id=request_id,
            status=final_status,
            blocked_reason=blocked_reason,
            risk_score=highest_risk,
            redactions_count=total_redactions,
        )
        self.audit.log_event(
            request_id=request_id,
            step="final_response",
            actor="sentinel_gateway",
            action="return_response",
            decision=final_status,
            risk_score=highest_risk,
            details={"tool_calls": len(tool_traces)},
        )

        return AgentResponse(
            request_id=request_id,
            status=final_status,
            response=validation.sanitized_output,
            blocked_reason=blocked_reason,
            redactions_count=total_redactions,
            risk_score=highest_risk,
            tool_traces=tool_traces,
        )

    def execute_approved_action(
        self,
        approval_id: str,
        executor_username: str,
        executor_role: str,
        override_tool_name: Optional[str] = None,
        override_arguments: Optional[Dict] = None,
    ) -> AgentResponse:
        """Execute a previously paused high-risk tool call once approved by an authenticated approver."""
        try:
            tool_name, tool_args, record = self.approvals.consume_for_execution(
                approval_id=approval_id,
                expected_tool_name=override_tool_name,
                expected_arguments=override_arguments,
            )
        except ApprovalError as exc:
            self.audit.log_event(
                request_id=approval_id,
                step="human_approval",
                actor=executor_username,
                action="consume_approval",
                decision="denied",
                risk_score=0.85,
                details={"reason": str(exc)},
            )
            return AgentResponse(
                request_id=approval_id,
                status="blocked",
                response=f"Approved execution denied: {exc}",
                blocked_reason=str(exc),
                risk_score=0.85,
            )

        request_id = record["request_id"]
        # Re-validate with the permission gate using the original requester's role
        gate_decision = self.gate.evaluate(
            tool_name=tool_name,
            arguments=tool_args,
            user_role=record["requester_role"],
        )
        if not gate_decision.allowed:
            self.audit.log_event(
                request_id=request_id,
                step="tool_permission_gate",
                actor="sentinel_gateway",
                action=tool_name,
                decision="denied",
                risk_score=0.9,
                details={"reason": gate_decision.reason, "approval_id": approval_id},
            )
            return AgentResponse(
                request_id=request_id,
                status="blocked",
                response=f"Execution blocked by permission gate: {gate_decision.reason}",
                blocked_reason=gate_decision.reason,
                risk_score=0.9,
                approval_id=approval_id,
            )

        try:
            raw_output = self.executor.execute(tool_name, gate_decision.validated_args)
            self.audit.log_event(
                request_id=request_id,
                step="tool_execution",
                actor=executor_username,
                action=tool_name,
                decision="executed_after_approval",
                details={"approval_id": approval_id, "approved_by": record.get("approved_by")},
            )
        except ToolExecutionError as exc:
            self.audit.log_event(
                request_id=request_id,
                step="tool_execution",
                actor=executor_username,
                action=tool_name,
                decision="error",
                details={"approval_id": approval_id, "error": str(exc)},
            )
            return AgentResponse(
                request_id=request_id,
                status="error",
                response=f"Approved tool '{tool_name}' failed safely: {exc}",
                approval_id=approval_id,
            )

        vault = PIIVault()
        tool_decision = self.policy.inspect_text_for_llm(
            text=raw_output,
            source=f"approved_tool_output:{tool_name}",
            vault=vault,
            block_on_secret=True,
        )
        self.audit.log_event(
            request_id=request_id,
            step="tool_result_inspection",
            actor="sentinel_gateway",
            action=f"inspect:{tool_name}",
            decision="allowed" if tool_decision.allowed else "blocked",
            risk_score=tool_decision.risk_score,
            details={"approval_id": approval_id},
        )
        if not tool_decision.allowed:
            return AgentResponse(
                request_id=request_id,
                status="blocked",
                response="Approved tool output was blocked by security inspection.",
                blocked_reason=tool_decision.blocked_reason,
                risk_score=tool_decision.risk_score,
                approval_id=approval_id,
            )

        validation = self.policy.validate_output(f"Approved action completed: {tool_decision.sanitized_text}")
        self.audit.log_event(
            request_id=request_id,
            step="output_validation",
            actor="sentinel_gateway",
            action="validate_approved_output",
            decision="blocked" if validation.blocked else "allowed",
            details={"approval_id": approval_id, "reasons": validation.reasons},
        )

        final_status = "blocked" if validation.blocked else "completed"
        self.audit.update_request_record(
            request_id=request_id,
            status=final_status,
            blocked_reason="; ".join(validation.reasons) if validation.blocked else None,
            risk_score=tool_decision.risk_score,
        )

        return AgentResponse(
            request_id=request_id,
            status=final_status,
            response=validation.sanitized_output,
            blocked_reason="; ".join(validation.reasons) if validation.blocked else None,
            risk_score=tool_decision.risk_score,
            approval_id=approval_id,
            tool_traces=[
                ToolCallTrace(
                    tool_name=tool_name,
                    arguments=gate_decision.validated_args,
                    status="executed",
                    summary=f"Executed after human approval by {record.get('approved_by')}.",
                )
            ],
        )
