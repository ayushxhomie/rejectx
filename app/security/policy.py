"""Security policy enforcement engine.

Keeps detection separate from enforcement and fails CLOSED whenever any
security scanner raises an unexpected error.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

from app.config import Settings
from app.security.injection import PromptInjectionDetector
from app.security.output_validator import OutputValidationResult, OutputValidator
from app.security.pii import PIIDetector, PIIVault
from app.security.secrets import SecretsScanner


@dataclass
class InspectionDecision:
    allowed: bool
    sanitized_text: str
    blocked_reason: str | None = None
    risk_score: float = 0.0
    redaction_count: int = 0
    pii_types: Dict[str, int] = field(default_factory=dict)
    secret_types: List[str] = field(default_factory=list)
    injection_rules: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


class SecurityPolicyEngine:
    """Enforces PII redaction, secret blocking/scrubbing, prompt injection blocking, and output validation."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.pii_detector = PIIDetector()
        self.secrets_scanner = SecretsScanner()
        self.injection_detector = PromptInjectionDetector()
        self.output_validator = OutputValidator(
            pii_detector=self.pii_detector,
            secrets_scanner=self.secrets_scanner,
            max_output_chars=settings.max_output_chars,
        )

    def inspect_text_for_llm(
        self,
        text: str,
        source: str,
        vault: PIIVault,
        block_on_secret: bool | None = None,
    ) -> InspectionDecision:
        """
        Run the mandatory security pipeline on ANY text before it reaches the LLM:
        1. PII redaction
        2. Secrets scan
        3. Prompt injection check

        Fails CLOSED if any scanner throws an exception.
        """
        try:
            # Step 1: PII Redaction
            pii_report, _ = self.pii_detector.detect_and_redact(text, vault=vault, source=source)
            safe_text = pii_report.redacted_text

            # Step 2: Secrets Scan
            secret_report = self.secrets_scanner.scan(safe_text, source=source)
            secret_types = list(secret_report.metadata.get("secret_types", []))
            should_block_secret = (
                block_on_secret
                if block_on_secret is not None
                else (self.settings.secrets_action == "block")
            )

            if secret_report.has_findings:
                safe_text = secret_report.redacted_text
                if should_block_secret:
                    return InspectionDecision(
                        allowed=False,
                        sanitized_text="",
                        blocked_reason=f"Secret detected in {source}: {', '.join(secret_types)}",
                        risk_score=max(secret_report.risk_score, pii_report.risk_score),
                        redaction_count=pii_report.redaction_count + secret_report.redaction_count,
                        pii_types=dict(pii_report.metadata.get("pii_types", {})),
                        secret_types=secret_types,
                    )

            # Step 3: Prompt Injection Detection
            inj_report = self.injection_detector.scan(safe_text, source=source)
            matched_rules = list(inj_report.metadata.get("matched_rules", []))
            combined_risk = round(
                max(inj_report.risk_score, secret_report.risk_score if secret_report.has_findings else 0.0),
                3,
            )

            if inj_report.risk_score >= self.settings.injection_block_threshold:
                return InspectionDecision(
                    allowed=False,
                    sanitized_text="",
                    blocked_reason=(
                        f"Prompt injection detected in {source} "
                        f"(score={inj_report.risk_score}, rules={', '.join(matched_rules)})"
                    ),
                    risk_score=combined_risk,
                    redaction_count=pii_report.redaction_count + secret_report.redaction_count,
                    pii_types=dict(pii_report.metadata.get("pii_types", {})),
                    secret_types=secret_types,
                    injection_rules=matched_rules,
                )

            warnings: List[str] = []
            if inj_report.risk_score >= self.settings.injection_warn_threshold:
                warnings.append(f"elevated_injection_risk:{inj_report.risk_score}")
            if secret_report.has_findings:
                warnings.append(f"secrets_scrubbed:{','.join(secret_types)}")

            return InspectionDecision(
                allowed=True,
                sanitized_text=safe_text,
                blocked_reason=None,
                risk_score=combined_risk,
                redaction_count=pii_report.redaction_count + secret_report.redaction_count,
                pii_types=dict(pii_report.metadata.get("pii_types", {})),
                secret_types=secret_types,
                injection_rules=matched_rules,
                warnings=warnings,
            )
        except Exception as exc:
            # FAIL CLOSED: never allow text through if a security check crashes
            return InspectionDecision(
                allowed=False,
                sanitized_text="",
                blocked_reason=f"Security check failed closed ({type(exc).__name__})",
                risk_score=1.0,
            )

    def validate_output(self, text: str) -> OutputValidationResult:
        """Fail-closed wrapper around OutputValidator."""
        try:
            return self.output_validator.validate(text)
        except Exception as exc:
            return OutputValidationResult(
                is_valid=False,
                sanitized_output="Response blocked due to an internal output security check error.",
                reasons=[f"output_validator_failed_closed:{type(exc).__name__}"],
                blocked=True,
            )

    def sanitize_for_log(self, value: Any) -> Any:
        """Recursively scrub any raw PII or secrets before writing to audit logs."""
        if isinstance(value, str):
            pii_report, _ = self.pii_detector.detect_and_redact(value, vault=PIIVault(), source="audit_log")
            sec_report = self.secrets_scanner.scan(pii_report.redacted_text, source="audit_log")
            return sec_report.redacted_text
        if isinstance(value, dict):
            return {str(k): self.sanitize_for_log(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.sanitize_for_log(item) for item in value]
        return value
