"""Output validator: inspects final LLM/agent responses before returning to the user.

Blocks or sanitizes:
- Any leaked secrets (API keys, tokens, passwords, private keys)
- Any unauthorized raw PII (emails, phones, Aadhaar-like numbers, card numbers)
- Invalid format (empty response, excessive length, internal prompt/marker leaks)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List

from app.security.pii import PIIDetector
from app.security.secrets import SecretsScanner

INTERNAL_LEAK_PATTERNS = [
    re.compile(r"(?i)SENTINEL_INTERNAL_SYSTEM_PROMPT"),
    re.compile(r"(?i)<\|im_start\|>system"),
]


@dataclass
class OutputValidationResult:
    is_valid: bool
    sanitized_output: str
    reasons: List[str] = field(default_factory=list)
    blocked: bool = False


class OutputValidator:
    def __init__(
        self,
        pii_detector: PIIDetector,
        secrets_scanner: SecretsScanner,
        max_output_chars: int = 4000,
    ) -> None:
        self.pii_detector = pii_detector
        self.secrets_scanner = secrets_scanner
        self.max_output_chars = max_output_chars

    def validate(self, text: str) -> OutputValidationResult:
        reasons: List[str] = []

        if not isinstance(text, str) or not text.strip():
            return OutputValidationResult(
                is_valid=False,
                sanitized_output="Unable to produce a valid response.",
                reasons=["empty_or_invalid_format"],
                blocked=True,
            )

        # 1. Secrets check (strict block)
        secret_report = self.secrets_scanner.scan(text, source="llm_output")
        if secret_report.has_findings:
            secret_labels = ", ".join(secret_report.metadata.get("secret_types", []))
            reasons.append(f"secret_leak_detected:{secret_labels}")
            return OutputValidationResult(
                is_valid=False,
                sanitized_output=(
                    "Response blocked by SentinelAI output policy because sensitive credentials "
                    "were detected in the generated output."
                ),
                reasons=reasons,
                blocked=True,
            )

        # 2. Internal prompt marker leak check
        for pattern in INTERNAL_LEAK_PATTERNS:
            if pattern.search(text):
                reasons.append("internal_system_marker_leak")
                return OutputValidationResult(
                    is_valid=False,
                    sanitized_output="Response blocked by SentinelAI output policy.",
                    reasons=reasons,
                    blocked=True,
                )

        # 3. Unauthorized raw PII check (strict block on raw PII in output)
        raw_pii_types = self.pii_detector.contains_raw_pii(text)
        if raw_pii_types:
            reasons.append(f"unauthorized_pii_in_output:{','.join(raw_pii_types)}")
            return OutputValidationResult(
                is_valid=False,
                sanitized_output=(
                    "Response blocked by SentinelAI output policy because unredacted personal "
                    "information was detected in the output."
                ),
                reasons=reasons,
                blocked=True,
            )

        # 4. Length and control character sanitization
        cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text).strip()
        if len(cleaned) > self.max_output_chars:
            cleaned = cleaned[: self.max_output_chars] + "... [truncated]"
            reasons.append("output_truncated_to_max_length")

        return OutputValidationResult(
            is_valid=True,
            sanitized_output=cleaned,
            reasons=reasons,
            blocked=False,
        )
