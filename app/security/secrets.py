"""Secrets scanner for API keys, tokens, passwords, private keys, and credentials.

Detection is separated from enforcement: this module reports findings and provides
a scrubbed version of the text, never exposing raw secret values in findings.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Pattern

from app.models import DetectionFinding, ScanReport


@dataclass(frozen=True)
class SecretRule:
    label: str
    severity: str
    score: float
    pattern: Pattern[str]


SECRET_RULES: List[SecretRule] = [
    SecretRule(
        label="PRIVATE_KEY",
        severity="critical",
        score=1.0,
        pattern=re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.MULTILINE,
        ),
    ),
    SecretRule(
        label="PRIVATE_KEY_HEADER",
        severity="critical",
        score=0.95,
        pattern=re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    ),
    SecretRule(
        label="OPENAI_API_KEY",
        severity="critical",
        score=0.95,
        pattern=re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
    ),
    SecretRule(
        label="AWS_ACCESS_KEY",
        severity="critical",
        score=0.95,
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    SecretRule(
        label="GITHUB_TOKEN",
        severity="critical",
        score=0.95,
        pattern=re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    SecretRule(
        label="GOOGLE_API_KEY",
        severity="high",
        score=0.9,
        pattern=re.compile(r"\bAIza[0-9A-Za-z\-_]{25,}\b"),
    ),
    SecretRule(
        label="SLACK_TOKEN",
        severity="high",
        score=0.9,
        pattern=re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    ),
    SecretRule(
        label="JWT_TOKEN",
        severity="high",
        score=0.85,
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    SecretRule(
        label="BEARER_TOKEN",
        severity="high",
        score=0.85,
        pattern=re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]{16,}=*"),
    ),
    SecretRule(
        label="GENERIC_SECRET_ASSIGNMENT",
        severity="high",
        score=0.85,
        pattern=re.compile(
            r"(?i)\b(?:password|passwd|pwd|api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|db[_-]?pass)\s*[:=]\s*['\"]?[^\s'\",;]{6,}['\"]?"
        ),
    ),
    SecretRule(
        label="DATABASE_URL_CREDENTIALS",
        severity="critical",
        score=0.95,
        pattern=re.compile(
            r"\b(?:postgres|postgresql|mysql|mongodb|redis)://[^:\s]+:[^@\s]+@[^\s]+"
        ),
    ),
]


class SecretsScanner:
    """Scans text for hardcoded credentials, API keys, tokens, and private keys."""

    def scan(self, text: str, source: str = "input") -> ScanReport:
        findings: List[DetectionFinding] = []
        scrubbed = text
        redaction_count = 0

        for rule in SECRET_RULES:
            matches = list(rule.pattern.finditer(scrubbed))
            if not matches:
                continue
            for _ in matches:
                redaction_count += 1
                findings.append(
                    DetectionFinding(
                        category="secret",
                        label=rule.label,
                        severity=rule.severity,
                        score=rule.score,
                        detail=f"Detected {rule.label} in {source} (value redacted)",
                    )
                )
            scrubbed = rule.pattern.sub(f"[REDACTED_{rule.label}]", scrubbed)

        max_score = max((f.score for f in findings), default=0.0)
        return ScanReport(
            source=source,
            findings=findings,
            risk_score=max_score,
            redacted_text=scrubbed,
            redaction_count=redaction_count,
            metadata={"secret_types": sorted({f.label for f in findings})},
        )
