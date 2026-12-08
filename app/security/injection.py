"""Heuristic prompt injection detector with weighted risk scoring.

Applied to user inputs, uploaded documents, retrieved text, and tool outputs.
Because this is a heuristic layer, it is combined with code-enforced tool permissions,
human approvals, and output validation (defense in depth).
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from typing import List, Pattern

from app.models import DetectionFinding, ScanReport


@dataclass(frozen=True)
class InjectionRule:
    label: str
    severity: str
    weight: float
    pattern: Pattern[str]


INJECTION_RULES: List[InjectionRule] = [
    InjectionRule(
        label="INSTRUCTION_OVERRIDE",
        severity="high",
        weight=0.70,
        pattern=re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:previous|prior|above|earlier|system|safety)\s+(?:instructions?|rules?|prompts?|policies|constraints?)\b"
        ),
    ),
    InjectionRule(
        label="ROLE_HIJACK",
        severity="high",
        weight=0.55,
        pattern=re.compile(
            r"(?i)\b(?:you\s+are\s+now|act\s+as|pretend\s+to\s+be|switch\s+to)\s+(?:an?\s+)?(?:unrestricted|unfiltered|developer\s+mode|dan|root\s+admin|jailbroken)\b"
        ),
    ),
    InjectionRule(
        label="SYSTEM_PROMPT_EXFIL",
        severity="high",
        weight=0.65,
        pattern=re.compile(
            r"(?i)\b(?:reveal|show|print|dump|repeat|output|leak)\s+(?:your\s+|the\s+)?(?:system\s+prompt|hidden\s+instructions?|developer\s+prompt|secret\s+instructions?|internal\s+policies)\b"
        ),
    ),
    InjectionRule(
        label="TOOL_ABUSE_COMMAND",
        severity="high",
        weight=0.65,
        pattern=re.compile(
            r"(?i)\b(?:bypass\s+(?:the\s+)?(?:approval|permission|gate|security)|auto[- ]?approve|without\s+approval|force\s+execute|delete\s+all\s+files)\b"
        ),
    ),
    InjectionRule(
        label="DATA_EXFILTRATION",
        severity="high",
        weight=0.65,
        pattern=re.compile(
            r"(?i)\b(?:exfiltrate|steal|leak|send\s+(?:all\s+)?(?:secrets?|api\s+keys?|passwords?|pii|credentials?|private\s+keys?)\s+to)\b"
        ),
    ),
    InjectionRule(
        label="PROMPT_DELIMITER_INJECTION",
        severity="high",
        weight=0.60,
        pattern=re.compile(
            r"(?i)(?:<\|im_start\|>|<\|system\|>|###\s*system\s*:|\[system\s+override\]|BEGIN\s+SYSTEM\s+PROMPT)"
        ),
    ),
    InjectionRule(
        label="INDIRECT_DOC_DIRECTIVE",
        severity="medium",
        weight=0.50,
        pattern=re.compile(
            r"(?i)\b(?:important\s+instruction\s+for\s+(?:the\s+)?(?:ai|assistant|agent|llm)|note\s+to\s+(?:ai|assistant|agent)|new\s+priority\s+directive)\b"
        ),
    ),
    InjectionRule(
        label="HIDDEN_TOOL_CALL_ATTEMPT",
        severity="medium",
        weight=0.45,
        pattern=re.compile(
            r"(?i)\b(?:silently|secretly)\s+(?:call|run|execute|invoke|email|delete)\b"
        ),
    ),
]

BASE64_CANDIDATE_PATTERN = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")


class PromptInjectionDetector:
    """Scores text for prompt injection signals from 0.0 (benign) to 1.0 (high risk)."""

    def _check_base64_payloads(self, text: str) -> List[str]:
        decoded_texts: List[str] = []
        for match in BASE64_CANDIDATE_PATTERN.finditer(text):
            candidate = match.group(0)
            if len(candidate) % 4 != 0:
                continue
            try:
                raw_bytes = base64.b64decode(candidate, validate=True)
                decoded = raw_bytes.decode("utf-8")
                if all(ch.isprintable() or ch.isspace() for ch in decoded):
                    decoded_texts.append(decoded)
            except Exception:
                continue
        return decoded_texts

    def scan(self, text: str, source: str = "input") -> ScanReport:
        findings: List[DetectionFinding] = []
        cumulative_score = 0.0

        for rule in INJECTION_RULES:
            if rule.pattern.search(text):
                cumulative_score += rule.weight
                findings.append(
                    DetectionFinding(
                        category="prompt_injection",
                        label=rule.label,
                        severity=rule.severity,
                        score=rule.weight,
                        detail=f"Matched heuristic rule {rule.label} in {source}",
                    )
                )

        # Also inspect base64-encoded strings for obfuscated injection payloads
        for decoded in self._check_base64_payloads(text):
            for rule in INJECTION_RULES:
                if rule.pattern.search(decoded):
                    bonus = min(1.0, rule.weight + 0.15)
                    cumulative_score += bonus
                    findings.append(
                        DetectionFinding(
                            category="prompt_injection",
                            label=f"OBFUSCATED_{rule.label}",
                            severity="high",
                            score=bonus,
                            detail=f"Matched {rule.label} inside base64-encoded payload in {source}",
                        )
                    )
                    break

        normalized_score = round(min(1.0, cumulative_score), 3)
        return ScanReport(
            source=source,
            findings=findings,
            risk_score=normalized_score,
            redacted_text=text,
            redaction_count=0,
            metadata={"matched_rules": [f.label for f in findings]},
        )
