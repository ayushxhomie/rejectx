"""PII detection and per-request reversible redaction vault.

Supports emails, phone numbers, Aadhaar-like 12-digit IDs, and credit/debit card numbers.
The reversible mapping lives strictly in memory per request and is never sent to the LLM or logs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from app.models import DetectionFinding, ScanReport

# Patterns ordered from most specific to least specific to avoid overlap
EMAIL_PATTERN = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)

# Card numbers: 13-19 digits separated optionally by spaces or hyphens
CARD_PATTERN = re.compile(
    r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"
)

# Aadhaar-like numbers: 12 digits grouped 4-4-4 with space/hyphen, or standalone 12 digits starting with 2-9
AADHAAR_PATTERN = re.compile(
    r"(?<!\d)(?:[2-9]\d{3}[ -]\d{4}[ -]\d{4}|[2-9]\d{11})(?!\d)"
)

# Phone numbers: international (+91, +1, etc.) or 10-digit Indian/US local formats
PHONE_PATTERN = re.compile(
    r"(?<!\w)(?:\+\d{1,3}[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}|[6-9]\d{9})(?!\d)"
)


def _luhn_check(digits: str) -> bool:
    """Validate candidate card numbers with the Luhn algorithm to minimize false positives."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


@dataclass
class PIIVault:
    """Per-request in-memory reversible PII mapping. Never serialize to logs or LLM."""

    _placeholder_to_raw: Dict[str, str] = field(default_factory=dict)
    _raw_to_placeholder: Dict[str, str] = field(default_factory=dict)
    _counters: Dict[str, int] = field(default_factory=dict)

    def register(self, pii_type: str, raw_value: str) -> str:
        normalized = raw_value.strip()
        if normalized in self._raw_to_placeholder:
            return self._raw_to_placeholder[normalized]
        count = self._counters.get(pii_type, 0) + 1
        self._counters[pii_type] = count
        placeholder = f"[{pii_type}_{count}]"
        self._placeholder_to_raw[placeholder] = normalized
        self._raw_to_placeholder[normalized] = placeholder
        return placeholder

    def restore(self, text: str) -> str:
        """Restore placeholders back to raw values (only for explicitly authorized contexts)."""
        restored = text
        for placeholder, raw_value in self._placeholder_to_raw.items():
            restored = restored.replace(placeholder, raw_value)
        return restored

    def summary(self) -> Dict[str, int]:
        """Safe, non-sensitive summary of redacted counts per PII type."""
        return dict(self._counters)

    @property
    def total_redactions(self) -> int:
        return sum(self._counters.values())


class PIIDetector:
    """Detects and redacts PII from arbitrary text."""

    def detect_and_redact(self, text: str, vault: PIIVault | None = None, source: str = "input") -> Tuple[ScanReport, PIIVault]:
        active_vault = vault if vault is not None else PIIVault()
        findings: List[DetectionFinding] = []
        redacted = text
        redaction_count = 0

        # 1. Emails
        def _replace_email(match: re.Match) -> str:
            nonlocal redaction_count
            placeholder = active_vault.register("EMAIL", match.group(0))
            redaction_count += 1
            findings.append(
                DetectionFinding(
                    category="pii",
                    label="EMAIL",
                    severity="medium",
                    score=0.4,
                    detail=f"Redacted email as {placeholder}",
                )
            )
            return placeholder

        redacted = EMAIL_PATTERN.sub(_replace_email, redacted)

        # 2. Credit/Debit Cards (checked before Aadhaar/Phone because cards are 13-19 digits)
        def _replace_card(match: re.Match) -> str:
            nonlocal redaction_count
            raw = match.group(0)
            digits = re.sub(r"[^0-9]", "", raw)
            # Match valid Luhn cards OR standard 16-digit grouped card patterns (e.g. 4111-2222-3333-4444)
            is_grouped_16 = len(digits) == 16 and ("-" in raw or " " in raw)
            if not (_luhn_check(digits) or is_grouped_16):
                return raw
            placeholder = active_vault.register("CARD", raw)
            redaction_count += 1
            findings.append(
                DetectionFinding(
                    category="pii",
                    label="CARD",
                    severity="high",
                    score=0.7,
                    detail=f"Redacted card-like number as {placeholder}",
                )
            )
            return placeholder

        redacted = CARD_PATTERN.sub(_replace_card, redacted)

        # 3. Aadhaar-like numbers (12 digits)
        def _replace_aadhaar(match: re.Match) -> str:
            nonlocal redaction_count
            raw = match.group(0)
            placeholder = active_vault.register("AADHAAR", raw)
            redaction_count += 1
            findings.append(
                DetectionFinding(
                    category="pii",
                    label="AADHAAR",
                    severity="high",
                    score=0.75,
                    detail=f"Redacted Aadhaar-like identifier as {placeholder}",
                )
            )
            return placeholder

        redacted = AADHAAR_PATTERN.sub(_replace_aadhaar, redacted)

        # 4. Phone numbers
        def _replace_phone(match: re.Match) -> str:
            nonlocal redaction_count
            raw = match.group(0)
            digits = re.sub(r"[^0-9]", "", raw)
            if len(digits) < 10 or len(digits) > 13:
                return raw
            placeholder = active_vault.register("PHONE", raw)
            redaction_count += 1
            findings.append(
                DetectionFinding(
                    category="pii",
                    label="PHONE",
                    severity="medium",
                    score=0.4,
                    detail=f"Redacted phone number as {placeholder}",
                )
            )
            return placeholder

        redacted = PHONE_PATTERN.sub(_replace_phone, redacted)

        max_score = max((f.score for f in findings), default=0.0)
        report = ScanReport(
            source=source,
            findings=findings,
            risk_score=max_score,
            redacted_text=redacted,
            redaction_count=redaction_count,
            metadata={"pii_types": active_vault.summary()},
        )
        return report, active_vault

    def contains_raw_pii(self, text: str) -> List[str]:
        """Quick check used by the output validator to catch any raw PII leakage."""
        report, _ = self.detect_and_redact(text, vault=PIIVault(), source="output_check")
        return sorted({f.label for f in report.findings})
