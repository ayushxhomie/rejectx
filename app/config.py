"""Configuration management loaded strictly from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict

from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent


def _parse_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _parse_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _load_api_tokens() -> Dict[str, Dict[str, str]]:
    """
    Load API tokens and roles from environment variables.
    Format: SENTINEL_API_TOKENS="token1:alice:analyst,token2:bob:approver,token3:carol:admin"
    Falls back to local demo tokens ONLY when SENTINEL_ENV is not 'production'.
    """
    raw = os.getenv("SENTINEL_API_TOKENS", "").strip()
    tokens: Dict[str, Dict[str, str]] = {}

    if raw:
        for entry in raw.split(","):
            entry = entry.strip()
            if not entry:
                continue
            parts = entry.split(":")
            if len(parts) == 3:
                token, username, role = parts[0].strip(), parts[1].strip(), parts[2].strip().lower()
                if token and username and role:
                    tokens[token] = {"username": username, "role": role}
        return tokens

    env = os.getenv("SENTINEL_ENV", "development").lower()
    if env != "production":
        # Safe local-only development tokens (never used in production)
        return {
            "dev-viewer-token": {"username": "demo_viewer", "role": "viewer"},
            "dev-analyst-token": {"username": "demo_analyst", "role": "analyst"},
            "dev-approver-token": {"username": "security_approver", "role": "approver"},
            "dev-admin-token": {"username": "demo_admin", "role": "admin"},
        }
    return tokens


@dataclass
class Settings:
    env: str = field(default_factory=lambda: os.getenv("SENTINEL_ENV", "development"))
    db_path: Path = field(
        default_factory=lambda: Path(os.getenv("SENTINEL_DB_PATH", str(BASE_DIR / "sentinelai_audit.db")))
    )
    sandbox_dir: Path = field(
        default_factory=lambda: Path(os.getenv("SENTINEL_SANDBOX_DIR", str(BASE_DIR / "sandbox_files")))
    )

    # Agent & security limits
    max_tool_steps: int = field(default_factory=lambda: _parse_int("SENTINEL_MAX_TOOL_STEPS", 4))
    max_input_chars: int = field(default_factory=lambda: _parse_int("SENTINEL_MAX_INPUT_CHARS", 4000))
    max_output_chars: int = field(default_factory=lambda: _parse_int("SENTINEL_MAX_OUTPUT_CHARS", 4000))
    max_upload_bytes: int = field(default_factory=lambda: _parse_int("SENTINEL_MAX_UPLOAD_BYTES", 102400))
    approval_ttl_seconds: int = field(default_factory=lambda: _parse_int("SENTINEL_APPROVAL_TTL_SECONDS", 300))

    # Detection thresholds
    injection_block_threshold: float = field(
        default_factory=lambda: _parse_float("SENTINEL_INJECTION_BLOCK_THRESHOLD", 0.65)
    )
    injection_warn_threshold: float = field(
        default_factory=lambda: _parse_float("SENTINEL_INJECTION_WARN_THRESHOLD", 0.35)
    )
    secrets_action: str = field(
        default_factory=lambda: os.getenv("SENTINEL_SECRETS_ACTION", "block").lower()
    )

    # LLM configuration
    llm_provider: str = field(default_factory=lambda: os.getenv("LLM_PROVIDER", "mock").lower())
    llm_api_key: str = field(default_factory=lambda: os.getenv("LLM_API_KEY", ""))
    llm_base_url: str = field(
        default_factory=lambda: os.getenv("LLM_BASE_URL", "https://api.openai.com/v1")
    )
    llm_model: str = field(default_factory=lambda: os.getenv("LLM_MODEL", "gpt-4o-mini"))
    llm_timeout_seconds: int = field(default_factory=lambda: _parse_int("LLM_TIMEOUT_SECONDS", 30))

    # Auth tokens
    api_tokens: Dict[str, Dict[str, str]] = field(default_factory=_load_api_tokens)

    def ensure_directories(self) -> None:
        self.sandbox_dir.mkdir(parents=True, exist_ok=True)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)


def get_settings() -> Settings:
    settings = Settings()
    settings.ensure_directories()
    return settings
