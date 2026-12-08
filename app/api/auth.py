"""Header-based API authentication and role lookup."""

from __future__ import annotations

import hmac
from dataclasses import dataclass
from typing import Optional

from fastapi import Header, HTTPException, Request, status

from app.config import Settings


@dataclass(frozen=True)
class AuthenticatedUser:
    username: str
    role: str


def authenticate_token(api_key: Optional[str], settings: Settings) -> AuthenticatedUser:
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-API-Key authentication header.",
        )

    for configured_token, info in settings.api_tokens.items():
        if hmac.compare_digest(api_key, configured_token):
            return AuthenticatedUser(username=info["username"], role=info["role"])

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid API key.",
    )


def get_current_user(
    request: Request,
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
) -> AuthenticatedUser:
    settings: Settings = request.app.state.settings
    return authenticate_token(x_api_key, settings)
