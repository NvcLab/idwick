"""Typed exception hierarchy for the idwick Python SDK."""

from __future__ import annotations

from typing import Literal

TokenErrorCode = Literal[
    "malformed_token",
    "invalid_algorithm",
    "invalid_issuer",
    "invalid_audience",
    "invalid_token_use",
    "invalid_nonce",
    "max_age_exceeded",
    "invalid_acr",
    "token_expired",
    "token_not_yet_valid",
    "unknown_kid",
    "invalid_signature",
    "jwks_fetch_failed",
]


class IdwickError(Exception):
    """Base exception for all idwick SDK errors."""


class IdwickConfigError(IdwickError):
    """Raised when SDK configuration or caller arguments are invalid."""


class IdwickApiError(IdwickError):
    """Raised when an idwick HTTP endpoint returns a non-2xx RFC 9457 Problem Details error."""

    def __init__(
        self,
        *,
        status: int,
        code: str,
        title: str,
        detail: str,
        instance: str | None = None,
    ) -> None:
        super().__init__(f"{title} ({status} {code}): {detail}")
        self.status = status
        self.code = code
        self.title = title
        self.detail = detail
        self.instance = instance


class IdwickTokenError(IdwickError):
    """Raised when JWT or JWKS verification fails."""

    def __init__(self, code: TokenErrorCode, message: str) -> None:
        super().__init__(message)
        self.code: TokenErrorCode = code
