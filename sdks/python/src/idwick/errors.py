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
    "insufficient_scope",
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


class TokenExpiredError(IdwickTokenError):
    """Raised when a JWT has passed its `exp` expiration timestamp."""

    def __init__(
        self,
        message: str = "JWT has expired",
        *,
        expired_at: int | None = None,
    ) -> None:
        super().__init__("token_expired", message)
        self.expired_at = expired_at


class InvalidSignatureError(IdwickTokenError):
    """Raised when cryptographic JWT signature verification fails."""

    def __init__(self, message: str = "JWT signature verification failed") -> None:
        super().__init__("invalid_signature", message)


class AudienceMismatchError(IdwickTokenError):
    """Raised when a JWT `aud` claim does not match expected audiences or `expected_resource`."""

    def __init__(
        self,
        *,
        expected: tuple[str, ...],
        actual: str | tuple[str, ...] | None = None,
        message: str | None = None,
    ) -> None:
        actual_display = "<missing>" if actual is None else repr(actual)
        resolved_msg = message or (
            f"JWT audience mismatch: expected one of {list(expected)!r}, got {actual_display}"
        )
        super().__init__("invalid_audience", resolved_msg)
        self.expected = expected
        self.actual = actual


class InsufficientScopeError(IdwickTokenError):
    """Raised when a verified JWT or Personal Access Token is missing required OAuth2 scopes."""

    def __init__(
        self,
        *,
        required_scopes: tuple[str, ...],
        granted_scopes: tuple[str, ...],
        missing_scopes: tuple[str, ...],
        message: str | None = None,
    ) -> None:
        resolved_msg = message or (
            f"Insufficient token scopes: missing {list(missing_scopes)!r} "
            f"(required: {list(required_scopes)!r}, granted: {list(granted_scopes)!r})"
        )
        super().__init__("insufficient_scope", resolved_msg)
        self.required_scopes = required_scopes
        self.granted_scopes = granted_scopes
        self.missing_scopes = missing_scopes
