"""Strict asymmetric JWT verification backed by PyJWT and cryptography."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import jwt
from jwt import PyJWK

from idwick.errors import IdwickConfigError, IdwickTokenError
from idwick.jwks import AsyncJwksCache, SyncJwksCache
from idwick.models import AccessTokenClaims, ActorClaim, IdTokenClaims

DEFAULT_ALLOWED_ALGORITHMS: tuple[str, ...] = ("EdDSA", "ES256", "RS256")
_SUPPORTED_ASYMMETRIC_ALGORITHMS: frozenset[str] = frozenset(
    {"EdDSA", "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512"}
)


def _validate_algorithms(algorithms: Sequence[str] | None) -> list[str]:
    if isinstance(algorithms, str):
        raise IdwickConfigError("algorithms must be a sequence of algorithm names, not a bare str")
    allowed = list(algorithms) if algorithms is not None else list(DEFAULT_ALLOWED_ALGORITHMS)
    if not allowed:
        raise IdwickConfigError("algorithms allowlist must not be empty")
    for alg in allowed:
        if not alg or alg not in _SUPPORTED_ASYMMETRIC_ALGORITHMS:
            raise IdwickConfigError(
                f"Algorithm {alg!r} is not permitted for asymmetric JWT verification"
            )
    return allowed


def _parse_and_check_header(
    token: str,
    allowed_algorithms: Sequence[str],
) -> tuple[str | None, str]:
    if not token or not isinstance(token, str):
        raise IdwickTokenError("malformed_token", "JWT must be a non-empty string")
    try:
        header = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError as exc:
        raise IdwickTokenError("malformed_token", "Malformed JWT header") from exc

    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in allowed_algorithms:
        raise IdwickTokenError(
            "invalid_algorithm",
            f"JWT algorithm {alg!r} is not allowed",
        )
    raw_kid = header.get("kid")
    kid = raw_kid if isinstance(raw_kid, str) and raw_kid else None
    return kid, alg


def _select_jwk(
    keys: Sequence[dict[str, Any]],
    kid: str | None,
    *,
    expected_alg: str,
) -> PyJWK | None:
    sig_keys = [k for k in keys if k.get("use") in (None, "sig")]
    candidate: dict[str, Any] | None = None
    if kid is not None:
        for entry in sig_keys:
            if entry.get("kid") == kid:
                candidate = entry
                break
    elif len(sig_keys) == 1:
        candidate = sig_keys[0]

    if candidate is None:
        return None
    jwk_alg = candidate.get("alg")
    if jwk_alg is not None and (not isinstance(jwk_alg, str) or jwk_alg != expected_alg):
        raise IdwickTokenError(
            "invalid_algorithm",
            f"JWT algorithm {expected_alg!r} does not match JWK algorithm {jwk_alg!r}",
        )
    try:
        return PyJWK.from_dict(candidate)
    except (jwt.PyJWKError, jwt.InvalidKeyError, ValueError) as exc:
        raise IdwickTokenError("jwks_fetch_failed", "Malformed JWK entry in JWKS") from exc


def _decode_with_key(
    token: str,
    signing_key: PyJWK,
    *,
    issuer: str,
    audience: str | Sequence[str],
    allowed_algorithms: Sequence[str],
    leeway_seconds: int = 0,
) -> dict[str, Any]:
    try:
        payload = jwt.decode(
            token,
            key=signing_key.key,
            algorithms=list(allowed_algorithms),
            issuer=issuer,
            audience=audience,
            leeway=leeway_seconds,
            options={
                "require": ["iss", "sub", "aud", "exp", "iat"],
                "verify_signature": True,
                "verify_exp": True,
                "verify_iss": True,
                "verify_aud": True,
            },
        )
    except jwt.ExpiredSignatureError as exc:
        raise IdwickTokenError("token_expired", "JWT has expired") from exc
    except jwt.ImmatureSignatureError as exc:
        raise IdwickTokenError("token_not_yet_valid", "JWT is not yet valid") from exc
    except jwt.InvalidIssuerError as exc:
        raise IdwickTokenError("invalid_issuer", "JWT issuer mismatch") from exc
    except jwt.InvalidAudienceError as exc:
        raise IdwickTokenError("invalid_audience", "JWT audience mismatch") from exc
    except jwt.InvalidAlgorithmError as exc:
        raise IdwickTokenError("invalid_algorithm", "JWT signing algorithm is not allowed") from exc
    except jwt.InvalidSignatureError as exc:
        raise IdwickTokenError("invalid_signature", "JWT signature verification failed") from exc
    except jwt.InvalidTokenError as exc:
        raise IdwickTokenError("malformed_token", "JWT verification failed") from exc

    if not isinstance(payload, dict):
        raise IdwickTokenError("malformed_token", "JWT payload must be a JSON object")
    return payload


def _extract_roles(payload: dict[str, Any]) -> tuple[str, ...]:
    raw = payload.get("roles")
    if isinstance(raw, list):
        return tuple(item for item in raw if isinstance(item, str))
    return ()


def _extract_actor(payload: dict[str, Any]) -> ActorClaim | None:
    raw = payload.get("act")
    if isinstance(raw, dict) and isinstance(raw.get("sub"), str) and raw["sub"]:
        return ActorClaim(sub=raw["sub"])
    return None


def _to_access_claims(payload: dict[str, Any]) -> AccessTokenClaims:
    if payload.get("token_use") != "access":
        raise IdwickTokenError(
            "invalid_token_use",
            'JWT is not an access token (expected token_use="access")',
        )
    sub = payload.get("sub")
    if not isinstance(sub, str) or not sub:
        raise IdwickTokenError("malformed_token", "JWT is missing a valid sub claim")
    return AccessTokenClaims(
        iss=str(payload["iss"]),
        sub=sub,
        aud=payload["aud"],
        exp=int(payload["exp"]),
        iat=int(payload["iat"]),
        jti=str(payload["jti"]) if payload.get("jti") is not None else None,
        scope=str(payload.get("scope", "")),
        token_use="access",  # noqa: S106
        role=payload["role"] if isinstance(payload.get("role"), str) else None,
        roles=_extract_roles(payload),
        act=_extract_actor(payload),
        email=payload["email"] if isinstance(payload.get("email"), str) else None,
        email_verified=(
            payload["email_verified"] if isinstance(payload.get("email_verified"), bool) else None
        ),
        name=payload["name"] if isinstance(payload.get("name"), str) else None,
        preferred_username=(
            payload["preferred_username"]
            if isinstance(payload.get("preferred_username"), str)
            else None
        ),
        picture=payload["picture"] if isinstance(payload.get("picture"), str) else None,
        claims=dict(payload),
    )


def _to_id_claims(payload: dict[str, Any], *, expected_nonce: str | None) -> IdTokenClaims:
    if "token_use" in payload and payload["token_use"] is not None:
        raise IdwickTokenError(
            "invalid_token_use",
            "JWT has token_use set and is not an OIDC id_token",
        )
    sub = payload.get("sub")
    if not isinstance(sub, str) or not sub:
        raise IdwickTokenError("malformed_token", "JWT is missing a valid sub claim")
    if expected_nonce is not None and payload.get("nonce") != expected_nonce:
        raise IdwickTokenError("invalid_nonce", "ID token nonce mismatch")
    return IdTokenClaims(
        iss=str(payload["iss"]),
        sub=sub,
        aud=payload["aud"],
        exp=int(payload["exp"]),
        iat=int(payload["iat"]),
        auth_time=int(payload["auth_time"]) if payload.get("auth_time") is not None else None,
        nonce=payload["nonce"] if isinstance(payload.get("nonce"), str) else None,
        at_hash=payload["at_hash"] if isinstance(payload.get("at_hash"), str) else None,
        preferred_username=(
            payload["preferred_username"]
            if isinstance(payload.get("preferred_username"), str)
            else None
        ),
        name=payload["name"] if isinstance(payload.get("name"), str) else None,
        picture=payload["picture"] if isinstance(payload.get("picture"), str) else None,
        locale=payload["locale"] if isinstance(payload.get("locale"), str) else None,
        zoneinfo=payload["zoneinfo"] if isinstance(payload.get("zoneinfo"), str) else None,
        role=payload["role"] if isinstance(payload.get("role"), str) else None,
        roles=_extract_roles(payload),
        act=_extract_actor(payload),
        email=payload["email"] if isinstance(payload.get("email"), str) else None,
        email_verified=(
            payload["email_verified"] if isinstance(payload.get("email_verified"), bool) else None
        ),
        claims=dict(payload),
    )


def _verify_raw_sync(
    token: str,
    *,
    issuer: str,
    audience: str | Sequence[str],
    jwks_cache: SyncJwksCache,
    algorithms: Sequence[str] | None = None,
    leeway_seconds: int = 0,
) -> dict[str, Any]:
    if not issuer:
        raise IdwickConfigError("issuer is required for JWT verification")
    if not audience:
        raise IdwickConfigError("audience is required for JWT verification")
    allowed = _validate_algorithms(algorithms)
    kid, header_alg = _parse_and_check_header(token, allowed)

    keys = jwks_cache.get_keys()
    signing_key = _select_jwk(keys, kid, expected_alg=header_alg)
    if signing_key is None:
        keys = jwks_cache.get_keys(force_refresh=True, reason="unknown_kid")
        signing_key = _select_jwk(keys, kid, expected_alg=header_alg)
    if signing_key is None:
        raise IdwickTokenError("unknown_kid", "No matching signing key found in JWKS")

    return _decode_with_key(
        token,
        signing_key,
        issuer=issuer,
        audience=audience,
        allowed_algorithms=[header_alg],
        leeway_seconds=leeway_seconds,
    )


async def _verify_raw_async(
    token: str,
    *,
    issuer: str,
    audience: str | Sequence[str],
    jwks_cache: AsyncJwksCache,
    algorithms: Sequence[str] | None = None,
    leeway_seconds: int = 0,
) -> dict[str, Any]:
    if not issuer:
        raise IdwickConfigError("issuer is required for JWT verification")
    if not audience:
        raise IdwickConfigError("audience is required for JWT verification")
    allowed = _validate_algorithms(algorithms)
    kid, header_alg = _parse_and_check_header(token, allowed)

    keys = await jwks_cache.get_keys()
    signing_key = _select_jwk(keys, kid, expected_alg=header_alg)
    if signing_key is None:
        keys = await jwks_cache.get_keys(force_refresh=True, reason="unknown_kid")
        signing_key = _select_jwk(keys, kid, expected_alg=header_alg)
    if signing_key is None:
        raise IdwickTokenError("unknown_kid", "No matching signing key found in JWKS")

    return _decode_with_key(
        token,
        signing_key,
        issuer=issuer,
        audience=audience,
        allowed_algorithms=[header_alg],
        leeway_seconds=leeway_seconds,
    )


def verify_access_token_sync(
    token: str,
    *,
    issuer: str,
    audience: str | Sequence[str],
    jwks_cache: SyncJwksCache,
    algorithms: Sequence[str] | None = None,
    leeway_seconds: int = 0,
) -> AccessTokenClaims:
    """Synchronously verify an idwick JWT `access_token`."""
    payload = _verify_raw_sync(
        token,
        issuer=issuer,
        audience=audience,
        jwks_cache=jwks_cache,
        algorithms=algorithms,
        leeway_seconds=leeway_seconds,
    )
    return _to_access_claims(payload)


async def verify_access_token_async(
    token: str,
    *,
    issuer: str,
    audience: str | Sequence[str],
    jwks_cache: AsyncJwksCache,
    algorithms: Sequence[str] | None = None,
    leeway_seconds: int = 0,
) -> AccessTokenClaims:
    """Asynchronously verify an idwick JWT `access_token`."""
    payload = await _verify_raw_async(
        token,
        issuer=issuer,
        audience=audience,
        jwks_cache=jwks_cache,
        algorithms=algorithms,
        leeway_seconds=leeway_seconds,
    )
    return _to_access_claims(payload)


def verify_id_token_sync(
    token: str,
    *,
    issuer: str,
    audience: str | Sequence[str],
    jwks_cache: SyncJwksCache,
    nonce: str | None = None,
    algorithms: Sequence[str] | None = None,
    leeway_seconds: int = 0,
) -> IdTokenClaims:
    """Synchronously verify an idwick OIDC `id_token`."""
    payload = _verify_raw_sync(
        token,
        issuer=issuer,
        audience=audience,
        jwks_cache=jwks_cache,
        algorithms=algorithms,
        leeway_seconds=leeway_seconds,
    )
    return _to_id_claims(payload, expected_nonce=nonce)


async def verify_id_token_async(
    token: str,
    *,
    issuer: str,
    audience: str | Sequence[str],
    jwks_cache: AsyncJwksCache,
    nonce: str | None = None,
    algorithms: Sequence[str] | None = None,
    leeway_seconds: int = 0,
) -> IdTokenClaims:
    """Asynchronously verify an idwick OIDC `id_token`."""
    payload = await _verify_raw_async(
        token,
        issuer=issuer,
        audience=audience,
        jwks_cache=jwks_cache,
        algorithms=algorithms,
        leeway_seconds=leeway_seconds,
    )
    return _to_id_claims(payload, expected_nonce=nonce)
