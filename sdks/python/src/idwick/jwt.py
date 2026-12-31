"""Strict asymmetric JWT verification backed by PyJWT and cryptography."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import jwt
from jwt import PyJWK

from idwick.errors import (
    AudienceMismatchError,
    IdwickConfigError,
    IdwickTokenError,
    InvalidSignatureError,
    TokenExpiredError,
)
from idwick.jwks import AsyncJwksCache, SyncJwksCache, _ParsedKeySet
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
) -> tuple[str | None, str, object]:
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
    return kid, alg, header.get("typ")


def _select_jwk(
    key_set: _ParsedKeySet,
    kid: str | None,
    *,
    expected_alg: str,
) -> PyJWK | None:
    parsed = key_set.by_kid.get(kid) if kid is not None else key_set.single_key
    if parsed is None:
        return None
    jwk_alg = parsed.alg
    if jwk_alg is not None and (not isinstance(jwk_alg, str) or jwk_alg != expected_alg):
        raise IdwickTokenError(
            "invalid_algorithm",
            f"JWT algorithm {expected_alg!r} does not match JWK algorithm {jwk_alg!r}",
        )
    if parsed.parse_error is not None or parsed.pyjwk is None:
        raise IdwickTokenError(
            "jwks_fetch_failed", "Malformed JWK entry in JWKS"
        ) from parsed.parse_error
    return parsed.pyjwk


def _decode_with_key(
    token: str,
    signing_key: PyJWK,
    *,
    issuer: str,
    audience: str | Sequence[str],
    allowed_algorithms: Sequence[str],
    leeway_seconds: int = 0,
) -> dict[str, Any]:
    expected_audiences = (audience,) if isinstance(audience, str) else tuple(audience)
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
        expired_at: int | None = None
        try:
            unverified = jwt.decode(token, options={"verify_signature": False})
            raw_exp = unverified.get("exp") if isinstance(unverified, dict) else None
            if isinstance(raw_exp, int) and not isinstance(raw_exp, bool):
                expired_at = raw_exp
        except Exception:  # noqa: S110
            pass
        raise TokenExpiredError("JWT has expired", expired_at=expired_at) from exc
    except jwt.ImmatureSignatureError as exc:
        raise IdwickTokenError("token_not_yet_valid", "JWT is not yet valid") from exc
    except jwt.InvalidIssuerError as exc:
        raise IdwickTokenError("invalid_issuer", "JWT issuer mismatch") from exc
    except jwt.InvalidAudienceError as exc:
        actual_aud: str | tuple[str, ...] | None = None
        try:
            unverified = jwt.decode(token, options={"verify_signature": False})
            raw_aud = unverified.get("aud") if isinstance(unverified, dict) else None
            if isinstance(raw_aud, str):
                actual_aud = raw_aud
            elif isinstance(raw_aud, list):
                actual_aud = tuple(str(a) for a in raw_aud)
        except Exception:  # noqa: S110
            pass
        raise AudienceMismatchError(expected=expected_audiences, actual=actual_aud) from exc
    except jwt.InvalidAlgorithmError as exc:
        raise IdwickTokenError("invalid_algorithm", "JWT signing algorithm is not allowed") from exc
    except jwt.InvalidSignatureError as exc:
        raise InvalidSignatureError("JWT signature verification failed") from exc
    except jwt.InvalidTokenError as exc:
        raise IdwickTokenError("malformed_token", "JWT verification failed") from exc

    if not isinstance(payload, dict):
        raise IdwickTokenError("malformed_token", "JWT payload must be a JSON object")
    return payload


def _resolve_effective_audience(
    audience: str | Sequence[str] | None,
    expected_resource: str | None,
) -> str | Sequence[str]:
    if expected_resource is not None and expected_resource.strip():
        return expected_resource.strip()
    if not audience:
        raise IdwickConfigError("audience or expected_resource is required for JWT verification")
    return audience


def _extract_str_tuple(payload: dict[str, Any], key: str) -> tuple[str, ...]:
    raw = payload.get(key)
    if isinstance(raw, list):
        return tuple(item for item in raw if isinstance(item, str))
    return ()


def _extract_actor(payload: dict[str, Any]) -> ActorClaim | None:
    raw = payload.get("act")
    if isinstance(raw, dict) and isinstance(raw.get("sub"), str) and raw["sub"]:
        return ActorClaim(sub=raw["sub"])
    return None


def _parse_optional_int_claim(payload: dict[str, Any], key: str) -> int | None:
    raw = payload.get(key)
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise IdwickTokenError("malformed_token", f"JWT {key} claim must be an integer")
    return raw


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
        sid=payload["sid"] if isinstance(payload.get("sid"), str) else None,
        client_id=payload["client_id"] if isinstance(payload.get("client_id"), str) else None,
        acr=payload["acr"] if isinstance(payload.get("acr"), str) else None,
        amr=_extract_str_tuple(payload, "amr"),
        scope=str(payload.get("scope", "")),
        token_use="access",  # noqa: S106
        role=payload["role"] if isinstance(payload.get("role"), str) else None,
        roles=_extract_str_tuple(payload, "roles"),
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


def _validate_id_token_azp(
    payload: dict[str, Any],
    *,
    expected_audience: str | Sequence[str],
    authorized_party: str | None,
) -> str | None:
    expected_audiences = (
        [expected_audience] if isinstance(expected_audience, str) else list(expected_audience)
    )
    expected_azp = (
        authorized_party
        if authorized_party is not None
        else (expected_audiences[0] if len(expected_audiences) == 1 else None)
    )
    aud_claim = payload.get("aud")
    has_multiple_aud = isinstance(aud_claim, list) and len(aud_claim) > 1
    has_azp = "azp" in payload and payload["azp"] is not None

    if has_azp:
        raw_azp = payload["azp"]
        if not isinstance(raw_azp, str) or not raw_azp:
            raise IdwickTokenError(
                "invalid_audience",
                "ID token azp claim must be a non-empty string",
            )
        if expected_azp is not None:
            if raw_azp != expected_azp:
                raise IdwickTokenError("invalid_audience", "ID token azp claim mismatch")
        elif raw_azp not in expected_audiences:
            raise IdwickTokenError(
                "invalid_audience",
                "ID token azp claim is not in allowed audiences",
            )
        return raw_azp

    if has_multiple_aud:
        raise IdwickTokenError(
            "invalid_audience",
            "ID token with multiple audiences must include an azp claim",
        )
    return None


def _to_id_claims(
    payload: dict[str, Any],
    *,
    header_typ: object,
    expected_audience: str | Sequence[str],
    authorized_party: str | None,
    expected_nonce: str | None,
    max_age_seconds: int | None = None,
    required_acr_values: Sequence[str] | None = None,
    leeway_seconds: int = 0,
) -> IdTokenClaims:
    # OIDC Back-Channel Logout 1.0 §2.4 & §2.8: reject logout+jwt and any non-JWT typ header.
    if header_typ is not None and (not isinstance(header_typ, str) or header_typ.lower() != "jwt"):
        raise IdwickTokenError(
            "invalid_token_use",
            f"ID token has disallowed typ header {header_typ!r}",
        )
    if "token_use" in payload and payload["token_use"] is not None:
        raise IdwickTokenError(
            "invalid_token_use",
            "JWT has token_use set and is not an OIDC id_token",
        )
    if "events" in payload:
        raise IdwickTokenError(
            "invalid_token_use",
            "JWT has events claim and is not an OIDC id_token",
        )
    sub = payload.get("sub")
    if not isinstance(sub, str) or not sub:
        raise IdwickTokenError("malformed_token", "JWT is missing a valid sub claim")

    azp = _validate_id_token_azp(
        payload,
        expected_audience=expected_audience,
        authorized_party=authorized_party,
    )

    if expected_nonce is not None and payload.get("nonce") != expected_nonce:
        raise IdwickTokenError("invalid_nonce", "ID token nonce mismatch")

    auth_time = _parse_optional_int_claim(payload, "auth_time")
    acr = payload["acr"] if isinstance(payload.get("acr"), str) else None

    if max_age_seconds is not None:
        if max_age_seconds < 0:
            raise IdwickConfigError("max_age_seconds must be a non-negative integer")
        if auth_time is None:
            raise IdwickTokenError(
                "max_age_exceeded",
                "ID token is missing auth_time claim required by max_age_seconds",
            )
        import time

        now_ts = int(time.time())
        if now_ts - auth_time > max_age_seconds + leeway_seconds:
            raise IdwickTokenError(
                "max_age_exceeded",
                "ID token auth_time exceeds configured max_age_seconds",
            )

    if (
        required_acr_values is not None
        and len(required_acr_values) > 0
        and (acr is None or acr not in required_acr_values)
    ):
        raise IdwickTokenError(
            "invalid_acr",
            "ID token acr claim does not satisfy required_acr_values",
        )

    return IdTokenClaims(
        iss=str(payload["iss"]),
        sub=sub,
        aud=payload["aud"],
        exp=int(payload["exp"]),
        iat=int(payload["iat"]),
        sid=payload["sid"] if isinstance(payload.get("sid"), str) else None,
        azp=azp,
        client_id=payload["client_id"] if isinstance(payload.get("client_id"), str) else None,
        acr=acr,
        amr=_extract_str_tuple(payload, "amr"),
        auth_time=auth_time,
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
        roles=_extract_str_tuple(payload, "roles"),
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
) -> tuple[dict[str, Any], object]:
    if not issuer:
        raise IdwickConfigError("issuer is required for JWT verification")
    if not audience:
        raise IdwickConfigError("audience is required for JWT verification")
    allowed = _validate_algorithms(algorithms)
    kid, header_alg, header_typ = _parse_and_check_header(token, allowed)

    key_set = jwks_cache.get_parsed_key_set()
    signing_key = _select_jwk(key_set, kid, expected_alg=header_alg)
    if signing_key is None:
        key_set = jwks_cache.get_parsed_key_set(force_refresh=True, reason="unknown_kid")
        signing_key = _select_jwk(key_set, kid, expected_alg=header_alg)
    if signing_key is None:
        raise IdwickTokenError("unknown_kid", "No matching signing key found in JWKS")

    payload = _decode_with_key(
        token,
        signing_key,
        issuer=issuer,
        audience=audience,
        allowed_algorithms=[header_alg],
        leeway_seconds=leeway_seconds,
    )
    return payload, header_typ


async def _verify_raw_async(
    token: str,
    *,
    issuer: str,
    audience: str | Sequence[str],
    jwks_cache: AsyncJwksCache,
    algorithms: Sequence[str] | None = None,
    leeway_seconds: int = 0,
) -> tuple[dict[str, Any], object]:
    if not issuer:
        raise IdwickConfigError("issuer is required for JWT verification")
    if not audience:
        raise IdwickConfigError("audience is required for JWT verification")
    allowed = _validate_algorithms(algorithms)
    kid, header_alg, header_typ = _parse_and_check_header(token, allowed)

    key_set = await jwks_cache.get_parsed_key_set()
    signing_key = _select_jwk(key_set, kid, expected_alg=header_alg)
    if signing_key is None:
        key_set = await jwks_cache.get_parsed_key_set(force_refresh=True, reason="unknown_kid")
        signing_key = _select_jwk(key_set, kid, expected_alg=header_alg)
    if signing_key is None:
        raise IdwickTokenError("unknown_kid", "No matching signing key found in JWKS")

    payload = _decode_with_key(
        token,
        signing_key,
        issuer=issuer,
        audience=audience,
        allowed_algorithms=[header_alg],
        leeway_seconds=leeway_seconds,
    )
    return payload, header_typ


def verify_access_token_sync(
    token: str,
    *,
    issuer: str,
    audience: str | Sequence[str] | None = None,
    expected_resource: str | None = None,
    jwks_cache: SyncJwksCache,
    algorithms: Sequence[str] | None = None,
    leeway_seconds: int = 0,
) -> AccessTokenClaims:
    """Synchronously verify an idwick JWT `access_token`."""
    effective_aud = _resolve_effective_audience(audience, expected_resource)
    payload, _header_typ = _verify_raw_sync(
        token,
        issuer=issuer,
        audience=effective_aud,
        jwks_cache=jwks_cache,
        algorithms=algorithms,
        leeway_seconds=leeway_seconds,
    )
    return _to_access_claims(payload)


async def verify_access_token_async(
    token: str,
    *,
    issuer: str,
    audience: str | Sequence[str] | None = None,
    expected_resource: str | None = None,
    jwks_cache: AsyncJwksCache,
    algorithms: Sequence[str] | None = None,
    leeway_seconds: int = 0,
) -> AccessTokenClaims:
    """Asynchronously verify an idwick JWT `access_token`."""
    effective_aud = _resolve_effective_audience(audience, expected_resource)
    payload, _header_typ = await _verify_raw_async(
        token,
        issuer=issuer,
        audience=effective_aud,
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
    authorized_party: str | None = None,
    max_age_seconds: int | None = None,
    required_acr_values: Sequence[str] | None = None,
    algorithms: Sequence[str] | None = None,
    leeway_seconds: int = 0,
) -> IdTokenClaims:
    """Synchronously verify an idwick OIDC `id_token`."""
    payload, header_typ = _verify_raw_sync(
        token,
        issuer=issuer,
        audience=audience,
        jwks_cache=jwks_cache,
        algorithms=algorithms,
        leeway_seconds=leeway_seconds,
    )
    return _to_id_claims(
        payload,
        header_typ=header_typ,
        expected_audience=audience,
        authorized_party=authorized_party,
        expected_nonce=nonce,
        max_age_seconds=max_age_seconds,
        required_acr_values=required_acr_values,
        leeway_seconds=leeway_seconds,
    )


async def verify_id_token_async(
    token: str,
    *,
    issuer: str,
    audience: str | Sequence[str],
    jwks_cache: AsyncJwksCache,
    nonce: str | None = None,
    authorized_party: str | None = None,
    max_age_seconds: int | None = None,
    required_acr_values: Sequence[str] | None = None,
    algorithms: Sequence[str] | None = None,
    leeway_seconds: int = 0,
) -> IdTokenClaims:
    """Asynchronously verify an idwick OIDC `id_token`."""
    payload, header_typ = await _verify_raw_async(
        token,
        issuer=issuer,
        audience=audience,
        jwks_cache=jwks_cache,
        algorithms=algorithms,
        leeway_seconds=leeway_seconds,
    )
    return _to_id_claims(
        payload,
        header_typ=header_typ,
        expected_audience=audience,
        authorized_party=authorized_party,
        expected_nonce=nonce,
        max_age_seconds=max_age_seconds,
        required_acr_values=required_acr_values,
        leeway_seconds=leeway_seconds,
    )
