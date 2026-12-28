"""Unit and security tests for EdDSA JWT verification and JWKS ETag/rotation caching."""

from __future__ import annotations

import base64
import json
import time
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jwt.algorithms import ECAlgorithm, OKPAlgorithm, RSAAlgorithm

from idwick import (
    MAX_RESPONSE_BYTES,
    ActorClaim,
    AsyncIdwickClient,
    AsyncJwksCache,
    IdwickClient,
    IdwickConfigError,
    IdwickTokenError,
    SyncJwksCache,
    verify_access_token_sync,
    verify_id_token_async,
    verify_id_token_sync,
)

ISSUER = "https://auth.example.com"
AUDIENCE = "my-app-client"
JWKS_URI = f"{ISSUER}/.well-known/jwks.json"


def _make_ed25519_key(kid: str) -> tuple[Ed25519PrivateKey, dict[str, Any]]:
    private_key = Ed25519PrivateKey.generate()
    public_jwk = json.loads(OKPAlgorithm.to_jwk(private_key.public_key()))
    public_jwk["kid"] = kid
    public_jwk["use"] = "sig"
    public_jwk["alg"] = "EdDSA"
    return private_key, public_jwk


def _sign_access_jwt(
    private_key: Ed25519PrivateKey,
    kid: str,
    **overrides: Any,
) -> str:
    now = int(time.time())
    payload: dict[str, Any] = {
        "iss": ISSUER,
        "sub": "01955555-5555-7555-8555-000000000001",
        "aud": AUDIENCE,
        "iat": now - 10,
        "exp": now + 300,
        "jti": "01955555-5555-7555-8555-555555555555",
        "scope": "openid profile email",
        "token_use": "access",
    }
    payload.update(overrides)
    return jwt.encode(payload, private_key, algorithm="EdDSA", headers={"kid": kid})


def _make_jwks_handler(state: dict[str, Any]) -> tuple[Any, dict[str, Any]]:
    stats: dict[str, Any] = {"calls": 0, "last_if_none_match": None}

    def handler(request: httpx.Request) -> httpx.Response:
        stats["calls"] += 1
        inm = request.headers.get("if-none-match")
        stats["last_if_none_match"] = inm
        cache_control = f"public, max-age={state.get('max_age', 300)}"

        if inm and inm == state["etag"]:
            return httpx.Response(
                304,
                headers={"ETag": state["etag"], "Cache-Control": cache_control},
            )
        return httpx.Response(
            200,
            json={"keys": state["keys"]},
            headers={"ETag": state["etag"], "Cache-Control": cache_control},
        )

    return handler, stats


def test_valid_eddsa_access_token_and_cache_hit() -> None:
    priv, jwk = _make_ed25519_key("key-1")
    state = {"keys": [jwk], "etag": '"etag-1"'}
    handler, stats = _make_jwks_handler(state)
    transport = httpx.MockTransport(handler)

    token = _sign_access_jwt(priv, "key-1", role="admin")
    with IdwickClient(ISSUER, audience=AUDIENCE, transport=transport) as client:
        claims = client.verify_access_token(token)
        assert claims.sub == "01955555-5555-7555-8555-000000000001"
        assert claims.role == "admin"
        assert claims.scopes == ("openid", "profile", "email")
        assert stats["calls"] == 1

        # Second verification uses cached JWKS
        client.verify_access_token(token)
        assert stats["calls"] == 1


def test_rejects_expired_wrong_iss_aud_alg_and_type_confusion() -> None:
    priv, jwk = _make_ed25519_key("key-1")
    state = {"keys": [jwk], "etag": '"etag-1"'}
    handler, _ = _make_jwks_handler(state)
    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    cache = SyncJwksCache(JWKS_URI, http_client=http_client)
    now = int(time.time())

    # Expired
    expired = _sign_access_jwt(priv, "key-1", iat=now - 600, exp=now - 60)
    with pytest.raises(IdwickTokenError) as exc_info:
        verify_access_token_sync(expired, issuer=ISSUER, audience=AUDIENCE, jwks_cache=cache)
    assert exc_info.value.code == "token_expired"

    # Wrong issuer
    wrong_iss = _sign_access_jwt(priv, "key-1", iss="https://evil.example.com")
    with pytest.raises(IdwickTokenError) as exc_info:
        verify_access_token_sync(wrong_iss, issuer=ISSUER, audience=AUDIENCE, jwks_cache=cache)
    assert exc_info.value.code == "invalid_issuer"

    # Wrong audience
    wrong_aud = _sign_access_jwt(priv, "key-1", aud="other-client")
    with pytest.raises(IdwickTokenError) as exc_info:
        verify_access_token_sync(wrong_aud, issuer=ISSUER, audience=AUDIENCE, jwks_cache=cache)
    assert exc_info.value.code == "invalid_audience"

    # Symmetric HS256 confusion
    hs_token = jwt.encode(
        {
            "iss": ISSUER,
            "sub": "u-1",
            "aud": AUDIENCE,
            "iat": now - 10,
            "exp": now + 300,
            "token_use": "access",
        },
        "hmac-secret-not-allowed-1234567890",
        algorithm="HS256",
        headers={"kid": "key-1"},
    )
    with pytest.raises(IdwickTokenError) as exc_info:
        verify_access_token_sync(hs_token, issuer=ISSUER, audience=AUDIENCE, jwks_cache=cache)
    assert exc_info.value.code == "invalid_algorithm"

    # alg: none forged token
    b64_hdr = (
        base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode())
        .rstrip(b"=")
        .decode()
    )
    b64_pld = (
        base64.urlsafe_b64encode(
            json.dumps(
                {
                    "iss": ISSUER,
                    "sub": "u-1",
                    "aud": AUDIENCE,
                    "iat": now,
                    "exp": now + 300,
                    "token_use": "access",
                }
            ).encode()
        )
        .rstrip(b"=")
        .decode()
    )
    with pytest.raises(IdwickTokenError) as exc_info:
        verify_access_token_sync(
            f"{b64_hdr}.{b64_pld}.",
            issuer=ISSUER,
            audience=AUDIENCE,
            jwks_cache=cache,
        )
    assert exc_info.value.code == "invalid_algorithm"

    # Disallowed algorithm in allowlist config
    with pytest.raises(IdwickConfigError):
        verify_access_token_sync(
            expired,
            issuer=ISSUER,
            audience=AUDIENCE,
            jwks_cache=cache,
            algorithms=["HS256"],
        )

    # ID token passed to verify_access_token_sync must fail
    id_token = jwt.encode(
        {
            "iss": ISSUER,
            "sub": "u-1",
            "aud": AUDIENCE,
            "iat": now - 10,
            "exp": now + 300,
            "nonce": "nonce-1",
            "email": "alice@example.com",
        },
        priv,
        algorithm="EdDSA",
        headers={"kid": "key-1"},
    )
    with pytest.raises(IdwickTokenError) as exc_info:
        verify_access_token_sync(id_token, issuer=ISSUER, audience=AUDIENCE, jwks_cache=cache)
    assert exc_info.value.code == "invalid_token_use"

    # Valid ID token accepted with matching nonce, rejected on mismatch
    id_claims = verify_id_token_sync(
        id_token,
        issuer=ISSUER,
        audience=AUDIENCE,
        nonce="nonce-1",
        jwks_cache=cache,
    )
    assert id_claims.email == "alice@example.com"
    with pytest.raises(IdwickTokenError) as exc_info:
        verify_id_token_sync(
            id_token,
            issuer=ISSUER,
            audience=AUDIENCE,
            nonce="wrong-nonce",
            jwks_cache=cache,
        )
    assert exc_info.value.code == "invalid_nonce"
    http_client.close()


async def test_jwks_etag_304_rotation_reload_and_unknown_kid_throttling() -> None:
    priv1, jwk1 = _make_ed25519_key("key-1")
    priv2, jwk2 = _make_ed25519_key("key-2")
    state: dict[str, Any] = {"keys": [jwk1], "etag": '"etag-1"', "max_age": 60}
    handler, stats = _make_jwks_handler(state)

    current_time = 1000.0

    def clock() -> float:
        return current_time

    async with AsyncIdwickClient(
        ISSUER,
        audience=AUDIENCE,
        transport=httpx.MockTransport(handler),
        unknown_kid_cooldown_seconds=30.0,
        clock=clock,
    ) as client:
        assert isinstance(client.jwks_cache, AsyncJwksCache)
        # Initial load
        t1 = _sign_access_jwt(priv1, "key-1")
        await client.verify_access_token(t1)
        assert stats["calls"] == 1

        # Advance past max-age=60 -> sends If-None-Match and receives 304
        current_time += 61.0
        await client.verify_access_token(t1)
        assert stats["calls"] == 2
        assert stats["last_if_none_match"] == '"etag-1"'

        # Key rotation: server adds key-2 with new ETag
        state["keys"] = [jwk1, jwk2]
        state["etag"] = '"etag-2"'
        t2 = _sign_access_jwt(priv2, "key-2")
        claims2 = await client.verify_access_token(t2)
        assert claims2.sub == "01955555-5555-7555-8555-000000000001"
        assert stats["calls"] == 3

        # Repeated unknown kid within 30s cooldown must NOT trigger more JWKS fetches
        bogus_priv, _ = _make_ed25519_key("unknown-999")
        bogus_token = _sign_access_jwt(bogus_priv, "unknown-999")
        with pytest.raises(IdwickTokenError) as exc_info:
            await client.verify_access_token(bogus_token)
        assert exc_info.value.code == "unknown_kid"
        with pytest.raises(IdwickTokenError):
            await client.verify_access_token(bogus_token)
        assert stats["calls"] == 3


def test_verifies_eddsa_es256_rs256_by_default_and_pins_jwk_alg() -> None:
    ed_priv, ed_jwk = _make_ed25519_key("ed-1")

    es_priv = ec.generate_private_key(ec.SECP256R1())
    es_jwk = json.loads(ECAlgorithm.to_jwk(es_priv.public_key()))
    es_jwk.update({"kid": "es-1", "use": "sig", "alg": "ES256"})

    rs_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rs_jwk = json.loads(RSAAlgorithm.to_jwk(rs_priv.public_key()))
    rs_jwk.update({"kid": "rs-1", "use": "sig", "alg": "RS256"})

    state = {"keys": [ed_jwk, es_jwk, rs_jwk], "etag": '"etag-multi"'}
    handler, _ = _make_jwks_handler(state)
    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    cache = SyncJwksCache(JWKS_URI, http_client=http_client)
    now = int(time.time())

    ed_token = _sign_access_jwt(ed_priv, "ed-1", sub="sub-ed")
    es_token = jwt.encode(
        {
            "iss": ISSUER,
            "sub": "sub-es",
            "aud": AUDIENCE,
            "iat": now - 10,
            "exp": now + 300,
            "jti": "jti-es",
            "scope": "api:read",
            "token_use": "access",
        },
        es_priv,
        algorithm="ES256",
        headers={"kid": "es-1"},
    )
    rs_token = jwt.encode(
        {
            "iss": ISSUER,
            "sub": "sub-rs",
            "aud": AUDIENCE,
            "iat": now - 10,
            "exp": now + 300,
            "jti": "jti-rs",
            "scope": "api:write",
            "token_use": "access",
        },
        rs_priv,
        algorithm="RS256",
        headers={"kid": "rs-1"},
    )

    assert (
        verify_access_token_sync(ed_token, issuer=ISSUER, audience=AUDIENCE, jwks_cache=cache).sub
        == "sub-ed"
    )
    assert (
        verify_access_token_sync(es_token, issuer=ISSUER, audience=AUDIENCE, jwks_cache=cache).sub
        == "sub-es"
    )
    assert (
        verify_access_token_sync(rs_token, issuer=ISSUER, audience=AUDIENCE, jwks_cache=cache).sub
        == "sub-rs"
    )

    # Algorithm confusion: RS256 header referencing ES256 JWK kid must fail with invalid_algorithm
    confused_token = jwt.encode(
        {
            "iss": ISSUER,
            "sub": "sub-confused",
            "aud": AUDIENCE,
            "iat": now - 10,
            "exp": now + 300,
            "jti": "jti-confused",
            "scope": "api:read",
            "token_use": "access",
        },
        rs_priv,
        algorithm="RS256",
        headers={"kid": "es-1"},
    )
    with pytest.raises(IdwickTokenError) as exc_info:
        verify_access_token_sync(confused_token, issuer=ISSUER, audience=AUDIENCE, jwks_cache=cache)
    assert exc_info.value.code == "invalid_algorithm"
    http_client.close()


async def test_jwks_caches_context_managers_and_reuses_parsed_pyjwk() -> None:
    _, jwk1 = _make_ed25519_key("ctx-1")
    state: dict[str, Any] = {"keys": [jwk1], "etag": '"ctx-etag-1"'}
    now = 100.0
    handler, _ = _make_jwks_handler(state)

    with SyncJwksCache(
        JWKS_URI,
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
        clock=lambda: now,
    ) as sync_cache:
        parsed1 = sync_cache.get_parsed_key_set()
        parsed2 = sync_cache.get_parsed_key_set()
        assert parsed1 is parsed2
        assert parsed1.by_kid["ctx-1"].pyjwk is parsed2.by_kid["ctx-1"].pyjwk

        # 304 Not Modified preserves the pre-parsed PyJWK snapshot.
        now += 61.0
        parsed3 = sync_cache.get_parsed_key_set()
        assert parsed3 is parsed1

    async with AsyncJwksCache(
        JWKS_URI,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        clock=lambda: now,
    ) as async_cache:
        async_parsed1 = await async_cache.get_parsed_key_set()
        async_parsed2 = await async_cache.get_parsed_key_set()
        assert async_parsed1 is async_parsed2
        assert async_cache.has_key_id("ctx-1")


async def test_verify_id_token_rejects_logout_token_and_malformed_auth_time() -> None:
    priv, jwk = _make_ed25519_key("bcl-1")
    state = {"keys": [jwk], "etag": '"bcl-etag"'}
    handler, _ = _make_jwks_handler(state)
    now = int(time.time())

    logout_token = jwt.encode(
        {
            "iss": ISSUER,
            "sub": "user-1",
            "aud": AUDIENCE,
            "iat": now - 5,
            "exp": now + 300,
            "jti": "logout-jti-1",
            "sid": "sess-1",
            "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
        },
        priv,
        algorithm="EdDSA",
        headers={"kid": "bcl-1", "typ": "logout+jwt"},
    )
    events_with_jwt_typ = jwt.encode(
        {
            "iss": ISSUER,
            "sub": "user-1",
            "aud": AUDIENCE,
            "iat": now - 5,
            "exp": now + 300,
            "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
        },
        priv,
        algorithm="EdDSA",
        headers={"kid": "bcl-1", "typ": "JWT"},
    )
    at_typ_token = jwt.encode(
        {
            "iss": ISSUER,
            "sub": "user-1",
            "aud": AUDIENCE,
            "iat": now - 5,
            "exp": now + 300,
        },
        priv,
        algorithm="EdDSA",
        headers={"kid": "bcl-1", "typ": "at+jwt"},
    )
    bad_auth_time_str = jwt.encode(
        {
            "iss": ISSUER,
            "sub": "user-1",
            "aud": AUDIENCE,
            "iat": now - 5,
            "exp": now + 300,
            "auth_time": "not-an-int",
        },
        priv,
        algorithm="EdDSA",
        headers={"kid": "bcl-1", "typ": "JWT"},
    )
    bad_auth_time_bool = jwt.encode(
        {
            "iss": ISSUER,
            "sub": "user-1",
            "aud": AUDIENCE,
            "iat": now - 5,
            "exp": now + 300,
            "auth_time": True,
        },
        priv,
        algorithm="EdDSA",
        headers={"kid": "bcl-1", "typ": "JWT"},
    )

    with SyncJwksCache(
        JWKS_URI, http_client=httpx.Client(transport=httpx.MockTransport(handler))
    ) as cache:
        for bad_tok in (logout_token, events_with_jwt_typ, at_typ_token):
            with pytest.raises(IdwickTokenError) as exc_info:
                verify_id_token_sync(bad_tok, issuer=ISSUER, audience=AUDIENCE, jwks_cache=cache)
            assert exc_info.value.code == "invalid_token_use"

        for bad_time_tok in (bad_auth_time_str, bad_auth_time_bool):
            with pytest.raises(IdwickTokenError) as exc_info:
                verify_id_token_sync(
                    bad_time_tok, issuer=ISSUER, audience=AUDIENCE, jwks_cache=cache
                )
            assert exc_info.value.code == "malformed_token"

    async with AsyncJwksCache(
        JWKS_URI, http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler))
    ) as async_cache:
        with pytest.raises(IdwickTokenError) as exc_info:
            await verify_id_token_async(
                logout_token, issuer=ISSUER, audience=AUDIENCE, jwks_cache=async_cache
            )
        assert exc_info.value.code == "invalid_token_use"


def test_verify_id_token_enforces_oidc_azp_rules() -> None:
    priv, jwk = _make_ed25519_key("azp-1")
    state = {"keys": [jwk], "etag": '"azp-etag"'}
    handler, _ = _make_jwks_handler(state)
    now = int(time.time())

    def _sign_id(**extra: Any) -> str:
        payload: dict[str, Any] = {
            "iss": ISSUER,
            "sub": "user-1",
            "aud": [AUDIENCE, "other-api"],
            "iat": now - 5,
            "exp": now + 300,
        }
        payload.update(extra)
        return jwt.encode(payload, priv, algorithm="EdDSA", headers={"kid": "azp-1", "typ": "JWT"})

    with SyncJwksCache(
        JWKS_URI, http_client=httpx.Client(transport=httpx.MockTransport(handler))
    ) as cache:
        # Multi-aud without azp -> rejected
        with pytest.raises(IdwickTokenError) as exc_info:
            verify_id_token_sync(_sign_id(), issuer=ISSUER, audience=AUDIENCE, jwks_cache=cache)
        assert exc_info.value.code == "invalid_audience"

        # Multi-aud with wrong azp -> rejected
        with pytest.raises(IdwickTokenError) as exc_info:
            verify_id_token_sync(
                _sign_id(azp="other-api"), issuer=ISSUER, audience=AUDIENCE, jwks_cache=cache
            )
        assert exc_info.value.code == "invalid_audience"

        # Multi-aud with matching azp -> accepted
        claims = verify_id_token_sync(
            _sign_id(
                azp=AUDIENCE,
                sid="s-1",
                client_id=AUDIENCE,
                amr=["pwd"],
                act={"sub": "admin-1"},
            ),
            issuer=ISSUER,
            audience=AUDIENCE,
            jwks_cache=cache,
        )
        assert claims.azp == AUDIENCE
        assert claims.sid == "s-1"
        assert claims.client_id == AUDIENCE
        assert claims.amr == ("pwd",)
        assert claims.act == ActorClaim(sub="admin-1")

        # Explicit authorized_party override
        partner_claims = verify_id_token_sync(
            _sign_id(azp="other-api"),
            issuer=ISSUER,
            audience=[AUDIENCE, "other-api"],
            authorized_party="other-api",
            jwks_cache=cache,
        )
        assert partner_claims.azp == "other-api"

        # Single-aud with wrong azp -> rejected
        with pytest.raises(IdwickTokenError) as exc_info:
            verify_id_token_sync(
                _sign_id(aud=AUDIENCE, azp="evil-client"),
                issuer=ISSUER,
                audience=AUDIENCE,
                jwks_cache=cache,
            )
        assert exc_info.value.code == "invalid_audience"


def test_jwks_excludes_non_sig_kids_caps_size_and_enforces_https() -> None:
    _, sig_jwk = _make_ed25519_key("sig-1")
    enc_jwk = dict(sig_jwk, kid="enc-1", use="enc")

    def handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"keys": [enc_jwk, sig_jwk]})

    with SyncJwksCache(
        JWKS_URI, http_client=httpx.Client(transport=httpx.MockTransport(handler))
    ) as cache:
        cache.get_parsed_key_set()
        assert cache.has_key_id("sig-1") is True
        assert cache.has_key_id("enc-1") is False

    # Oversized JWKS (> 1 MiB) rejected
    def huge_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"x" * (MAX_RESPONSE_BYTES + 128))

    with (
        SyncJwksCache(
            JWKS_URI, http_client=httpx.Client(transport=httpx.MockTransport(huge_handler))
        ) as huge_cache,
        pytest.raises(IdwickTokenError) as exc_info,
    ):
        huge_cache.get_parsed_key_set()
    assert exc_info.value.code == "jwks_fetch_failed"

    # Plain http:// non-loopback rejected by default; allowed with opt-in; loopback allowed
    with pytest.raises(IdwickConfigError):
        SyncJwksCache("http://auth.example.com/.well-known/jwks.json")

    with SyncJwksCache(
        "http://auth.example.com/.well-known/jwks.json", allow_insecure_http=True
    ) as allowed_cache:
        assert allowed_cache.jwks_uri == "http://auth.example.com/.well-known/jwks.json"

    with SyncJwksCache("http://127.0.0.1:8080/.well-known/jwks.json") as lb_cache:
        assert lb_cache.jwks_uri == "http://127.0.0.1:8080/.well-known/jwks.json"


def test_verify_id_token_enforces_max_age_and_required_acr() -> None:
    priv, jwk = _make_ed25519_key("step-up-1")
    state = {"keys": [jwk], "etag": '"etag-step-up"'}
    handler, _ = _make_jwks_handler(state)
    now = int(time.time())

    def sign_id(extra: dict[str, Any]) -> str:
        payload: dict[str, Any] = {
            "iss": ISSUER,
            "sub": "user-step-up",
            "aud": AUDIENCE,
            "iat": now - 5,
            "exp": now + 600,
            **extra,
        }
        return jwt.encode(payload, priv, algorithm="EdDSA", headers={"kid": "step-up-1"})

    with SyncJwksCache(
        JWKS_URI, http_client=httpx.Client(transport=httpx.MockTransport(handler))
    ) as cache:
        strong_fresh = sign_id({"auth_time": now - 10, "acr": "urn:idwick:aal:2"})
        claims = verify_id_token_sync(
            strong_fresh,
            issuer=ISSUER,
            audience=AUDIENCE,
            jwks_cache=cache,
            max_age_seconds=60,
            required_acr_values=["urn:idwick:aal:2"],
        )
        assert claims.acr == "urn:idwick:aal:2"
        assert claims.auth_time == now - 10

        stale = sign_id({"auth_time": now - 400, "acr": "urn:idwick:aal:2"})
        with pytest.raises(IdwickTokenError) as exc_stale:
            verify_id_token_sync(
                stale,
                issuer=ISSUER,
                audience=AUDIENCE,
                jwks_cache=cache,
                max_age_seconds=300,
            )
        assert exc_stale.value.code == "max_age_exceeded"

        missing_auth_time = sign_id({"acr": "urn:idwick:aal:2"})
        with pytest.raises(IdwickTokenError) as exc_missing:
            verify_id_token_sync(
                missing_auth_time,
                issuer=ISSUER,
                audience=AUDIENCE,
                jwks_cache=cache,
                max_age_seconds=300,
            )
        assert exc_missing.value.code == "max_age_exceeded"

        weak_acr = sign_id({"auth_time": now - 5, "acr": "urn:idwick:aal:1"})
        with pytest.raises(IdwickTokenError) as exc_acr:
            verify_id_token_sync(
                weak_acr,
                issuer=ISSUER,
                audience=AUDIENCE,
                jwks_cache=cache,
                required_acr_values=["urn:idwick:aal:2"],
            )
        assert exc_acr.value.code == "invalid_acr"
