"""Tests for v0.9 PAR, PAT, MCP Resource Server helpers, typed errors, and AuthFlow (#173, #224)."""

import json
import time
from typing import Annotated
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from jwt.algorithms import OKPAlgorithm

from idwick import (
    AsyncAuthFlow,
    AsyncIdwickClient,
    AudienceMismatchError,
    IdwickClient,
    IdwickConfigError,
    IdwickTokenError,
    IdwickUser,
    InsufficientScopeError,
    IntrospectResponse,
    InvalidSignatureError,
    SyncAuthFlow,
    TokenExpiredError,
    build_authorization_url,
    build_authorize_url_with_request_uri,
    build_protected_resource_metadata,
    build_www_authenticate_header,
    generate_pkce_pair,
    is_personal_access_token_introspection,
    parse_personal_access_token_introspection,
    require_scopes,
)
from idwick.fastapi import IdwickAuth

ISSUER = "https://auth.example.com"
RESOURCE_A = "https://mcp-a.example.com"
RESOURCE_B = "https://mcp-b.example.com"
RESOURCE_METADATA_URL = f"{RESOURCE_A}/.well-known/oauth-protected-resource"


def _make_ed25519_keypair(kid: str = "kid-v09") -> tuple[Ed25519PrivateKey, dict[str, object]]:
    priv = Ed25519PrivateKey.generate()
    pub_jwk = json.loads(OKPAlgorithm.to_jwk(priv.public_key()))
    pub_jwk["kid"] = kid
    pub_jwk["use"] = "sig"
    pub_jwk["alg"] = "EdDSA"
    return priv, pub_jwk


def _sign_jwt(
    priv: Ed25519PrivateKey,
    claims: dict[str, object],
    *,
    kid: str = "kid-v09",
    exp_offset: int = 300,
) -> str:
    now = int(time.time())
    payload = {"iat": now, "exp": now + exp_offset, **claims}
    return jwt.encode(payload, priv, algorithm="EdDSA", headers={"kid": kid})


def test_par_and_rfc8707_resource_sync() -> None:
    captured: list[tuple[str, str, dict[str, str]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        captured.append((request.url.path, request.headers.get("authorization", ""), body))
        if request.url.path == "/oauth/par":
            return httpx.Response(
                201,
                json={
                    "request_uri": "urn:ietf:params:oauth:request_uri:py-par-1",
                    "expires_in": 60,
                },
            )
        if request.url.path == "/oauth/token":
            return httpx.Response(
                200,
                json={"access_token": "at-1", "token_type": "Bearer", "expires_in": 300},
            )
        return httpx.Response(404)

    pkce = generate_pkce_pair()
    auth_url = build_authorization_url(
        authorization_endpoint=f"{ISSUER}/oauth/authorize",
        client_id="mcp-client",
        redirect_uri="https://app.example.com/cb",
        state="st-1",
        code_challenge=pkce.code_challenge,
        resource=RESOURCE_A,
    )
    assert parse_qs(urlsplit(auth_url).query)["resource"] == [RESOURCE_A]

    with IdwickClient(issuer=ISSUER, transport=httpx.MockTransport(handler)) as client:
        par = client.push_authorization_request(
            client_id="mcp-client",
            client_secret="top-secret",
            redirect_uri="https://app.example.com/cb",
            code_challenge=pkce.code_challenge,
            scope="openid mcp:read",
            state="st-1",
            nonce="nc-1",
            resource=RESOURCE_A,
            acr_values=["urn:idwick:aal:2"],
            max_age=300,
        )
        assert par.request_uri == "urn:ietf:params:oauth:request_uri:py-par-1"
        assert par.expires_in == 60

        par_url = client.build_authorize_url_with_request_uri("mcp-client", par.request_uri)
        q = parse_qs(urlsplit(par_url).query)
        assert q["client_id"] == ["mcp-client"]
        assert q["request_uri"] == [par.request_uri]

        client.exchange_code(
            code="code-1",
            redirect_uri="https://app.example.com/cb",
            client_id="mcp-client",
            code_verifier=pkce.code_verifier,
            resource=RESOURCE_A,
        )

    assert captured[0][0] == "/oauth/par"
    assert captured[0][1].startswith("Basic ")
    assert captured[0][2]["resource"] == RESOURCE_A
    assert captured[0][2]["code_challenge_method"] == "S256"
    assert captured[0][2]["acr_values"] == "urn:idwick:aal:2"
    assert captured[0][2]["max_age"] == "300"
    assert captured[1][0] == "/oauth/token"
    assert captured[1][2]["resource"] == RESOURCE_A


def test_build_authorize_url_with_request_uri_standalone() -> None:
    url = build_authorize_url_with_request_uri(
        f"{ISSUER}/oauth/authorize",
        "client-1",
        "urn:ietf:params:oauth:request_uri:abc",
    )
    q = parse_qs(urlsplit(url).query)
    assert q["client_id"] == ["client-1"]
    assert q["request_uri"] == ["urn:ietf:params:oauth:request_uri:abc"]


def test_rfc9728_metadata_www_authenticate_and_pat_helpers() -> None:
    meta = build_protected_resource_metadata(
        resource=f"{RESOURCE_A}/",
        authorization_servers=[f"{ISSUER}/"],
        scopes_supported=["mcp:read", "mcp:write"],
        resource_name="MCP Demo",
    )
    assert meta.resource == RESOURCE_A
    assert meta.authorization_servers == [ISSUER]
    assert meta.bearer_methods_supported == ["header"]
    assert meta.scopes_supported == ["mcp:read", "mcp:write"]

    header = build_www_authenticate_header(
        resource_metadata_url=RESOURCE_METADATA_URL,
        scope=["mcp:read", "mcp:write"],
        error="invalid_token",
    )
    assert header == (
        f'Bearer resource_metadata="{RESOURCE_METADATA_URL}", '
        'error="invalid_token", scope="mcp:read mcp:write"'
    )

    with pytest.raises(IdwickConfigError):
        build_www_authenticate_header(
            resource_metadata_url=f"{RESOURCE_METADATA_URL}\r\nX-Injected: 1"
        )

    pat_resp = IntrospectResponse(
        active=True,
        token_type="personal_access_token",
        sub="user-7",
        username="alice",
        email="alice@example.com",
        scope="mcp:read profile",
        jti="pat-1",
        iss=ISSUER,
    )
    assert is_personal_access_token_introspection(pat_resp) is True
    pat = parse_personal_access_token_introspection(pat_resp)
    assert pat is not None
    assert pat.sub == "user-7"
    assert pat.username == "alice"
    assert pat.scopes == ("mcp:read", "profile")

    assert parse_personal_access_token_introspection(IntrospectResponse(active=False)) is None

    require_scopes(pat, ["mcp:read"])
    with pytest.raises(InsufficientScopeError) as exc_info:
        require_scopes(pat, ["mcp:read", "mcp:write"])
    assert isinstance(exc_info.value, IdwickTokenError)
    assert exc_info.value.code == "insufficient_scope"
    assert exc_info.value.missing_scopes == ("mcp:write",)


def test_typed_errors_and_cross_resource_aud_rejection() -> None:
    priv_a, jwk_a = _make_ed25519_keypair("kid-v09")
    priv_wrong, _ = _make_ed25519_keypair("kid-v09")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/jwks.json":
            return httpx.Response(200, json={"keys": [jwk_a]})
        return httpx.Response(404)

    with IdwickClient(
        issuer=ISSUER,
        expected_resource=RESOURCE_A,
        transport=httpx.MockTransport(handler),
    ) as client:
        wrong_aud_token = _sign_jwt(
            priv_a,
            {
                "iss": ISSUER,
                "sub": "u1",
                "aud": RESOURCE_B,
                "jti": "j1",
                "scope": "mcp:read",
                "token_use": "access",
            },
        )
        with pytest.raises(AudienceMismatchError) as aud_exc:
            client.verify_access_token(wrong_aud_token)
        assert isinstance(aud_exc.value, IdwickTokenError)
        assert aud_exc.value.code == "invalid_audience"
        assert aud_exc.value.expected == (RESOURCE_A,)
        assert aud_exc.value.actual == RESOURCE_B

        expired_token = _sign_jwt(
            priv_a,
            {
                "iss": ISSUER,
                "sub": "u1",
                "aud": RESOURCE_A,
                "jti": "j2",
                "scope": "mcp:read",
                "token_use": "access",
            },
            exp_offset=-60,
        )
        with pytest.raises(TokenExpiredError) as exp_exc:
            client.verify_access_token(expired_token)
        assert isinstance(exp_exc.value, IdwickTokenError)
        assert exp_exc.value.code == "token_expired"

        bad_sig_token = _sign_jwt(
            priv_wrong,
            {
                "iss": ISSUER,
                "sub": "u1",
                "aud": RESOURCE_A,
                "jti": "j3",
                "scope": "mcp:read",
                "token_use": "access",
            },
        )
        with pytest.raises(InvalidSignatureError) as sig_exc:
            client.verify_access_token(bad_sig_token)
        assert isinstance(sig_exc.value, IdwickTokenError)
        assert sig_exc.value.code == "invalid_signature"

        valid_token = _sign_jwt(
            priv_a,
            {
                "iss": ISSUER,
                "sub": "u1",
                "aud": RESOURCE_A,
                "jti": "j4",
                "scope": "mcp:read",
                "token_use": "access",
            },
        )
        claims = client.verify_access_token(valid_token)
        assert claims.aud == RESOURCE_A


@pytest.mark.asyncio
async def test_auth_flow_sync_and_async_with_par_and_discovery() -> None:
    priv, jwk = _make_ed25519_keypair("kid-flow")
    captured_nonce = ""

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal captured_nonce
        if request.url.path == "/.well-known/oauth-authorization-server":
            return httpx.Response(
                200,
                json={
                    "issuer": ISSUER,
                    "authorization_endpoint": f"{ISSUER}/oauth/authorize",
                    "token_endpoint": f"{ISSUER}/oauth/token",
                    "userinfo_endpoint": f"{ISSUER}/oauth/userinfo",
                    "jwks_uri": f"{ISSUER}/.well-known/jwks.json",
                    "pushed_authorization_request_endpoint": f"{ISSUER}/oauth/par",
                },
            )
        if request.url.path == "/.well-known/jwks.json":
            return httpx.Response(200, json={"keys": [jwk]})
        if request.url.path == "/oauth/par":
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            captured_nonce = form.get("nonce", "")
            assert form["resource"] == RESOURCE_A
            return httpx.Response(
                201,
                json={
                    "request_uri": "urn:ietf:params:oauth:request_uri:flow-1",
                    "expires_in": 60,
                },
            )
        if request.url.path == "/oauth/token":
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            assert form["resource"] == RESOURCE_A
            id_tok = _sign_jwt(
                priv,
                {
                    "iss": ISSUER,
                    "sub": "user-flow",
                    "aud": "web-client",
                    "azp": "web-client",
                    "nonce": captured_nonce,
                },
                kid="kid-flow",
            )
            at_tok = _sign_jwt(
                priv,
                {
                    "iss": ISSUER,
                    "sub": "user-flow",
                    "aud": RESOURCE_A,
                    "jti": "j-flow",
                    "scope": "openid mcp:read",
                    "token_use": "access",
                },
                kid="kid-flow",
            )
            return httpx.Response(
                200,
                json={
                    "access_token": at_tok,
                    "id_token": id_tok,
                    "token_type": "Bearer",
                    "expires_in": 300,
                },
            )
        return httpx.Response(404)

    async_flow = AsyncAuthFlow(
        issuer=ISSUER,
        client_id="web-client",
        client_secret="web-secret",
        redirect_uri="https://app.example.com/callback",
        scope="openid mcp:read",
        resource=RESOURCE_A,
        use_par=True,
        transport=httpx.MockTransport(handler),
    )
    try:
        login = await async_flow.start_login()
        assert login.request_uri == "urn:ietf:params:oauth:request_uri:flow-1"
        assert "request_uri=" in login.authorization_url

        with pytest.raises(IdwickTokenError):
            await async_flow.handle_callback(
                callback_url="https://app.example.com/callback?code=c1&state=wrong",
                expected_state=login.state,
                code_verifier=login.code_verifier,
                expected_nonce=login.nonce,
            )

        res = await async_flow.handle_callback(
            callback_url=f"https://app.example.com/callback?code=c1&state={login.state}",
            expected_state=login.state,
            code_verifier=login.code_verifier,
            expected_nonce=login.nonce,
            verify_access_token=True,
        )
        assert res.id_token_claims is not None
        assert res.id_token_claims.sub == "user-flow"
        assert res.access_token_claims is not None
        assert res.access_token_claims.aud == RESOURCE_A
    finally:
        await async_flow.aclose()

    sync_flow = SyncAuthFlow(
        issuer=ISSUER,
        client_id="web-client",
        redirect_uri="https://app.example.com/callback",
        resource=RESOURCE_A,
        use_par=False,
        transport=httpx.MockTransport(handler),
    )
    try:
        sync_login = sync_flow.start_login()
        assert "resource=" in sync_login.authorization_url
    finally:
        sync_flow.close()


def test_fastapi_mcp_resource_server_aud_scopes_pat_and_rfc9728_headers() -> None:
    priv, jwk = _make_ed25519_keypair("kid-fa")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/jwks.json":
            return httpx.Response(200, json={"keys": [jwk]})
        if request.url.path == "/oauth/introspect":
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            if form.get("token") == "idw_pat_valid":
                return httpx.Response(
                    200,
                    json={
                        "active": True,
                        "token_type": "personal_access_token",
                        "sub": "pat-user-1",
                        "username": "mcp-bot",
                        "scope": "mcp:read",
                    },
                )
            return httpx.Response(200, json={"active": False})
        return httpx.Response(404)

    auth = IdwickAuth(
        issuer=ISSUER,
        expected_resource=RESOURCE_A,
        resource_metadata_url=RESOURCE_METADATA_URL,
        allow_pat_introspection=True,
        internal_api_key="int-key-1",
        transport=httpx.MockTransport(handler),
    )
    app = FastAPI()

    require_mcp_read = auth.require_scopes("mcp:read")

    @app.get("/mcp")
    async def mcp_endpoint(user: Annotated[IdwickUser, Depends(require_mcp_read)]) -> dict:
        return {"sub": user.sub, "scopes": sorted(user.scopes)}

    client = TestClient(app)

    # Missing token -> 401 with resource_metadata
    r_missing = client.get("/mcp")
    assert r_missing.status_code == 401
    assert f'resource_metadata="{RESOURCE_METADATA_URL}"' in r_missing.headers["www-authenticate"]

    # Cross-resource JWT -> 401
    wrong_aud = _sign_jwt(
        priv,
        {
            "iss": ISSUER,
            "sub": "u1",
            "aud": RESOURCE_B,
            "jti": "j-b",
            "scope": "mcp:read",
            "token_use": "access",
        },
        kid="kid-fa",
    )
    r_wrong_aud = client.get("/mcp", headers={"Authorization": f"Bearer {wrong_aud}"})
    assert r_wrong_aud.status_code == 401

    # Missing scope -> 403 with insufficient_scope
    no_scope = _sign_jwt(
        priv,
        {
            "iss": ISSUER,
            "sub": "u1",
            "aud": RESOURCE_A,
            "jti": "j-ns",
            "scope": "openid",
            "token_use": "access",
        },
        kid="kid-fa",
    )
    r_no_scope = client.get("/mcp", headers={"Authorization": f"Bearer {no_scope}"})
    assert r_no_scope.status_code == 403
    assert 'error="insufficient_scope"' in r_no_scope.headers["www-authenticate"]

    # Valid JWT -> 200
    ok_jwt = _sign_jwt(
        priv,
        {
            "iss": ISSUER,
            "sub": "u1",
            "aud": RESOURCE_A,
            "jti": "j-ok",
            "scope": "mcp:read",
            "token_use": "access",
        },
        kid="kid-fa",
    )
    r_ok = client.get("/mcp", headers={"Authorization": f"Bearer {ok_jwt}"})
    assert r_ok.status_code == 200
    assert r_ok.json()["sub"] == "u1"

    # Valid PAT -> 200
    r_pat = client.get("/mcp", headers={"Authorization": "Bearer idw_pat_valid"})
    assert r_pat.status_code == 200
    assert r_pat.json()["sub"] == "pat-user-1"


def test_async_client_issuer_only_init() -> None:
    client = AsyncIdwickClient(issuer=ISSUER, expected_resource=RESOURCE_A)
    assert client.base_url == ISSUER
    assert client.issuer == ISSUER
    assert client.expected_resource == RESOURCE_A
