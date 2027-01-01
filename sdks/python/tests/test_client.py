"""Tests for sync and async IdwickClient discovery, batch, and Telegram Mini App methods."""

from __future__ import annotations

import json
from urllib.parse import parse_qs
from uuid import UUID

import httpx
import pytest

from idwick import (
    AsyncIdwickClient,
    DeviceAuthorizationResponse,
    IdwickApiError,
    IdwickClient,
    IdwickConfigError,
    IntrospectResponse,
    PasskeyDto,
    TokenResponse,
    __version__,
    build_authorization_url,
    generate_pkce_pair,
)

BASE_URL = "https://auth.example.com"
USER_UUID = UUID("01955555-5555-7555-8555-000000000001")


def _make_api_handler(captured: list[dict[str, object]]) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode()) if request.content else None
        captured.append(
            {
                "method": request.method,
                "url": str(request.url),
                "auth": request.headers.get("authorization"),
                "body": body,
            }
        )

        if request.url.path == "/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": BASE_URL,
                    "authorization_endpoint": f"{BASE_URL}/oauth/authorize",
                    "token_endpoint": f"{BASE_URL}/oauth/token",
                    "userinfo_endpoint": f"{BASE_URL}/oauth/userinfo",
                    "jwks_uri": f"{BASE_URL}/.well-known/jwks.json",
                    "revocation_endpoint": f"{BASE_URL}/oauth/revoke",
                    "end_session_endpoint": f"{BASE_URL}/oauth/logout",
                },
            )

        if request.url.path == "/internal/users/batch":
            return httpx.Response(
                200,
                json={
                    "users": [
                        {
                            "id": str(USER_UUID),
                            "username": "alice",
                            "display_name": "Alice",
                            "avatar_url": None,
                        }
                    ]
                },
            )

        if request.url.path == "/internal/auth/telegram-miniapp":
            if isinstance(body, dict) and body.get("init_data") == "forged":
                return httpx.Response(
                    401,
                    json={
                        "type": "about:blank",
                        "title": "Unauthorized",
                        "status": 401,
                        "code": "telegram_init_data_invalid",
                        "detail": "forged initData signature",
                    },
                    headers={"Content-Type": "application/problem+json"},
                )
            return httpx.Response(
                200,
                json={
                    "user": {
                        "id": str(USER_UUID),
                        "username": "alice_tg",
                        "display_name": "Alice TG",
                        "avatar_url": None,
                        "email": None,
                        "email_verified": False,
                        "has_password": False,
                        "role": "user",
                        "locale": "en",
                        "zoneinfo": None,
                        "preferences": {},
                        "identities": [],
                        "created_at": "2026-01-01T00:00:00Z",
                        "updated_at": "2026-01-01T00:00:00Z",
                    },
                    "session_id": "01955555-5555-7555-8555-000000000099",
                    "session_token": "opaque-session-token",
                    "session_expires_at": "2026-01-02T00:00:00Z",
                    "created": True,
                },
            )

        if request.url.path == "/api/v1/ui/config":
            return httpx.Response(
                200,
                json={
                    "brand_name": "idwick",
                    "logo_url": None,
                    "primary_color": "#f9631b",
                    "default_theme": "dark",
                    "languages": [
                        {"code": "en", "label": "English"},
                        {"code": "ru", "label": "Русский"},
                    ],
                    "issuer": BASE_URL,
                    "oidc_discovery_url": f"{BASE_URL}/.well-known/openid-configuration",
                    "csrf_cookie_name": "idwick_csrf",
                    "passkeys_enabled": True,
                    "email_magic_link_enabled": True,
                    "email_otp_enabled": True,
                    "email_verification_enabled": True,
                    "password_enabled": True,
                    "password_registration_enabled": True,
                    "registration_mode": "open",
                    "invite_required": False,
                    "impersonation_mode": "disabled",
                    "data_export_enabled": True,
                    "account_deletion_mode": "disabled",
                    "deletion_grace_period_days": 14,
                    "anti_abuse": {"provider": "pow"},
                },
            )

        if request.url.path == "/api/v1/auth/providers":
            return httpx.Response(
                200,
                json={
                    "providers": [
                        {
                            "id": "github",
                            "display_name": "GitHub",
                            "kind": "oauth2",
                            "login_url": "/api/v1/auth/github/login",
                        }
                    ],
                    "passkeys_enabled": True,
                },
            )

        return httpx.Response(404)

    return httpx.MockTransport(handler)


def test_sync_client_discovery_batch_telegram_and_redaction() -> None:
    captured: list[dict[str, object]] = []
    with IdwickClient(
        BASE_URL,
        internal_api_key="super-secret-internal-key",
        transport=_make_api_handler(captured),
    ) as client:
        assert "super-secret-internal-key" not in repr(client)
        assert "[REDACTED]" in repr(client)

        discovery = client.get_discovery()
        assert discovery.jwks_uri == f"{BASE_URL}/.well-known/jwks.json"

        batch = client.get_users_batch([USER_UUID])
        assert len(batch.users) == 1
        assert batch.users[0].username == "alice"
        assert captured[-1]["auth"] == "Bearer super-secret-internal-key"

        tg = client.exchange_telegram_miniapp("main-bot", "query_id=1&hash=abc")
        assert tg.created is True
        assert tg.user.username == "alice_tg"

        with pytest.raises(IdwickApiError) as exc_info:
            client.exchange_telegram_miniapp("main-bot", "forged")
        assert exc_info.value.status == 401
        assert exc_info.value.code == "telegram_init_data_invalid"

        with pytest.raises(IdwickConfigError):
            client.get_users_batch([])


async def test_async_client_batch_and_telegram() -> None:
    captured: list[dict[str, object]] = []
    async with AsyncIdwickClient(
        BASE_URL,
        internal_api_key="async-internal-key",
        transport=_make_api_handler(captured),
    ) as client:
        assert "async-internal-key" not in repr(client)

        discovery = await client.get_discovery()
        assert discovery.token_endpoint == f"{BASE_URL}/oauth/token"

        batch = await client.get_users_batch([str(USER_UUID)])
        assert batch.users[0].id == USER_UUID
        assert captured[-1]["auth"] == "Bearer async-internal-key"

        tg = await client.exchange_telegram_miniapp("main-bot", "query_id=1&hash=abc")
        assert tg.user.id == USER_UUID

        ui_config = await client.get_ui_config()
        assert ui_config.passkeys_enabled is True
        assert ui_config.brand_name == "idwick"

        providers = await client.get_auth_providers()
        assert providers.passkeys_enabled is True
        assert len(providers.providers) == 1
        assert providers.providers[0].id == "github"


def test_sync_ui_config_auth_providers_and_passkey_models() -> None:
    assert __version__ == "1.0.0"
    captured: list[dict[str, object]] = []
    with IdwickClient(BASE_URL, transport=_make_api_handler(captured)) as client:
        ui_config = client.get_ui_config()
        assert ui_config.passkeys_enabled is True

        providers = client.get_auth_providers()
        assert providers.passkeys_enabled is True
        assert providers.providers[0].display_name == "GitHub"

    passkey = PasskeyDto.model_validate(
        {
            "id": str(USER_UUID),
            "label": "MacBook Pro",
            "transports": ["internal", "hybrid"],
            "backup_eligible": True,
            "backup_state": True,
            "created_at": "2026-01-01T00:00:00Z",
            "last_used_at": None,
        }
    )
    assert passkey.label == "MacBook Pro"
    assert passkey.backup_state is True


def _make_oauth_handler(captured: list[dict[str, object]]) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        form_raw = parse_qs(request.content.decode()) if request.content else {}
        form = {k: v[0] for k, v in form_raw.items()}
        captured.append(
            {
                "method": request.method,
                "path": request.url.path,
                "auth": request.headers.get("authorization"),
                "form": form,
            }
        )

        if request.url.path == "/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": BASE_URL,
                    "authorization_endpoint": f"{BASE_URL}/oauth/authorize",
                    "token_endpoint": f"{BASE_URL}/oauth/token",
                    "userinfo_endpoint": f"{BASE_URL}/oauth/userinfo",
                    "jwks_uri": f"{BASE_URL}/.well-known/jwks.json",
                    "revocation_endpoint": f"{BASE_URL}/oauth/revoke",
                    "introspection_endpoint": f"{BASE_URL}/oauth/introspect",
                    "device_authorization_endpoint": f"{BASE_URL}/oauth/device_authorization",
                    "end_session_endpoint": f"{BASE_URL}/oauth/logout",
                    "introspection_endpoint_auth_methods_supported": [
                        "client_secret_basic",
                        "client_secret_post",
                    ],
                },
            )

        if request.url.path == "/oauth/token" and form.get("grant_type") == "client_credentials":
            return httpx.Response(
                200,
                json={
                    "access_token": "m2m-at-1",
                    "token_type": "Bearer",
                    "expires_in": 600,
                    "scope": "metrics:read",
                },
            )

        if request.url.path == "/oauth/introspect":
            if form.get("token") == "revoked-token":
                return httpx.Response(200, json={"active": False})
            return httpx.Response(
                200,
                json={
                    "active": True,
                    "sub": "svc-client",
                    "client_id": "svc-client",
                    "scope": "metrics:read",
                    "token_type": "Bearer",
                    "exp": 1_900_000_000,
                    "iat": 1_899_999_400,
                    "iss": BASE_URL,
                    "aud": "svc-client",
                },
            )

        if request.url.path == "/oauth/device_authorization":
            return httpx.Response(
                200,
                json={
                    "device_code": "dev-code-123",
                    "user_code": "ABCD-EFGH",
                    "verification_uri": f"{BASE_URL}/device",
                    "verification_uri_complete": f"{BASE_URL}/device?user_code=ABCD-EFGH",
                    "expires_in": 600,
                    "interval": 5,
                },
            )

        if (
            request.url.path == "/oauth/token"
            and form.get("grant_type") == "urn:ietf:params:oauth:grant-type:device_code"
        ):
            if form.get("device_code") == "pending-code":
                return httpx.Response(
                    400,
                    json={
                        "error": "authorization_pending",
                        "error_description": "user has not completed authorization yet",
                    },
                )
            return httpx.Response(
                200,
                json={
                    "access_token": "device-at-1",
                    "token_type": "Bearer",
                    "expires_in": 900,
                    "id_token": "device-id-1",
                    "refresh_token": "device-rt-1",
                    "scope": "openid profile",
                },
            )

        return httpx.Response(404)

    return httpx.MockTransport(handler)


def test_sync_client_m2m_introspect_and_device_flow() -> None:
    captured: list[dict[str, object]] = []
    with IdwickClient(
        BASE_URL,
        internal_api_key="internal-secret",
        transport=_make_oauth_handler(captured),
    ) as client:
        discovery = client.get_discovery()
        assert discovery.introspection_endpoint == f"{BASE_URL}/oauth/introspect"
        assert discovery.device_authorization_endpoint == f"{BASE_URL}/oauth/device_authorization"

        m2m = client.client_credentials_token(
            client_id="svc-client",
            client_secret="svc-secret",
            scope="metrics:read",
        )
        assert isinstance(m2m, TokenResponse)
        assert m2m.access_token == "m2m-at-1"

        active = client.introspect_token(
            "m2m-at-1",
            token_type_hint="access_token",
            client_id="svc-client",
            client_secret="svc-secret",
        )
        assert isinstance(active, IntrospectResponse)
        assert active.active is True
        assert active.sub == "svc-client"

        inactive = client.introspect_token("revoked-token")
        assert inactive.active is False
        assert captured[-1]["auth"] == "Bearer internal-secret"

        dev = client.request_device_authorization(client_id="cli-app", scope="openid profile")
        assert isinstance(dev, DeviceAuthorizationResponse)
        assert dev.user_code == "ABCD-EFGH"

        with pytest.raises(IdwickApiError) as exc_info:
            client.exchange_device_code(client_id="cli-app", device_code="pending-code")
        assert exc_info.value.status == 400
        assert exc_info.value.code == "authorization_pending"

        tokens = client.exchange_device_code(client_id="cli-app", device_code=dev.device_code)
        assert tokens.access_token == "device-at-1"
        assert tokens.refresh_token == "device-rt-1"


async def test_async_client_m2m_introspect_and_device_flow() -> None:
    captured: list[dict[str, object]] = []
    async with AsyncIdwickClient(
        BASE_URL,
        internal_api_key="internal-secret",
        transport=_make_oauth_handler(captured),
    ) as client:
        m2m = await client.client_credentials_token(
            client_id="svc-client",
            client_secret="svc-secret",
            scope="metrics:read",
        )
        assert m2m.access_token == "m2m-at-1"

        active = await client.introspect_token("m2m-at-1")
        assert active.active is True
        assert captured[-1]["auth"] == "Bearer internal-secret"

        dev = await client.request_device_authorization(client_id="cli-app", scope="openid")
        assert dev.interval == 5

        tokens = await client.exchange_device_code(client_id="cli-app", device_code=dev.device_code)
        assert tokens.access_token == "device-at-1"


async def test_pkce_helpers_split_horizon_discovery_ttl_and_oauth_parity() -> None:
    import asyncio

    from idwick import (
        MAX_RESPONSE_BYTES,
        IdwickError,
        UserInfoResponse,
        build_authorization_url,
        compute_pkce_s256_challenge,
        generate_pkce_pair,
    )

    # RFC 7636 Appendix B test vector + length validation
    assert (
        compute_pkce_s256_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
        == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    )
    with pytest.raises(IdwickConfigError):
        compute_pkce_s256_challenge("too-short")

    pkce = generate_pkce_pair()
    assert pkce.code_challenge_method == "S256"
    assert "[REDACTED]" in repr(pkce)
    assert pkce.code_verifier not in repr(pkce)

    auth_url = build_authorization_url(
        authorization_endpoint="https://public.auth.example.com/oauth/authorize",
        client_id="app-1",
        redirect_uri="https://app.example.com/callback",
        state="st-1",
        nonce="nc-1",
        code_challenge=pkce.code_challenge,
    )
    assert "code_challenge_method=S256" in auth_url
    assert "nonce=nc-1" in auth_url

    discovery_calls = 0
    revoked_calls = 0
    clock_now = 100.0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal discovery_calls, revoked_calls
        if request.url == httpx.URL("http://127.0.0.1:8080/.well-known/openid-configuration"):
            discovery_calls += 1
            return httpx.Response(
                200,
                json={
                    "issuer": "https://public.auth.example.com",
                    "authorization_endpoint": "https://public.auth.example.com/oauth/authorize",
                    "token_endpoint": "https://public.auth.example.com/oauth/token",
                    "userinfo_endpoint": "https://public.auth.example.com/oauth/userinfo",
                    "jwks_uri": "https://public.auth.example.com/.well-known/jwks.json",
                    "backchannel_logout_supported": True,
                    "backchannel_logout_session_supported": True,
                },
            )
        if request.url.path == "/oauth/token":
            return httpx.Response(
                200,
                json={
                    "access_token": "tok-1",
                    "token_type": "Bearer",
                    "expires_in": 600,
                    "refresh_token": "rt-2",
                },
            )
        if request.url.path == "/oauth/revoke":
            revoked_calls += 1
            return httpx.Response(200)
        if request.url.path == "/oauth/userinfo":
            assert request.headers["authorization"] == "Bearer tok-1"
            return httpx.Response(
                200,
                json={
                    "sub": "user-1",
                    "email": "alice@example.com",
                    "roles": ["admin"],
                    "act": {"sub": "actor-1"},
                },
            )
        if request.url.path == "/oversized":
            return httpx.Response(200, content=b"x" * (MAX_RESPONSE_BYTES + 64))
        return httpx.Response(404)

    # Sync client: split-horizon discovery + TTL + new OAuth parity methods
    with IdwickClient(
        "http://127.0.0.1:8080",
        issuer="https://public.auth.example.com",
        discovery_ttl_seconds=60.0,
        clock=lambda: clock_now,
        transport=httpx.MockTransport(handler),
    ) as sync_client:
        d1 = sync_client.get_discovery()
        assert d1.backchannel_logout_supported is True
        assert d1.backchannel_logout_session_supported is True
        assert discovery_calls == 1

        clock_now += 30.0
        assert sync_client.get_discovery() is d1
        assert discovery_calls == 1

        clock_now += 31.0
        sync_client.get_discovery()
        assert discovery_calls == 2

        exchanged = sync_client.exchange_code(
            code="code-1",
            redirect_uri="https://app.example.com/callback",
            client_id="app-1",
            code_verifier=pkce.code_verifier,
        )
        assert exchanged.access_token == "tok-1"

        refreshed = sync_client.refresh_token("rt-1", client_id="app-1", scope="openid")
        assert refreshed.refresh_token == "rt-2"

        sync_client.revoke_token("rt-2", client_id="app-1", token_type_hint="refresh_token")
        assert revoked_calls == 1

        userinfo = sync_client.get_userinfo("tok-1")
        assert isinstance(userinfo, UserInfoResponse)
        assert userinfo.sub == "user-1"
        assert userinfo.act is not None
        assert userinfo.act.sub == "actor-1"

        with pytest.raises(IdwickError):
            sync_client.get_userinfo("tok-1", userinfo_endpoint="http://127.0.0.1:8080/oversized")

    # Async client: concurrent discovery coalescing + parity methods
    async_discovery_calls = 0

    async def async_handler(request: httpx.Request) -> httpx.Response:
        nonlocal async_discovery_calls
        if request.url.path == "/.well-known/openid-configuration":
            async_discovery_calls += 1
            await asyncio.sleep(0.02)
            return httpx.Response(
                200,
                json={
                    "issuer": "https://public.auth.example.com",
                    "authorization_endpoint": "https://public.auth.example.com/oauth/authorize",
                    "token_endpoint": "https://public.auth.example.com/oauth/token",
                    "userinfo_endpoint": "https://public.auth.example.com/oauth/userinfo",
                    "jwks_uri": "https://public.auth.example.com/.well-known/jwks.json",
                },
            )
        return handler(request)

    async with AsyncIdwickClient(
        "http://127.0.0.1:8080",
        issuer="https://public.auth.example.com",
        discovery_ttl_seconds=60.0,
        clock=lambda: clock_now,
        transport=httpx.MockTransport(async_handler),
    ) as async_client:
        r1, r2 = await asyncio.gather(
            async_client.get_discovery(),
            async_client.get_discovery(),
        )
        assert r1 is r2
        assert async_discovery_calls == 1

        ex = await async_client.exchange_code(
            code="code-1",
            redirect_uri="https://app.example.com/callback",
            client_id="app-1",
            code_verifier=pkce.code_verifier,
        )
        assert ex.access_token == "tok-1"

        rf = await async_client.refresh_token("rt-1", client_id="app-1")
        assert rf.refresh_token == "rt-2"

        await async_client.revoke_token("rt-2", client_id="app-1")
        assert revoked_calls == 2

        ui = await async_client.get_userinfo("tok-1")
        assert ui.email == "alice@example.com"


def test_build_authorization_url_step_up_params() -> None:
    pkce = generate_pkce_pair()
    url = build_authorization_url(
        authorization_endpoint=f"{BASE_URL}/oauth/authorize",
        client_id="step-up-app",
        redirect_uri="https://app.example.com/callback",
        state="st-1",
        code_challenge=pkce.code_challenge,
        acr_values=["urn:idwick:aal:2", "urn:idwick:aal:1"],
        max_age=0,
    )
    assert "acr_values=urn%3Aidwick%3Aaal%3A2+urn%3Aidwick%3Aaal%3A1" in url
    assert "max_age=0" in url

    url2 = build_authorization_url(
        authorization_endpoint=f"{BASE_URL}/oauth/authorize",
        client_id="step-up-app",
        redirect_uri="https://app.example.com/callback",
        state="st-2",
        code_challenge=pkce.code_challenge,
        acr_values="urn:idwick:aal:2",
        max_age=300,
    )
    assert "acr_values=urn%3Aidwick%3Aaal%3A2" in url2
    assert "max_age=300" in url2

    with pytest.raises(IdwickConfigError):
        build_authorization_url(
            authorization_endpoint=f"{BASE_URL}/oauth/authorize",
            client_id="step-up-app",
            redirect_uri="https://app.example.com/callback",
            state="st-3",
            code_challenge=pkce.code_challenge,
            max_age=-5,
        )
