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
                    "impersonation_mode": "disabled",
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
    assert __version__ == "0.5.0"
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
