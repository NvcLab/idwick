"""Thin synchronous and asynchronous HTTP clients for idwick."""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from types import TracebackType
from uuid import UUID

import httpx

from idwick.errors import IdwickApiError, IdwickConfigError, IdwickError
from idwick.jwks import DEFAULT_HTTP_TIMEOUT, AsyncJwksCache, SyncJwksCache
from idwick.jwt import (
    DEFAULT_ALLOWED_ALGORITHMS,
    verify_access_token_async,
    verify_access_token_sync,
    verify_id_token_async,
    verify_id_token_sync,
)
from idwick.models import (
    AccessTokenClaims,
    DeviceAuthorizationResponse,
    DiscoveryDocument,
    IdTokenClaims,
    InternalTelegramMiniAppRequest,
    InternalTelegramMiniAppResponse,
    InternalUsersBatchRequest,
    InternalUsersBatchResponse,
    IntrospectResponse,
    ProvidersListResponse,
    TokenResponse,
    UiConfigResponse,
)

MAX_INTERNAL_BATCH_SIZE = 100
DEVICE_CODE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code"


def _normalize_base_url(base_url: str) -> str:
    cleaned = base_url.strip().rstrip("/")
    if not cleaned or not cleaned.lower().startswith(("http://", "https://")):
        raise IdwickConfigError("base_url must be a valid http(s) URL")
    return cleaned


def _parse_api_error(response: httpx.Response) -> IdwickApiError:
    payload: dict[str, object] | None = None
    try:
        parsed = response.json()
        if isinstance(parsed, dict):
            payload = parsed
    except ValueError:
        payload = None

    status = payload.get("status") if payload else None
    code = payload.get("code") if payload else None
    title = payload.get("title") if payload else None
    detail = payload.get("detail") if payload else None
    instance = payload.get("instance") if payload else None

    return IdwickApiError(
        status=status if isinstance(status, int) else response.status_code,
        code=code if isinstance(code, str) else "http_error",
        title=title if isinstance(title, str) else "Request failed",
        detail=(
            detail if isinstance(detail, str) else f"idwick returned HTTP {response.status_code}"
        ),
        instance=instance if isinstance(instance, str) else None,
    )


def _parse_oauth_error(
    response: httpx.Response,
    *,
    fallback_code: str,
    title: str,
) -> IdwickApiError:
    payload: dict[str, object] | None = None
    try:
        parsed = response.json()
        if isinstance(parsed, dict):
            payload = parsed
    except ValueError:
        payload = None

    oauth_err = payload.get("error") if payload else None
    oauth_desc = payload.get("error_description") if payload else None
    if isinstance(oauth_err, str):
        return IdwickApiError(
            status=response.status_code,
            code=oauth_err,
            title=title,
            detail=(
                oauth_desc
                if isinstance(oauth_desc, str)
                else f"OAuth endpoint returned HTTP {response.status_code}"
            ),
        )
    err = _parse_api_error(response)
    if err.code == "http_error":
        return IdwickApiError(
            status=err.status,
            code=fallback_code,
            title=title,
            detail=err.detail,
            instance=err.instance,
        )
    return err


def _build_introspect_request(
    token: str,
    *,
    token_type_hint: str | None,
    client_id: str | None,
    client_secret: str | None,
    internal_api_key: str | None,
) -> tuple[dict[str, str], dict[str, str]]:
    if not token.strip():
        raise IdwickConfigError("token must not be empty")
    form: dict[str, str] = {"token": token}
    if token_type_hint:
        form["token_type_hint"] = token_type_hint
    headers: dict[str, str] = {"Accept": "application/json"}

    if client_id is not None or client_secret is not None:
        if not client_id or not client_secret:
            raise IdwickConfigError(
                "Both client_id and client_secret are required for client authentication"
            )
        form["client_id"] = client_id
        form["client_secret"] = client_secret
    elif internal_api_key:
        headers["Authorization"] = f"Bearer {internal_api_key}"
    else:
        raise IdwickConfigError(
            "Provide client_id+client_secret or configure internal_api_key for introspect_token()"
        )
    return form, headers


def _validate_batch_uuids(user_ids: Sequence[UUID | str]) -> list[UUID]:
    if not user_ids or len(user_ids) > MAX_INTERNAL_BATCH_SIZE:
        raise IdwickConfigError(
            f"user_ids must contain between 1 and {MAX_INTERNAL_BATCH_SIZE} UUIDs"
        )
    try:
        return [uid if isinstance(uid, UUID) else UUID(uid) for uid in user_ids]
    except ValueError as exc:
        raise IdwickConfigError("user_ids must contain valid UUID values") from exc


class IdwickClient:
    """Thin sync client for idwick OIDC Discovery, JWKS/JWT verification, and `/internal/*`."""

    def __init__(
        self,
        base_url: str,
        *,
        issuer: str | None = None,
        jwks_uri: str | None = None,
        audience: str | Sequence[str] | None = None,
        internal_api_key: str | None = None,
        algorithms: Sequence[str] = DEFAULT_ALLOWED_ALGORITHMS,
        timeout: httpx.Timeout = DEFAULT_HTTP_TIMEOUT,
        transport: httpx.BaseTransport | None = None,
        http_client: httpx.Client | None = None,
        jwks_cache: SyncJwksCache | None = None,
        unknown_kid_cooldown_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.base_url = _normalize_base_url(base_url)
        self.issuer = issuer.strip().rstrip("/") if issuer else self.base_url
        self.audience = audience
        self._internal_api_key = internal_api_key
        self._algorithms = tuple(algorithms)
        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(timeout=timeout, transport=transport)
        self.jwks_cache = jwks_cache or SyncJwksCache(
            jwks_uri or f"{self.base_url}/.well-known/jwks.json",
            http_client=self._client,
            timeout=timeout,
            unknown_kid_cooldown_seconds=unknown_kid_cooldown_seconds,
            clock=clock,
        )
        self._discovery: DiscoveryDocument | None = None

    def __repr__(self) -> str:
        has_key = bool(self._internal_api_key)
        return (
            f"IdwickClient(base_url={self.base_url!r}, issuer={self.issuer!r}, "
            f"internal_api_key={'[REDACTED]' if has_key else None})"
        )

    def __enter__(self) -> IdwickClient:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying `httpx.Client` if owned by this instance."""
        if self._owns_client:
            self._client.close()

    def get_discovery(self, *, force_refresh: bool = False) -> DiscoveryDocument:
        """Fetch and cache `/.well-known/openid-configuration`, enforcing issuer match."""
        if not force_refresh and self._discovery is not None:
            return self._discovery
        response = self._client.get(
            f"{self.issuer}/.well-known/openid-configuration",
            headers={"Accept": "application/json"},
        )
        if response.status_code != 200:
            raise _parse_api_error(response)
        doc = DiscoveryDocument.model_validate_json(response.content)
        if doc.issuer.rstrip("/") != self.issuer:
            raise IdwickError("OIDC discovery issuer mismatch")
        self._discovery = doc
        return doc

    def verify_access_token(
        self,
        token: str,
        *,
        audience: str | Sequence[str] | None = None,
        leeway_seconds: int = 0,
    ) -> AccessTokenClaims:
        """Verify an idwick JWT `access_token` against the cached JWKS."""
        resolved_aud = audience if audience is not None else self.audience
        if not resolved_aud:
            raise IdwickConfigError(
                "audience must be configured on IdwickClient or passed to verify_access_token()"
            )
        return verify_access_token_sync(
            token,
            issuer=self.issuer,
            audience=resolved_aud,
            jwks_cache=self.jwks_cache,
            algorithms=self._algorithms,
            leeway_seconds=leeway_seconds,
        )

    def verify_id_token(
        self,
        token: str,
        *,
        audience: str | Sequence[str] | None = None,
        nonce: str | None = None,
        leeway_seconds: int = 0,
    ) -> IdTokenClaims:
        """Verify an idwick OIDC `id_token` against the cached JWKS."""
        resolved_aud = audience if audience is not None else self.audience
        if not resolved_aud:
            raise IdwickConfigError(
                "audience must be configured on IdwickClient or passed to verify_id_token()"
            )
        return verify_id_token_sync(
            token,
            issuer=self.issuer,
            audience=resolved_aud,
            jwks_cache=self.jwks_cache,
            nonce=nonce,
            algorithms=self._algorithms,
            leeway_seconds=leeway_seconds,
        )

    def get_ui_config(self) -> UiConfigResponse:
        """Fetch public UI branding & runtime configuration from `GET /api/v1/ui/config`."""
        response = self._client.get(
            f"{self.base_url}/api/v1/ui/config",
            headers={"Accept": "application/json"},
        )
        if response.status_code != 200:
            raise _parse_api_error(response)
        return UiConfigResponse.model_validate_json(response.content)

    def get_auth_providers(self) -> ProvidersListResponse:
        """Fetch enabled auth providers & Passkey support from `GET /api/v1/auth/providers`."""
        response = self._client.get(
            f"{self.base_url}/api/v1/auth/providers",
            headers={"Accept": "application/json"},
        )
        if response.status_code != 200:
            raise _parse_api_error(response)
        return ProvidersListResponse.model_validate_json(response.content)

    def get_users_batch(self, user_ids: Sequence[UUID | str]) -> InternalUsersBatchResponse:
        """Resolve public profiles for 1..100 user UUIDs via `POST /internal/users/batch`."""
        uuids = _validate_batch_uuids(user_ids)
        req = InternalUsersBatchRequest(user_ids=uuids)
        response = self._post_internal("/internal/users/batch", req.model_dump(mode="json"))
        return InternalUsersBatchResponse.model_validate_json(response.content)

    def exchange_telegram_miniapp(
        self,
        bot_id: str,
        init_data: str,
    ) -> InternalTelegramMiniAppResponse:
        """Verify Telegram Mini App `initData` via `POST /internal/auth/telegram-miniapp`."""
        if not bot_id.strip():
            raise IdwickConfigError("bot_id must not be empty")
        if not init_data.strip():
            raise IdwickConfigError("init_data must not be empty")
        req = InternalTelegramMiniAppRequest(bot_id=bot_id, init_data=init_data)
        response = self._post_internal(
            "/internal/auth/telegram-miniapp",
            req.model_dump(mode="json"),
        )
        return InternalTelegramMiniAppResponse.model_validate_json(response.content)

    def client_credentials_token(
        self,
        *,
        client_id: str,
        client_secret: str,
        scope: str | None = None,
        token_endpoint: str | None = None,
    ) -> TokenResponse:
        """Request an M2M access token via `grant_type=client_credentials` (RFC 6749 §4.4)."""
        if not client_id.strip() or not client_secret.strip():
            raise IdwickConfigError(
                "client_id and client_secret are required for client_credentials"
            )
        form: dict[str, str] = {
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
        }
        if scope:
            form["scope"] = scope
        response = self._client.post(
            token_endpoint or f"{self.base_url}/oauth/token",
            headers={"Accept": "application/json"},
            data=form,
        )
        if response.status_code != 200:
            raise _parse_oauth_error(
                response,
                fallback_code="token_exchange_failed",
                title="OAuth2 client_credentials request failed",
            )
        return TokenResponse.model_validate_json(response.content)

    def introspect_token(
        self,
        token: str,
        *,
        token_type_hint: str | None = None,
        client_id: str | None = None,
        client_secret: str | None = None,
        introspection_endpoint: str | None = None,
    ) -> IntrospectResponse:
        """Introspect an access or refresh token via `POST /oauth/introspect` (RFC 7662)."""
        form, headers = _build_introspect_request(
            token,
            token_type_hint=token_type_hint,
            client_id=client_id,
            client_secret=client_secret,
            internal_api_key=self._internal_api_key,
        )
        response = self._client.post(
            introspection_endpoint or f"{self.base_url}/oauth/introspect",
            headers=headers,
            data=form,
        )
        if response.status_code != 200:
            raise _parse_oauth_error(
                response,
                fallback_code="introspect_failed",
                title="OAuth2 token introspection failed",
            )
        return IntrospectResponse.model_validate_json(response.content)

    def request_device_authorization(
        self,
        *,
        client_id: str,
        client_secret: str | None = None,
        scope: str | None = None,
        device_authorization_endpoint: str | None = None,
    ) -> DeviceAuthorizationResponse:
        """Initiate an RFC 8628 Device Authorization Grant (`POST /oauth/device_authorization`)."""
        if not client_id.strip():
            raise IdwickConfigError("client_id is required for device authorization")
        form: dict[str, str] = {"client_id": client_id}
        if client_secret:
            form["client_secret"] = client_secret
        if scope:
            form["scope"] = scope
        response = self._client.post(
            device_authorization_endpoint or f"{self.base_url}/oauth/device_authorization",
            headers={"Accept": "application/json"},
            data=form,
        )
        if response.status_code != 200:
            raise _parse_oauth_error(
                response,
                fallback_code="device_authorization_failed",
                title="OAuth2 device authorization failed",
            )
        return DeviceAuthorizationResponse.model_validate_json(response.content)

    def exchange_device_code(
        self,
        *,
        client_id: str,
        device_code: str,
        client_secret: str | None = None,
        token_endpoint: str | None = None,
    ) -> TokenResponse:
        """Poll `POST /oauth/token` with RFC 8628 `device_code` grant type."""
        if not client_id.strip() or not device_code.strip():
            raise IdwickConfigError(
                "client_id and device_code are required for exchange_device_code"
            )
        form: dict[str, str] = {
            "grant_type": DEVICE_CODE_GRANT_TYPE,
            "client_id": client_id,
            "device_code": device_code,
        }
        if client_secret:
            form["client_secret"] = client_secret
        response = self._client.post(
            token_endpoint or f"{self.base_url}/oauth/token",
            headers={"Accept": "application/json"},
            data=form,
        )
        if response.status_code != 200:
            raise _parse_oauth_error(
                response,
                fallback_code="device_token_exchange_failed",
                title="OAuth2 device code exchange failed",
            )
        return TokenResponse.model_validate_json(response.content)

    def _post_internal(self, path: str, body: dict[str, object]) -> httpx.Response:
        if not self._internal_api_key:
            raise IdwickConfigError("internal_api_key is required to call /internal/* endpoints")
        response = self._client.post(
            f"{self.base_url}{path}",
            headers={
                "Authorization": f"Bearer {self._internal_api_key}",
                "Accept": "application/json",
            },
            json=body,
        )
        if response.status_code != 200:
            raise _parse_api_error(response)
        return response


class AsyncIdwickClient:
    """Thin async client for idwick OIDC Discovery, JWKS/JWT verification, and `/internal/*`."""

    def __init__(
        self,
        base_url: str,
        *,
        issuer: str | None = None,
        jwks_uri: str | None = None,
        audience: str | Sequence[str] | None = None,
        internal_api_key: str | None = None,
        algorithms: Sequence[str] = DEFAULT_ALLOWED_ALGORITHMS,
        timeout: httpx.Timeout = DEFAULT_HTTP_TIMEOUT,
        transport: httpx.AsyncBaseTransport | None = None,
        http_client: httpx.AsyncClient | None = None,
        jwks_cache: AsyncJwksCache | None = None,
        unknown_kid_cooldown_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.base_url = _normalize_base_url(base_url)
        self.issuer = issuer.strip().rstrip("/") if issuer else self.base_url
        self.audience = audience
        self._internal_api_key = internal_api_key
        self._algorithms = tuple(algorithms)
        self._owns_client = http_client is None
        self._client = http_client or httpx.AsyncClient(timeout=timeout, transport=transport)
        self.jwks_cache = jwks_cache or AsyncJwksCache(
            jwks_uri or f"{self.base_url}/.well-known/jwks.json",
            http_client=self._client,
            timeout=timeout,
            unknown_kid_cooldown_seconds=unknown_kid_cooldown_seconds,
            clock=clock,
        )
        self._discovery: DiscoveryDocument | None = None

    def __repr__(self) -> str:
        has_key = bool(self._internal_api_key)
        return (
            f"AsyncIdwickClient(base_url={self.base_url!r}, issuer={self.issuer!r}, "
            f"internal_api_key={'[REDACTED]' if has_key else None})"
        )

    async def __aenter__(self) -> AsyncIdwickClient:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Close the underlying `httpx.AsyncClient` if owned by this instance."""
        if self._owns_client:
            await self._client.aclose()

    async def get_discovery(self, *, force_refresh: bool = False) -> DiscoveryDocument:
        """Fetch and cache `/.well-known/openid-configuration`, enforcing issuer match."""
        if not force_refresh and self._discovery is not None:
            return self._discovery
        response = await self._client.get(
            f"{self.issuer}/.well-known/openid-configuration",
            headers={"Accept": "application/json"},
        )
        if response.status_code != 200:
            raise _parse_api_error(response)
        doc = DiscoveryDocument.model_validate_json(response.content)
        if doc.issuer.rstrip("/") != self.issuer:
            raise IdwickError("OIDC discovery issuer mismatch")
        self._discovery = doc
        return doc

    async def verify_access_token(
        self,
        token: str,
        *,
        audience: str | Sequence[str] | None = None,
        leeway_seconds: int = 0,
    ) -> AccessTokenClaims:
        """Verify an idwick JWT `access_token` against the cached JWKS."""
        resolved_aud = audience if audience is not None else self.audience
        if not resolved_aud:
            raise IdwickConfigError(
                "audience must be set on AsyncIdwickClient or passed to verify_access_token()"
            )
        return await verify_access_token_async(
            token,
            issuer=self.issuer,
            audience=resolved_aud,
            jwks_cache=self.jwks_cache,
            algorithms=self._algorithms,
            leeway_seconds=leeway_seconds,
        )

    async def verify_id_token(
        self,
        token: str,
        *,
        audience: str | Sequence[str] | None = None,
        nonce: str | None = None,
        leeway_seconds: int = 0,
    ) -> IdTokenClaims:
        """Verify an idwick OIDC `id_token` against the cached JWKS."""
        resolved_aud = audience if audience is not None else self.audience
        if not resolved_aud:
            raise IdwickConfigError(
                "audience must be configured on AsyncIdwickClient or passed to verify_id_token()"
            )
        return await verify_id_token_async(
            token,
            issuer=self.issuer,
            audience=resolved_aud,
            jwks_cache=self.jwks_cache,
            nonce=nonce,
            algorithms=self._algorithms,
            leeway_seconds=leeway_seconds,
        )

    async def get_ui_config(self) -> UiConfigResponse:
        """Fetch public UI branding & runtime configuration from `GET /api/v1/ui/config`."""
        response = await self._client.get(
            f"{self.base_url}/api/v1/ui/config",
            headers={"Accept": "application/json"},
        )
        if response.status_code != 200:
            raise _parse_api_error(response)
        return UiConfigResponse.model_validate_json(response.content)

    async def get_auth_providers(self) -> ProvidersListResponse:
        """Fetch enabled auth providers & Passkey support from `GET /api/v1/auth/providers`."""
        response = await self._client.get(
            f"{self.base_url}/api/v1/auth/providers",
            headers={"Accept": "application/json"},
        )
        if response.status_code != 200:
            raise _parse_api_error(response)
        return ProvidersListResponse.model_validate_json(response.content)

    async def get_users_batch(self, user_ids: Sequence[UUID | str]) -> InternalUsersBatchResponse:
        """Resolve public profiles for 1..100 user UUIDs via `POST /internal/users/batch`."""
        uuids = _validate_batch_uuids(user_ids)
        req = InternalUsersBatchRequest(user_ids=uuids)
        response = await self._post_internal("/internal/users/batch", req.model_dump(mode="json"))
        return InternalUsersBatchResponse.model_validate_json(response.content)

    async def exchange_telegram_miniapp(
        self,
        bot_id: str,
        init_data: str,
    ) -> InternalTelegramMiniAppResponse:
        """Verify Telegram Mini App `initData` via `POST /internal/auth/telegram-miniapp`."""
        if not bot_id.strip():
            raise IdwickConfigError("bot_id must not be empty")
        if not init_data.strip():
            raise IdwickConfigError("init_data must not be empty")
        req = InternalTelegramMiniAppRequest(bot_id=bot_id, init_data=init_data)
        response = await self._post_internal(
            "/internal/auth/telegram-miniapp",
            req.model_dump(mode="json"),
        )
        return InternalTelegramMiniAppResponse.model_validate_json(response.content)

    async def client_credentials_token(
        self,
        *,
        client_id: str,
        client_secret: str,
        scope: str | None = None,
        token_endpoint: str | None = None,
    ) -> TokenResponse:
        """Request an M2M access token via `grant_type=client_credentials` (RFC 6749 §4.4)."""
        if not client_id.strip() or not client_secret.strip():
            raise IdwickConfigError(
                "client_id and client_secret are required for client_credentials"
            )
        form: dict[str, str] = {
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
        }
        if scope:
            form["scope"] = scope
        response = await self._client.post(
            token_endpoint or f"{self.base_url}/oauth/token",
            headers={"Accept": "application/json"},
            data=form,
        )
        if response.status_code != 200:
            raise _parse_oauth_error(
                response,
                fallback_code="token_exchange_failed",
                title="OAuth2 client_credentials request failed",
            )
        return TokenResponse.model_validate_json(response.content)

    async def introspect_token(
        self,
        token: str,
        *,
        token_type_hint: str | None = None,
        client_id: str | None = None,
        client_secret: str | None = None,
        introspection_endpoint: str | None = None,
    ) -> IntrospectResponse:
        """Introspect an access or refresh token via `POST /oauth/introspect` (RFC 7662)."""
        form, headers = _build_introspect_request(
            token,
            token_type_hint=token_type_hint,
            client_id=client_id,
            client_secret=client_secret,
            internal_api_key=self._internal_api_key,
        )
        response = await self._client.post(
            introspection_endpoint or f"{self.base_url}/oauth/introspect",
            headers=headers,
            data=form,
        )
        if response.status_code != 200:
            raise _parse_oauth_error(
                response,
                fallback_code="introspect_failed",
                title="OAuth2 token introspection failed",
            )
        return IntrospectResponse.model_validate_json(response.content)

    async def request_device_authorization(
        self,
        *,
        client_id: str,
        client_secret: str | None = None,
        scope: str | None = None,
        device_authorization_endpoint: str | None = None,
    ) -> DeviceAuthorizationResponse:
        """Initiate an RFC 8628 Device Authorization Grant (`POST /oauth/device_authorization`)."""
        if not client_id.strip():
            raise IdwickConfigError("client_id is required for device authorization")
        form: dict[str, str] = {"client_id": client_id}
        if client_secret:
            form["client_secret"] = client_secret
        if scope:
            form["scope"] = scope
        response = await self._client.post(
            device_authorization_endpoint or f"{self.base_url}/oauth/device_authorization",
            headers={"Accept": "application/json"},
            data=form,
        )
        if response.status_code != 200:
            raise _parse_oauth_error(
                response,
                fallback_code="device_authorization_failed",
                title="OAuth2 device authorization failed",
            )
        return DeviceAuthorizationResponse.model_validate_json(response.content)

    async def exchange_device_code(
        self,
        *,
        client_id: str,
        device_code: str,
        client_secret: str | None = None,
        token_endpoint: str | None = None,
    ) -> TokenResponse:
        """Poll `POST /oauth/token` with RFC 8628 `device_code` grant type."""
        if not client_id.strip() or not device_code.strip():
            raise IdwickConfigError(
                "client_id and device_code are required for exchange_device_code"
            )
        form: dict[str, str] = {
            "grant_type": DEVICE_CODE_GRANT_TYPE,
            "client_id": client_id,
            "device_code": device_code,
        }
        if client_secret:
            form["client_secret"] = client_secret
        response = await self._client.post(
            token_endpoint or f"{self.base_url}/oauth/token",
            headers={"Accept": "application/json"},
            data=form,
        )
        if response.status_code != 200:
            raise _parse_oauth_error(
                response,
                fallback_code="device_token_exchange_failed",
                title="OAuth2 device code exchange failed",
            )
        return TokenResponse.model_validate_json(response.content)

    async def _post_internal(self, path: str, body: dict[str, object]) -> httpx.Response:
        if not self._internal_api_key:
            raise IdwickConfigError("internal_api_key is required to call /internal/* endpoints")
        response = await self._client.post(
            f"{self.base_url}{path}",
            headers={
                "Authorization": f"Bearer {self._internal_api_key}",
                "Accept": "application/json",
            },
            json=body,
        )
        if response.status_code != 200:
            raise _parse_api_error(response)
        return response
