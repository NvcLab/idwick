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
    DiscoveryDocument,
    IdTokenClaims,
    InternalTelegramMiniAppRequest,
    InternalTelegramMiniAppResponse,
    InternalUsersBatchRequest,
    InternalUsersBatchResponse,
    ProvidersListResponse,
    UiConfigResponse,
)

MAX_INTERNAL_BATCH_SIZE = 100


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
        doc = DiscoveryDocument.model_validate(response.json())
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
        return UiConfigResponse.model_validate(response.json())

    def get_auth_providers(self) -> ProvidersListResponse:
        """Fetch enabled auth providers & Passkey support from `GET /api/v1/auth/providers`."""
        response = self._client.get(
            f"{self.base_url}/api/v1/auth/providers",
            headers={"Accept": "application/json"},
        )
        if response.status_code != 200:
            raise _parse_api_error(response)
        return ProvidersListResponse.model_validate(response.json())

    def get_users_batch(self, user_ids: Sequence[UUID | str]) -> InternalUsersBatchResponse:
        """Resolve public profiles for 1..100 user UUIDs via `POST /internal/users/batch`."""
        uuids = _validate_batch_uuids(user_ids)
        req = InternalUsersBatchRequest(user_ids=uuids)
        response = self._post_internal("/internal/users/batch", req.model_dump(mode="json"))
        return InternalUsersBatchResponse.model_validate(response.json())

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
        return InternalTelegramMiniAppResponse.model_validate(response.json())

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
        doc = DiscoveryDocument.model_validate(response.json())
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
        return UiConfigResponse.model_validate(response.json())

    async def get_auth_providers(self) -> ProvidersListResponse:
        """Fetch enabled auth providers & Passkey support from `GET /api/v1/auth/providers`."""
        response = await self._client.get(
            f"{self.base_url}/api/v1/auth/providers",
            headers={"Accept": "application/json"},
        )
        if response.status_code != 200:
            raise _parse_api_error(response)
        return ProvidersListResponse.model_validate(response.json())

    async def get_users_batch(self, user_ids: Sequence[UUID | str]) -> InternalUsersBatchResponse:
        """Resolve public profiles for 1..100 user UUIDs via `POST /internal/users/batch`."""
        uuids = _validate_batch_uuids(user_ids)
        req = InternalUsersBatchRequest(user_ids=uuids)
        response = await self._post_internal("/internal/users/batch", req.model_dump(mode="json"))
        return InternalUsersBatchResponse.model_validate(response.json())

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
        return InternalTelegramMiniAppResponse.model_validate(response.json())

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
