"""Thin synchronous and asynchronous HTTP clients for idwick."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import secrets
import threading
import time
from collections.abc import Callable, Sequence
from types import TracebackType
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit
from uuid import UUID

import httpx

from idwick._http import (
    MAX_RESPONSE_BYTES,
    BoundedResponse,
    request_bounded_async,
    request_bounded_sync,
    validate_http_url,
)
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
    ParResponse,
    PkcePair,
    ProvidersListResponse,
    TokenResponse,
    UiConfigResponse,
    UserInfoResponse,
)

MAX_INTERNAL_BATCH_SIZE = 100
DEFAULT_DISCOVERY_TTL_SECONDS = 300.0
DEVICE_CODE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code"
MIN_PKCE_VERIFIER_LEN = 43
MAX_PKCE_VERIFIER_LEN = 128


def compute_pkce_s256_challenge(code_verifier: str) -> str:
    """Compute the RFC 7636 PKCE `S256` code challenge for `code_verifier`."""
    if not (MIN_PKCE_VERIFIER_LEN <= len(code_verifier) <= MAX_PKCE_VERIFIER_LEN):
        raise IdwickConfigError(
            f"PKCE code_verifier length must be between {MIN_PKCE_VERIFIER_LEN} "
            f"and {MAX_PKCE_VERIFIER_LEN} characters"
        )
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def generate_pkce_pair(byte_length: int = 48) -> PkcePair:
    """Generate a cryptographically random RFC 7636 PKCE (`S256`) verifier and challenge."""
    if byte_length < 32 or byte_length > 96:
        raise IdwickConfigError("byte_length must be between 32 and 96")
    raw = secrets.token_bytes(byte_length)
    verifier = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    challenge = compute_pkce_s256_challenge(verifier)
    return PkcePair(
        code_verifier=verifier,
        code_challenge=challenge,
        code_challenge_method="S256",
    )


def build_authorization_url(
    *,
    authorization_endpoint: str,
    client_id: str,
    redirect_uri: str,
    state: str,
    code_challenge: str,
    scope: str = "openid profile email",
    nonce: str | None = None,
    prompt: str | None = None,
    acr_values: str | Sequence[str] | None = None,
    max_age: int | None = None,
    resource: str | None = None,
    allow_insecure_http: bool = False,
) -> str:
    """Build an OIDC Authorization Code + PKCE (`S256`) authorization URL."""
    endpoint = validate_http_url(
        authorization_endpoint,
        label="authorization_endpoint",
        allow_insecure_http=allow_insecure_http,
    )
    if not client_id.strip():
        raise IdwickConfigError("client_id must not be empty")
    if not redirect_uri.strip():
        raise IdwickConfigError("redirect_uri must not be empty")
    if not state.strip():
        raise IdwickConfigError("state must not be empty")
    if not code_challenge.strip():
        raise IdwickConfigError("code_challenge must not be empty")

    parts = urlsplit(endpoint)
    query_items = dict(parse_qsl(parts.query, keep_blank_values=True))
    query_items.update(
        {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": scope,
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
    )
    if nonce:
        query_items["nonce"] = nonce
    if prompt:
        query_items["prompt"] = prompt
    if acr_values is not None:
        raw_acr = (
            acr_values.strip()
            if isinstance(acr_values, str)
            else " ".join(v.strip() for v in acr_values if v.strip())
        )
        if raw_acr:
            query_items["acr_values"] = raw_acr
    if max_age is not None:
        if isinstance(max_age, bool) or max_age < 0:
            raise IdwickConfigError("max_age must be a non-negative integer")
        query_items["max_age"] = str(max_age)
    if resource is not None and resource.strip():
        query_items["resource"] = resource.strip()
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode(query_items), parts.fragment)
    )


def build_authorize_url_with_request_uri(
    authorization_endpoint: str,
    client_id: str,
    request_uri: str,
    *,
    allow_insecure_http: bool = False,
) -> str:
    """Build an RFC 9126 authorization redirect URL referencing a pushed `request_uri`."""
    endpoint = validate_http_url(
        authorization_endpoint,
        label="authorization_endpoint",
        allow_insecure_http=allow_insecure_http,
    )
    if not client_id.strip():
        raise IdwickConfigError("client_id must not be empty")
    if not request_uri.strip():
        raise IdwickConfigError("request_uri must not be empty")
    parts = urlsplit(endpoint)
    query_items = dict(parse_qsl(parts.query, keep_blank_values=True))
    query_items["client_id"] = client_id.strip()
    query_items["request_uri"] = request_uri.strip()
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode(query_items), parts.fragment)
    )


def _encode_basic_auth(client_id: str, client_secret: str) -> str:
    raw = f"{quote(client_id, safe='')}:{quote(client_secret, safe='')}".encode()
    return f"Basic {base64.b64encode(raw).decode('ascii')}"


def _build_par_request(
    *,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    scope: str = "openid profile email",
    state: str | None = None,
    nonce: str | None = None,
    prompt: str | None = None,
    acr_values: str | Sequence[str] | None = None,
    max_age: int | None = None,
    resource: str | None = None,
    client_secret: str | None = None,
    client_auth_method: str = "client_secret_basic",
) -> tuple[dict[str, str], dict[str, str]]:
    if not client_id.strip() or not redirect_uri.strip() or not code_challenge.strip():
        raise IdwickConfigError("client_id, redirect_uri, and code_challenge are required for PAR")
    form: dict[str, str] = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": scope,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    if state:
        form["state"] = state
    if nonce:
        form["nonce"] = nonce
    if prompt:
        form["prompt"] = prompt
    if acr_values is not None:
        raw_acr = (
            acr_values.strip()
            if isinstance(acr_values, str)
            else " ".join(v.strip() for v in acr_values if v.strip())
        )
        if raw_acr:
            form["acr_values"] = raw_acr
    if max_age is not None:
        if isinstance(max_age, bool) or max_age < 0:
            raise IdwickConfigError("max_age must be a non-negative integer")
        form["max_age"] = str(max_age)
    if resource is not None and resource.strip():
        form["resource"] = resource.strip()

    headers: dict[str, str] = {"Accept": "application/json"}
    if client_secret:
        if client_auth_method == "client_secret_basic":
            headers["Authorization"] = _encode_basic_auth(client_id, client_secret)
        elif client_auth_method == "client_secret_post":
            form["client_secret"] = client_secret
        else:
            raise IdwickConfigError(
                "client_auth_method must be 'client_secret_basic' or 'client_secret_post'"
            )
    return form, headers


def _normalize_base_url(
    base_url: str,
    *,
    label: str = "base_url",
    allow_insecure_http: bool = False,
) -> str:
    return validate_http_url(
        base_url,
        label=label,
        allow_insecure_http=allow_insecure_http,
    ).rstrip("/")


def _parse_api_error(response: BoundedResponse) -> IdwickApiError:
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
    response: BoundedResponse,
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
        base_url: str | None = None,
        *,
        issuer: str | None = None,
        jwks_uri: str | None = None,
        audience: str | Sequence[str] | None = None,
        expected_resource: str | None = None,
        internal_api_key: str | None = None,
        algorithms: Sequence[str] = DEFAULT_ALLOWED_ALGORITHMS,
        timeout: httpx.Timeout = DEFAULT_HTTP_TIMEOUT,
        transport: httpx.BaseTransport | None = None,
        http_client: httpx.Client | None = None,
        jwks_cache: SyncJwksCache | None = None,
        allow_insecure_http: bool = False,
        discovery_ttl_seconds: float = DEFAULT_DISCOVERY_TTL_SECONDS,
        unknown_kid_cooldown_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._allow_insecure_http = allow_insecure_http
        raw_base = base_url if base_url is not None else issuer
        if raw_base is None:
            raise IdwickConfigError("Either base_url or issuer is required for IdwickClient")
        self.base_url = _normalize_base_url(
            raw_base,
            label="base_url",
            allow_insecure_http=allow_insecure_http,
        )
        self.issuer = (
            _normalize_base_url(
                issuer,
                label="issuer",
                allow_insecure_http=allow_insecure_http,
            )
            if issuer is not None
            else self.base_url
        )
        self.audience = audience
        self.expected_resource = (
            expected_resource.strip() if expected_resource and expected_resource.strip() else None
        )
        self._internal_api_key = internal_api_key
        self._algorithms = tuple(algorithms)
        self._clock = clock
        self._discovery_ttl_seconds = discovery_ttl_seconds
        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(timeout=timeout, transport=transport)
        self.jwks_cache = jwks_cache or SyncJwksCache(
            jwks_uri or f"{self.base_url}/.well-known/jwks.json",
            http_client=self._client,
            timeout=timeout,
            allow_insecure_http=allow_insecure_http,
            unknown_kid_cooldown_seconds=unknown_kid_cooldown_seconds,
            clock=clock,
        )
        self._discovery: DiscoveryDocument | None = None
        self._discovery_expires_at: float = 0.0
        self._discovery_lock = threading.Lock()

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

    def _resolve_endpoint(self, override: str | None, default_path: str, label: str) -> str:
        if override is None:
            return f"{self.base_url}{default_path}"
        return validate_http_url(
            override,
            label=label,
            allow_insecure_http=self._allow_insecure_http,
        )

    def get_discovery(self, *, force_refresh: bool = False) -> DiscoveryDocument:
        """Fetch and cache `/.well-known/openid-configuration` with TTL & single-flight lock."""
        now = self._clock()
        if not force_refresh and self._discovery is not None and now < self._discovery_expires_at:
            return self._discovery

        with self._discovery_lock:
            now = self._clock()
            if (
                not force_refresh
                and self._discovery is not None
                and now < self._discovery_expires_at
            ):
                return self._discovery
            response = request_bounded_sync(
                self._client,
                "GET",
                f"{self.base_url}/.well-known/oauth-authorization-server",
                max_bytes=MAX_RESPONSE_BYTES,
                headers={"Accept": "application/json"},
            )
            if response.status_code == 404:
                response = request_bounded_sync(
                    self._client,
                    "GET",
                    f"{self.base_url}/.well-known/openid-configuration",
                    max_bytes=MAX_RESPONSE_BYTES,
                    headers={"Accept": "application/json"},
                )
            if response.status_code != 200:
                raise _parse_api_error(response)
            doc = DiscoveryDocument.model_validate_json(response.content)
            if doc.issuer.rstrip("/") != self.issuer:
                raise IdwickError("OIDC discovery issuer mismatch")
            self._discovery = doc
            self._discovery_expires_at = self._clock() + self._discovery_ttl_seconds
            return doc

    def verify_access_token(
        self,
        token: str,
        *,
        audience: str | Sequence[str] | None = None,
        expected_resource: str | None = None,
        leeway_seconds: int = 0,
    ) -> AccessTokenClaims:
        """Verify an idwick JWT `access_token` against the cached JWKS."""
        resolved_resource = (
            expected_resource if expected_resource is not None else self.expected_resource
        )
        resolved_aud = audience if audience is not None else self.audience
        if not resolved_aud and not resolved_resource:
            raise IdwickConfigError(
                "audience or expected_resource must be configured on IdwickClient or passed to "
                "verify_access_token()"
            )
        return verify_access_token_sync(
            token,
            issuer=self.issuer,
            audience=resolved_aud,
            expected_resource=resolved_resource,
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
        authorized_party: str | None = None,
        max_age_seconds: int | None = None,
        required_acr_values: Sequence[str] | None = None,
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
            authorized_party=authorized_party,
            max_age_seconds=max_age_seconds,
            required_acr_values=required_acr_values,
            algorithms=self._algorithms,
            leeway_seconds=leeway_seconds,
        )

    def get_ui_config(self) -> UiConfigResponse:
        """Fetch public UI branding & runtime configuration from `GET /api/v1/ui/config`."""
        response = request_bounded_sync(
            self._client,
            "GET",
            f"{self.base_url}/api/v1/ui/config",
            max_bytes=MAX_RESPONSE_BYTES,
            headers={"Accept": "application/json"},
        )
        if response.status_code != 200:
            raise _parse_api_error(response)
        return UiConfigResponse.model_validate_json(response.content)

    def get_auth_providers(self) -> ProvidersListResponse:
        """Fetch enabled auth providers & Passkey support from `GET /api/v1/auth/providers`."""
        response = request_bounded_sync(
            self._client,
            "GET",
            f"{self.base_url}/api/v1/auth/providers",
            max_bytes=MAX_RESPONSE_BYTES,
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
        req = InternalTelegramMiniAppRequest(bot_id=bot_id, init_data=init_data, invite_code=None)
        response = self._post_internal(
            "/internal/auth/telegram-miniapp",
            req.model_dump(mode="json"),
        )
        return InternalTelegramMiniAppResponse.model_validate_json(response.content)

    def push_authorization_request(
        self,
        *,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        scope: str = "openid profile email",
        state: str | None = None,
        nonce: str | None = None,
        prompt: str | None = None,
        acr_values: str | Sequence[str] | None = None,
        max_age: int | None = None,
        resource: str | None = None,
        client_secret: str | None = None,
        client_auth_method: str = "client_secret_basic",
        par_endpoint: str | None = None,
    ) -> ParResponse:
        """Push an OAuth 2.1 authorization request via RFC 9126 `POST /oauth/par`."""
        form, headers = _build_par_request(
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            scope=scope,
            state=state,
            nonce=nonce,
            prompt=prompt,
            acr_values=acr_values,
            max_age=max_age,
            resource=resource,
            client_secret=client_secret,
            client_auth_method=client_auth_method,
        )
        endpoint = self._resolve_endpoint(par_endpoint, "/oauth/par", "par_endpoint")
        response = request_bounded_sync(
            self._client,
            "POST",
            endpoint,
            max_bytes=MAX_RESPONSE_BYTES,
            headers=headers,
            data=form,
        )
        if response.status_code not in (200, 201):
            raise _parse_oauth_error(
                response,
                fallback_code="par_failed",
                title="OAuth2 Pushed Authorization Request failed",
            )
        return ParResponse.model_validate_json(response.content)

    def build_authorize_url_with_request_uri(
        self,
        client_id: str,
        request_uri: str,
        *,
        authorization_endpoint: str | None = None,
    ) -> str:
        """Build an RFC 9126 authorization URL from a pushed `request_uri`."""
        endpoint = authorization_endpoint or f"{self.issuer}/oauth/authorize"
        return build_authorize_url_with_request_uri(
            endpoint,
            client_id,
            request_uri,
            allow_insecure_http=self._allow_insecure_http,
        )

    def exchange_code(
        self,
        *,
        code: str,
        redirect_uri: str,
        client_id: str,
        code_verifier: str,
        client_secret: str | None = None,
        resource: str | None = None,
        token_endpoint: str | None = None,
    ) -> TokenResponse:
        """Exchange an OAuth2 authorization code + PKCE verifier at `POST /oauth/token`."""
        if not code.strip() or not redirect_uri.strip() or not client_id.strip():
            raise IdwickConfigError("code, redirect_uri, and client_id are required")
        if not code_verifier.strip():
            raise IdwickConfigError("code_verifier is required")
        form: dict[str, str] = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": client_id,
            "code_verifier": code_verifier,
        }
        if client_secret:
            form["client_secret"] = client_secret
        if resource is not None and resource.strip():
            form["resource"] = resource.strip()
        endpoint = self._resolve_endpoint(token_endpoint, "/oauth/token", "token_endpoint")
        response = request_bounded_sync(
            self._client,
            "POST",
            endpoint,
            max_bytes=MAX_RESPONSE_BYTES,
            headers={"Accept": "application/json"},
            data=form,
        )
        if response.status_code != 200:
            raise _parse_oauth_error(
                response,
                fallback_code="token_exchange_failed",
                title="OAuth2 token exchange failed",
            )
        return TokenResponse.model_validate_json(response.content)

    def refresh_token(
        self,
        refresh_token: str,
        *,
        client_id: str,
        client_secret: str | None = None,
        scope: str | None = None,
        resource: str | None = None,
        token_endpoint: str | None = None,
    ) -> TokenResponse:
        """Refresh tokens using a rotating `refresh_token` at `POST /oauth/token`."""
        if not refresh_token.strip() or not client_id.strip():
            raise IdwickConfigError("refresh_token and client_id are required")
        form: dict[str, str] = {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": client_id,
        }
        if client_secret:
            form["client_secret"] = client_secret
        if scope:
            form["scope"] = scope
        if resource is not None and resource.strip():
            form["resource"] = resource.strip()
        endpoint = self._resolve_endpoint(token_endpoint, "/oauth/token", "token_endpoint")
        response = request_bounded_sync(
            self._client,
            "POST",
            endpoint,
            max_bytes=MAX_RESPONSE_BYTES,
            headers={"Accept": "application/json"},
            data=form,
        )
        if response.status_code != 200:
            raise _parse_oauth_error(
                response,
                fallback_code="token_refresh_failed",
                title="OAuth2 refresh token request failed",
            )
        return TokenResponse.model_validate_json(response.content)

    def revoke_token(
        self,
        token: str,
        *,
        client_id: str,
        client_secret: str | None = None,
        token_type_hint: str | None = None,
        revocation_endpoint: str | None = None,
    ) -> None:
        """Revoke an access or refresh token via RFC 7009 `POST /oauth/revoke`."""
        if not token.strip() or not client_id.strip():
            raise IdwickConfigError("token and client_id are required for revoke_token()")
        form: dict[str, str] = {"token": token, "client_id": client_id}
        if token_type_hint:
            form["token_type_hint"] = token_type_hint
        if client_secret:
            form["client_secret"] = client_secret
        endpoint = self._resolve_endpoint(
            revocation_endpoint, "/oauth/revoke", "revocation_endpoint"
        )
        response = request_bounded_sync(
            self._client,
            "POST",
            endpoint,
            max_bytes=MAX_RESPONSE_BYTES,
            headers={"Accept": "application/json"},
            data=form,
        )
        if response.status_code != 200:
            raise _parse_oauth_error(
                response,
                fallback_code="token_revocation_failed",
                title="OAuth2 token revocation failed",
            )

    def get_userinfo(
        self,
        access_token: str,
        *,
        userinfo_endpoint: str | None = None,
    ) -> UserInfoResponse:
        """Call `GET /oauth/userinfo` using a Bearer access token."""
        if not access_token.strip():
            raise IdwickConfigError("access_token must not be empty")
        endpoint = self._resolve_endpoint(userinfo_endpoint, "/oauth/userinfo", "userinfo_endpoint")
        response = request_bounded_sync(
            self._client,
            "GET",
            endpoint,
            max_bytes=MAX_RESPONSE_BYTES,
            headers={
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/json",
            },
        )
        if response.status_code != 200:
            raise _parse_oauth_error(
                response,
                fallback_code="userinfo_failed",
                title="OIDC UserInfo request failed",
            )
        return UserInfoResponse.model_validate_json(response.content)

    def client_credentials_token(
        self,
        *,
        client_id: str,
        client_secret: str,
        scope: str | None = None,
        resource: str | None = None,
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
        if resource is not None and resource.strip():
            form["resource"] = resource.strip()
        endpoint = self._resolve_endpoint(token_endpoint, "/oauth/token", "token_endpoint")
        response = request_bounded_sync(
            self._client,
            "POST",
            endpoint,
            max_bytes=MAX_RESPONSE_BYTES,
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
        endpoint = self._resolve_endpoint(
            introspection_endpoint, "/oauth/introspect", "introspection_endpoint"
        )
        response = request_bounded_sync(
            self._client,
            "POST",
            endpoint,
            max_bytes=MAX_RESPONSE_BYTES,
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
        endpoint = self._resolve_endpoint(
            device_authorization_endpoint,
            "/oauth/device_authorization",
            "device_authorization_endpoint",
        )
        response = request_bounded_sync(
            self._client,
            "POST",
            endpoint,
            max_bytes=MAX_RESPONSE_BYTES,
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
        endpoint = self._resolve_endpoint(token_endpoint, "/oauth/token", "token_endpoint")
        response = request_bounded_sync(
            self._client,
            "POST",
            endpoint,
            max_bytes=MAX_RESPONSE_BYTES,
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

    def _post_internal(self, path: str, body: dict[str, object]) -> BoundedResponse:
        if not self._internal_api_key:
            raise IdwickConfigError("internal_api_key is required to call /internal/* endpoints")
        response = request_bounded_sync(
            self._client,
            "POST",
            f"{self.base_url}{path}",
            max_bytes=MAX_RESPONSE_BYTES,
            headers={
                "Authorization": f"Bearer {self._internal_api_key}",
                "Accept": "application/json",
            },
            json_body=body,
        )
        if response.status_code != 200:
            raise _parse_api_error(response)
        return response


class AsyncIdwickClient:
    """Thin async client for idwick OIDC Discovery, JWKS/JWT verification, and `/internal/*`."""

    def __init__(
        self,
        base_url: str | None = None,
        *,
        issuer: str | None = None,
        jwks_uri: str | None = None,
        audience: str | Sequence[str] | None = None,
        expected_resource: str | None = None,
        internal_api_key: str | None = None,
        algorithms: Sequence[str] = DEFAULT_ALLOWED_ALGORITHMS,
        timeout: httpx.Timeout = DEFAULT_HTTP_TIMEOUT,
        transport: httpx.AsyncBaseTransport | None = None,
        http_client: httpx.AsyncClient | None = None,
        jwks_cache: AsyncJwksCache | None = None,
        allow_insecure_http: bool = False,
        discovery_ttl_seconds: float = DEFAULT_DISCOVERY_TTL_SECONDS,
        unknown_kid_cooldown_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._allow_insecure_http = allow_insecure_http
        raw_base = base_url if base_url is not None else issuer
        if raw_base is None:
            raise IdwickConfigError("Either base_url or issuer is required for AsyncIdwickClient")
        self.base_url = _normalize_base_url(
            raw_base,
            label="base_url",
            allow_insecure_http=allow_insecure_http,
        )
        self.issuer = (
            _normalize_base_url(
                issuer,
                label="issuer",
                allow_insecure_http=allow_insecure_http,
            )
            if issuer is not None
            else self.base_url
        )
        self.audience = audience
        self.expected_resource = (
            expected_resource.strip() if expected_resource and expected_resource.strip() else None
        )
        self._internal_api_key = internal_api_key
        self._algorithms = tuple(algorithms)
        self._clock = clock
        self._discovery_ttl_seconds = discovery_ttl_seconds
        self._owns_client = http_client is None
        self._client = http_client or httpx.AsyncClient(timeout=timeout, transport=transport)
        self.jwks_cache = jwks_cache or AsyncJwksCache(
            jwks_uri or f"{self.base_url}/.well-known/jwks.json",
            http_client=self._client,
            timeout=timeout,
            allow_insecure_http=allow_insecure_http,
            unknown_kid_cooldown_seconds=unknown_kid_cooldown_seconds,
            clock=clock,
        )
        self._discovery: DiscoveryDocument | None = None
        self._discovery_expires_at: float = 0.0
        self._discovery_lock = asyncio.Lock()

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

    def _resolve_endpoint(self, override: str | None, default_path: str, label: str) -> str:
        if override is None:
            return f"{self.base_url}{default_path}"
        return validate_http_url(
            override,
            label=label,
            allow_insecure_http=self._allow_insecure_http,
        )

    async def get_discovery(self, *, force_refresh: bool = False) -> DiscoveryDocument:
        """Fetch and cache `/.well-known/openid-configuration` with TTL & single-flight lock."""
        now = self._clock()
        if not force_refresh and self._discovery is not None and now < self._discovery_expires_at:
            return self._discovery

        async with self._discovery_lock:
            now = self._clock()
            if (
                not force_refresh
                and self._discovery is not None
                and now < self._discovery_expires_at
            ):
                return self._discovery
            response = await request_bounded_async(
                self._client,
                "GET",
                f"{self.base_url}/.well-known/oauth-authorization-server",
                max_bytes=MAX_RESPONSE_BYTES,
                headers={"Accept": "application/json"},
            )
            if response.status_code == 404:
                response = await request_bounded_async(
                    self._client,
                    "GET",
                    f"{self.base_url}/.well-known/openid-configuration",
                    max_bytes=MAX_RESPONSE_BYTES,
                    headers={"Accept": "application/json"},
                )
            if response.status_code != 200:
                raise _parse_api_error(response)
            doc = DiscoveryDocument.model_validate_json(response.content)
            if doc.issuer.rstrip("/") != self.issuer:
                raise IdwickError("OIDC discovery issuer mismatch")
            self._discovery = doc
            self._discovery_expires_at = self._clock() + self._discovery_ttl_seconds
            return doc

    async def verify_access_token(
        self,
        token: str,
        *,
        audience: str | Sequence[str] | None = None,
        expected_resource: str | None = None,
        leeway_seconds: int = 0,
    ) -> AccessTokenClaims:
        """Verify an idwick JWT `access_token` against the cached JWKS."""
        resolved_resource = (
            expected_resource if expected_resource is not None else self.expected_resource
        )
        resolved_aud = audience if audience is not None else self.audience
        if not resolved_aud and not resolved_resource:
            raise IdwickConfigError(
                "audience or expected_resource must be set on AsyncIdwickClient or passed to "
                "verify_access_token()"
            )
        return await verify_access_token_async(
            token,
            issuer=self.issuer,
            audience=resolved_aud,
            expected_resource=resolved_resource,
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
        authorized_party: str | None = None,
        max_age_seconds: int | None = None,
        required_acr_values: Sequence[str] | None = None,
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
            authorized_party=authorized_party,
            max_age_seconds=max_age_seconds,
            required_acr_values=required_acr_values,
            algorithms=self._algorithms,
            leeway_seconds=leeway_seconds,
        )

    async def get_ui_config(self) -> UiConfigResponse:
        """Fetch public UI branding & runtime configuration from `GET /api/v1/ui/config`."""
        response = await request_bounded_async(
            self._client,
            "GET",
            f"{self.base_url}/api/v1/ui/config",
            max_bytes=MAX_RESPONSE_BYTES,
            headers={"Accept": "application/json"},
        )
        if response.status_code != 200:
            raise _parse_api_error(response)
        return UiConfigResponse.model_validate_json(response.content)

    async def get_auth_providers(self) -> ProvidersListResponse:
        """Fetch enabled auth providers & Passkey support from `GET /api/v1/auth/providers`."""
        response = await request_bounded_async(
            self._client,
            "GET",
            f"{self.base_url}/api/v1/auth/providers",
            max_bytes=MAX_RESPONSE_BYTES,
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
        req = InternalTelegramMiniAppRequest(bot_id=bot_id, init_data=init_data, invite_code=None)
        response = await self._post_internal(
            "/internal/auth/telegram-miniapp",
            req.model_dump(mode="json"),
        )
        return InternalTelegramMiniAppResponse.model_validate_json(response.content)

    async def push_authorization_request(
        self,
        *,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        scope: str = "openid profile email",
        state: str | None = None,
        nonce: str | None = None,
        prompt: str | None = None,
        acr_values: str | Sequence[str] | None = None,
        max_age: int | None = None,
        resource: str | None = None,
        client_secret: str | None = None,
        client_auth_method: str = "client_secret_basic",
        par_endpoint: str | None = None,
    ) -> ParResponse:
        """Push an OAuth 2.1 authorization request via RFC 9126 `POST /oauth/par`."""
        form, headers = _build_par_request(
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            scope=scope,
            state=state,
            nonce=nonce,
            prompt=prompt,
            acr_values=acr_values,
            max_age=max_age,
            resource=resource,
            client_secret=client_secret,
            client_auth_method=client_auth_method,
        )
        endpoint = self._resolve_endpoint(par_endpoint, "/oauth/par", "par_endpoint")
        response = await request_bounded_async(
            self._client,
            "POST",
            endpoint,
            max_bytes=MAX_RESPONSE_BYTES,
            headers=headers,
            data=form,
        )
        if response.status_code not in (200, 201):
            raise _parse_oauth_error(
                response,
                fallback_code="par_failed",
                title="OAuth2 Pushed Authorization Request failed",
            )
        return ParResponse.model_validate_json(response.content)

    def build_authorize_url_with_request_uri(
        self,
        client_id: str,
        request_uri: str,
        *,
        authorization_endpoint: str | None = None,
    ) -> str:
        """Build an RFC 9126 authorization URL from a pushed `request_uri`."""
        endpoint = authorization_endpoint or f"{self.issuer}/oauth/authorize"
        return build_authorize_url_with_request_uri(
            endpoint,
            client_id,
            request_uri,
            allow_insecure_http=self._allow_insecure_http,
        )

    async def exchange_code(
        self,
        *,
        code: str,
        redirect_uri: str,
        client_id: str,
        code_verifier: str,
        client_secret: str | None = None,
        resource: str | None = None,
        token_endpoint: str | None = None,
    ) -> TokenResponse:
        """Exchange an OAuth2 authorization code + PKCE verifier at `POST /oauth/token`."""
        if not code.strip() or not redirect_uri.strip() or not client_id.strip():
            raise IdwickConfigError("code, redirect_uri, and client_id are required")
        if not code_verifier.strip():
            raise IdwickConfigError("code_verifier is required")
        form: dict[str, str] = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": client_id,
            "code_verifier": code_verifier,
        }
        if client_secret:
            form["client_secret"] = client_secret
        if resource is not None and resource.strip():
            form["resource"] = resource.strip()
        endpoint = self._resolve_endpoint(token_endpoint, "/oauth/token", "token_endpoint")
        response = await request_bounded_async(
            self._client,
            "POST",
            endpoint,
            max_bytes=MAX_RESPONSE_BYTES,
            headers={"Accept": "application/json"},
            data=form,
        )
        if response.status_code != 200:
            raise _parse_oauth_error(
                response,
                fallback_code="token_exchange_failed",
                title="OAuth2 token exchange failed",
            )
        return TokenResponse.model_validate_json(response.content)

    async def refresh_token(
        self,
        refresh_token: str,
        *,
        client_id: str,
        client_secret: str | None = None,
        scope: str | None = None,
        resource: str | None = None,
        token_endpoint: str | None = None,
    ) -> TokenResponse:
        """Refresh tokens using a rotating `refresh_token` at `POST /oauth/token`."""
        if not refresh_token.strip() or not client_id.strip():
            raise IdwickConfigError("refresh_token and client_id are required")
        form: dict[str, str] = {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": client_id,
        }
        if client_secret:
            form["client_secret"] = client_secret
        if scope:
            form["scope"] = scope
        if resource is not None and resource.strip():
            form["resource"] = resource.strip()
        endpoint = self._resolve_endpoint(token_endpoint, "/oauth/token", "token_endpoint")
        response = await request_bounded_async(
            self._client,
            "POST",
            endpoint,
            max_bytes=MAX_RESPONSE_BYTES,
            headers={"Accept": "application/json"},
            data=form,
        )
        if response.status_code != 200:
            raise _parse_oauth_error(
                response,
                fallback_code="token_refresh_failed",
                title="OAuth2 refresh token request failed",
            )
        return TokenResponse.model_validate_json(response.content)

    async def revoke_token(
        self,
        token: str,
        *,
        client_id: str,
        client_secret: str | None = None,
        token_type_hint: str | None = None,
        revocation_endpoint: str | None = None,
    ) -> None:
        """Revoke an access or refresh token via RFC 7009 `POST /oauth/revoke`."""
        if not token.strip() or not client_id.strip():
            raise IdwickConfigError("token and client_id are required for revoke_token()")
        form: dict[str, str] = {"token": token, "client_id": client_id}
        if token_type_hint:
            form["token_type_hint"] = token_type_hint
        if client_secret:
            form["client_secret"] = client_secret
        endpoint = self._resolve_endpoint(
            revocation_endpoint, "/oauth/revoke", "revocation_endpoint"
        )
        response = await request_bounded_async(
            self._client,
            "POST",
            endpoint,
            max_bytes=MAX_RESPONSE_BYTES,
            headers={"Accept": "application/json"},
            data=form,
        )
        if response.status_code != 200:
            raise _parse_oauth_error(
                response,
                fallback_code="token_revocation_failed",
                title="OAuth2 token revocation failed",
            )

    async def get_userinfo(
        self,
        access_token: str,
        *,
        userinfo_endpoint: str | None = None,
    ) -> UserInfoResponse:
        """Call `GET /oauth/userinfo` using a Bearer access token."""
        if not access_token.strip():
            raise IdwickConfigError("access_token must not be empty")
        endpoint = self._resolve_endpoint(userinfo_endpoint, "/oauth/userinfo", "userinfo_endpoint")
        response = await request_bounded_async(
            self._client,
            "GET",
            endpoint,
            max_bytes=MAX_RESPONSE_BYTES,
            headers={
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/json",
            },
        )
        if response.status_code != 200:
            raise _parse_oauth_error(
                response,
                fallback_code="userinfo_failed",
                title="OIDC UserInfo request failed",
            )
        return UserInfoResponse.model_validate_json(response.content)

    async def client_credentials_token(
        self,
        *,
        client_id: str,
        client_secret: str,
        scope: str | None = None,
        resource: str | None = None,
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
        if resource is not None and resource.strip():
            form["resource"] = resource.strip()
        endpoint = self._resolve_endpoint(token_endpoint, "/oauth/token", "token_endpoint")
        response = await request_bounded_async(
            self._client,
            "POST",
            endpoint,
            max_bytes=MAX_RESPONSE_BYTES,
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
        endpoint = self._resolve_endpoint(
            introspection_endpoint, "/oauth/introspect", "introspection_endpoint"
        )
        response = await request_bounded_async(
            self._client,
            "POST",
            endpoint,
            max_bytes=MAX_RESPONSE_BYTES,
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
        endpoint = self._resolve_endpoint(
            device_authorization_endpoint,
            "/oauth/device_authorization",
            "device_authorization_endpoint",
        )
        response = await request_bounded_async(
            self._client,
            "POST",
            endpoint,
            max_bytes=MAX_RESPONSE_BYTES,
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
        endpoint = self._resolve_endpoint(token_endpoint, "/oauth/token", "token_endpoint")
        response = await request_bounded_async(
            self._client,
            "POST",
            endpoint,
            max_bytes=MAX_RESPONSE_BYTES,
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

    async def _post_internal(self, path: str, body: dict[str, object]) -> BoundedResponse:
        if not self._internal_api_key:
            raise IdwickConfigError("internal_api_key is required to call /internal/* endpoints")
        response = await request_bounded_async(
            self._client,
            "POST",
            f"{self.base_url}{path}",
            max_bytes=MAX_RESPONSE_BYTES,
            headers={
                "Authorization": f"Bearer {self._internal_api_key}",
                "Accept": "application/json",
            },
            json_body=body,
        )
        if response.status_code != 200:
            raise _parse_api_error(response)
        return response
