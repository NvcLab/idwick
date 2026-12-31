"""High-level OIDC Authorization Code + PKCE (and optional PAR) AuthFlow helpers."""

from __future__ import annotations

import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from urllib.parse import parse_qs, urlsplit

import httpx

from idwick.client import (
    AsyncIdwickClient,
    IdwickClient,
    build_authorization_url,
    build_authorize_url_with_request_uri,
    generate_pkce_pair,
)
from idwick.errors import IdwickApiError, IdwickConfigError, IdwickTokenError
from idwick.models import AccessTokenClaims, IdTokenClaims, TokenResponse


@dataclass(frozen=True, slots=True)
class StartLoginResult:
    """Ephemeral login parameters produced by `start_login()`."""

    authorization_url: str
    state: str
    nonce: str
    code_verifier: str
    resource: str | None = None
    request_uri: str | None = None
    expires_in: int | None = None

    def __repr__(self) -> str:
        return (
            f"StartLoginResult(authorization_url={self.authorization_url!r}, "
            f"state={self.state!r}, nonce={self.nonce!r}, code_verifier='[REDACTED]', "
            f"resource={self.resource!r}, request_uri={self.request_uri!r})"
        )


@dataclass(frozen=True, slots=True)
class AuthFlowResult:
    """Result returned by `handle_callback()` after token exchange and verification."""

    tokens: TokenResponse
    id_token_claims: IdTokenClaims | None = None
    access_token_claims: AccessTokenClaims | None = None


def _parse_callback_params(
    *,
    callback_url: str | None,
    code: str | None,
    state: str | None,
    error: str | None,
    error_description: str | None,
    expected_state: str,
) -> str:
    if callback_url is not None:
        parsed = urlsplit(callback_url)
        query = parse_qs(parsed.query, keep_blank_values=False)
        code = code or (query.get("code", [None])[0])
        state = state or (query.get("state", [None])[0])
        error = error or (query.get("error", [None])[0])
        error_description = error_description or (query.get("error_description", [None])[0])

    if error:
        raise IdwickApiError(
            status=400,
            code=error,
            title="OAuth2 authorization callback returned an error",
            detail=error_description or error,
        )
    if not expected_state or not state or not secrets.compare_digest(state, expected_state):
        raise IdwickTokenError(
            "malformed_token",
            "OAuth2 callback state mismatch (possible CSRF or stale login flow)",
        )
    if not code:
        raise IdwickTokenError("malformed_token", "OAuth2 callback is missing authorization code")
    return code


class SyncAuthFlow:
    """Synchronous high-level OIDC Authorization Code + PKCE (`S256`) flow helper."""

    def __init__(
        self,
        *,
        issuer: str,
        client_id: str,
        redirect_uri: str,
        client_secret: str | None = None,
        scope: str = "openid profile email",
        resource: str | None = None,
        use_par: bool = False,
        par_client_auth_method: str = "client_secret_basic",
        base_url: str | None = None,
        client: IdwickClient | None = None,
        transport: httpx.BaseTransport | None = None,
        allow_insecure_http: bool = False,
    ) -> None:
        if not client_id.strip():
            raise IdwickConfigError("client_id is required for SyncAuthFlow")
        if not redirect_uri.strip():
            raise IdwickConfigError("redirect_uri is required for SyncAuthFlow")
        self.client_id = client_id.strip()
        self.redirect_uri = redirect_uri.strip()
        self._client_secret = client_secret
        self._default_scope = scope
        self._default_resource = resource.strip() if resource and resource.strip() else None
        self._default_use_par = use_par
        self._par_client_auth_method = par_client_auth_method
        self._allow_insecure_http = allow_insecure_http
        self._owns_client = client is None
        self.client = client or IdwickClient(
            base_url=base_url or issuer,
            issuer=issuer,
            audience=self.client_id,
            transport=transport,
            allow_insecure_http=allow_insecure_http,
        )

    def close(self) -> None:
        if self._owns_client:
            self.client.close()

    def start_login(
        self,
        *,
        scope: str | None = None,
        prompt: str | None = None,
        acr_values: str | Sequence[str] | None = None,
        max_age: int | None = None,
        resource: str | None = None,
        use_par: bool | None = None,
    ) -> StartLoginResult:
        """Start an OIDC login flow (generates PKCE `S256`, `state`, `nonce`, optional PAR)."""
        discovery = self.client.get_discovery()
        pkce = generate_pkce_pair()
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        eff_scope = scope if scope is not None else self._default_scope
        eff_resource = resource.strip() if resource and resource.strip() else self._default_resource
        eff_par = self._default_use_par if use_par is None else use_par

        if eff_par:
            par_endpoint = (
                discovery.pushed_authorization_request_endpoint
                or f"{self.client.base_url}/oauth/par"
            )
            par = self.client.push_authorization_request(
                client_id=self.client_id,
                redirect_uri=self.redirect_uri,
                code_challenge=pkce.code_challenge,
                scope=eff_scope,
                state=state,
                nonce=nonce,
                prompt=prompt,
                acr_values=acr_values,
                max_age=max_age,
                resource=eff_resource,
                client_secret=self._client_secret,
                client_auth_method=self._par_client_auth_method,
                par_endpoint=par_endpoint,
            )
            auth_url = build_authorize_url_with_request_uri(
                discovery.authorization_endpoint,
                self.client_id,
                par.request_uri,
                allow_insecure_http=self._allow_insecure_http,
            )
            return StartLoginResult(
                authorization_url=auth_url,
                state=state,
                nonce=nonce,
                code_verifier=pkce.code_verifier,
                resource=eff_resource,
                request_uri=par.request_uri,
                expires_in=par.expires_in,
            )

        auth_url = build_authorization_url(
            authorization_endpoint=discovery.authorization_endpoint,
            client_id=self.client_id,
            redirect_uri=self.redirect_uri,
            state=state,
            code_challenge=pkce.code_challenge,
            scope=eff_scope,
            nonce=nonce,
            prompt=prompt,
            acr_values=acr_values,
            max_age=max_age,
            resource=eff_resource,
            allow_insecure_http=self._allow_insecure_http,
        )
        return StartLoginResult(
            authorization_url=auth_url,
            state=state,
            nonce=nonce,
            code_verifier=pkce.code_verifier,
            resource=eff_resource,
        )

    def handle_callback(
        self,
        *,
        expected_state: str,
        code_verifier: str,
        callback_url: str | None = None,
        code: str | None = None,
        state: str | None = None,
        error: str | None = None,
        error_description: str | None = None,
        expected_nonce: str | None = None,
        resource: str | None = None,
        verify_id_token: bool = True,
        verify_access_token: bool = False,
        max_age_seconds: int | None = None,
        required_acr_values: Sequence[str] | None = None,
        leeway_seconds: int = 0,
    ) -> AuthFlowResult:
        """Validate callback `state`, exchange `code`, and verify returned tokens."""
        resolved_code = _parse_callback_params(
            callback_url=callback_url,
            code=code,
            state=state,
            error=error,
            error_description=error_description,
            expected_state=expected_state,
        )
        discovery = self.client.get_discovery()
        eff_resource = resource.strip() if resource and resource.strip() else self._default_resource
        tokens = self.client.exchange_code(
            code=resolved_code,
            redirect_uri=self.redirect_uri,
            client_id=self.client_id,
            code_verifier=code_verifier,
            client_secret=self._client_secret,
            resource=eff_resource,
            token_endpoint=discovery.token_endpoint,
        )
        id_claims: IdTokenClaims | None = None
        if tokens.id_token and verify_id_token:
            id_claims = self.client.verify_id_token(
                tokens.id_token,
                audience=self.client_id,
                nonce=expected_nonce,
                authorized_party=self.client_id,
                max_age_seconds=max_age_seconds,
                required_acr_values=required_acr_values,
                leeway_seconds=leeway_seconds,
            )
        access_claims: AccessTokenClaims | None = None
        if verify_access_token:
            access_claims = self.client.verify_access_token(
                tokens.access_token,
                audience=eff_resource or self.client_id,
                expected_resource=eff_resource,
                leeway_seconds=leeway_seconds,
            )
        return AuthFlowResult(
            tokens=tokens,
            id_token_claims=id_claims,
            access_token_claims=access_claims,
        )


class AsyncAuthFlow:
    """Asynchronous high-level OIDC Authorization Code + PKCE (`S256`) flow helper."""

    def __init__(
        self,
        *,
        issuer: str,
        client_id: str,
        redirect_uri: str,
        client_secret: str | None = None,
        scope: str = "openid profile email",
        resource: str | None = None,
        use_par: bool = False,
        par_client_auth_method: str = "client_secret_basic",
        base_url: str | None = None,
        client: AsyncIdwickClient | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        allow_insecure_http: bool = False,
    ) -> None:
        if not client_id.strip():
            raise IdwickConfigError("client_id is required for AsyncAuthFlow")
        if not redirect_uri.strip():
            raise IdwickConfigError("redirect_uri is required for AsyncAuthFlow")
        self.client_id = client_id.strip()
        self.redirect_uri = redirect_uri.strip()
        self._client_secret = client_secret
        self._default_scope = scope
        self._default_resource = resource.strip() if resource and resource.strip() else None
        self._default_use_par = use_par
        self._par_client_auth_method = par_client_auth_method
        self._allow_insecure_http = allow_insecure_http
        self._owns_client = client is None
        self.client = client or AsyncIdwickClient(
            base_url=base_url or issuer,
            issuer=issuer,
            audience=self.client_id,
            transport=transport,
            allow_insecure_http=allow_insecure_http,
        )

    async def aclose(self) -> None:
        if self._owns_client:
            await self.client.aclose()

    async def start_login(
        self,
        *,
        scope: str | None = None,
        prompt: str | None = None,
        acr_values: str | Sequence[str] | None = None,
        max_age: int | None = None,
        resource: str | None = None,
        use_par: bool | None = None,
    ) -> StartLoginResult:
        """Start an OIDC login flow (generates PKCE `S256`, `state`, `nonce`, optional PAR)."""
        discovery = await self.client.get_discovery()
        pkce = generate_pkce_pair()
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        eff_scope = scope if scope is not None else self._default_scope
        eff_resource = resource.strip() if resource and resource.strip() else self._default_resource
        eff_par = self._default_use_par if use_par is None else use_par

        if eff_par:
            par_endpoint = (
                discovery.pushed_authorization_request_endpoint
                or f"{self.client.base_url}/oauth/par"
            )
            par = await self.client.push_authorization_request(
                client_id=self.client_id,
                redirect_uri=self.redirect_uri,
                code_challenge=pkce.code_challenge,
                scope=eff_scope,
                state=state,
                nonce=nonce,
                prompt=prompt,
                acr_values=acr_values,
                max_age=max_age,
                resource=eff_resource,
                client_secret=self._client_secret,
                client_auth_method=self._par_client_auth_method,
                par_endpoint=par_endpoint,
            )
            auth_url = build_authorize_url_with_request_uri(
                discovery.authorization_endpoint,
                self.client_id,
                par.request_uri,
                allow_insecure_http=self._allow_insecure_http,
            )
            return StartLoginResult(
                authorization_url=auth_url,
                state=state,
                nonce=nonce,
                code_verifier=pkce.code_verifier,
                resource=eff_resource,
                request_uri=par.request_uri,
                expires_in=par.expires_in,
            )

        auth_url = build_authorization_url(
            authorization_endpoint=discovery.authorization_endpoint,
            client_id=self.client_id,
            redirect_uri=self.redirect_uri,
            state=state,
            code_challenge=pkce.code_challenge,
            scope=eff_scope,
            nonce=nonce,
            prompt=prompt,
            acr_values=acr_values,
            max_age=max_age,
            resource=eff_resource,
            allow_insecure_http=self._allow_insecure_http,
        )
        return StartLoginResult(
            authorization_url=auth_url,
            state=state,
            nonce=nonce,
            code_verifier=pkce.code_verifier,
            resource=eff_resource,
        )

    async def handle_callback(
        self,
        *,
        expected_state: str,
        code_verifier: str,
        callback_url: str | None = None,
        code: str | None = None,
        state: str | None = None,
        error: str | None = None,
        error_description: str | None = None,
        expected_nonce: str | None = None,
        resource: str | None = None,
        verify_id_token: bool = True,
        verify_access_token: bool = False,
        max_age_seconds: int | None = None,
        required_acr_values: Sequence[str] | None = None,
        leeway_seconds: int = 0,
    ) -> AuthFlowResult:
        """Validate callback `state`, exchange `code`, and verify returned tokens."""
        resolved_code = _parse_callback_params(
            callback_url=callback_url,
            code=code,
            state=state,
            error=error,
            error_description=error_description,
            expected_state=expected_state,
        )
        discovery = await self.client.get_discovery()
        eff_resource = resource.strip() if resource and resource.strip() else self._default_resource
        tokens = await self.client.exchange_code(
            code=resolved_code,
            redirect_uri=self.redirect_uri,
            client_id=self.client_id,
            code_verifier=code_verifier,
            client_secret=self._client_secret,
            resource=eff_resource,
            token_endpoint=discovery.token_endpoint,
        )
        id_claims: IdTokenClaims | None = None
        if tokens.id_token and verify_id_token:
            id_claims = await self.client.verify_id_token(
                tokens.id_token,
                audience=self.client_id,
                nonce=expected_nonce,
                authorized_party=self.client_id,
                max_age_seconds=max_age_seconds,
                required_acr_values=required_acr_values,
                leeway_seconds=leeway_seconds,
            )
        access_claims: AccessTokenClaims | None = None
        if verify_access_token:
            access_claims = await self.client.verify_access_token(
                tokens.access_token,
                audience=eff_resource or self.client_id,
                expected_resource=eff_resource,
                leeway_seconds=leeway_seconds,
            )
        return AuthFlowResult(
            tokens=tokens,
            id_token_claims=id_claims,
            access_token_claims=access_claims,
        )
