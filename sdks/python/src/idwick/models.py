"""OpenAPI-backed DTO re-exports and OIDC/JWT Pydantic v2 models."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from idwick._generated import (
    ApiProblem,
    DeletePasskeyResponse,
    InternalPublicUserDto,
    InternalTelegramMiniAppRequest,
    InternalTelegramMiniAppResponse,
    InternalUsersBatchRequest,
    InternalUsersBatchResponse,
    LinkedIdentityDto,
    PasskeyAuthResponse,
    PasskeyDto,
    PasskeyLoginFinishRequest,
    PasskeyLoginStartRequest,
    PasskeyLoginStartResponse,
    PasskeyRegisterFinishRequest,
    PasskeyRegisterStartRequest,
    PasskeyRegisterStartResponse,
    PasskeysListResponse,
    ProfileResponse,
    ProviderInfoDto,
    ProvidersListResponse,
    UiConfigResponse,
    UpdatePasskeyLabelRequest,
)

__all__ = [
    "AccessTokenClaims",
    "ActorClaim",
    "ApiProblem",
    "DeletePasskeyResponse",
    "DeviceAuthorizationResponse",
    "DiscoveryDocument",
    "IdTokenClaims",
    "IdwickUser",
    "InternalPublicUserDto",
    "InternalTelegramMiniAppRequest",
    "InternalTelegramMiniAppResponse",
    "InternalUsersBatchRequest",
    "InternalUsersBatchResponse",
    "IntrospectResponse",
    "LinkedIdentityDto",
    "ParResponse",
    "PasskeyAuthResponse",
    "PasskeyDto",
    "PasskeyLoginFinishRequest",
    "PasskeyLoginStartRequest",
    "PasskeyLoginStartResponse",
    "PasskeyRegisterFinishRequest",
    "PasskeyRegisterStartRequest",
    "PasskeyRegisterStartResponse",
    "PasskeysListResponse",
    "PersonalAccessTokenInfo",
    "PkcePair",
    "ProfileResponse",
    "ProtectedResourceMetadata",
    "ProviderInfoDto",
    "ProvidersListResponse",
    "TokenResponse",
    "UiConfigResponse",
    "UpdatePasskeyLabelRequest",
    "UserInfoResponse",
]


class DiscoveryDocument(BaseModel):
    """RFC 8414 / OpenID Connect Discovery 1.0 metadata document."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    userinfo_endpoint: str
    jwks_uri: str
    revocation_endpoint: str | None = None
    introspection_endpoint: str | None = None
    device_authorization_endpoint: str | None = None
    pushed_authorization_request_endpoint: str | None = None
    require_pushed_authorization_requests: bool = False
    end_session_endpoint: str | None = None
    response_types_supported: list[str] = Field(default_factory=list)
    subject_types_supported: list[str] = Field(default_factory=list)
    id_token_signing_alg_values_supported: list[str] = Field(default_factory=list)
    scopes_supported: list[str] = Field(default_factory=list)
    token_endpoint_auth_methods_supported: list[str] = Field(default_factory=list)
    revocation_endpoint_auth_methods_supported: list[str] = Field(default_factory=list)
    introspection_endpoint_auth_methods_supported: list[str] = Field(default_factory=list)
    grant_types_supported: list[str] = Field(default_factory=list)
    code_challenge_methods_supported: list[str] = Field(default_factory=list)
    acr_values_supported: list[str] = Field(default_factory=list)
    claims_supported: list[str] = Field(default_factory=list)
    backchannel_logout_supported: bool = False
    backchannel_logout_session_supported: bool = False


class PkcePair(BaseModel):
    """RFC 7636 PKCE (`S256`) code verifier and challenge pair."""

    model_config = ConfigDict(frozen=True)

    code_verifier: str
    code_challenge: str
    code_challenge_method: Literal["S256"] = "S256"

    def __repr__(self) -> str:
        return (
            f"PkcePair(code_verifier='[REDACTED]', "
            f"code_challenge={self.code_challenge!r}, "
            f"code_challenge_method={self.code_challenge_method!r})"
        )


class UserInfoResponse(BaseModel):
    """Standard OpenID Connect `GET /oauth/userinfo` response."""

    model_config = ConfigDict(frozen=True, extra="allow")

    sub: str
    email: str | None = None
    email_verified: bool | None = None
    name: str | None = None
    preferred_username: str | None = None
    picture: str | None = None
    locale: str | None = None
    zoneinfo: str | None = None
    role: str | None = None
    roles: tuple[str, ...] = ()
    act: ActorClaim | None = None


class TokenResponse(BaseModel):
    """Standardized OAuth2 / OIDC token endpoint response payload."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    access_token: str
    token_type: str
    expires_in: int
    refresh_token: str | None = None
    id_token: str | None = None
    scope: str | None = None


class ActorClaim(BaseModel):
    """RFC 8693 §4.1 actor claim identifying the acting administrator during impersonation."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    sub: str


class IntrospectResponse(BaseModel):
    """RFC 7662 §2.2 OAuth2 Token Introspection response."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    active: bool
    scope: str | None = None
    client_id: str | None = None
    token_type: str | None = None
    exp: int | None = None
    iat: int | None = None
    nbf: int | None = None
    sub: str | None = None
    username: str | None = None
    email: str | None = None
    aud: str | list[str] | None = None
    iss: str | None = None
    jti: str | None = None
    acr: str | None = None
    act: ActorClaim | None = None


class ParResponse(BaseModel):
    """RFC 9126 Pushed Authorization Request (`POST /oauth/par`) response."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    request_uri: str
    expires_in: int


class ProtectedResourceMetadata(BaseModel):
    """RFC 9728 OAuth 2.0 Protected Resource Metadata document."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    resource: str
    authorization_servers: list[str]
    bearer_methods_supported: list[str] = Field(default_factory=lambda: ["header"])
    scopes_supported: list[str] | None = None
    jwks_uri: str | None = None
    resource_name: str | None = None
    resource_documentation: str | None = None


class PersonalAccessTokenInfo(BaseModel):
    """Typed introspection result for an active idwick Personal Access Token."""

    model_config = ConfigDict(frozen=True)

    active: Literal[True] = True
    token_type: Literal["personal_access_token"] = "personal_access_token"  # noqa: S105
    sub: str
    username: str | None = None
    email: str | None = None
    scope: str | None = None
    scopes: tuple[str, ...] = ()
    exp: int | None = None
    iat: int | None = None
    nbf: int | None = None
    jti: str | None = None
    iss: str | None = None


class DeviceAuthorizationResponse(BaseModel):
    """RFC 8628 §3.2 OAuth2 Device Authorization response."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    device_code: str
    user_code: str
    verification_uri: str
    verification_uri_complete: str
    expires_in: int
    interval: int


class AccessTokenClaims(BaseModel):
    """Verified claims extracted from an idwick JWT `access_token`."""

    model_config = ConfigDict(frozen=True)

    iss: str
    sub: str
    aud: str | list[str]
    exp: int
    iat: int
    jti: str | None = None
    sid: str | None = None
    client_id: str | None = None
    acr: str | None = None
    amr: tuple[str, ...] = ()
    scope: str = ""
    token_use: str = "access"  # noqa: S105
    role: str | None = None
    roles: tuple[str, ...] = ()
    act: ActorClaim | None = None
    email: str | None = None
    email_verified: bool | None = None
    name: str | None = None
    preferred_username: str | None = None
    picture: str | None = None
    claims: dict[str, Any] = Field(default_factory=dict)

    @property
    def scopes(self) -> tuple[str, ...]:
        """Return space-delimited OAuth2 scopes as an immutable tuple."""
        return tuple(s for s in self.scope.split(" ") if s)


class IdTokenClaims(BaseModel):
    """Verified claims extracted from an idwick OIDC `id_token`."""

    model_config = ConfigDict(frozen=True)

    iss: str
    sub: str
    aud: str | list[str]
    exp: int
    iat: int
    sid: str | None = None
    azp: str | None = None
    client_id: str | None = None
    acr: str | None = None
    amr: tuple[str, ...] = ()
    auth_time: int | None = None
    nonce: str | None = None
    at_hash: str | None = None
    preferred_username: str | None = None
    name: str | None = None
    picture: str | None = None
    locale: str | None = None
    zoneinfo: str | None = None
    role: str | None = None
    roles: tuple[str, ...] = ()
    act: ActorClaim | None = None
    email: str | None = None
    email_verified: bool | None = None
    claims: dict[str, Any] = Field(default_factory=dict)


class IdwickUser(BaseModel):
    """Typed authenticated user principal returned by `IdwickAuth` FastAPI dependencies."""

    model_config = ConfigDict(frozen=True)

    sub: str
    iss: str
    aud: str | list[str]
    exp: int
    iat: int
    jti: str | None = None
    sid: str | None = None
    client_id: str | None = None
    acr: str | None = None
    amr: tuple[str, ...] = ()
    scopes: tuple[str, ...] = ()
    role: str | None = None
    roles: tuple[str, ...] = ()
    act: ActorClaim | None = None
    email: str | None = None
    email_verified: bool | None = None
    name: str | None = None
    preferred_username: str | None = None
    picture: str | None = None
    claims: dict[str, Any] = Field(default_factory=dict)

    def has_role(self, role: str) -> bool:
        """Return `True` when `role` matches `self.role` or appears in `self.roles`."""
        return self.role == role or role in self.roles

    @property
    def is_admin(self) -> bool:
        """Return `True` when the verified JWT carries `role == "admin"` or `"admin"` in `roles`."""
        return self.role == "admin" or "admin" in self.roles

    @classmethod
    def from_access_claims(cls, claims: AccessTokenClaims) -> IdwickUser:
        """Build an `IdwickUser` principal from verified `AccessTokenClaims`."""
        return cls.model_construct(
            sub=claims.sub,
            iss=claims.iss,
            aud=claims.aud,
            exp=claims.exp,
            iat=claims.iat,
            jti=claims.jti,
            sid=claims.sid,
            client_id=claims.client_id,
            acr=claims.acr,
            amr=claims.amr,
            scopes=claims.scopes,
            role=claims.role,
            roles=claims.roles,
            act=claims.act,
            email=claims.email,
            email_verified=claims.email_verified,
            name=claims.name,
            preferred_username=claims.preferred_username,
            picture=claims.picture,
            claims=dict(claims.claims),
        )
