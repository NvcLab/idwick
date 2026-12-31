"""RFC 9728 MCP Resource Server metadata, WWW-Authenticate, PAT, and scope helpers."""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from idwick._http import validate_http_url
from idwick.errors import IdwickConfigError, InsufficientScopeError
from idwick.models import (
    AccessTokenClaims,
    IdwickUser,
    IntrospectResponse,
    PersonalAccessTokenInfo,
    ProtectedResourceMetadata,
)

PAT_TOKEN_PREFIX = "idw_pat_"  # noqa: S105

ScopeSource = (
    str
    | Iterable[str]
    | AccessTokenClaims
    | IntrospectResponse
    | PersonalAccessTokenInfo
    | IdwickUser
    | None
)


def _sanitize_header_param(value: str, label: str) -> str:
    if "\r" in value or "\n" in value:
        raise IdwickConfigError(f"{label} must not contain CR or LF characters")
    return value.replace("\\", "\\\\").replace('"', '\\"')


def build_protected_resource_metadata(
    *,
    resource: str,
    authorization_servers: Sequence[str],
    scopes_supported: Sequence[str] | None = None,
    bearer_methods_supported: Sequence[str] | None = None,
    jwks_uri: str | None = None,
    resource_name: str | None = None,
    resource_documentation: str | None = None,
    allow_insecure_http: bool = False,
) -> ProtectedResourceMetadata:
    """Build an RFC 9728 Protected Resource Metadata document for
    `GET /.well-known/oauth-protected-resource`.
    """
    normalized_resource = validate_http_url(
        resource,
        label="resource",
        allow_insecure_http=allow_insecure_http,
    ).rstrip("/")
    if not authorization_servers:
        raise IdwickConfigError("authorization_servers must contain at least one issuer URL")
    normalized_servers = [
        validate_http_url(
            server,
            label=f"authorization_servers[{idx}]",
            allow_insecure_http=allow_insecure_http,
        ).rstrip("/")
        for idx, server in enumerate(authorization_servers)
    ]
    bearer_methods = list(bearer_methods_supported) if bearer_methods_supported else ["header"]
    validated_jwks_uri = (
        validate_http_url(
            jwks_uri,
            label="jwks_uri",
            allow_insecure_http=allow_insecure_http,
        )
        if jwks_uri is not None
        else None
    )
    validated_docs = (
        validate_http_url(
            resource_documentation,
            label="resource_documentation",
            allow_insecure_http=allow_insecure_http,
        )
        if resource_documentation is not None
        else None
    )
    cleaned_name = resource_name.strip() if resource_name and resource_name.strip() else None
    return ProtectedResourceMetadata(
        resource=normalized_resource,
        authorization_servers=normalized_servers,
        bearer_methods_supported=bearer_methods,
        scopes_supported=list(scopes_supported) if scopes_supported else None,
        jwks_uri=validated_jwks_uri,
        resource_name=cleaned_name,
        resource_documentation=validated_docs,
    )


def build_www_authenticate_header(
    *,
    resource_metadata_url: str | None = None,
    scope: str | Sequence[str] | None = None,
    realm: str | None = None,
    error: str | None = None,
    error_description: str | None = None,
) -> str:
    """Build an RFC 6750 / RFC 9728 `WWW-Authenticate` header value."""
    parts: list[str] = []
    if realm and realm.strip():
        parts.append(f'realm="{_sanitize_header_param(realm.strip(), "realm")}"')
    if resource_metadata_url and resource_metadata_url.strip():
        escaped_meta = _sanitize_header_param(
            resource_metadata_url.strip(), "resource_metadata_url"
        )
        parts.append(f'resource_metadata="{escaped_meta}"')
    if error and error.strip():
        parts.append(f'error="{_sanitize_header_param(error.strip(), "error")}"')
    if error_description and error_description.strip():
        escaped_desc = _sanitize_header_param(error_description.strip(), "error_description")
        parts.append(f'error_description="{escaped_desc}"')
    if scope is not None:
        scope_str = (
            scope.strip()
            if isinstance(scope, str)
            else " ".join(s.strip() for s in scope if s.strip())
        )
        if scope_str:
            parts.append(f'scope="{_sanitize_header_param(scope_str, "scope")}"')
    return f"Bearer {', '.join(parts)}" if parts else "Bearer"


def parse_scopes(source: ScopeSource) -> tuple[str, ...]:
    """Parse a space-delimited scope string, collection, or token model into unique scopes."""
    if source is None:
        return ()
    if isinstance(source, str):
        return tuple(dict.fromkeys(s for s in source.split() if s))
    if isinstance(source, PersonalAccessTokenInfo):
        return tuple(dict.fromkeys(s.strip() for s in source.scopes if s.strip()))
    if isinstance(source, IdwickUser):
        return tuple(dict.fromkeys(s.strip() for s in source.scopes if s.strip()))
    if isinstance(source, (AccessTokenClaims, IntrospectResponse)):
        return parse_scopes(source.scope)
    return tuple(dict.fromkeys(s.strip() for s in source if isinstance(s, str) and s.strip()))


def is_personal_access_token_introspection(response: IntrospectResponse) -> bool:
    """Return `True` when an RFC 7662 introspection response represents an active idwick PAT."""
    return (
        response.active is True
        and response.token_type == "personal_access_token"  # noqa: S105
        and bool(response.sub)
    )


def parse_personal_access_token_introspection(
    response: IntrospectResponse,
) -> PersonalAccessTokenInfo | None:
    """Parse an active `personal_access_token` introspection response into a typed model."""
    if not is_personal_access_token_introspection(response) or not response.sub:
        return None
    return PersonalAccessTokenInfo(
        active=True,
        token_type="personal_access_token",  # noqa: S106
        sub=response.sub,
        username=response.username,
        email=response.email,
        scope=response.scope,
        scopes=parse_scopes(response.scope),
        exp=response.exp,
        iat=response.iat,
        nbf=response.nbf,
        jti=response.jti,
        iss=response.iss,
    )


def require_scopes(granted: ScopeSource, required: str | Sequence[str]) -> None:
    """Assert that `granted` contains all scopes in `required`.

    Raises `InsufficientScopeError` with `required_scopes`, `granted_scopes`, and `missing_scopes`
    when any required scope is absent.
    """
    required_tuple = parse_scopes(required)
    if not required_tuple:
        return
    granted_tuple = parse_scopes(granted)
    granted_set = frozenset(granted_tuple)
    missing = tuple(scope for scope in required_tuple if scope not in granted_set)
    if missing:
        raise InsufficientScopeError(
            required_scopes=required_tuple,
            granted_scopes=granted_tuple,
            missing_scopes=missing,
        )
