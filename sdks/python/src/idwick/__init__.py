"""Thin OpenAPI-backed Python SDK for idwick."""

from idwick.client import MAX_INTERNAL_BATCH_SIZE, AsyncIdwickClient, IdwickClient
from idwick.errors import (
    IdwickApiError,
    IdwickConfigError,
    IdwickError,
    IdwickTokenError,
    TokenErrorCode,
)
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
    ApiProblem,
    DiscoveryDocument,
    IdTokenClaims,
    IdwickUser,
    InternalPublicUserDto,
    InternalTelegramMiniAppRequest,
    InternalTelegramMiniAppResponse,
    InternalUsersBatchRequest,
    InternalUsersBatchResponse,
    LinkedIdentityDto,
    ProfileResponse,
    UiConfigResponse,
)

__version__ = "0.3.0"

__all__ = [
    "DEFAULT_ALLOWED_ALGORITHMS",
    "DEFAULT_HTTP_TIMEOUT",
    "MAX_INTERNAL_BATCH_SIZE",
    "AccessTokenClaims",
    "ApiProblem",
    "AsyncIdwickClient",
    "AsyncJwksCache",
    "DiscoveryDocument",
    "IdTokenClaims",
    "IdwickApiError",
    "IdwickClient",
    "IdwickConfigError",
    "IdwickError",
    "IdwickTokenError",
    "IdwickUser",
    "InternalPublicUserDto",
    "InternalTelegramMiniAppRequest",
    "InternalTelegramMiniAppResponse",
    "InternalUsersBatchRequest",
    "InternalUsersBatchResponse",
    "LinkedIdentityDto",
    "ProfileResponse",
    "SyncJwksCache",
    "TokenErrorCode",
    "UiConfigResponse",
    "__version__",
    "verify_access_token_async",
    "verify_access_token_sync",
    "verify_id_token_async",
    "verify_id_token_sync",
]
