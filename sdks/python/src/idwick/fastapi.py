"""Ergonomic FastAPI dependencies for idwick JWT authentication (`idwick[fastapi]`)."""

from collections.abc import Callable, Coroutine, Sequence
from typing import Annotated, Any

import httpx

try:
    from fastapi import Depends, HTTPException, status
    from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
except ImportError as exc:  # pragma: no cover - triggered only without [fastapi] extra
    raise ImportError(
        "FastAPI integration requires the optional extra: install `idwick[fastapi]`."
    ) from exc

from idwick.client import AsyncIdwickClient
from idwick.errors import IdwickConfigError, IdwickTokenError
from idwick.jwks import DEFAULT_HTTP_TIMEOUT
from idwick.jwt import DEFAULT_ALLOWED_ALGORITHMS
from idwick.models import IdwickUser

_BEARER_SCHEME = HTTPBearer(auto_error=False)


class IdwickAuth:
    """FastAPI auth helper exposing `require_user()`, `require_admin()`, and `require_scopes()`.

    Note on `require_admin()`:
    `require_admin()` enforces `user.role == "admin"` from the verified JWT claims.
    By default, idwick emits `role` in `id_token` and `/oauth/userinfo`; to include `role`
    inside `access_token` JWTs, configure a `ClaimsEnricher` on your idwick server.
    """

    def __init__(
        self,
        *,
        issuer: str,
        audience: str | Sequence[str],
        jwks_uri: str | None = None,
        algorithms: Sequence[str] = DEFAULT_ALLOWED_ALGORITHMS,
        leeway_seconds: int = 0,
        timeout: httpx.Timeout = DEFAULT_HTTP_TIMEOUT,
        transport: httpx.AsyncBaseTransport | None = None,
        client: AsyncIdwickClient | None = None,
    ) -> None:
        self._owns_client = client is None
        self.client = client or AsyncIdwickClient(
            base_url=issuer,
            issuer=issuer,
            jwks_uri=jwks_uri,
            audience=audience,
            algorithms=algorithms,
            timeout=timeout,
            transport=transport,
        )
        self._audience = audience
        self._leeway_seconds = leeway_seconds
        self._user_dep = self._build_user_dependency()

    async def aclose(self) -> None:
        """Close the owned `AsyncIdwickClient` (call during FastAPI lifespan shutdown)."""
        if self._owns_client:
            await self.client.aclose()

    def _build_user_dependency(self) -> Callable[..., Coroutine[Any, Any, IdwickUser]]:
        async def _dependency(
            credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_BEARER_SCHEME)],
        ) -> IdwickUser:
            if (
                credentials is None
                or credentials.scheme.lower() != "bearer"
                or not credentials.credentials
            ):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Missing Bearer access token",
                    headers={"WWW-Authenticate": "Bearer"},
                )

            try:
                claims = await self.client.verify_access_token(
                    credentials.credentials,
                    audience=self._audience,
                    leeway_seconds=self._leeway_seconds,
                )
            except IdwickTokenError as exc:
                if exc.code == "jwks_fetch_failed":
                    raise HTTPException(
                        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                        detail="Identity provider JWKS temporarily unavailable",
                    ) from exc
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid or expired access token",
                    headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
                ) from exc

            return IdwickUser.from_access_claims(claims)

        return _dependency

    def require_user(self) -> Callable[..., Coroutine[Any, Any, IdwickUser]]:
        """Return a FastAPI dependency that validates a Bearer JWT and returns `IdwickUser`."""
        return self._user_dep

    def require_admin(self) -> Callable[..., Coroutine[Any, Any, IdwickUser]]:
        """Return a FastAPI dependency requiring an authenticated user with `role == "admin"`."""
        user_dep = self._user_dep

        async def _dependency(user: Annotated[IdwickUser, Depends(user_dep)]) -> IdwickUser:
            if not user.is_admin:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Administrator role required",
                )
            return user

        return _dependency

    def require_scopes(self, *scopes: str) -> Callable[..., Coroutine[Any, Any, IdwickUser]]:
        """Return a FastAPI dependency requiring all specified OAuth2 scopes."""
        required = frozenset(s for s in scopes if s)
        if not required:
            raise IdwickConfigError("require_scopes() requires at least one non-empty scope")
        user_dep = self._user_dep

        async def _dependency(user: Annotated[IdwickUser, Depends(user_dep)]) -> IdwickUser:
            if not required.issubset(user.scopes):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Insufficient token scopes",
                )
            return user

        return _dependency
