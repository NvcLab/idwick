"""In-memory sync and async JWKS caches with ETag, Cache-Control, and unknown-kid throttling."""

from __future__ import annotations

import asyncio
import re
import threading
import time
from collections.abc import Callable
from typing import Any

import httpx

from idwick.errors import IdwickConfigError, IdwickTokenError

DEFAULT_HTTP_TIMEOUT = httpx.Timeout(10.0, connect=3.0)
_MAX_AGE_RE = re.compile(r"(?:^|,)\s*max-age=(\d+)", re.IGNORECASE)


def _parse_max_age_seconds(cache_control: str | None) -> float | None:
    if not cache_control:
        return None
    match = _MAX_AGE_RE.search(cache_control)
    if not match:
        return None
    return float(int(match.group(1)))


def _validate_jwks_uri(jwks_uri: str) -> str:
    if not jwks_uri or not jwks_uri.lower().startswith(("http://", "https://")):
        raise IdwickConfigError("jwks_uri must be a valid http(s) URL")
    return jwks_uri


def _extract_keys(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, dict):
        raise IdwickTokenError("jwks_fetch_failed", "JWKS response must be a JSON object")
    keys = payload.get("keys")
    if not isinstance(keys, list) or not all(isinstance(k, dict) for k in keys):
        raise IdwickTokenError("jwks_fetch_failed", "JWKS response is missing a valid keys array")
    return list(keys)


class _JwksState:
    """Shared cache metadata and TTL/throttling helpers for sync and async JWKS caches."""

    def __init__(
        self,
        *,
        jwks_uri: str,
        default_ttl_seconds: float = 300.0,
        min_ttl_seconds: float = 10.0,
        max_ttl_seconds: float = 3600.0,
        unknown_kid_cooldown_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.jwks_uri = _validate_jwks_uri(jwks_uri)
        self.default_ttl_seconds = default_ttl_seconds
        self.min_ttl_seconds = min_ttl_seconds
        self.max_ttl_seconds = max_ttl_seconds
        self.unknown_kid_cooldown_seconds = unknown_kid_cooldown_seconds
        self.clock = clock

        self.keys: list[dict[str, Any]] | None = None
        self.etag: str | None = None
        self.expires_at: float = 0.0
        self.last_unknown_kid_refresh: float = float("-inf")

    def has_key_id(self, kid: str) -> bool:
        if not self.keys:
            return False
        return any(k.get("kid") == kid for k in self.keys)

    def clear(self) -> None:
        self.keys = None
        self.etag = None
        self.expires_at = 0.0
        self.last_unknown_kid_refresh = float("-inf")

    def is_fresh(self) -> bool:
        return self.keys is not None and self.clock() < self.expires_at

    def is_unknown_kid_throttled(self) -> bool:
        if self.keys is None:
            return False
        return (self.clock() - self.last_unknown_kid_refresh) < self.unknown_kid_cooldown_seconds

    def compute_ttl(self, cache_control: str | None) -> float:
        parsed = _parse_max_age_seconds(cache_control)
        raw = parsed if parsed is not None else self.default_ttl_seconds
        return min(self.max_ttl_seconds, max(self.min_ttl_seconds, raw))

    def build_headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.etag and self.keys is not None:
            headers["If-None-Match"] = self.etag
        return headers

    def apply_response(self, response: httpx.Response) -> list[dict[str, Any]]:
        ttl = self.compute_ttl(response.headers.get("cache-control"))
        response_etag = response.headers.get("etag")

        if response.status_code == 304 and self.keys is not None:
            if response_etag:
                self.etag = response_etag
            self.expires_at = self.clock() + ttl
            return list(self.keys)

        if response.status_code != 200:
            raise IdwickTokenError(
                "jwks_fetch_failed",
                f"JWKS endpoint returned HTTP {response.status_code}",
            )

        try:
            payload = response.json()
        except ValueError as exc:
            raise IdwickTokenError(
                "jwks_fetch_failed",
                "JWKS endpoint returned invalid JSON",
            ) from exc

        keys = _extract_keys(payload)
        self.keys = keys
        self.etag = response_etag
        self.expires_at = self.clock() + ttl
        return list(keys)


class SyncJwksCache:
    """Thread-safe sync JWKS cache with `ETag`, `Cache-Control`, and unknown-`kid` throttling."""

    def __init__(
        self,
        jwks_uri: str,
        *,
        http_client: httpx.Client | None = None,
        timeout: httpx.Timeout = DEFAULT_HTTP_TIMEOUT,
        default_ttl_seconds: float = 300.0,
        min_ttl_seconds: float = 10.0,
        max_ttl_seconds: float = 3600.0,
        unknown_kid_cooldown_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._state = _JwksState(
            jwks_uri=jwks_uri,
            default_ttl_seconds=default_ttl_seconds,
            min_ttl_seconds=min_ttl_seconds,
            max_ttl_seconds=max_ttl_seconds,
            unknown_kid_cooldown_seconds=unknown_kid_cooldown_seconds,
            clock=clock,
        )
        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(timeout=timeout)
        self._state_lock = threading.Lock()
        self._refresh_lock = threading.Lock()

    @property
    def jwks_uri(self) -> str:
        return self._state.jwks_uri

    def has_key_id(self, kid: str) -> bool:
        with self._state_lock:
            return self._state.has_key_id(kid)

    def clear(self) -> None:
        with self._state_lock:
            self._state.clear()

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def get_keys(
        self,
        *,
        force_refresh: bool = False,
        reason: str = "expired",
    ) -> list[dict[str, Any]]:
        with self._state_lock:
            if not force_refresh and self._state.is_fresh() and self._state.keys is not None:
                return list(self._state.keys)

            if (
                force_refresh
                and reason == "unknown_kid"
                and self._state.is_unknown_kid_throttled()
                and self._state.keys is not None
            ):
                return list(self._state.keys)

        with self._refresh_lock:
            with self._state_lock:
                if not force_refresh and self._state.is_fresh() and self._state.keys is not None:
                    return list(self._state.keys)

                if (
                    force_refresh
                    and reason == "unknown_kid"
                    and self._state.is_unknown_kid_throttled()
                    and self._state.keys is not None
                ):
                    return list(self._state.keys)

                if force_refresh and reason == "unknown_kid":
                    self._state.last_unknown_kid_refresh = self._state.clock()

                headers = self._state.build_headers()

            try:
                response = self._client.get(self._state.jwks_uri, headers=headers)
            except httpx.HTTPError as exc:
                raise IdwickTokenError(
                    "jwks_fetch_failed",
                    "Failed to fetch JWKS endpoint",
                ) from exc

            with self._state_lock:
                return self._state.apply_response(response)


class AsyncJwksCache:
    """Asyncio-safe JWKS cache with `ETag`, `Cache-Control`, and unknown-`kid` throttling."""

    def __init__(
        self,
        jwks_uri: str,
        *,
        http_client: httpx.AsyncClient | None = None,
        timeout: httpx.Timeout = DEFAULT_HTTP_TIMEOUT,
        default_ttl_seconds: float = 300.0,
        min_ttl_seconds: float = 10.0,
        max_ttl_seconds: float = 3600.0,
        unknown_kid_cooldown_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._state = _JwksState(
            jwks_uri=jwks_uri,
            default_ttl_seconds=default_ttl_seconds,
            min_ttl_seconds=min_ttl_seconds,
            max_ttl_seconds=max_ttl_seconds,
            unknown_kid_cooldown_seconds=unknown_kid_cooldown_seconds,
            clock=clock,
        )
        self._owns_client = http_client is None
        self._client = http_client or httpx.AsyncClient(timeout=timeout)
        self._lock = asyncio.Lock()

    @property
    def jwks_uri(self) -> str:
        return self._state.jwks_uri

    def has_key_id(self, kid: str) -> bool:
        return self._state.has_key_id(kid)

    def clear(self) -> None:
        self._state.clear()

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def get_keys(
        self,
        *,
        force_refresh: bool = False,
        reason: str = "expired",
    ) -> list[dict[str, Any]]:
        if not force_refresh and self._state.is_fresh() and self._state.keys is not None:
            return list(self._state.keys)

        async with self._lock:
            if not force_refresh and self._state.is_fresh() and self._state.keys is not None:
                return list(self._state.keys)

            if (
                force_refresh
                and reason == "unknown_kid"
                and self._state.is_unknown_kid_throttled()
                and self._state.keys is not None
            ):
                return list(self._state.keys)

            if force_refresh and reason == "unknown_kid":
                self._state.last_unknown_kid_refresh = self._state.clock()

            headers = self._state.build_headers()
            try:
                response = await self._client.get(self._state.jwks_uri, headers=headers)
            except httpx.HTTPError as exc:
                raise IdwickTokenError(
                    "jwks_fetch_failed",
                    "Failed to fetch JWKS endpoint",
                ) from exc

            return self._state.apply_response(response)
