"""In-memory sync and async JWKS caches with ETag, Cache-Control, and unknown-kid throttling."""

from __future__ import annotations

import asyncio
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from types import TracebackType
from typing import Any

import httpx
import jwt
from jwt import PyJWK

from idwick._http import (
    MAX_RESPONSE_BYTES,
    BoundedResponse,
    ResponseTooLargeError,
    request_bounded_async,
    request_bounded_sync,
    validate_http_url,
)
from idwick.errors import IdwickTokenError

DEFAULT_HTTP_TIMEOUT = httpx.Timeout(10.0, connect=3.0)
_MAX_AGE_RE = re.compile(r"(?:^|,)\s*max-age=(\d+)", re.IGNORECASE)


def _parse_max_age_seconds(cache_control: str | None) -> float | None:
    if not cache_control:
        return None
    match = _MAX_AGE_RE.search(cache_control)
    if not match:
        return None
    return float(int(match.group(1)))


def _validate_jwks_uri(jwks_uri: str, *, allow_insecure_http: bool = False) -> str:
    return validate_http_url(
        jwks_uri,
        label="jwks_uri",
        allow_insecure_http=allow_insecure_http,
    )


def _extract_keys(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, dict):
        raise IdwickTokenError("jwks_fetch_failed", "JWKS response must be a JSON object")
    keys = payload.get("keys")
    if not isinstance(keys, list) or not all(isinstance(k, dict) for k in keys):
        raise IdwickTokenError("jwks_fetch_failed", "JWKS response is missing a valid keys array")
    return list(keys)


@dataclass(frozen=True, slots=True)
class _ParsedKey:
    """Pre-parsed signing JWK entry with original `alg` metadata."""

    alg: object
    pyjwk: PyJWK | None
    parse_error: Exception | None = None


@dataclass(frozen=True, slots=True)
class _ParsedKeySet:
    """Immutable pre-parsed JWKS snapshot for O(1) per-request JWT verification."""

    raw_keys: tuple[dict[str, Any], ...]
    by_kid: dict[str, _ParsedKey]
    single_key: _ParsedKey | None
    key_ids: frozenset[str]


def _build_parsed_key_set(keys: list[dict[str, Any]]) -> _ParsedKeySet:
    key_ids: set[str] = set()
    by_kid: dict[str, _ParsedKey] = {}
    single_key: _ParsedKey | None = None
    sig_count = 0

    for entry in keys:
        if entry.get("use") not in (None, "sig"):
            continue
        kid = entry.get("kid")
        if isinstance(kid, str) and kid:
            key_ids.add(kid)

        try:
            parsed = _ParsedKey(alg=entry.get("alg"), pyjwk=PyJWK.from_dict(entry))
        except (jwt.PyJWKError, jwt.InvalidKeyError, ValueError) as exc:
            parsed = _ParsedKey(alg=entry.get("alg"), pyjwk=None, parse_error=exc)

        sig_count += 1
        single_key = parsed if sig_count == 1 else None

        if isinstance(kid, str) and kid and kid not in by_kid:
            by_kid[kid] = parsed

    return _ParsedKeySet(
        raw_keys=tuple(keys),
        by_kid=by_kid,
        single_key=single_key,
        key_ids=frozenset(key_ids),
    )


class _JwksState:
    """Shared cache metadata and TTL/throttling helpers for sync and async JWKS caches."""

    def __init__(
        self,
        *,
        jwks_uri: str,
        allow_insecure_http: bool = False,
        default_ttl_seconds: float = 300.0,
        min_ttl_seconds: float = 10.0,
        max_ttl_seconds: float = 3600.0,
        unknown_kid_cooldown_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.jwks_uri = _validate_jwks_uri(jwks_uri, allow_insecure_http=allow_insecure_http)
        self.default_ttl_seconds = default_ttl_seconds
        self.min_ttl_seconds = min_ttl_seconds
        self.max_ttl_seconds = max_ttl_seconds
        self.unknown_kid_cooldown_seconds = unknown_kid_cooldown_seconds
        self.clock = clock

        self.keys: list[dict[str, Any]] | None = None
        self.parsed_key_set: _ParsedKeySet | None = None
        self.etag: str | None = None
        self.expires_at: float = 0.0
        self.last_unknown_kid_refresh: float = float("-inf")

    def has_key_id(self, kid: str) -> bool:
        if self.parsed_key_set is None:
            return False
        return kid in self.parsed_key_set.key_ids

    def clear(self) -> None:
        self.keys = None
        self.parsed_key_set = None
        self.etag = None
        self.expires_at = 0.0
        self.last_unknown_kid_refresh = float("-inf")

    def is_fresh(self) -> bool:
        return self.parsed_key_set is not None and self.clock() < self.expires_at

    def is_unknown_kid_throttled(self) -> bool:
        if self.parsed_key_set is None:
            return False
        return (self.clock() - self.last_unknown_kid_refresh) < self.unknown_kid_cooldown_seconds

    def compute_ttl(self, cache_control: str | None) -> float:
        parsed = _parse_max_age_seconds(cache_control)
        raw = parsed if parsed is not None else self.default_ttl_seconds
        return min(self.max_ttl_seconds, max(self.min_ttl_seconds, raw))

    def build_headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.etag and self.parsed_key_set is not None:
            headers["If-None-Match"] = self.etag
        return headers

    def apply_response(self, response: BoundedResponse) -> _ParsedKeySet:
        ttl = self.compute_ttl(response.headers.get("cache-control"))
        response_etag = response.headers.get("etag")

        if response.status_code == 304 and self.parsed_key_set is not None:
            if response_etag:
                self.etag = response_etag
            self.expires_at = self.clock() + ttl
            return self.parsed_key_set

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
        parsed_key_set = _build_parsed_key_set(keys)
        self.keys = keys
        self.parsed_key_set = parsed_key_set
        self.etag = response_etag
        self.expires_at = self.clock() + ttl
        return parsed_key_set


class SyncJwksCache:
    """Thread-safe sync JWKS cache with `ETag`, `Cache-Control`, and unknown-`kid` throttling."""

    def __init__(
        self,
        jwks_uri: str,
        *,
        http_client: httpx.Client | None = None,
        timeout: httpx.Timeout = DEFAULT_HTTP_TIMEOUT,
        allow_insecure_http: bool = False,
        default_ttl_seconds: float = 300.0,
        min_ttl_seconds: float = 10.0,
        max_ttl_seconds: float = 3600.0,
        unknown_kid_cooldown_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._state = _JwksState(
            jwks_uri=jwks_uri,
            allow_insecure_http=allow_insecure_http,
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

    def __enter__(self) -> SyncJwksCache:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def get_parsed_key_set(
        self,
        *,
        force_refresh: bool = False,
        reason: str = "expired",
    ) -> _ParsedKeySet:
        with self._state_lock:
            if (
                not force_refresh
                and self._state.is_fresh()
                and self._state.parsed_key_set is not None
            ):
                return self._state.parsed_key_set

            if (
                force_refresh
                and reason == "unknown_kid"
                and self._state.is_unknown_kid_throttled()
                and self._state.parsed_key_set is not None
            ):
                return self._state.parsed_key_set

        with self._refresh_lock:
            with self._state_lock:
                if (
                    not force_refresh
                    and self._state.is_fresh()
                    and self._state.parsed_key_set is not None
                ):
                    return self._state.parsed_key_set

                if (
                    force_refresh
                    and reason == "unknown_kid"
                    and self._state.is_unknown_kid_throttled()
                    and self._state.parsed_key_set is not None
                ):
                    return self._state.parsed_key_set

                if force_refresh and reason == "unknown_kid":
                    self._state.last_unknown_kid_refresh = self._state.clock()

                headers = self._state.build_headers()

            try:
                response = request_bounded_sync(
                    self._client,
                    "GET",
                    self._state.jwks_uri,
                    max_bytes=MAX_RESPONSE_BYTES,
                    headers=headers,
                )
            except ResponseTooLargeError as exc:
                raise IdwickTokenError("jwks_fetch_failed", str(exc)) from exc
            except httpx.HTTPError as exc:
                raise IdwickTokenError(
                    "jwks_fetch_failed",
                    "Failed to fetch JWKS endpoint",
                ) from exc

            with self._state_lock:
                return self._state.apply_response(response)

    def get_keys(
        self,
        *,
        force_refresh: bool = False,
        reason: str = "expired",
    ) -> list[dict[str, Any]]:
        return list(self.get_parsed_key_set(force_refresh=force_refresh, reason=reason).raw_keys)


class AsyncJwksCache:
    """Asyncio-safe JWKS cache with `ETag`, `Cache-Control`, and unknown-`kid` throttling."""

    def __init__(
        self,
        jwks_uri: str,
        *,
        http_client: httpx.AsyncClient | None = None,
        timeout: httpx.Timeout = DEFAULT_HTTP_TIMEOUT,
        allow_insecure_http: bool = False,
        default_ttl_seconds: float = 300.0,
        min_ttl_seconds: float = 10.0,
        max_ttl_seconds: float = 3600.0,
        unknown_kid_cooldown_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._state = _JwksState(
            jwks_uri=jwks_uri,
            allow_insecure_http=allow_insecure_http,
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

    async def __aenter__(self) -> AsyncJwksCache:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def get_parsed_key_set(
        self,
        *,
        force_refresh: bool = False,
        reason: str = "expired",
    ) -> _ParsedKeySet:
        if not force_refresh and self._state.is_fresh() and self._state.parsed_key_set is not None:
            return self._state.parsed_key_set

        if (
            force_refresh
            and reason == "unknown_kid"
            and self._state.is_unknown_kid_throttled()
            and self._state.parsed_key_set is not None
        ):
            return self._state.parsed_key_set

        async with self._lock:
            if (
                not force_refresh
                and self._state.is_fresh()
                and self._state.parsed_key_set is not None
            ):
                return self._state.parsed_key_set

            if (
                force_refresh
                and reason == "unknown_kid"
                and self._state.is_unknown_kid_throttled()
                and self._state.parsed_key_set is not None
            ):
                return self._state.parsed_key_set

            if force_refresh and reason == "unknown_kid":
                self._state.last_unknown_kid_refresh = self._state.clock()

            headers = self._state.build_headers()
            try:
                response = await request_bounded_async(
                    self._client,
                    "GET",
                    self._state.jwks_uri,
                    max_bytes=MAX_RESPONSE_BYTES,
                    headers=headers,
                )
            except ResponseTooLargeError as exc:
                raise IdwickTokenError("jwks_fetch_failed", str(exc)) from exc
            except httpx.HTTPError as exc:
                raise IdwickTokenError(
                    "jwks_fetch_failed",
                    "Failed to fetch JWKS endpoint",
                ) from exc

            return self._state.apply_response(response)

    async def get_keys(
        self,
        *,
        force_refresh: bool = False,
        reason: str = "expired",
    ) -> list[dict[str, Any]]:
        key_set = await self.get_parsed_key_set(force_refresh=force_refresh, reason=reason)
        return list(key_set.raw_keys)
