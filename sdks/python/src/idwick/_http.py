"""Internal HTTP safety helpers: URL validation and bounded 1 MiB response reading."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx

from idwick.errors import IdwickConfigError, IdwickError

MAX_RESPONSE_BYTES = 1024 * 1024


class ResponseTooLargeError(IdwickError):
    """Raised when an upstream HTTP response exceeds `MAX_RESPONSE_BYTES`."""

    def __init__(self, max_bytes: int = MAX_RESPONSE_BYTES) -> None:
        super().__init__(f"HTTP response exceeded maximum allowed size of {max_bytes} bytes")
        self.max_bytes = max_bytes


def is_loopback_host(hostname: str | None) -> bool:
    """Return `True` for `localhost`, IPv4 loopback (`127.0.0.0/8`), or IPv6 loopback (`::1`)."""
    if not hostname:
        return False
    lowered = hostname.lower()
    if lowered == "localhost":
        return True
    try:
        return ipaddress.ip_address(lowered).is_loopback
    except ValueError:
        return False


def validate_http_url(
    raw: str,
    *,
    label: str,
    allow_insecure_http: bool = False,
) -> str:
    """Validate URL syntax, `http`/`https` scheme, and HTTPS requirement for non-loopback hosts."""
    cleaned = raw.strip()
    if not cleaned:
        raise IdwickConfigError(f"{label} must be a valid http(s) URL")
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        raise IdwickConfigError(f"{label} must be a valid http(s) URL")
    if scheme == "http" and not allow_insecure_http and not is_loopback_host(parsed.hostname):
        raise IdwickConfigError(
            f"{label} must use https:// for non-loopback hosts "
            "(pass allow_insecure_http=True to override)"
        )
    return cleaned


@dataclass(frozen=True, slots=True)
class BoundedResponse:
    """Buffered HTTP response guaranteed to be at most `MAX_RESPONSE_BYTES` bytes."""

    status_code: int
    headers: httpx.Headers
    content: bytes

    def json(self) -> Any:
        return json.loads(self.content)


def _check_content_length(headers: httpx.Headers, max_bytes: int) -> None:
    raw = headers.get("content-length")
    if raw is None:
        return
    try:
        length = int(raw.strip())
    except ValueError:
        return
    if length > max_bytes:
        raise ResponseTooLargeError(max_bytes)


def request_bounded_sync(
    client: httpx.Client,
    method: str,
    url: str,
    *,
    max_bytes: int = MAX_RESPONSE_BYTES,
    headers: dict[str, str] | None = None,
    data: dict[str, str] | None = None,
    json_body: dict[str, object] | None = None,
) -> BoundedResponse:
    """Perform a sync HTTP request with redirects disabled and a hard response size cap."""
    with client.stream(
        method,
        url,
        headers=headers,
        data=data,
        json=json_body,
        follow_redirects=False,
    ) as response:
        _check_content_length(response.headers, max_bytes)
        buf = bytearray()
        for chunk in response.iter_bytes():
            if len(buf) + len(chunk) > max_bytes:
                raise ResponseTooLargeError(max_bytes)
            buf.extend(chunk)
        return BoundedResponse(
            status_code=response.status_code,
            headers=response.headers,
            content=bytes(buf),
        )


async def request_bounded_async(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    max_bytes: int = MAX_RESPONSE_BYTES,
    headers: dict[str, str] | None = None,
    data: dict[str, str] | None = None,
    json_body: dict[str, object] | None = None,
) -> BoundedResponse:
    """Perform an async HTTP request with redirects disabled and a hard response size cap."""
    async with client.stream(
        method,
        url,
        headers=headers,
        data=data,
        json=json_body,
        follow_redirects=False,
    ) as response:
        _check_content_length(response.headers, max_bytes)
        buf = bytearray()
        async for chunk in response.aiter_bytes():
            if len(buf) + len(chunk) > max_bytes:
                raise ResponseTooLargeError(max_bytes)
            buf.extend(chunk)
        return BoundedResponse(
            status_code=response.status_code,
            headers=response.headers,
            content=bytes(buf),
        )
