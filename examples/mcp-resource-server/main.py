"""Minimal MCP-compatible OAuth 2.1 Protected Resource Server backed by idwick.

Demonstrates:
- RFC 9728 Protected Resource Metadata (`GET /.well-known/oauth-protected-resource`)
- RFC 6750 / RFC 9728 `WWW-Authenticate: Bearer resource_metadata="...", scope="..."` on 401/403
- Strict RFC 8707 `expected_resource` (`aud`) enforcement on JWT access tokens
- Optional idwick Personal Access Token (`idw_pat_...`) introspection fallback
"""

from __future__ import annotations

import os
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI
from idwick import (
    IdwickUser,
    ProtectedResourceMetadata,
    build_protected_resource_metadata,
)
from idwick.fastapi import IdwickAuth

IDWICK_ISSUER = os.environ.get("IDWICK_ISSUER", "http://127.0.0.1:8080").rstrip("/")
MCP_RESOURCE_URL = os.environ.get("MCP_RESOURCE_URL", "http://127.0.0.1:8090").rstrip("/")
MCP_RESOURCE_METADATA_URL = f"{MCP_RESOURCE_URL}/.well-known/oauth-protected-resource"
IDWICK_INTERNAL_API_KEY = os.environ.get("IDWICK_INTERNAL_API_KEY") or None
IDWICK_CLIENT_ID = os.environ.get("IDWICK_CLIENT_ID") or None
IDWICK_CLIENT_SECRET = os.environ.get("IDWICK_CLIENT_SECRET") or None
ALLOW_PAT = bool(IDWICK_INTERNAL_API_KEY or (IDWICK_CLIENT_ID and IDWICK_CLIENT_SECRET))

auth = IdwickAuth(
    issuer=IDWICK_ISSUER,
    expected_resource=MCP_RESOURCE_URL,
    resource_metadata_url=MCP_RESOURCE_METADATA_URL,
    allow_pat_introspection=ALLOW_PAT,
    pat_client_id=IDWICK_CLIENT_ID,
    pat_client_secret=IDWICK_CLIENT_SECRET,
    internal_api_key=IDWICK_INTERNAL_API_KEY,
)

PROTECTED_RESOURCE_METADATA: ProtectedResourceMetadata = build_protected_resource_metadata(
    resource=MCP_RESOURCE_URL,
    authorization_servers=[IDWICK_ISSUER],
    scopes_supported=["mcp:read", "mcp:write"],
    resource_name="idwick Example MCP Resource Server",
)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    yield
    await auth.aclose()


app = FastAPI(
    title="idwick MCP Resource Server Example",
    version="0.9.0",
    lifespan=lifespan,
)

require_mcp_read = auth.require_scopes("mcp:read")
require_mcp_write = auth.require_scopes("mcp:write")


@app.get("/.well-known/oauth-protected-resource")
async def oauth_protected_resource() -> dict[str, object]:
    """RFC 9728 Protected Resource Metadata discovery endpoint."""
    return PROTECTED_RESOURCE_METADATA.model_dump(exclude_none=True)


@app.get("/mcp/tools")
async def list_tools(
    user: Annotated[IdwickUser, Depends(require_mcp_read)],
) -> dict[str, object]:
    """Protected MCP tool listing requiring `aud == MCP_RESOURCE_URL` and `mcp:read`."""
    return {
        "resource": MCP_RESOURCE_URL,
        "subject": user.sub,
        "scopes": sorted(user.scopes),
        "tools": [
            {"name": "whoami", "description": "Return verified caller identity and scopes"},
            {"name": "echo", "description": "Echo a message (requires mcp:write)"},
        ],
    }


@app.post("/mcp/echo")
async def echo_tool(
    payload: dict[str, object],
    user: Annotated[IdwickUser, Depends(require_mcp_write)],
) -> dict[str, object]:
    """Protected write tool requiring `aud == MCP_RESOURCE_URL` and `mcp:write`."""
    return {
        "subject": user.sub,
        "echo": payload,
    }
