"""Minimal FastAPI OIDC Authorization Code + PKCE (S256) client for idwick.

Security notes:
- Always uses PKCE S256, cryptographic `state`, and `nonce`.
- Verifies ID tokens against idwick's JWKS endpoint using EdDSA (Ed25519).
- In production, replace the in-memory `PENDING_AUTH` and `SESSIONS` dicts with
  signed cookies or Redis/Valkey, and serve strictly over HTTPS.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import html
import os
import secrets
import time
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from jwt import PyJWKClient

IDWICK_ISSUER = os.environ.get("IDWICK_ISSUER", "http://127.0.0.1:8080").rstrip("/")
CLIENT_ID = os.environ.get("IDWICK_CLIENT_ID", "idwick-dev-client")
CLIENT_SECRET = os.environ.get("IDWICK_CLIENT_SECRET") or None
REDIRECT_URI = os.environ.get("IDWICK_REDIRECT_URI", "http://127.0.0.1:8000/callback")
SCOPES = os.environ.get("IDWICK_SCOPES", "openid profile email")

app = FastAPI(title="idwick FastAPI OIDC Example")

# Demo-only in-memory stores (replace with Redis/Valkey in production).
PENDING_AUTH: dict[str, dict[str, Any]] = {}
PENDING_AUTH_TTL_SECS = 600
MAX_PENDING_AUTH = 1000
SESSIONS: dict[str, dict[str, Any]] = {}
_DISCOVERY_CACHE: dict[str, Any] | None = None
_JWKS_CLIENT: PyJWKClient | None = None


def _pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


async def _get_discovery() -> dict[str, Any]:
    global _DISCOVERY_CACHE
    if _DISCOVERY_CACHE is None:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(f"{IDWICK_ISSUER}/.well-known/openid-configuration")
            resp.raise_for_status()
            _DISCOVERY_CACHE = resp.json()
    return _DISCOVERY_CACHE


def _get_jwks_client(jwks_uri: str) -> PyJWKClient:
    global _JWKS_CLIENT
    if _JWKS_CLIENT is None:
        _JWKS_CLIENT = PyJWKClient(jwks_uri, cache_keys=True)
    return _JWKS_CLIENT


@app.get("/", response_class=HTMLResponse)
async def index(request: Request) -> str:
    session_id = request.cookies.get("demo_session")
    user = SESSIONS.get(session_id) if session_id else None
    if not user:
        return '<h1>idwick FastAPI OIDC Demo</h1><p><a href="/login">Sign in with idwick</a></p>'
    safe_sub = html.escape(str(user.get("sub", "")), quote=True)
    safe_email = html.escape(str(user.get("email", "n/a")), quote=True)
    return (
        "<h1>Signed in</h1>"
        f"<p><strong>sub:</strong> {safe_sub}</p>"
        f"<p><strong>email:</strong> {safe_email}</p>"
        '<form method="post" action="/logout"><button type="submit">Sign out</button></form>'
    )


@app.get("/login")
async def login() -> RedirectResponse:
    discovery = await _get_discovery()
    if discovery.get("issuer", "").rstrip("/") != IDWICK_ISSUER:
        raise HTTPException(status_code=502, detail="Discovery issuer mismatch")
    verifier, challenge = _pkce_pair()
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    now = time.monotonic()
    expired = [k for k, v in PENDING_AUTH.items() if now - v["created_at"] > PENDING_AUTH_TTL_SECS]
    for k in expired:
        PENDING_AUTH.pop(k, None)
    if len(PENDING_AUTH) >= MAX_PENDING_AUTH:
        PENDING_AUTH.pop(next(iter(PENDING_AUTH)), None)
    PENDING_AUTH[state] = {"verifier": verifier, "nonce": nonce, "created_at": now}

    params = urlencode(
        {
            "response_type": "code",
            "client_id": CLIENT_ID,
            "redirect_uri": REDIRECT_URI,
            "scope": SCOPES,
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    )
    response = RedirectResponse(url=f"{discovery['authorization_endpoint']}?{params}")
    response.set_cookie(
        key="demo_oidc_state",
        value=state,
        httponly=True,
        samesite="lax",
        secure=REDIRECT_URI.startswith("https://"),
        max_age=PENDING_AUTH_TTL_SECS,
    )
    return response


@app.get("/callback")
async def callback(
    request: Request,
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
) -> RedirectResponse:
    if error:
        if state:
            PENDING_AUTH.pop(state, None)
        raise HTTPException(status_code=400, detail=f"OIDC authorization failed: {error}")
    cookie_state = request.cookies.get("demo_oidc_state")
    if not code or not state or not cookie_state or not secrets.compare_digest(state, cookie_state):
        raise HTTPException(status_code=400, detail="Invalid or missing OAuth state")
    pending = PENDING_AUTH.pop(state, None)
    if pending is None or time.monotonic() - pending["created_at"] > PENDING_AUTH_TTL_SECS:
        raise HTTPException(status_code=400, detail="Invalid or expired OAuth state")

    discovery = await _get_discovery()
    if discovery.get("issuer", "").rstrip("/") != IDWICK_ISSUER:
        raise HTTPException(status_code=502, detail="Discovery issuer mismatch")
    form_data: dict[str, str] = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": REDIRECT_URI,
        "client_id": CLIENT_ID,
        "code_verifier": pending["verifier"],
    }
    if CLIENT_SECRET:
        form_data["client_secret"] = CLIENT_SECRET

    async with httpx.AsyncClient(timeout=10.0) as client:
        token_resp = await client.post(discovery["token_endpoint"], data=form_data)
        if token_resp.status_code != 200:
            raise HTTPException(status_code=502, detail="Token exchange with idwick failed")
        tokens = token_resp.json()

    id_token = tokens.get("id_token")
    if not id_token:
        raise HTTPException(status_code=502, detail="Missing id_token in token response")

    jwks_client = _get_jwks_client(discovery["jwks_uri"])
    header = jwt.get_unverified_header(id_token)
    header_typ = header.get("typ")
    if header_typ is not None and (not isinstance(header_typ, str) or header_typ.lower() != "jwt"):
        raise HTTPException(status_code=400, detail="Invalid ID token typ header")
    signing_key = await asyncio.to_thread(jwks_client.get_signing_key_from_jwt, id_token)
    claims = jwt.decode(
        id_token,
        signing_key.key,
        algorithms=["EdDSA", "ES256", "RS256"],
        audience=CLIENT_ID,
        issuer=discovery["issuer"],
        options={"require": ["iss", "sub", "aud", "exp", "iat"]},
    )
    if claims.get("token_use") is not None or "events" in claims:
        raise HTTPException(status_code=400, detail="Token is not a valid OIDC ID token")
    if claims.get("nonce") != pending["nonce"]:
        raise HTTPException(status_code=400, detail="ID token nonce mismatch")

    session_id = secrets.token_urlsafe(32)
    SESSIONS[session_id] = claims

    response = RedirectResponse(url="/", status_code=302)
    response.delete_cookie("demo_oidc_state")
    response.set_cookie(
        key="demo_session",
        value=session_id,
        httponly=True,
        samesite="lax",
        secure=REDIRECT_URI.startswith("https://"),
    )
    return response


@app.post("/logout")
async def logout(request: Request) -> RedirectResponse:
    session_id = request.cookies.get("demo_session")
    if session_id:
        SESSIONS.pop(session_id, None)
    response = RedirectResponse(url="/", status_code=302)
    response.delete_cookie("demo_session")
    return response
