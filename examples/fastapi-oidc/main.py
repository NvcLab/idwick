"""Minimal FastAPI OIDC Authorization Code + PKCE (S256) client for idwick.

Security notes:
- Always uses PKCE S256, cryptographic `state`, and `nonce`.
- Verifies ID tokens against idwick's JWKS endpoint using EdDSA (Ed25519).
- In production, replace the in-memory `PENDING_AUTH` and `SESSIONS` dicts with
  signed cookies or Redis/Valkey, and serve strictly over HTTPS.
"""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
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
PENDING_AUTH: dict[str, dict[str, str]] = {}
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
    return (
        "<h1>Signed in</h1>"
        f"<p><strong>sub:</strong> {user.get('sub')}</p>"
        f"<p><strong>email:</strong> {user.get('email', 'n/a')}</p>"
        '<p><a href="/logout">Sign out</a></p>'
    )


@app.get("/login")
async def login() -> RedirectResponse:
    discovery = await _get_discovery()
    verifier, challenge = _pkce_pair()
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    PENDING_AUTH[state] = {"verifier": verifier, "nonce": nonce}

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
    return RedirectResponse(url=f"{discovery['authorization_endpoint']}?{params}")


@app.get("/callback")
async def callback(code: str, state: str) -> RedirectResponse:
    pending = PENDING_AUTH.pop(state, None)
    if pending is None:
        raise HTTPException(status_code=400, detail="Invalid or expired OAuth state")

    discovery = await _get_discovery()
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
    signing_key = jwks_client.get_signing_key_from_jwt(id_token)
    claims = jwt.decode(
        id_token,
        signing_key.key,
        algorithms=["EdDSA"],
        audience=CLIENT_ID,
        issuer=discovery["issuer"],
    )
    if claims.get("nonce") != pending["nonce"]:
        raise HTTPException(status_code=400, detail="ID token nonce mismatch")

    session_id = secrets.token_urlsafe(32)
    SESSIONS[session_id] = claims

    response = RedirectResponse(url="/", status_code=302)
    response.set_cookie(
        key="demo_session",
        value=session_id,
        httponly=True,
        samesite="lax",
        secure=REDIRECT_URI.startswith("https://"),
    )
    return response


@app.get("/logout")
async def logout(request: Request) -> RedirectResponse:
    session_id = request.cookies.get("demo_session")
    if session_id:
        SESSIONS.pop(session_id, None)
    response = RedirectResponse(url="/", status_code=302)
    response.delete_cookie("demo_session")
    return response
