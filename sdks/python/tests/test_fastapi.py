"""Tests for FastAPI IdwickAuth dependencies (401, 403, 200)."""

import json
import time
from typing import Annotated, Any

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Depends, FastAPI
from jwt.algorithms import OKPAlgorithm

from idwick.fastapi import IdwickAuth
from idwick.models import IdwickUser

ISSUER = "https://auth.example.com"
AUDIENCE = "fastapi-app"


def _make_key_and_transport() -> tuple[Ed25519PrivateKey, httpx.MockTransport]:
    priv = Ed25519PrivateKey.generate()
    pub_jwk = json.loads(OKPAlgorithm.to_jwk(priv.public_key()))
    pub_jwk["kid"] = "k-1"
    pub_jwk["use"] = "sig"
    pub_jwk["alg"] = "EdDSA"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/jwks.json":
            return httpx.Response(
                200,
                json={"keys": [pub_jwk]},
                headers={"ETag": '"etag-1"', "Cache-Control": "public, max-age=300"},
            )
        return httpx.Response(404)

    return priv, httpx.MockTransport(handler)


def _sign(priv: Ed25519PrivateKey, **overrides: Any) -> str:
    now = int(time.time())
    payload: dict[str, Any] = {
        "iss": ISSUER,
        "sub": "01955555-5555-7555-8555-000000000001",
        "aud": AUDIENCE,
        "iat": now - 10,
        "exp": now + 300,
        "jti": "01955555-5555-7555-8555-555555555555",
        "scope": "openid profile",
        "token_use": "access",
    }
    payload.update(overrides)
    return jwt.encode(payload, priv, algorithm="EdDSA", headers={"kid": "k-1"})


async def test_fastapi_require_user_admin_and_scopes() -> None:
    priv, jwks_transport = _make_key_and_transport()
    auth = IdwickAuth(issuer=ISSUER, audience=AUDIENCE, transport=jwks_transport)

    app = FastAPI()

    @app.get("/me")
    async def me(user: Annotated[IdwickUser, Depends(auth.require_user())]) -> dict[str, Any]:
        return {"sub": user.sub, "role": user.role, "is_admin": user.is_admin}

    @app.get("/admin")
    async def admin(user: Annotated[IdwickUser, Depends(auth.require_admin())]) -> dict[str, Any]:
        return {"sub": user.sub, "admin": True}

    @app.get("/email-only")
    async def email_only(
        user: Annotated[IdwickUser, Depends(auth.require_scopes("email"))],
    ) -> dict[str, Any]:
        return {"sub": user.sub}

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            # Missing Authorization -> 401
            resp = await client.get("/me")
            assert resp.status_code == 401
            assert resp.headers["www-authenticate"] == "Bearer"

            # Expired token -> 401
            expired = _sign(priv, exp=int(time.time()) - 30, iat=int(time.time()) - 120)
            resp = await client.get("/me", headers={"Authorization": f"Bearer {expired}"})
            assert resp.status_code == 401

            # Valid non-admin user -> 200 on /me, 403 on /admin and /email-only
            user_token = _sign(priv, role="user")
            resp = await client.get("/me", headers={"Authorization": f"Bearer {user_token}"})
            assert resp.status_code == 200
            assert resp.json() == {
                "sub": "01955555-5555-7555-8555-000000000001",
                "role": "user",
                "is_admin": False,
            }

            resp = await client.get("/admin", headers={"Authorization": f"Bearer {user_token}"})
            assert resp.status_code == 403

            resp = await client.get(
                "/email-only",
                headers={"Authorization": f"Bearer {user_token}"},
            )
            assert resp.status_code == 403

            # Valid admin user with email scope -> 200 on /admin and /email-only
            admin_token = _sign(priv, role="admin", scope="openid profile email")
            resp = await client.get("/admin", headers={"Authorization": f"Bearer {admin_token}"})
            assert resp.status_code == 200
            assert resp.json() == {
                "sub": "01955555-5555-7555-8555-000000000001",
                "admin": True,
            }

            resp = await client.get(
                "/email-only",
                headers={"Authorization": f"Bearer {admin_token}"},
            )
            assert resp.status_code == 200
    finally:
        await auth.aclose()
