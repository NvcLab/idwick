"""Minimal FastAPI resource server protected by the official `idwick[fastapi]` SDK.

Run locally against `idwick serve --dev`:
    pip install "idwick[fastapi]" uvicorn
    uvicorn sdk_api:app --port 8001 --reload
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import os
from typing import Annotated

from fastapi import Depends, FastAPI
from idwick.fastapi import IdwickAuth
from idwick.models import IdwickUser

IDWICK_ISSUER = os.environ.get("IDWICK_ISSUER", "http://127.0.0.1:8080")
IDWICK_AUDIENCE = os.environ.get("IDWICK_CLIENT_ID", "idwick-dev-client")

auth = IdwickAuth(issuer=IDWICK_ISSUER, audience=IDWICK_AUDIENCE)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    yield
    await auth.aclose()


app = FastAPI(title="idwick FastAPI SDK Example", lifespan=lifespan)


@app.get("/api/me")
async def get_me(user: Annotated[IdwickUser, Depends(auth.require_user())]) -> dict[str, object]:
    return {
        "sub": user.sub,
        "scopes": list(user.scopes),
        "role": user.role,
        "is_admin": user.is_admin,
    }


@app.get("/api/admin")
async def get_admin(user: Annotated[IdwickUser, Depends(auth.require_admin())]) -> dict[str, str]:
    return {"status": "ok", "admin_sub": user.sub}
