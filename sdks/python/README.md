# `idwick` Python SDK

Thin, OpenAPI 3.1–backed Python SDK for **[idwick](https://github.com/NvcLab/idwick)** with optional FastAPI integration (`idwick[fastapi]`).

- **Built on vetted libraries:** `httpx` (sync & async with strict timeouts), `Pydantic v2`, and `PyJWT[crypto]` (`cryptography` for `EdDSA`).
- **Resilient JWKS caching:** Honors `ETag` (`If-None-Match` → `304`) and `Cache-Control: max-age`, with thread/async-safe locking and bounded unknown-`kid` refresh throttling.
- **Ergonomic FastAPI auth:** `IdwickAuth` dependencies (`require_user()`, `require_admin()`, `require_scopes(...)`) returning a typed `IdwickUser` principal.

## Installation

```bash
# Core SDK (sync & async clients)
uv add idwick

# With FastAPI dependencies
uv add "idwick[fastapi]"
```

## Quick Start

### 1. FastAPI Protected Endpoints (`idwick[fastapi]`)

```python
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI
from idwick.fastapi import IdwickAuth
from idwick.models import IdwickUser

auth = IdwickAuth(
    issuer="https://auth.example.com",
    audience="my-fastapi-client",
)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    yield
    await auth.aclose()


app = FastAPI(lifespan=lifespan)


@app.get("/me")
async def me(user: Annotated[IdwickUser, Depends(auth.require_user())]) -> dict[str, object]:
    return {"sub": user.sub, "scopes": list(user.scopes), "role": user.role}


@app.get("/admin/stats")
async def admin_stats(user: Annotated[IdwickUser, Depends(auth.require_admin())]) -> dict[str, str]:
    return {"admin_sub": user.sub}
```

> **Note on `require_admin()`:** `require_admin()` enforces `user.role == "admin"` from the verified JWT claims (returning `403 Forbidden` otherwise). By default, idwick emits `role` in `id_token` and `/oauth/userinfo`; to include `role` inside `access_token` JWTs, configure a `ClaimsEnricher` on your idwick server.

### 2. Async & Sync Clients (`/internal/*` and JWT Verification)

```python
from idwick import AsyncIdwickClient, IdwickClient

# Async
async with AsyncIdwickClient(
    "https://auth.example.com",
    audience="my-app-client",
    internal_api_key="...",
) as client:
    claims = await client.verify_access_token(bearer_token)
    providers = await client.get_auth_providers()  # OAuth/Telegram providers + passkeys_enabled
    batch = await client.get_users_batch([claims.sub])
    tg = await client.exchange_telegram_miniapp("main-bot", raw_init_data)

# Sync
with IdwickClient(
    "https://auth.example.com",
    audience="my-app-client",
    internal_api_key="...",
) as client:
    discovery = client.get_discovery()
    batch = client.get_users_batch(["01955555-5555-7555-8555-000000000001"])
```

## Development

```bash
uv sync --all-extras --dev
uv run ruff check
uv run ruff format --check
uv run pyright
uv run pytest
```

## License

MPL-2.0
