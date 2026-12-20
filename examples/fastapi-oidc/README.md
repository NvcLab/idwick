# FastAPI OIDC + PKCE (`S256`) example

Minimal Python FastAPI application authenticating users via **idwick** using OIDC Discovery, Authorization Code Flow with PKCE (`S256`), and `EdDSA` (`Ed25519`) JWKS ID token verification.

## Prerequisites

1. Register an OAuth2 client in **idwick** (or use `idwick serve --dev` with a client allowing `http://127.0.0.1:8000/callback`).
2. Python 3.11+.

## Run

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

export IDWICK_ISSUER="http://127.0.0.1:8080"
export IDWICK_CLIENT_ID="my-fastapi-app"
export IDWICK_REDIRECT_URI="http://127.0.0.1:8000/callback"
# Optional for confidential clients:
# export IDWICK_CLIENT_SECRET="your-client-secret"

uvicorn main:app --host 127.0.0.1 --port 8000
```

Then open `http://127.0.0.1:8000` in your browser.

## Thin SDK alternative (`idwick[fastapi]`)

If you are protecting a FastAPI API with Bearer JWTs (instead of handling raw OIDC callbacks manually), use [`sdk_api.py`](./sdk_api.py) with the official [`idwick[fastapi]`](../../sdks/python/README.md) SDK:

```bash
uv pip install "../../sdks/python[fastapi]" uvicorn
export IDWICK_ISSUER="http://127.0.0.1:8080"
export IDWICK_CLIENT_ID="idwick-dev-client"
uvicorn sdk_api:app --host 127.0.0.1 --port 8001
```

`IdwickAuth` caches JWKS with `ETag` / `Cache-Control`, enforces `EdDSA` + `iss` + `aud` + `exp`, and exposes `Depends(auth.require_user())` and `Depends(auth.require_admin())`.
