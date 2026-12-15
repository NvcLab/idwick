# FastAPI OIDC + PKCE (`S256`) Example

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
