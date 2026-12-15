# idwick Integration Examples

Minimal, copy-pasteable integration examples for **idwick** (`v0.2+`).

| Example | Use Case | Flow / Endpoint |
| :--- | :--- | :--- |
| [`fastapi-oidc/`](./fastapi-oidc/) | Python FastAPI backend web app | OIDC Discovery + Authorization Code + PKCE (`S256`) + `EdDSA` JWKS verification |
| [`spa-pkce/`](./spa-pkce/) | Zero-build browser Single-Page App | Web Crypto PKCE (`S256`) + `/oauth/authorize` + `/oauth/token` + `/oauth/userinfo` |
| [`caddy-forward-auth/`](./caddy-forward-auth/) | Reverse-proxy auth for internal apps | Caddy `forward_auth` using `GET /api/v1/auth/forward?mode=redirect` |

## Quick Local Sandbox

To test any example locally without setting up PostgreSQL or Valkey:

```bash
cargo run --manifest-path backend/Cargo.toml -- serve --dev
```

This starts **idwick** on `http://127.0.0.1:8080` with an in-memory store and a pre-seeded public OAuth2 client (`idwick-dev-client`).
