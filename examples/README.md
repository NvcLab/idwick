# idwick integration examples

Minimal integration examples for **idwick** (`v0.2+`).

| Example | Use case | Flow / endpoint |
| :--- | :--- | :--- |
| [`fastapi-oidc/`](./fastapi-oidc/) | Python FastAPI backend web app & API | Raw OIDC + PKCE (`main.py`) and thin `idwick[fastapi]` SDK (`sdk_api.py`) |
| [`mcp-resource-server/`](./mcp-resource-server/) | MCP-compatible OAuth 2.1 Resource Server | RFC 9728 metadata, `WWW-Authenticate` 401/403, strict RFC 8707 `aud`, and PAT introspection |
| [`spa-pkce/`](./spa-pkce/) | Browser Single-Page App | Zero-build Web Crypto PKCE (`app.js`) + `@idwick/sdk` thin SDK snippet |
| [`caddy-forward-auth/`](./caddy-forward-auth/) | Reverse-proxy auth for internal apps | Caddy `forward_auth` using `GET /api/v1/auth/forward?mode=redirect` |

For official thin SDK packages (`@idwick/sdk` for TypeScript, `idwick[fastapi]` for Python, and `idwick-sdk` for Rust), see [`sdks/README.md`](../sdks/README.md).

## Local sandbox

To test any example locally without setting up PostgreSQL or Valkey:

```bash
cargo run --manifest-path backend/Cargo.toml -- serve --dev
```

This starts **idwick** on `http://127.0.0.1:8080` with an in-memory store and a pre-seeded public OAuth2 client (`idwick-dev-client`).
