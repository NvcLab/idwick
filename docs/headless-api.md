# Headless API Guide (`SERVE_UI=false`)

**idwick** is headless-first: every authentication, OIDC/OAuth 2.1, profile, passkey, 2FA, PAT, MCP, and admin capability is exposed through a documented **OpenAPI 3.1** REST and OIDC surface. Running with `SERVE_UI=false` disables the bundled React SPA completely so you can build your own frontend, mobile app, CLI, or backend-for-frontend (BFF) on top of idwick.

---

## 1. Enabling Headless Mode

```dotenv
SERVE_UI=false
OIDC_ISSUER=https://auth.example.com
ENABLE_DOCS=true   # Serves interactive OpenAPI UI at /docs and spec at /openapi.json
```

When `SERVE_UI=false`:
- No SPA HTML/JS/CSS assets are served.
- All `/oauth/*`, `/.well-known/*`, `/api/v1/*`, `/internal/*`, `/health`, and `/ready` endpoints remain fully active.
- You can also dump the exact OpenAPI 3.1 schema offline without starting the server:
  ```bash
  idwick openapi > idwick-openapi.json
  ```

---

## 2. Discovery & Runtime Capabilities

### OIDC & OAuth 2.1 Metadata

| Endpoint | Standard | Purpose |
| :--- | :--- | :--- |
| `GET /.well-known/openid-configuration` | OIDC Discovery 1.0 | Issuer, endpoints, supported scopes/grants/signing algorithms |
| `GET /.well-known/oauth-authorization-server` | RFC 8414 | OAuth 2.1 metadata including `pushed_authorization_request_endpoint` & `registration_endpoint` |
| `GET /.well-known/jwks.json` | RFC 7517 | Public `EdDSA`/`ES256`/`RS256` verification keys (`ETag` + `Cache-Control`) |
| `GET /.well-known/oauth-protected-resource` | RFC 9728 | MCP Protected Resource Metadata (when enabled) |
| `GET /openapi.json` / `GET /docs` | OpenAPI 3.1 | Machine-readable API contract & interactive explorer |

### Runtime Feature Discovery (`GET /api/v1/meta/capabilities`)

Custom frontends and SDKs should query `GET /api/v1/meta/capabilities` (supports `ETag` / `If-None-Match` → `304 Not Modified`) to adapt UI flows dynamically without hardcoding feature flags:

```bash
curl -sS https://auth.example.com/api/v1/meta/capabilities | jq .
```

```json
{
  "par_enabled": true,
  "require_pushed_authorization_requests": false,
  "pat_enabled": true,
  "pat_allow_non_expiring": false,
  "pat_max_ttl_days": 90,
  "available_scopes": ["openid", "profile", "email", "roles", "mcp:read", "mcp:write"],
  "mcp_dcr_mode": "disabled",
  "mcp_protected_resource_metadata_enabled": false,
  "mcp_gateway_enabled": false,
  "geoip_enabled": false,
  "passkeys_enabled": true,
  "totp_enabled": true,
  "email_verification_enabled": true,
  "registration_mode": "open"
}
```

Pair this with `GET /api/v1/auth/providers` (enabled OAuth/OIDC/Telegram providers + `passkeys_enabled`) and `GET /api/v1/ui/config` (branding name, logo, primary color, theme, languages).

---

## 3. Authentication Models

Choose the authentication model that matches your client architecture:

### Model A: Browser Cookie + Dual-Layer CSRF (Custom First-Party Frontend)

For your own login/profile/admin UI hosted on the same site as idwick:

1. Authenticate via `/api/v1/auth/*` (Passkeys, OAuth provider redirect, Email Magic Link/OTP, or Password).
2. idwick sets two cookies:
   - `idwick_session` — `HttpOnly; Secure; SameSite=Lax` SSO session cookie.
   - `idwick_csrf` — non-`HttpOnly` double-submit CSRF token cookie.
3. For every **state-changing** request (`POST`, `PUT`, `PATCH`, `DELETE`) to `/api/v1/*`, your frontend MUST:
   - Send cookies (`credentials: 'include'`),
   - Read the `idwick_csrf` cookie and echo its value in the `X-CSRF-Token` request header,
   - Send a matching `Origin` header (verified against `OIDC_ISSUER`).

```ts
const csrf = document.cookie
  .split('; ')
  .find((row) => row.startsWith('idwick_csrf='))
  ?.split('=')[1]

const res = await fetch('https://auth.example.com/api/v1/profile', {
  method: 'PATCH',
  credentials: 'include',
  headers: {
    'Content-Type': 'application/json',
    'X-CSRF-Token': decodeURIComponent(csrf ?? ''),
  },
  body: JSON.stringify({ name: 'Ada Lovelace' }),
})
```

### Model B: OAuth 2.1 PAR + PKCE (`S256`) (Web Apps, SPAs, Mobile & Native Clients)

Recommended for all applications integrating with idwick as an OIDC Identity Provider:

1. **Push authorization parameters (`POST /oauth/par`, RFC 9126):**
   Send `client_id`, `redirect_uri`, `response_type=code`, `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method=S256`, and optional `resource` (RFC 8707) or `acr_values` (`urn:idwick:aal:2`). Receive a short-lived `request_uri` (`urn:ietf:params:oauth:request_uri:...`).
2. **Redirect the browser (`GET /oauth/authorize`):**
   Redirect to `https://auth.example.com/oauth/authorize?client_id=<id>&request_uri=<uri>`. The `request_uri` is consumed atomically (single-use `GETDEL`).
3. **Exchange the code (`POST /oauth/token`):**
   Exchange `code` + `code_verifier` for a short-lived asymmetric JWT `access_token` (15m default), `id_token`, and rotating `refresh_token` (with family-wide reuse detection).

### Model C: Bearer JWT & Personal Access Tokens (APIs, CLIs & MCP Servers)

- **Stateless JWT verification:** Resource servers verify `Authorization: Bearer <jwt>` locally against `/.well-known/jwks.json` using an explicit asymmetric algorithm allowlist (`EdDSA`, `ES256`, `RS256`), validating `iss`, `aud` (or RFC 8707 `resource`), `exp`, `nbf`, and `scope`/`roles`.
- **Personal Access Tokens (`idw_pat_...`):** Users mint scoped, expiring PATs via `POST /api/v1/profile/tokens`. Resource servers validate opaque `idw_pat_...` tokens via RFC 7662 `POST /oauth/introspect` using either `INTERNAL_API_KEY` or a confidential OAuth client with `allow_pat_introspection=true`.

---

## 4. Error Contract (RFC 9457 Problem Details)

All REST errors return `application/problem+json` (RFC 9457) with stable machine-readable `code`, `status`, `title`, and `detail` fields. OIDC validation errors also include actionable remediation hints so client developers can diagnose `redirect_uri` mismatches, missing PKCE, or PAR requirements immediately.

---

## 5. Official SDK Quickstarts (`v1.0.0`)

### TypeScript / Node / Bun / Deno / Edge (`@idwick/sdk@1.0.0`)

```bash
npm install @idwick/sdk@1.0.0
```

```ts
import { IdwickClient } from '@idwick/sdk'

const idwick = new IdwickClient({
  baseUrl: 'https://auth.example.com',
  audience: 'my-api-client',
})

// Verify a Bearer JWT access token (cached JWKS + ETag + strict EdDSA/ES256/RS256 allowlist)
const claims = await idwick.verifyAccessToken(bearerToken)
console.log(claims.sub, claims.scope, claims.roles)
```

### Python / FastAPI (`idwick[fastapi]==1.0.0`)

```bash
uv add "idwick[fastapi]==1.0.0"
```

```python
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI
from idwick import IdwickUser
from idwick.fastapi import IdwickAuth

auth = IdwickAuth(
    issuer="https://auth.example.com",
    audience="my-fastapi-client",
)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    yield
    await auth.aclose()


app = FastAPI(lifespan=lifespan)


@app.get("/api/me")
async def me(user: Annotated[IdwickUser, Depends(auth.require_user())]) -> dict[str, object]:
    return {"sub": user.sub, "roles": list(user.roles), "scopes": sorted(user.scopes)}
```

### Rust / Axum (`idwick-sdk@1.0.0`)

```toml
[dependencies]
axum = "0.8"
idwick-sdk = { version = "1.0", features = ["axum"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

```rust
use axum::extract::FromRef;
use axum::routing::get;
use axum::{Json, Router};
use idwick_sdk::{IdwickClaims, IdwickClient, IdwickClientConfig};
use serde_json::{Value, json};

#[derive(Clone)]
struct AppState {
    idwick: IdwickClient,
}

impl FromRef<AppState> for IdwickClient {
    fn from_ref(state: &AppState) -> Self {
        state.idwick.clone()
    }
}

async fn me(claims: IdwickClaims) -> Json<Value> {
    Json(json!({ "sub": claims.sub, "email": claims.email, "roles": claims.roles }))
}
```

See [`examples/`](../examples/README.md) for complete runnable projects (FastAPI OIDC + PKCE, browser SPA PKCE, Caddy ForwardAuth, and MCP Protected Resource Server).
