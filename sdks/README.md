# idwick SDKs

Stateless, OpenAPI 3.1-backed SDKs for **[idwick](../README.md)**.

| SDK | Package | Directory | Contents |
| :--- | :--- | :--- | :--- |
| TypeScript / JavaScript | `@idwick/sdk` | [`sdks/typescript/`](./typescript/) | OpenAPI 3.1 types (`orval`), Web `fetch` + Web Crypto PKCE `S256`, `jose` `EdDSA` JWT/JWKS verifier with `ETag`/`Cache-Control` caching, internal batch and Telegram Mini App helpers |
| Python and FastAPI | `idwick` / `idwick[fastapi]` | [`sdks/python/`](./python/) | OpenAPI 3.1 Pydantic v2 models, sync and async `httpx` clients, `PyJWT` + `cryptography` `EdDSA` verifier with `ETag` caching, `IdwickAuth` FastAPI dependencies (`require_user()`, `require_admin()`, `require_scopes()`) |
| Rust and Axum | `idwick-sdk` | [`sdks/rust/idwick-sdk/`](./rust/) | Async `reqwest` client with strict timeouts and `SecretString`, `jsonwebtoken` (`aws-lc-rs`) `EdDSA`/`ES256`/`RS256` verifier with JWKS `ETag` caching & rate-limited `kid`-miss refresh, PKCE `S256`, optional `axum` `IdwickClaims` extractor |

## Security guarantees

- **No custom cryptography:** uses `jose` (TypeScript), `PyJWT[crypto]` + `cryptography` (Python), and `jsonwebtoken` + `aws-lc-rs` (Rust) with explicit asymmetric algorithm allowlists (`none` and `HS*` are rejected).
- **JWT type-confusion checks:** access-token verification requires `token_use == "access"`; ID-token verification rejects tokens that include `token_use`.
- **JWKS caching:** honors `Cache-Control: max-age` and `ETag` (`If-None-Match` -> `304 Not Modified`), with single-flight deduplication and rate-limited unknown-`kid` refreshes.
- **Timeouts and secret handling:** every HTTP request sets explicit timeouts and never logs bearer tokens, `INTERNAL_API_KEY`, client secrets, or raw Telegram `initData`.

## Real-time logout & token revocation for Relying Parties

Stateless JWT verification via JWKS validates signatures and expiry without a network round-trip, which means short-lived access tokens remain cryptographically valid until `exp` unless your application pairs them with one of `idwick`'s instant-revocation hooks:

1. **OIDC Back-Channel Logout 1.0 (`backchannel_logout_uri`):** Register a `backchannel_logout_uri` on your OAuth client (with `backchannel_logout_session_required: true`). Whenever a user revokes a device, logs out, changes/resets their password, ends impersonation, or is suspended/banned, `idwick` immediately wakes its outbox dispatcher and `POST`s a signed `logout_token` containing `sub` and `sid`. Verify the `logout_token` against `/.well-known/jwks.json` and invalidate the local app session matching `sid`.
2. **`sid`-aware Token Introspection (`POST /oauth/introspect`):** Interactive user `access_token` JWTs include a `sid` claim bound to their `oidc_client_sessions` record (omitted for M2M `client_credentials`). For high-sensitivity API routes (billing, admin actions, account changes), call `POST /oauth/introspect` as a confidential client or with `INTERNAL_API_KEY` — `idwick` verifies both account status (`active`) and `oidc_client_sessions.revoked_at IS NULL` in real time, immediately returning `{"active": false}` for a revoked device without affecting other active devices of the same user.

## Regenerating OpenAPI models

The TypeScript (`@idwick/sdk`) and Python (`idwick`) SDKs generate DTO types from `idwick`'s OpenAPI 3.1 schema and are checked for drift in CI, while the Rust SDK (`idwick-sdk`) maintains hand-written typed structs verified by its own CI test suite:

```bash
# 1. Export the current OpenAPI 3.1 schema (no DB/Valkey required)
cargo run --locked --manifest-path backend/Cargo.toml --bin idwick -- openapi > /tmp/idwick-openapi.json

# 2. Regenerate TypeScript schema types
(cd sdks/typescript && npm run api:generate)

# 3. Regenerate Python Pydantic v2 models
(cd sdks/python && uv run datamodel-codegen \
  --input /tmp/idwick-openapi.json \
  --input-file-type openapi \
  --output src/idwick/_generated.py \
  --output-model-type pydantic_v2.BaseModel \
  --target-python-version 3.11 \
  --use-standard-collections \
  --use-union-operator \
  --disable-timestamp \
  --collapse-root-models \
  --formatters ruff-format)
```
