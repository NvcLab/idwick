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
