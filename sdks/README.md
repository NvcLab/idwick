# Official idwick Thin SDKs

Official, stateless, OpenAPI 3.1–backed thin SDKs for **[idwick](../README.md)**.

| SDK | Package | Directory | Highlights |
| :--- | :--- | :--- | :--- |
| **TypeScript / JavaScript** | `@idwick/sdk` | [`sdks/typescript/`](./typescript/) | OpenAPI 3.1 types (`openapi-typescript`), Web `fetch` + Web Crypto PKCE `S256`, `jose` `EdDSA` JWT/JWKS verifier with `ETag`/`Cache-Control` caching, internal batch & Telegram Mini App helpers |
| **Python & FastAPI** | `idwick` / `idwick[fastapi]` | [`sdks/python/`](./python/) | OpenAPI 3.1 Pydantic v2 models, sync & async `httpx` clients, `PyJWT` + `cryptography` `EdDSA` verifier with `ETag` caching, `IdwickAuth` FastAPI dependencies (`require_user()`, `require_admin()`, `require_scopes()`) |

## Security Invariants

- **Zero custom cryptography:** Uses vetted `jose` (TypeScript) and `PyJWT[crypto]` + `cryptography` (Python) with an explicit `EdDSA` algorithm allowlist (`none` and `HS*` are always rejected).
- **JWT type-confusion protection:** Access-token verification enforces `token_use == "access"`; ID-token verification rejects tokens carrying `token_use`.
- **Resilient JWKS caching:** Honors `Cache-Control: max-age` and `ETag` (`If-None-Match` → `304 Not Modified`), with single-flight deduplication and bounded unknown-`kid` refresh throttling to prevent JWKS stampedes.
- **Strict timeouts & secret hygiene:** All HTTP requests enforce explicit timeouts and never log bearer tokens, `INTERNAL_API_KEY`, client secrets, or raw Telegram `initData`.

## Regenerating OpenAPI Models

Both SDKs derive their DTO types directly from `idwick`'s OpenAPI 3.1 contract and are checked for drift in CI:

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
