# OIDC Core Expansion: Multi-Algorithm Signing, Client Credentials, Introspection, and Device Authorization Grant

**Date:** 2026-12-19
**Issue:** [#78](https://github.com/NvcLab/idwick/issues/78)
**Milestone:** `v0.6`
**Status:** Approved

---

## 1. Intent & Why

`idwick` v0.5.0 provides an OIDC/OAuth 2.1 Authorization Code + PKCE (`S256`) core with `EdDSA` (`Ed25519`) signing. To serve production ecosystems beyond browser-based user logins, `idwick` needs:

1. **Multi-algorithm JWT signing (`EdDSA`, `ES256`, `RS256`)** — many legacy/enterprise resource servers and third-party SaaS integrations require `RS256` or `ES256` rather than `EdDSA`.
2. **Machine-to-Machine (`client_credentials`)** — backend services and workers need short-lived JWT access tokens without a human user session.
3. **Token Introspection (`POST /oauth/introspect`, RFC 7662)** — resource servers and API gateways need an authoritative endpoint to check JWT access tokens and opaque refresh tokens (including revocation state).
4. **Device Authorization Grant (RFC 8628)** — CLI tools, smart TVs, and headless IoT devices need a secure browser-delegated login flow without embedding a browser or local callback server.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- Support per-client JWT signing algorithms (`EdDSA` default, `ES256` P-256, `RS256` 2048-bit RSA) with zero-downtime per-algorithm key rotation (`active` → `verify_only` → `retired`) and CLI support (`idwick keys rotate --alg <eddsa|es256|rs256>`).
- Support OAuth 2.1 `grant_type=client_credentials` for confidential clients with `client_credentials` explicitly enabled in `allowed_grants`.
- Support RFC 7662 `POST /oauth/introspect` for both JWT access tokens and opaque refresh tokens, authenticated by any confidential client or `INTERNAL_API_KEY`.
- Support RFC 8628 Device Authorization Grant (`POST /oauth/device_authorization`, `grant_type=urn:ietf:params:oauth:grant-type:device_code` on `POST /oauth/token`, headless `/api/v1/oidc/device` endpoints, and optional SPA `/device` page).
- Expose `allowed_grants`, `allowed_scopes`, and `signing_algorithm` in Admin API, OpenAPI 3.1 (`utoipa`), Admin UI, and regenerated TypeScript & Python SDK types (plus multi-algorithm JWT verification in both SDKs).

### Non-Goals
- Dynamic Client Registration (RFC 7591), PAR (RFC 9126), DPoP (RFC 9449), or mTLS client authentication.
- `private_key_jwt` client authentication (only `client_secret_basic` and `client_secret_post` are in scope).
- RSA key sizes other than 2048-bit or EC curves other than P-256 (`ES256`).
- Backchannel / CIBA flows.

### Anti-Goals (Failure Conditions)
- **Any custom cryptography** — all key generation, signing, and verification must use `aws-lc-rs` and `jsonwebtoken` (and `jose` / `PyJWT[crypto]` in SDKs).
- **Algorithm confusion vulnerabilities** — JWT verification must strictly pin the JWK's `alg`, `kty`, and `crv` against the JWT header `alg` and `kid`.
- **Public client privilege escalation** — public clients must never be allowed to use `client_credentials` or call `/oauth/introspect`.
- **Token/secret leakage** — no `device_code`, `user_code`, `client_secret`, access token, or refresh token values in logs, metrics labels, error descriptions, or `audit_logs`.
- **Error oracle on introspection** — invalid, expired, revoked, or malformed tokens must always return HTTP `200` with `{"active": false}`.
- **Wall-clock flakiness** — all expiration, `nbf`, and `slow_down` polling checks must use the injected `Clock` (`FakeClock` in tests).

---

## 3. Constraints & Security Invariants

- **Rust standards:** Zero `.unwrap()`, `.expect()`, or `panic!()` in production paths (`clippy` workspace lints enforce this). All secrets/codes wrapped in `secrecy::SecretString` / `SecretBox`.
- **PostgreSQL 16+ compatibility:** Migration `0008_*` must be backward-compatible with existing `oauth_clients` rows and PostgreSQL 16+.
- **Headless-first:** `SERVE_UI=false` must remain 100% functional; `/device` SPA is optional while `/api/v1/oidc/device` provides the full headless API.
- **Rate limiting:** Enforce `TRUSTED_PROXIES`-aware IP rate limiting on `/oauth/device_authorization`, `/oauth/introspect`, and `/api/v1/oidc/device` (strict brute-force protection against short `user_code`).
- **Audit logging:** Synchronously persist `oidc.client_credentials_issued`, `oidc.device_code_approved`, `oidc.device_code_denied`, and `keys.signing_key_rotated` to `audit_logs` with zero secret/token material.

---

## 4. Approaches Considered

### Approach 1 (Selected): Eager Multi-Algorithm `KeyManager` + Generic Atomic CAS on `CacheStore`
- **`KeyManager`** caches one active key per `SigningAlgorithm` (`HashMap<SigningAlgorithm, CachedActiveKey>`) and a unified `CachedJwks` containing all `active` and `verify_only` keys across all algorithms. `bootstrap()` eagerly ensures an active key exists for `EdDSA`, `ES256`, and `RS256` under `lock_signing_keys()`.
- **`CacheStore`** adds two generic atomic primitives: `set_nx_ex` and `compare_and_swap` (backed by a Valkey Lua script and `MemoryCache` write lock). All Device Flow state-machine logic stays cleanly inside `idwick-oidc`.
- **Tradeoffs:** Adds ~50–100 ms once on first cold boot against an empty DB to generate RSA-2048, in exchange for an always-consistent JWKS/Discovery document, zero latency spikes on first `RS256` token issuance, predictable `idwick keys rotate --alg <alg>`, and clean hexagonal boundaries.

### Approach 2 (Rejected): Lazy `ES256`/`RS256` Bootstrap + Device-Specific `CacheStore` Methods
- **Tradeoffs:** Avoids first-boot RSA generation when unused, but causes Discovery to advertise algorithms absent from JWKS until first use, risks cold-start latency on live token requests, and leaks OIDC Device Flow domain semantics into `idwick-storage`.

### Introspection Authorization Model (Selected: Option A — Standard RFC 7662 RS Pattern)
- Any authenticated confidential OAuth client (`client_secret_basic` / `client_secret_post`) **or** an internal service presenting `Authorization: Bearer <INTERNAL_API_KEY>` may introspect any token issued by this `idwick` instance.
- **Why:** Allows backend Resource Servers to authenticate with their own confidential client credentials to introspect tokens issued to SPA/mobile/CLI clients without distributing the global `INTERNAL_API_KEY`.

---

## 5. Detailed Design

### 5.1 Multi-Algorithm Signing (`idwick-core`, `idwick-crypto`, `idwick-storage`, `idwick-server`)

#### `SigningAlgorithm`
Move `SigningAlgorithm` to `idwick-core::domain` (and re-export from `idwick-crypto` for API continuity) so `OAuthClient` can hold a strongly typed `SigningAlgorithm`:
- Variants: `EdDsa` (`"EdDSA"`, default), `Es256` (`"ES256"`), `Rs256` (`"RS256"`).
- `SigningAlgorithm::ALL: [SigningAlgorithm; 3] = [EdDsa, Es256, Rs256]`.
- `FromStr`: accepts canonical `"EdDSA"`, `"ES256"`, `"RS256"`; CLI `--alg` uses a `clap::ValueEnum` accepting `eddsa`, `es256`, `rs256` (default `eddsa`).

#### `PublicJwk` (RFC 7517)
Extend `PublicJwk` in `idwick-crypto/src/jwk.rs`:
```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicJwk {
    pub kty: String,
    #[serde(rename = "use")]
    pub key_use: String,
    pub alg: String,
    pub kid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub n: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub e: Option<String>,
}
```
Existing stored `EdDSA` `public_jwk` JSONB rows still deserialize without migration because `crv` and `x` are present and `y`/`n`/`e` default to `None`.

#### Key Generation (`aws-lc-rs`, zero custom crypto)
`generate_keypair(algorithm: SigningAlgorithm, kid: &KeyId) -> Result<(PublicJwk, SecretBox<[u8]>), CoreError>`:
- **`EdDSA`**: `Ed25519KeyPair::generate_pkcs8(&rng)` → `kty: "OKP"`, `crv: Some("Ed25519")`, `x: Some(base64url(pub))`.
- **`ES256`**: `EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)` → parse uncompressed SEC1 public key (`0x04 || x[32] || y[32]`) → `kty: "EC"`, `crv: Some("P-256")`, `x: Some(base64url(x))`, `y: Some(base64url(y))`.
- **`RS256`**: `aws_lc_rs::rsa::PrivateDecryptingKey::generate(KeySize::Rsa2048)` → PKCS#8 v1 DER via `AsDer::as_der()` → parse via `aws_lc_rs::rsa::KeyPair::from_pkcs8` to extract public modulus `n` and exponent `e` (`big_endian_without_leading_zeros()`) → `kty: "RSA"`, `n: Some(base64url(n))`, `e: Some(base64url(e))`.

#### JWT Signing, Verification & `at_hash`
- `sign_jwt` selects `EncodingKey::from_ed_der`, `EncodingKey::from_ec_der`, or `EncodingKey::from_rsa_der` based on `SigningAlgorithm`.
- `verify_jwt_with_decoded_header` strictly checks:
  - `jwk.key_use == "sig"`
  - `header.kid == Some(jwk.kid)`
  - `header.alg == algorithm.jwt_algorithm()`
  - `kty` (and `crv` for OKP/EC) match `algorithm`
  - `DecodingKey::from_ed_components` / `from_ec_components` / `from_rsa_components`
  - `pinned_validation.algorithms = vec![expected_alg]`
- **OIDC `at_hash` (OIDC Core §3.1.3.6):**
  - `EdDSA`: left-most half of SHA-512 (32 bytes, base64url) — unchanged.
  - `ES256` & `RS256`: left-most half of SHA-256 (16 bytes, base64url).

#### `KeyManager` Lifecycle & Rotation
- `bootstrap(&self) -> Result<Vec<SigningKey>, CoreError>`: acquires `lock_signing_keys()` once and ensures an `active` key exists for every algorithm in `SigningAlgorithm::ALL`.
- `sign_jwt_for<T: Serialize>(&self, algorithm: SigningAlgorithm, claims: &T) -> Result<String, CoreError>` (plus `sign_jwt<T>` delegating to `self.policy.algorithm` for backward compatibility).
- `rotate_for(&self, algorithm: SigningAlgorithm) -> Result<KeyRotationResult, CoreError>`:
  - Transitions the current `active` key for `algorithm` to `verify_only` (`rotated_at = now`).
  - Inserts a newly generated `active` key for `algorithm`.
  - Retires expired `verify_only` keys for `algorithm`.
  - Writes synchronous `audit_logs` entry `keys.signing_key_rotated` (metadata: `algorithm`, `new_kid`, `previous_kid`, `retired_kids`).
  - Refreshes JWKS and per-algorithm active-key cache.
- CLI: `idwick keys rotate [--alg <eddsa|es256|rs256>]` (defaults to `eddsa`).
- `/.well-known/jwks.json` publishes all `active` and `verify_only` keys across all algorithms.
- `/.well-known/openid-configuration` advertises `id_token_signing_alg_values_supported: ["EdDSA", "ES256", "RS256"]`.

---

### 5.2 Database Migration `0008_oidc_grants_and_signing_alg.sql` & `OAuthClient`

```sql
ALTER TABLE oauth_clients
    ADD COLUMN allowed_grants TEXT[] NOT NULL DEFAULT ARRAY['authorization_code', 'refresh_token']::TEXT[],
    ADD COLUMN signing_algorithm TEXT NOT NULL DEFAULT 'EdDSA'
        CHECK (signing_algorithm IN ('EdDSA', 'ES256', 'RS256'));
```

#### `OAuthClient` Domain Model & Invariants
- Add `allowed_grants: Vec<String>` and `signing_algorithm: SigningAlgorithm`.
- Supported grant identifiers:
  - `"authorization_code"`
  - `"refresh_token"`
  - `"client_credentials"`
  - `"urn:ietf:params:oauth:grant-type:device_code"`
- Validation invariants (enforced in Admin API, declarative config loader, and `OidcService`):
  - `allowed_grants` must be non-empty and contain only known grant identifiers (deduplicated).
  - If `is_public == true`, `allowed_grants` MUST NOT contain `"client_credentials"`.
  - **Admin API `redirect_uris` & `allowed_scopes` (author call):** If `"authorization_code"` is in `allowed_grants`, `redirect_uris` must be non-empty and omitted/empty `allowed_scopes` defaults to `["openid"]` (preserving existing Admin API behavior). Clients without `"authorization_code"` (e.g., pure `client_credentials` or Device Flow) may have empty `redirect_uris` and empty `allowed_scopes`.
  - **Declarative YAML `oauth_clients` (author call):** `DeclarativeOAuthClientConfig` adds optional `allowed_grants` (default `["authorization_code", "refresh_token"]`) and `signing_algorithm` (default `"EdDSA"`), validating grant names, `is_public`/`client_credentials`, and `signing_algorithm`, while continuing to tolerate `redirect_uris: []` in declarative fixtures for backward compatibility (`/oauth/authorize` already rejects any unmatched `redirect_uri`).
- **Shared token issuance alignment (author call):**
  - Existing flows (`authorize`, `authorization_code` exchange, `refresh_token` exchange) enforce that the respective grant is present in `client.allowed_grants` (existing rows default to `['authorization_code', 'refresh_token']`).
  - `exchange_authorization_code` omits `refresh_token` if `"refresh_token"` is not in `client.allowed_grants`.
  - `refresh_access_token` only requires `"openid"` and mints `id_token` when the stored refresh token's granted scopes include `"openid"` (enabling refresh of non-`openid` Device Flow tokens while preserving strict OIDC behavior for `openid` tokens).

---

### 5.3 Client Credentials Flow (`grant_type=client_credentials`)

- **Endpoint:** `POST /oauth/token` (`application/x-www-form-urlencoded`).
- **Rate limit:** `RateLimitBucket::Token`.
- **Client authentication:** Must be a confidential client (`!client.is_public` and `client_secret_hash.is_some()`) authenticated via `client_secret_basic` or `client_secret_post` (constant-time verification). Public clients or missing/invalid secrets return `401 invalid_client`.
- **Grant check:** `"client_credentials"` must be in `client.allowed_grants`; otherwise return `400 unauthorized_client`.
- **Scope validation:**
  - If `scope` is provided: every requested scope must exist in `client.allowed_scopes` (otherwise `400 invalid_scope`).
  - If `scope` is omitted: grant `client.allowed_scopes` (if `client.allowed_scopes` is empty, `scope` is `""`).
- **Token issuance:**
  - Mint short-lived JWT access token (`oidc.access_token_ttl`) signed with `client.signing_algorithm`.
  - Claims: `iss`, `sub = client.client_id`, `aud = client.client_id`, `client_id = Some(client.client_id)`, `exp`, `iat`, `jti` (UUIDv7), `scope`, `token_use = "access"`.
  - Response (`200 OK`, `Cache-Control: no-store`, `Pragma: no-cache`):
    ```json
    {
      "access_token": "<jwt>",
      "token_type": "Bearer",
      "expires_in": 900,
      "scope": "api:read"
    }
    ```
    Never includes `refresh_token` or `id_token` (`TokenResponse.id_token` and `TokenResponse.refresh_token` become `Option<String>` with `#[serde(skip_serializing_if = "Option::is_none")]`).
- **Audit log:** Synchronous `audit_logs` insert with `event_type = "oidc.client_credentials_issued"`, `user_id = None`, `metadata = { "client_id": ..., "scope": ... }`.

---

### 5.4 Token Introspection (`POST /oauth/introspect`, RFC 7662)

- **Endpoint:** `POST /oauth/introspect` (`application/x-www-form-urlencoded`: `token` required, `token_type_hint` optional).
- **Rate limit:** `RateLimitBucket::Token`.
- **Authentication:**
  1. If `Authorization: Bearer <key>` is present: validate against `INTERNAL_API_KEY` (constant-time SHA-256 digest comparison; fails closed with `401 invalid_client` if `INTERNAL_API_KEY` is unset or mismatched).
  2. Otherwise: extract `client_secret_basic` or `client_secret_post` credentials, require confidential client (`!is_public`) with valid secret. Public clients or missing/invalid credentials return `401 invalid_client` with `WWW-Authenticate: Basic realm="idwick"`.
- **Validation logic:**
  - Empty/whitespace `token` → `200 OK` `{ "active": false }`.
  - Lookup order: if `token_type_hint == Some("refresh_token")`, check opaque refresh token first then JWT access token; otherwise check JWT access token first then opaque refresh token.
  - **JWT access token:** verify signature via `KeyManager` (all `active`/`verify_only` keys across `EdDSA`/`ES256`/`RS256`), verify `iss == config.issuer`, `token_use == "access"`, `exp > clock.now()`, and if `nbf` is present, `nbf <= clock.now()`.
  - **Opaque refresh token:** SHA-256 lookup in `refresh_tokens`; active iff row exists, `revoked_at.is_none()`, `used_at.is_none()`, and `expires_at > clock.now()`.
- **Response (`200 OK`, `Cache-Control: no-store`, `Pragma: no-cache`):**
  - Inactive (any failure reason): `{ "active": false }`.
  - Active JWT access token:
    ```json
    {
      "active": true,
      "scope": "openid profile",
      "client_id": "my-client",
      "token_type": "Bearer",
      "exp": 1734615000,
      "iat": 1734614100,
      "sub": "<user_id_or_client_id>",
      "aud": "my-client",
      "iss": "https://auth.example.com",
      "jti": "<uuidv7>"
    }
    ```
    (`nbf` included when present on the JWT).
  - Active refresh token:
    ```json
    {
      "active": true,
      "scope": "openid profile",
      "client_id": "my-client",
      "token_type": "refresh_token",
      "exp": 1737206100,
      "iat": 1734614100,
      "sub": "<user_id>",
      "iss": "https://auth.example.com"
    }
    ```
- **Discovery:** Advertise `introspection_endpoint` and `introspection_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"]`.

---

### 5.5 Device Authorization Grant (RFC 8628)

#### `CacheStore` Atomic Extensions (`idwick-core`, `idwick-storage`)
Add two methods to `CacheStore` (implemented in both `MemoryCache` and `ValkeyCache`, covered by the storage contract test suite):
- `async fn set_nx_ex(&self, key: &str, value: &str, ttl: Duration) -> Result<bool, CoreError>`: sets `key` only if it does not exist (`SET key value PX ttl_ms NX`).
- `async fn compare_and_swap(&self, key: &str, expected: &str, new_value: &str, ttl: Duration) -> Result<bool, CoreError>`: atomically replaces `key` with `new_value` and `ttl` iff current value equals `expected` (single Valkey Lua script; write-locked check-and-set in `MemoryCache`).

#### Configuration (`OidcConfig` & `OidcServerConfig`)
- `device_code_ttl`: default `600s` (10 min), min `60s`, max `3600s`.
- `device_poll_interval`: default `5s`, min `1s`, max `60s`.
- `device_verification_url` (author call, analogous to `oidc.login_url`, env `OIDC_DEVICE_VERIFICATION_URL`): optional absolute HTTP(S) URL defaulting to `{issuer}/device`, so headless `SERVE_UI=false` deployments can point `verification_uri` / `verification_uri_complete` to an external frontend.

#### Step 1: `POST /oauth/device_authorization`
- **Rate limit:** `RateLimitBucket::Auth`.
- **Request:** `application/x-www-form-urlencoded` (`client_id`, optional `client_secret`, optional `scope`).
- **Client check:** Authenticate client (confidential clients must present valid secret via Basic or form body; public clients authenticate via `client_id`). Require `"urn:ietf:params:oauth:grant-type:device_code"` in `client.allowed_grants`.
- **Scope check:** Validate requested scopes against `client.allowed_scopes` (if omitted, default to `client.allowed_scopes`).
- **Code generation:**
  - `device_code`: 32 random bytes base64url (no pad). Stored keyed by `oidc:device:code:<sha256(device_code)>`.
  - `user_code`: 8 characters sampled uniformly via `aws-lc-rs` `SystemRandom` from the 20-char unambiguous uppercase consonant alphabet `BCDFGHJKLMNPQRSTVWXZ` (RFC 8628 §6.1), formatted `XXXX-XXXX`. Lookup normalizes input by stripping hyphens/whitespace and uppercasing. Stored as `oidc:device:user:<sha256(normalized_user_code)>` → `<device_code_hash>` via `set_nx_ex` (up to 5 collision retries).
- **State record (`DeviceAuthorizationRecord`):**
  - `client_id`, `scopes`, `user_code_hash`, `status: Pending | Approved { user_id, auth_time, amr } | Denied`, `created_at_unix`, `expires_at_unix`, `interval_secs`, `last_polled_at_unix: Option<i64>`.
- **Response (`200 OK`, `no-store`):**
  ```json
  {
    "device_code": "<opaque>",
    "user_code": "BCDF-GHJK",
    "verification_uri": "https://auth.example.com/device",
    "verification_uri_complete": "https://auth.example.com/device?user_code=BCDF-GHJK",
    "expires_in": 600,
    "interval": 5
  }
  ```

#### Step 2: Headless User Verification API & Optional SPA `/device`
- **`GET /api/v1/oidc/device?user_code=XXXX-XXXX`** (session cookie required; `RateLimitBucket::Auth` rate limit):
  - Normalizes `user_code`, looks up `oidc:device:user:<hash>` → `oidc:device:code:<hash>`.
  - Returns `200 OK` `{ client_id, client_name, scopes, user_code, expires_at }` if `Pending` and not expired; otherwise `404 Not Found` (`device_code_invalid`).
- **`POST /api/v1/oidc/device`** (session cookie + CSRF token required; `RateLimitBucket::Auth` rate limit):
  - Body: `{ user_code, decision: "approve" | "deny" }`.
  - Uses `compare_and_swap` (with bounded retry on concurrent poll timestamp update) to transition `Pending` → `Approved { user_id: auth.user.id, auth_time: auth.session.created_at, amr: auth.session.amr }` or `Denied`, preserving remaining TTL.
  - Deletes `oidc:device:user:<hash>` so the `user_code` cannot be replayed or re-decided.
  - Writes synchronous `audit_logs` entry: `oidc.device_code_approved` or `oidc.device_code_denied` (`user_id`, `client_id`, `scopes`; no codes).
  - Returns `200 OK` `{ status: "approved" | "denied" }`.
- **SPA `/device` page (`frontend/src/features/device/DeviceVerifyPage.tsx`):**
  - Reads optional `?user_code=...` query param.
  - If unauthenticated, redirects to `/login?return_to=<encoded /device?...>`.
  - Lets user enter/confirm `user_code`, displays requesting client name and scopes, and submits Approve/Deny.

#### Step 3: Token Polling (`POST /oauth/token` with `grant_type=urn:ietf:params:oauth:grant-type:device_code`)
- **Rate limit:** `RateLimitBucket::Token`.
- **Client check:** Authenticate client (confidential requires valid secret; public requires `client_id`). Require `"urn:ietf:params:oauth:grant-type:device_code"` in `client.allowed_grants`.
- **State evaluation (using injected `Clock`):**
  1. Fetch `oidc:device:code:<sha256(device_code)>`. If missing → `400 expired_token`.
  2. If `record.client_id != client.client_id` → `400 invalid_grant` (do not delete record so another client cannot DoS a legitimate device).
  3. If `now >= record.expires_at` → delete key, return `400 expired_token`.
  4. **Polling throttle (`slow_down`):** If `record.last_polled_at_unix` is `Some(prev)` and `now - prev < record.interval_secs`, atomically increment `interval_secs += 5` and set `last_polled_at_unix = Some(now)` via `compare_and_swap`, then return `400 slow_down`.
  5. **Pending:** Atomically set `last_polled_at_unix = Some(now)` via `compare_and_swap`, return `400 authorization_pending`.
  6. **Denied:** Atomically consume via `get_del`, return `400 access_denied`.
  7. **Approved:** Atomically consume via `get_del` (guarantees single-use; concurrent or subsequent replay gets `400 expired_token`). Load user, evaluate `AuthPolicy` (`TokenExchange`), run `ClaimsEnricher`, and mint:
     - `access_token` JWT (signed with `client.signing_algorithm`, including `client_id` claim).
     - `id_token` JWT (only when `"openid"` is in granted scopes, signed with `client.signing_algorithm` and algorithm-appropriate `at_hash`).
     - `refresh_token` (only when `"refresh_token"` is in `client.allowed_grants`, persisted in `refresh_tokens`).

#### Discovery Updates
- `device_authorization_endpoint`: `"{issuer}/oauth/device_authorization"`
- `grant_types_supported`: `["authorization_code", "refresh_token", "client_credentials", "urn:ietf:params:oauth:grant-type:device_code"]`

---

### 5.6 Admin UI, OpenAPI 3.1, and SDKs

- **Admin API (`idwick-server/src/routes/v1/admin.rs` & `dto.rs`):**
  - Expose `allowed_grants: Vec<String>` and `signing_algorithm: String` on `AdminOAuthClientDto`, `CreateOAuthClientRequest` (optional, defaulting to `["authorization_code", "refresh_token"]` and `"EdDSA"`), and `UpdateOAuthClientRequest` (optional patch fields).
  - Validate `allowed_grants` / `is_public` / `redirect_uris` / `signing_algorithm` invariants on both create and update.
- **OpenAPI 3.1 (`utoipa`):**
  - Register `/api/v1/oidc/device` (`GET`, `POST`) and device DTOs in `ApiDoc`.
  - Regenerate:
    - `frontend/src/api/schema.d.ts`
    - `sdks/typescript/src/generated/openapi.d.ts`
    - `sdks/python/src/idwick/_generated.py`
- **Admin UI (`frontend/src/features/admin/`):**
  - Add `allowed_grants` checkboxes, `allowed_scopes` input, and `signing_algorithm` select (`EdDSA`, `ES256`, `RS256`) to OAuth client create/edit forms.
  - Disable/clear `client_credentials` grant option when `is_public` is enabled.
- **SDKs (`@idwick/sdk` TypeScript & `idwick` Python):**
  - Update JWT/JWKS verification helpers to accept `["EdDSA", "ES256", "RS256"]` (configurable, defaulting to all three supported algorithms) while continuing to pin `header.alg` to the matched JWK's `alg`.
  - Add thin helpers for `clientCredentialsToken`, `introspectToken`, and `requestDeviceAuthorization` / `exchangeDeviceCode` with unit tests.

---

## 6. Testing & Verification Plan

- **Unit & contract tests:**
  - `idwick-crypto`: `EdDSA`, `ES256`, `RS256` keygen, sign, verify, algorithm-confusion rejection, per-algorithm zero-downtime rotation, and mixed-algorithm JWKS serialization.
  - `idwick-storage`: `set_nx_ex` and `compare_and_swap` contract tests for both `MemoryCache` and `ValkeyCache`; `0008_*` migration and `OAuthClient` persistence for `allowed_grants` and `signing_algorithm`.
- **Security regression & integration tests (`idwick-server/tests/`):**
  - Public client rejected on `client_credentials`; confidential client without `client_credentials` in `allowed_grants` rejected; M2M token has `sub == client_id` and no `refresh_token`/`id_token`.
  - Unauthenticated and public-client requests rejected on `/oauth/introspect`; confidential client and `INTERNAL_API_KEY` accepted; valid JWT (`EdDSA`/`ES256`/`RS256`) returns `active: true`; expired/tampered JWT returns `active: false`; active refresh token returns `active: true`; revoked/used refresh token returns `active: false`.
  - Device Flow end-to-end: `authorization_pending` → `slow_down` (verified deterministically via `FakeClock` + interval increment) → user approval → single-use token issuance → replay rejected; denial returns `access_denied`; expiry returns `expired_token`; wrong client cannot consume another client's `device_code`; rate limiting on `/oauth/device_authorization`, `/oauth/introspect`, and `/api/v1/oidc/device`.
  - Audit log assertions for `oidc.client_credentials_issued`, `oidc.device_code_approved`, `oidc.device_code_denied`, `keys.signing_key_rotated` verifying zero secret/token leakage.
- **CI quality gates:** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --workspace`, frontend `lint`/`typecheck`/`build`, TypeScript SDK `typecheck`/`build`/`test`, Python SDK `ruff`/`pyright`/`pytest`.

---

## 7. Left to the Builder

- Exact Prometheus metric label additions for new grant types (`client_credentials`, `device_code`) and introspection outcomes.
- Exact UI layout, icons, and i18n copy for `/device` and the Admin client form controls (following existing `ConsentPage` and Admin form patterns).
- Internal helper decomposition and module file organization within each crate.
