# OIDC Core Expansion (Issue #78) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Expand `idwick`'s OIDC/OAuth 2.1 core with multi-algorithm JWT signing (`EdDSA`, `ES256`, `RS256`), M2M `client_credentials`, RFC 7662 `/oauth/introspect`, RFC 8628 Device Authorization Grant, Admin UI/OpenAPI updates, and TypeScript/Python SDK support.

**Architecture:** Eager multi-algorithm `KeyManager` (bootstrapping `EdDSA`, `ES256`, `RS256` active keys via `aws-lc-rs`, caching per-algorithm active keys and a unified JWKS) paired with generic atomic `set_nx_ex` and `compare_and_swap` primitives on `CacheStore` (Valkey Lua + in-memory `RwLock`) so all Device Flow state transitions stay cleanly inside `idwick-oidc`. `/oauth/introspect` uses the standard RFC 7662 Resource Server model (any confidential client or `INTERNAL_API_KEY`).

**Tech Stack:** Rust 2024 (`aws-lc-rs`, `jsonwebtoken` v12, `sqlx` PostgreSQL 16+, `fred` Valkey/Redis, `axum` 0.8, `utoipa` 5, `secrecy`), React 19 + Vite + TypeScript + `openapi-typescript`, TypeScript SDK (`jose`, `vitest`), Python SDK (`PyJWT[crypto]`, `httpx`, `pydantic`, `pytest`).

**Spec:** [2026-12-19-oidc-m2m-introspect-device-alg-design.md](../specs/2026-12-19-oidc-m2m-introspect-device-alg-design.md)

## Global Constraints

- Zero custom cryptography: use only `aws-lc-rs` and `jsonwebtoken` (`jose` in TS SDK, `PyJWT[crypto]` in Python SDK).
- Zero `.unwrap()`, `.expect()`, or `panic!()` in production Rust paths (`cargo clippy --all-targets -- -D warnings` must pass).
- Wrap all secrets and sensitive codes (`device_code`, `user_code`, `client_secret`, opaque tokens) in `secrecy::SecretString` / `SecretBox`; never log secrets or tokens in tracing, metrics, error bodies, or `audit_logs`.
- All expiration, `nbf`, and `slow_down` polling checks must use the injected `Clock` (`FakeClock` in tests), never system wall-clock.
- PostgreSQL 16+ compatibility on migration `0008_*`; UUIDv7 generated in Rust.
- Headless-first: `SERVE_UI=false` must remain fully functional (`/api/v1/oidc/device` + `oidc.device_verification_url`).
- All git commits, code, comments, and docs in English; Conventional Commits format; signed commits.

## Review Focus

Five implied failure modes not obvious from happy-path descriptions — each is pinned by a dedicated test in its owning task:
1. **Algorithm confusion / cross-key verification (Task 2):** A token signed with `RS256` or `ES256` whose `kid` points to an `EdDSA` JWK (or vice versa) must be rejected even if both keys are in JWKS.
2. **OIDC `at_hash` hash-function mismatch (Task 4):** `ES256`/`RS256` ID tokens must compute `at_hash` with SHA-256 left-half (16 bytes), while `EdDSA` uses SHA-512 left-half (32 bytes).
3. **Introspection `nbf` (not-before) and error-oracle hygiene (Task 5):** A JWT with `nbf` in the future (relative to `FakeClock`) or malformed/garbage `token` input must return HTTP `200` `{"active": false}` with zero error details.
4. **Device `user_code` normalization & concurrent poll/approve race (Task 6):** Submitting `user_code` in lowercase without hyphen (`bcdfghjk`) must match `BCDF-GHJK`; a concurrent poll updating `last_polled_at` must not cause user approval to fail or lose the `Approved` transition.
5. **Cross-client `device_code` theft / DoS (Task 6 & Task 7):** Client B polling `/oauth/token` with Client A's `device_code` must receive `invalid_grant` without deleting or invalidating Client A's pending/approved device record.

---

### Task 1: Domain Types, Migration `0008_*`, and `CacheStore` Atomic Primitives

**Files:**
- Modify: `backend/crates/idwick-core/src/domain/mod.rs`
- Modify: `backend/crates/idwick-core/src/ports/mod.rs`
- Create: `backend/crates/idwick-storage/migrations/0008_oidc_grants_and_signing_alg.sql`
- Modify: `backend/crates/idwick-storage/src/memory/mod.rs`
- Modify: `backend/crates/idwick-storage/src/valkey/mod.rs`
- Modify: `backend/crates/idwick-storage/src/postgres/rows.rs`
- Modify: `backend/crates/idwick-storage/src/postgres/repos.rs`
- Modify: `backend/crates/idwick-storage/tests/contracts/cache.rs`
- Modify: `backend/crates/idwick-storage/tests/contracts/storage.rs`

**Interfaces:**
- Produces in `idwick_core::domain`:
  - `pub enum SigningAlgorithm { EdDsa, Es256, Rs256 }` with `ALL: [Self; 3]`, `as_str(&self) -> &'static str`, `Display`, `FromStr`, `Default` (`EdDsa`).
  - `pub const GRANT_AUTHORIZATION_CODE: &str = "authorization_code";`
  - `pub const GRANT_REFRESH_TOKEN: &str = "refresh_token";`
  - `pub const GRANT_CLIENT_CREDENTIALS: &str = "client_credentials";`
  - `pub const GRANT_DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";`
  - `pub const DEFAULT_OAUTH_GRANTS: &[&str] = &[GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN];`
  - `pub const SUPPORTED_OAUTH_GRANTS: &[&str] = &[GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN, GRANT_CLIENT_CREDENTIALS, GRANT_DEVICE_CODE];`
  - `OAuthClient` fields added: `pub allowed_grants: Vec<String>`, `pub signing_algorithm: SigningAlgorithm`.
- Produces in `idwick_core::ports::CacheStore`:
  - `async fn set_nx_ex(&self, key: &str, value: &str, ttl: Duration) -> Result<bool, CoreError>;`
  - `async fn compare_and_swap(&self, key: &str, expected: &str, new_value: &str, ttl: Duration) -> Result<bool, CoreError>;`

- [ ] **Step 1: Write failing contract tests for `set_nx_ex`, `compare_and_swap`, and `OAuthClient` new fields**
  - In `backend/crates/idwick-storage/tests/contracts/cache.rs`: add contract test exercising `set_nx_ex` (first insert returns `true`, second returns `false`, after expiry returns `true`) and `compare_and_swap` (matching expected returns `true` and updates value, mismatched expected returns `false` leaving value intact, missing key returns `false`).
  - In `backend/crates/idwick-storage/tests/contracts/storage.rs`: update `OAuthClient` fixtures and assert `allowed_grants` and `signing_algorithm` round-trip through create, find, update, and upsert.

- [ ] **Step 2: Run storage tests to verify failure**
  - Run: `cargo test -p idwick-storage`
  - Expected: FAIL (missing `SigningAlgorithm`, `allowed_grants`, `set_nx_ex`, `compare_and_swap`).

- [ ] **Step 3: Implement domain types, migration `0008_*`, `CacheStore` methods, and Postgres/Memory adapters**
  - Add `SigningAlgorithm` and grant constants to `idwick-core/src/domain/mod.rs` and add `allowed_grants` + `signing_algorithm` to `OAuthClient`.
  - Add `set_nx_ex` and `compare_and_swap` to `CacheStore` in `idwick-core/src/ports/mod.rs`.
  - Create `backend/crates/idwick-storage/migrations/0008_oidc_grants_and_signing_alg.sql` adding `allowed_grants TEXT[] NOT NULL DEFAULT ARRAY['authorization_code', 'refresh_token']::TEXT[]` and `signing_algorithm TEXT NOT NULL DEFAULT 'EdDSA' CHECK (signing_algorithm IN ('EdDSA', 'ES256', 'RS256'))`.
  - Implement `set_nx_ex` and `compare_and_swap` in `MemoryCache` (under `RwLock` with expiry check) and `ValkeyCache` (`SET ... PX ... NX` and atomic Lua script `if redis.call('GET', KEYS[1]) == ARGV[1] then redis.call('SET', KEYS[1], ARGV[2], 'PX', tonumber(ARGV[3])) return 1 else return 0 end`).
  - Update `OAuthClientRow` and all `oauth_clients` SQL queries in `postgres/rows.rs` and `postgres/repos.rs`, plus `memory/mod.rs` and any workspace `OAuthClient` struct literals so the workspace compiles.

- [ ] **Step 4: Run storage & workspace build tests**
  - Run: `cargo test -p idwick-core -p idwick-storage`
  - Expected: PASS (all unit and memory contract tests green).

- [ ] **Step 5: Commit**
  - `git add backend/crates/idwick-core backend/crates/idwick-storage` (and any updated `OAuthClient` literals)
  - `git commit -m "feat(core,storage): add SigningAlgorithm, OAuthClient grants, and CacheStore atomic CAS"`

---

### Task 2: Multi-Algorithm JWK, JWT (`EdDSA`, `ES256`, `RS256`), and `KeyManager`

**Files:**
- Modify: `backend/crates/idwick-crypto/src/jwk.rs`
- Modify: `backend/crates/idwick-crypto/src/jwt.rs`
- Modify: `backend/crates/idwick-crypto/src/key_manager.rs`
- Modify: `backend/crates/idwick-crypto/src/oidc.rs`
- Modify: `backend/crates/idwick-crypto/src/lib.rs`
- Test: `backend/crates/idwick-crypto/tests/crypto_security.rs`

**Interfaces:**
- Consumes: `idwick_core::domain::SigningAlgorithm`.
- Produces in `idwick_crypto`:
  - Re-exports `SigningAlgorithm` with extension trait or helper `jwt_algorithm(alg: SigningAlgorithm) -> jsonwebtoken::Algorithm`.
  - `PublicJwk` with optional `crv`, `x`, `y`, `n`, `e` (`skip_serializing_if = "Option::is_none"`).
  - `generate_keypair(algorithm: SigningAlgorithm, kid: &KeyId) -> Result<(PublicJwk, SecretBox<[u8]>), CoreError>` (supporting `EdDsa`, `Es256`, `Rs256` via `aws-lc-rs`).
  - `compute_at_hash(access_token: &str, algorithm: SigningAlgorithm) -> String` (SHA-512 left-half for `EdDsa`, SHA-256 left-half for `Es256`/`Rs256`).
  - `KeyManager::bootstrap(&self) -> Result<Vec<SigningKey>, CoreError>` (bootstraps all 3 algorithms).
  - `KeyManager::sign_jwt_for<T: Serialize>(&self, algorithm: SigningAlgorithm, claims: &T) -> Result<String, CoreError>`.
  - `KeyManager::rotate_for(&self, algorithm: SigningAlgorithm) -> Result<KeyRotationResult, CoreError>` (writes `keys.signing_key_rotated` audit log entry inside the rotation transaction).

- [ ] **Step 1: Write failing crypto tests**
  - In `backend/crates/idwick-crypto/tests/crypto_security.rs`:
    - `multi_algorithm_keygen_sign_verify_roundtrip`: generates `EdDSA`, `ES256`, `RS256` keypairs, verifies JWK fields (`OKP`/`Ed25519`/`x`, `EC`/`P-256`/`x`/`y`, `RSA`/`n`/`e`), signs and verifies JWTs for each.
    - `algorithm_confusion_rejected_across_algorithms` (Review Focus #1): verifies that a JWT signed with `ES256` or `RS256` cannot verify against an `EdDSA` JWK (and vice versa), and mismatched `header.alg` vs `jwk.alg` is rejected.
    - `key_manager_bootstraps_all_algorithms_and_rotates_independently`: calls `bootstrap()`, asserts JWKS contains 3 active keys (`EdDSA`, `ES256`, `RS256`), signs tokens with each, calls `rotate_for(SigningAlgorithm::Rs256)`, verifies old `RS256` token still validates via `verify_only`, new `RS256` token uses new `kid`, `EdDSA`/`ES256` active keys are untouched, and `keys.signing_key_rotated` audit log is recorded without key material.
    - `compute_at_hash_uses_algorithm_specific_digest`: verifies `EdDsa` uses SHA-512 (32 bytes → 43 base64url chars) and `Es256`/`Rs256` use SHA-256 (16 bytes → 22 base64url chars).

- [ ] **Step 2: Run crypto tests to verify failure**
  - Run: `cargo test -p idwick-crypto`
  - Expected: FAIL.

- [ ] **Step 3: Implement multi-algorithm `jwk.rs`, `jwt.rs`, `oidc.rs`, and `key_manager.rs`**
  - Implement `generate_ed25519_keypair`, `generate_es256_keypair` (`EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)`), `generate_rs256_keypair` (`aws_lc_rs::rsa::PrivateDecryptingKey::generate(KeySize::Rsa2048)` → PKCS#8 DER → `aws_lc_rs::rsa::KeyPair::from_pkcs8` for `n`, `e`), dispatched by `generate_keypair`.
  - Update `sign_jwt` and `verify_jwt_with_decoded_header` in `jwt.rs` for `EdDsa`, `Es256`, `Rs256` with strict `kty`/`crv`/`alg`/`kid` pinning.
  - Update `KeyManager` to maintain `active_key_cache: Arc<RwLock<HashMap<SigningAlgorithm, CachedActiveKey>>>`, bootstrap all 3 algorithms, add `sign_jwt_for` and `rotate_for` (recording `keys.signing_key_rotated` audit log in the same `UnitOfWork` transaction).
  - Add `compute_at_hash(access_token, algorithm)` in `oidc.rs` (keeping `compute_at_hash_sha512` delegating to it).

- [ ] **Step 4: Run crypto tests**
  - Run: `cargo test -p idwick-crypto`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git add backend/crates/idwick-crypto`
  - `git commit -m "feat(crypto): support EdDSA, ES256, and RS256 signing, JWKS, and per-algorithm rotation"`

---

### Task 3: CLI `idwick keys rotate --alg <eddsa|es256|rs256>` & JWKS Endpoint Verification

**Files:**
- Modify: `backend/crates/idwick-server/src/main.rs`
- Modify: `backend/crates/idwick-server/src/routes/jwks.rs`
- Test: `backend/crates/idwick-server/tests/cli_commands.rs`
- Test: `backend/crates/idwick-server/tests/jwks_endpoint.rs`

**Interfaces:**
- Consumes: `KeyManager::bootstrap`, `KeyManager::rotate_for`, `SigningAlgorithm`.
- Produces: CLI subcommand `idwick keys rotate [--alg <eddsa|es256|rs256>]` (default `eddsa`).

- [ ] **Step 1: Write failing tests for CLI `--alg` rotation and multi-algorithm JWKS**
  - In `backend/crates/idwick-server/tests/jwks_endpoint.rs`: verify `GET /.well-known/jwks.json` returns all 3 active keys (`EdDSA`, `ES256`, `RS256`) with proper RFC 7517 fields (`kty`, `crv`/`x`/`y` or `n`/`e`, `alg`, `use: "sig"`, `kid`) and never exposes private key parameters (`d`, `p`, `q`).
  - In `backend/crates/idwick-server/tests/cli_commands.rs`: test `rotate_for` across `es256` and `rs256` and verify `keys.signing_key_rotated` audit log entry.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p idwick-server --test jwks_endpoint --test cli_commands`
  - Expected: FAIL.

- [ ] **Step 3: Update CLI `KeysCommand::Rotate` in `main.rs`**
  - Add `#[derive(Debug, Clone, Copy, ValueEnum)] enum CliSigningAlgorithm { Eddsa, Es256, Rs256 }` and `--alg` flag on `KeysCommand::Rotate` (default `Eddsa`).
  - Wire `run_keys_rotate` to call `key_manager.rotate_for(alg)`.

- [ ] **Step 4: Run tests**
  - Run: `cargo test -p idwick-server --test jwks_endpoint --test cli_commands`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git add backend/crates/idwick-server/src/main.rs backend/crates/idwick-server/tests/jwks_endpoint.rs backend/crates/idwick-server/tests/cli_commands.rs`
  - `git commit -m "feat(cli): add --alg flag to idwick keys rotate for EdDSA, ES256, and RS256"`

---

### Task 4: `OidcConfig` Extensions, Shared Token Alignment, and Client Credentials Grant (`idwick-oidc`)

**Files:**
- Modify: `backend/crates/idwick-oidc/src/config.rs`
- Modify: `backend/crates/idwick-oidc/src/error.rs`
- Modify: `backend/crates/idwick-oidc/src/tokens.rs`
- Modify: `backend/crates/idwick-oidc/src/service.rs`
- Modify: `backend/crates/idwick-oidc/src/lib.rs`

**Interfaces:**
- Consumes: `KeyManager::sign_jwt_for`, `compute_at_hash`, `OAuthClient::{allowed_grants, signing_algorithm}`.
- Produces in `idwick_oidc`:
  - `OidcConfig` fields: `device_code_ttl: Duration`, `device_poll_interval: Duration`, `device_verification_url: String` (default `{issuer}/device`).
  - `AccessTokenClaims` additions: `#[serde(skip_serializing_if = "Option::is_none")] pub client_id: Option<String>`, `#[serde(skip_serializing_if = "Option::is_none")] pub nbf: Option<i64>`.
  - `TokenResponse`: `id_token: Option<String>` and `refresh_token: Option<String>` with `#[serde(skip_serializing_if = "Option::is_none")]`.
  - `ClientCredentialsGrantRequest { pub scope: Option<String> }`.
  - `OidcService::issue_client_credentials(&self, config: &OidcConfig, client_auth: &ClientAuth, req: ClientCredentialsGrantRequest, ctx: &RequestContext) -> Result<TokenResponse, OidcError>`.
  - `DiscoveryDocument`: adds `introspection_endpoint`, `introspection_endpoint_auth_methods_supported`, `device_authorization_endpoint`, `id_token_signing_alg_values_supported: ["EdDSA", "ES256", "RS256"]`, and `grant_types_supported` including `client_credentials` and `urn:ietf:params:oauth:grant-type:device_code`.

- [ ] **Step 1: Write failing unit tests in `idwick-oidc`**
  - Test `issue_client_credentials`:
    - Confidential client with `client_credentials` in `allowed_grants` receives JWT access token signed with `client.signing_algorithm` (`EdDSA`, `ES256`, `RS256`), `sub == client_id`, `client_id == Some(client_id)`, `id_token == None`, `refresh_token == None`, `audit_logs` contains `oidc.client_credentials_issued`.
    - Public client rejected (`InvalidClient`).
    - Confidential client without `client_credentials` in `allowed_grants` rejected (`UnauthorizedClient`).
    - Disallowed scope rejected (`InvalidScope`).
  - Test shared alignment:
    - `exchange_authorization_code` signs with `client.signing_algorithm`, computes algorithm-appropriate `at_hash` (Review Focus #2), and omits `refresh_token` when `refresh_token` is absent from `client.allowed_grants`.
    - `refresh_access_token` works for both `openid` tokens (mints `id_token`) and non-`openid` tokens (omits `id_token`).

- [ ] **Step 2: Run `idwick-oidc` tests to verify failure**
  - Run: `cargo test -p idwick-oidc`
  - Expected: FAIL.

- [ ] **Step 3: Implement `config.rs`, `tokens.rs`, `error.rs`, and `service.rs` changes**
  - Add `device_code_ttl`, `device_poll_interval`, `device_verification_url` to `OidcConfig` with bounds validation.
  - Add `AuthorizationPending`, `SlowDown`, `ExpiredToken` variants to `OidcError` (needed in Task 6, clean to add once).
  - Update `build_access_token_claims` (add `client_id`), `build_client_credentials_access_token_claims`, and `build_id_token_claims` (use `compute_at_hash(access_token, client.signing_algorithm)`).
  - Sign tokens with `self.key_manager.sign_jwt_for(client.signing_algorithm, &claims)`.
  - Implement `OidcService::issue_client_credentials` and align `exchange_authorization_code` / `refresh_access_token` / `discovery_document`.

- [ ] **Step 4: Run `idwick-oidc` tests**
  - Run: `cargo test -p idwick-oidc`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git add backend/crates/idwick-oidc`
  - `git commit -m "feat(oidc): add client_credentials grant, per-client signing algorithm, and discovery metadata"`

---

### Task 5: Token Introspection (`POST /oauth/introspect`, RFC 7662)

**Files:**
- Modify: `backend/crates/idwick-oidc/src/service.rs`
- Modify: `backend/crates/idwick-oidc/src/tokens.rs`
- Modify: `backend/crates/idwick-oidc/src/lib.rs`
- Modify: `backend/crates/idwick-server/src/routes/oidc.rs`
- Modify: `backend/crates/idwick-server/src/routes/mod.rs`
- Modify: `backend/crates/idwick-server/src/routes/internal.rs` (make `verify_internal_api_key` `pub(crate)` for reuse)
- Test: `backend/crates/idwick-server/tests/oidc_security.rs`

**Interfaces:**
- Consumes: `KeyManager::verify_jwt`, `verify_internal_api_key`.
- Produces:
  - `IntrospectRequest { pub token: SecretString, pub token_type_hint: Option<String> }`
  - `IntrospectResponse` (RFC 7662 fields, `active: bool`, optional `scope`, `client_id`, `token_type`, `exp`, `iat`, `nbf`, `sub`, `aud`, `iss`, `jti` with `skip_serializing_if = "Option::is_none"`).
  - `OidcService::introspect_token(&self, config: &OidcConfig, caller: IntrospectCaller<'_>, req: IntrospectRequest) -> Result<IntrospectResponse, OidcError>` where `IntrospectCaller<'a> = Client(&'a ClientAuth) | InternalService`.
  - HTTP route `POST /oauth/introspect` + `grant_type=client_credentials` wired in `POST /oauth/token`.

- [ ] **Step 1: Write failing introspection & client_credentials HTTP security regression tests**
  - In `backend/crates/idwick-server/tests/oidc_security.rs`:
    - `client_credentials_flow_end_to_end_and_rejects_public_client`: confidential client gets `EdDSA`/`ES256`/`RS256` M2M token (`sub == client_id`, no `refresh_token`/`id_token`); public client rejected with `401`.
    - `introspect_rejects_unauthenticated_and_public_client`: returns `401 invalid_client`.
    - `introspect_validates_jwt_and_refresh_tokens_with_confidential_client_and_internal_key`:
      - Active JWT (`EdDSA`, `ES256`, `RS256`) → `200 { active: true, sub, client_id, scope, ... }`.
      - Expired JWT (advanced via `FakeClock`) → `200 { active: false }`.
      - Future `nbf` JWT and malformed/garbage token (Review Focus #3) → `200 { active: false }` with no error fields.
      - Active refresh token → `200 { active: true, token_type: "refresh_token", ... }`.
      - Revoked or rotated/used refresh token → `200 { active: false }`.
      - Cross-client introspection by another confidential client (Variant A) and by `Bearer INTERNAL_API_KEY` both succeed.

- [ ] **Step 2: Run `oidc_security` tests to verify failure**
  - Run: `cargo test -p idwick-server --test oidc_security`
  - Expected: FAIL.

- [ ] **Step 3: Implement `introspect_token` in `idwick-oidc` and wire `/oauth/introspect` + `client_credentials` in `idwick-server`**
  - Validate `nbf` (if present: `nbf <= now`) and `exp` (`exp > now`) via injected `Clock` in `verify_access_token`.
  - Implement `OidcService::introspect_token` supporting `token_type_hint` ordering and never leaking errors on invalid tokens.
  - Wire `POST /oauth/introspect` in `routes/oidc.rs` and `routes/mod.rs` with `RateLimitBucket::Token`, supporting `Authorization: Bearer <INTERNAL_API_KEY>` OR confidential `client_secret_basic`/`client_secret_post`.
  - Wire `grant_type=client_credentials` in `POST /oauth/token` in `routes/oidc.rs`.

- [ ] **Step 4: Run `oidc_security` tests**
  - Run: `cargo test -p idwick-server --test oidc_security`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git add backend/crates/idwick-oidc backend/crates/idwick-server`
  - `git commit -m "feat(oidc): add /oauth/introspect (RFC 7662) and wire client_credentials token endpoint"`

---

### Task 6: Device Authorization Grant Core Service (`idwick-oidc`)

**Files:**
- Create: `backend/crates/idwick-oidc/src/device.rs`
- Modify: `backend/crates/idwick-oidc/src/service.rs`
- Modify: `backend/crates/idwick-oidc/src/lib.rs`

**Interfaces:**
- Consumes: `CacheStore::{set_nx_ex, compare_and_swap, get, get_del, delete}`, `OidcConfig::{device_code_ttl, device_poll_interval, device_verification_url}`, `KeyManager::sign_jwt_for`.
- Produces in `idwick_oidc`:
  - `DeviceAuthorizationRequest { pub scope: Option<String> }`
  - `DeviceAuthorizationResponse { pub device_code: String, pub user_code: String, pub verification_uri: String, pub verification_uri_complete: String, pub expires_in: i64, pub interval: i64 }`
  - `DeviceUserCodeInfo { pub client_id: String, pub client_name: String, pub scopes: Vec<String>, pub user_code: String, pub expires_at: OffsetDateTime }`
  - `DeviceCodeGrantRequest { pub device_code: SecretString }`
  - `OidcService::request_device_authorization(&self, config: &OidcConfig, client_auth: &ClientAuth, req: DeviceAuthorizationRequest, ctx: &RequestContext) -> Result<DeviceAuthorizationResponse, OidcError>`
  - `OidcService::get_device_authorization_by_user_code(&self, user_code: &SecretString) -> Result<DeviceUserCodeInfo, OidcError>`
  - `OidcService::resolve_device_authorization(&self, user_code: &SecretString, user_id: UserId, auth_time: OffsetDateTime, amr: Vec<String>, decision: ConsentDecision, ctx: &RequestContext) -> Result<(), OidcError>`
  - `OidcService::exchange_device_code(&self, config: &OidcConfig, client_auth: &ClientAuth, req: DeviceCodeGrantRequest, ctx: &RequestContext) -> Result<TokenResponse, OidcError>`

- [ ] **Step 1: Write failing unit tests in `idwick-oidc/src/device.rs`**
  - `device_flow_pending_slow_down_approve_and_single_use_replay`:
    - Request returns 8-char `XXXX-XXXX` `user_code` from unambiguous alphabet, `verification_uri`, `verification_uri_complete`.
    - First poll returns `AuthorizationPending`.
    - Immediate second poll before `interval` elapses returns `SlowDown` and increases interval by +5s (verified via `FakeClock`).
    - Polling after `interval` (but before `interval + 5`) still returns `SlowDown`; polling after `interval + 5` returns `AuthorizationPending`.
    - User approves with lowercase/unhyphenated `user_code` (Review Focus #4); audit log `oidc.device_code_approved` written without codes.
    - Next poll returns `TokenResponse`; immediate replay of `device_code` returns `ExpiredToken`.
  - `device_flow_denied_and_expired`: denial writes `oidc.device_code_denied` and poll returns `AccessDenied`; advancing `FakeClock` past `device_code_ttl` returns `ExpiredToken`.
  - `device_flow_wrong_client_rejected_without_deleting_record` (Review Focus #5): Client B polling Client A's `device_code` gets `InvalidGrant`, and Client A can still exchange it after approval.
  - `device_flow_concurrent_poll_does_not_break_approval` (Review Focus #4): CAS retry succeeds when `last_polled_at` changes between read and write.

- [ ] **Step 2: Run `idwick-oidc` tests to verify failure**
  - Run: `cargo test -p idwick-oidc`
  - Expected: FAIL.

- [ ] **Step 3: Implement `backend/crates/idwick-oidc/src/device.rs` and wire methods on `OidcService`**
  - Implement `generate_user_code` (uniform sampling from `BCDFGHJKLMNPQRSTVWXZ` via `aws_lc_rs::rand::SystemRandom`), `normalize_user_code`, `DeviceAuthorizationRecord`, CAS retry loop (max 3 retries on concurrent `last_polled_at` update), and all 4 `OidcService` methods.

- [ ] **Step 4: Run `idwick-oidc` tests**
  - Run: `cargo test -p idwick-oidc`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git add backend/crates/idwick-oidc`
  - `git commit -m "feat(oidc): implement RFC 8628 Device Authorization Grant service"`

---

### Task 7: Device Authorization HTTP Endpoints, Config, OpenAPI & Security Regression Tests (`idwick-server`)

**Files:**
- Create: `backend/crates/idwick-server/src/routes/v1/device.rs`
- Modify: `backend/crates/idwick-server/src/routes/v1/mod.rs`
- Modify: `backend/crates/idwick-server/src/routes/v1/dto.rs`
- Modify: `backend/crates/idwick-server/src/routes/oidc.rs`
- Modify: `backend/crates/idwick-server/src/routes/mod.rs`
- Modify: `backend/crates/idwick-server/src/routes/openapi.rs`
- Modify: `backend/crates/idwick-server/src/config.rs`
- Modify: `backend/crates/idwick-server/src/observability/metrics.rs`
- Create: `backend/crates/idwick-server/tests/device_flow_security.rs`

**Interfaces:**
- Consumes: `OidcService::{request_device_authorization, get_device_authorization_by_user_code, resolve_device_authorization, exchange_device_code}`.
- Produces:
  - `POST /oauth/device_authorization` (`RateLimitBucket::Auth`)
  - `POST /oauth/token` handling `grant_type=urn:ietf:params:oauth:grant-type:device_code` (`RateLimitBucket::Token`)
  - `GET /api/v1/oidc/device?user_code=...` (`AuthenticatedSession` + `RateLimitBucket::Auth`, OpenAPI documented)
  - `POST /api/v1/oidc/device` (`AuthenticatedSession` + `verify_csrf` + `RateLimitBucket::Auth`, OpenAPI documented)
  - Config fields: `oidc.device_code_ttl_secs` (default 600), `oidc.device_poll_interval_secs` (default 5), `oidc.device_verification_url` (optional, default `{issuer}/device`).

- [ ] **Step 1: Write failing integration & security regression tests in `device_flow_security.rs`**
  - End-to-end Device Flow over HTTP (`POST /oauth/device_authorization` → `GET /api/v1/oidc/device` → `POST /api/v1/oidc/device` → `POST /oauth/token` with `grant_type=urn:ietf:params:oauth:grant-type:device_code`), verifying `FakeClock` `slow_down`, `device_code` replay rejection, denial, wrong-client rejection, CSRF requirement on `POST /api/v1/oidc/device`, and rate limiting on `/oauth/device_authorization` and `/api/v1/oidc/device`.
  - Verify `/.well-known/openid-configuration` advertises `device_authorization_endpoint`, `introspection_endpoint`, `id_token_signing_alg_values_supported: ["EdDSA", "ES256", "RS256"]`, and all 4 `grant_types_supported`.
  - Verify custom `oidc.device_verification_url` works when `SERVE_UI=false`.

- [ ] **Step 2: Run `device_flow_security` tests to verify failure**
  - Run: `cargo test -p idwick-server --test device_flow_security`
  - Expected: FAIL.

- [ ] **Step 3: Implement HTTP routes, DTOs, OpenAPI paths, config wiring, and metrics labels**
  - Add `device_code_ttl_secs`, `device_poll_interval_secs`, `device_verification_url` to `OidcServerConfig` in `config.rs` and map into `OidcConfig`.
  - Add `DeviceVerificationInfoResponse`, `DeviceDecisionRequest`, `DeviceDecisionResponse` in `dto.rs` with `ToSchema`.
  - Implement `routes/v1/device.rs` (`get_device_verification`, `submit_device_decision`) with `RateLimitBucket::Auth` and `verify_csrf`, register in `routes/v1/mod.rs` and `routes/openapi.rs`.
  - Add `POST /oauth/device_authorization` and `grant_type=urn:ietf:params:oauth:grant-type:device_code` in `routes/oidc.rs` (mapping `AuthorizationPending`, `SlowDown`, `ExpiredToken` to HTTP `400`).
  - Add `ClientCredentials` and `DeviceCode` variants to `OidcGrantType` in `observability/metrics.rs`.

- [ ] **Step 4: Run `device_flow_security` and `oidc_security` tests**
  - Run: `cargo test -p idwick-server --test device_flow_security --test oidc_security`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git add backend/crates/idwick-server`
  - `git commit -m "feat(server): add RFC 8628 device authorization endpoints, config, and security tests"`

---

### Task 8: Admin Client API (`allowed_grants`, `signing_algorithm`) & Declarative YAML Config

**Files:**
- Modify: `backend/crates/idwick-server/src/routes/v1/admin.rs`
- Modify: `backend/crates/idwick-server/src/routes/v1/dto.rs`
- Modify: `backend/crates/idwick-server/src/config.rs`
- Modify: `config.example.yml`
- Modify: `.env.example`
- Test: `backend/crates/idwick-server/tests/admin_api.rs`

**Interfaces:**
- Consumes: `SigningAlgorithm`, `SUPPORTED_OAUTH_GRANTS`, `DEFAULT_OAUTH_GRANTS`.
- Produces:
  - `AdminOAuthClientDto`: adds `pub allowed_grants: Vec<String>`, `pub signing_algorithm: String`.
  - `CreateOAuthClientRequest`: adds optional `allowed_grants: Option<Vec<String>>`, `signing_algorithm: Option<String>`.
  - `UpdateOAuthClientRequest`: adds optional `allowed_grants: Option<Vec<String>>`, `signing_algorithm: Option<String>`.
  - `DeclarativeOAuthClientConfig`: adds optional `allowed_grants` and `signing_algorithm`.

- [ ] **Step 1: Write failing tests in `backend/crates/idwick-server/tests/admin_api.rs`**
  - Creating confidential M2M client with `allowed_grants: ["client_credentials"]`, `redirect_uris: []`, `allowed_scopes: ["api:read"]`, `signing_algorithm: "RS256"` succeeds and returns those fields.
  - Creating public client with `allowed_grants: ["client_credentials"]` fails with `400`.
  - Updating existing client to `signing_algorithm: "ES256"` and adding `urn:ietf:params:oauth:grant-type:device_code` succeeds; invalid `signing_algorithm` or unknown grant fails with `400`.
  - Creating client with `authorization_code` and empty `redirect_uris` still fails with `400`, and omitted `allowed_scopes` still defaults to `["openid"]`.

- [ ] **Step 2: Run `admin_api` tests to verify failure**
  - Run: `cargo test -p idwick-server --test admin_api`
  - Expected: FAIL.

- [ ] **Step 3: Implement Admin API DTO/validation updates, declarative config fields, and example config docs**
  - Update `dto.rs`, `admin.rs` (`validate_grants`, `validate_signing_algorithm`, conditional `redirect_uris`/`allowed_scopes` rules), `config.rs` (`DeclarativeOAuthClientConfig`), `config.example.yml`, and `.env.example`.

- [ ] **Step 4: Run `admin_api` and full backend test suite**
  - Run: `cargo test --workspace`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git add backend/crates/idwick-server config.example.yml .env.example`
  - `git commit -m "feat(admin): expose allowed_grants and signing_algorithm on OAuth clients"`

---

### Task 9: Frontend SPA — `/device` Page, Admin Client Form & OpenAPI Schema Regeneration

**Files:**
- Modify: `frontend/src/api/schema.d.ts` (regenerated via `idwick openapi`)
- Create: `frontend/src/features/device/DeviceVerifyPage.tsx`
- Modify: `frontend/src/App.tsx`
- Modify: `frontend/src/features/admin/clients/ClientFormDialog.tsx`
- Modify: `frontend/src/features/admin/clients/ClientsPage.tsx`
- Modify: `frontend/src/features/admin/clients/client-utils.ts`
- Modify: `frontend/src/locales/en/translation.json` (and any other locale files in `frontend/src/locales/`)

**Interfaces:**
- Consumes: OpenAPI endpoints `GET /api/v1/oidc/device`, `POST /api/v1/oidc/device`, updated `/api/v1/admin/clients` schema.
- Produces: SPA route `/device` and Admin client form controls for `allowed_grants`, `allowed_scopes`, and `signing_algorithm`.

- [ ] **Step 1: Regenerate OpenAPI schema for frontend**
  - Run: `cargo run --manifest-path backend/Cargo.toml -p idwick-server -- openapi > /tmp/idwick-openapi.json && cd frontend && npx openapi-typescript /tmp/idwick-openapi.json -o src/api/schema.d.ts`
  - Expected: `frontend/src/api/schema.d.ts` includes `/api/v1/oidc/device` and `allowed_grants`/`signing_algorithm`.

- [ ] **Step 2: Implement `/device` page (`DeviceVerifyPage.tsx`) and register route in `App.tsx`**
  - Mirror `ConsentPage.tsx` patterns: read `?user_code=` query param, redirect unauthenticated users to `/login?return_to=...`, allow code entry/lookup (`GET /api/v1/oidc/device`), display client name + requested scopes, and submit Approve/Deny (`POST /api/v1/oidc/device` with CSRF header).

- [ ] **Step 3: Update Admin OAuth Client form (`ClientFormDialog.tsx`, `ClientsPage.tsx`, `client-utils.ts`) and locales**
  - Add `allowed_grants` checkboxes (`authorization_code`, `refresh_token`, `client_credentials`, `urn:ietf:params:oauth:grant-type:device_code`) — automatically disabling/unchecking `client_credentials` when `is_public` is toggled on.
  - Ensure `allowed_scopes` input and `signing_algorithm` select (`EdDSA`, `ES256`, `RS256`) are editable in create/edit flows, and allow empty `redirect_uris` when `authorization_code` is unchecked.
  - Display `signing_algorithm` and `allowed_grants` badges in `ClientsPage.tsx`.
  - Add i18n keys to all locale files.

- [ ] **Step 4: Run frontend verification**
  - Run: `cd frontend && npm run lint && npm run typecheck && npm run build`
  - Expected: PASS with zero errors/warnings.

- [ ] **Step 5: Commit**
  - `git add frontend`
  - `git commit -m "feat(ui): add /device verification page and admin client grant/algorithm controls"`

---

### Task 10: TypeScript & Python SDK Updates, OpenAPI Regeneration, and Full CI Verification

**Files:**
- Modify: `sdks/typescript/src/generated/openapi.d.ts`
- Modify: `sdks/typescript/src/jwt.ts`
- Modify: `sdks/typescript/src/oidc.ts`
- Modify: `sdks/typescript/src/index.ts`
- Modify: `sdks/typescript/tests/jwt-jwks.test.ts`
- Modify: `sdks/typescript/tests/client-oidc.test.ts`
- Modify: `sdks/python/src/idwick/_generated.py`
- Modify: `sdks/python/src/idwick/jwt.py`
- Modify: `sdks/python/src/idwick/client.py`
- Modify: `sdks/python/src/idwick/models.py`
- Modify: `sdks/python/src/idwick/__init__.py`
- Modify: `sdks/python/tests/test_jwt_jwks.py`
- Modify: `sdks/python/tests/test_client.py`

**Interfaces:**
- Consumes: OpenAPI 3.1 document from `idwick openapi`.
- Produces:
  - Both SDKs default `algorithms` allowlist to `["EdDSA", "ES256", "RS256"]` while strictly pinning `header.alg` to matched JWK `alg`.
  - TS SDK helpers: `requestClientCredentialsToken`, `introspectToken`, `requestDeviceAuthorization`, `exchangeDeviceCode` + updated `DiscoveryDocument`.
  - Python SDK helpers: `client_credentials_token`, `introspect_token`, `request_device_authorization`, `exchange_device_code` + updated `DiscoveryDocument` / `IntrospectResponse` / `DeviceAuthorizationResponse` models.

- [ ] **Step 1: Regenerate OpenAPI types for TS and Python SDKs**
  - Run: `cargo run --manifest-path backend/Cargo.toml -p idwick-server -- openapi > /tmp/idwick-openapi.json`
  - TS SDK: `cd sdks/typescript && npm run api:generate`
  - Python SDK: `cd sdks/python && uv run datamodel-code-generator --input /tmp/idwick-openapi.json --input-file-type openapi --output src/idwick/_generated.py --output-model-type pydantic_v2.BaseModel --target-python-version 3.11`

- [ ] **Step 2: Write failing SDK tests for `ES256`/`RS256` JWT verification and M2M / Introspection / Device helpers**
  - TS SDK: test `verifyAccessToken` with `EdDSA`, `ES256`, and `RS256` JWKS; test `requestClientCredentialsToken`, `introspectToken`, `requestDeviceAuthorization`, `exchangeDeviceCode`.
  - Python SDK: test `verify_access_token` with `EdDSA`, `ES256`, and `RS256` JWKS; test `client_credentials_token`, `introspect_token`, `request_device_authorization`, `exchange_device_code`.

- [ ] **Step 3: Implement SDK updates and run SDK test suites**
  - Update TS SDK (`jwt.ts`, `oidc.ts`, `index.ts`) and Python SDK (`jwt.py`, `client.py`, `models.py`, `__init__.py`).
  - Run TS SDK: `cd sdks/typescript && npm run typecheck && npm run build && npm test`
  - Run Python SDK: `cd sdks/python && uv run ruff check . && uv run pyright && uv run pytest`
  - Expected: PASS.

- [ ] **Step 4: Run full workspace CI verification**
  - Run:
    - `cargo fmt --manifest-path backend/Cargo.toml --check`
    - `cargo clippy --manifest-path backend/Cargo.toml --all-targets -- -D warnings`
    - `cargo test --manifest-path backend/Cargo.toml --workspace`
    - `cd frontend && npm run lint && npm run typecheck && npm run build`
  - Expected: All green with zero warnings.

- [ ] **Step 5: Commit**
  - `git add sdks`
  - `git commit -m "feat(sdks): add ES256/RS256 verification and M2M/introspect/device helpers"`
