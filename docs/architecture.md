# Architecture Blueprint

**idwick** uses a **modular Hexagonal (Ports & Adapters)** architecture structured as a lean **Rust Cargo Workspace** with an optional **React + Vite SPA** frontend.

---

## 1. Repository & Workspace Structure

```text
idwick/
├── backend/
│   ├── Cargo.toml                    # Cargo workspace root
│   └── crates/
│       ├── idwick-core/              # Domain models, Newtype IDs, DomainEvents, error types, and Port traits (zero DB/HTTP deps)
│       │   └── src/
│       │       ├── domain/           # User, Identity, Credential, Session, RefreshToken, OAuthClient, SigningKey, AuditEvent
│       │       ├── events/           # Typed DomainEvent definitions & EventBus trait
│       │       ├── ports/            # Storage/UnitOfWork, CacheStore, KeyCipher, IdentityProvider, CredentialFactor, ClaimsEnricher, AuthPolicy
│       │       ├── clock.rs          # Injectable Clock trait (SystemClock / FakeClock)
│       │       ├── ids.rs            # Zero-cost Newtype IDs (UserId, SessionId, ClientId, KeyId, etc.)
│       │       ├── secrets.rs        # secrecy::SecretString / SecretBox re-exports
│       │       └── errors.rs         # Unified domain errors (thiserror)
│       │
│       ├── idwick-crypto/            # Cryptographic adapters (JWT/JWKS EdDSA & RS256, AES-256-GCM KEK, PKCE S256, constant-time HMAC)
│       │
│       ├── idwick-storage/           # Interchangeable storage & cache adapters
│       │   ├── migrations/           # SQLx migrations (PostgreSQL 16+ compatible)
│       │   └── src/
│       │       ├── postgres/         # SQLx PostgreSQL repositories + UnitOfWork transactions
│       │       ├── valkey/           # Fred Valkey/Redis CacheStore + sliding-window rate limiter
│       │       └── memory/           # In-memory adapters for fast, Docker-free unit tests
│       │
│       ├── idwick-oidc/              # Pure OIDC Provider domain service (depends only on idwick-core + idwick-crypto)
│       │   └── src/                  # Discovery, JWKS, Authorize, Token, Refresh Reuse Detection, UserInfo, Revoke
│       │
│       ├── idwick-providers/         # Pluggable authentication providers (Cargo features + runtime registry)
│       │   └── src/
│       │       ├── registry.rs       # ProviderRegistry (config-driven enable/disable)
│       │       ├── google.rs         # v0.2: Google OAuth2/OIDC
│       │       ├── telegram.rs       # v0.3: Multi-bot Telegram Mini App + Login Widget
│       │       ├── webauthn.rs       # v0.4: Passkeys (webauthn-rs)
│       │       ├── email/            # v0.5: Pluggable SMTP EmailSender, Magic Links, Email OTP
│       │       └── password.rs       # v0.5: Optional Email + Password (Argon2id) & HIBP k-Anonymity
│       │
│       └── idwick-server/            # Thin HTTP transport (Axum), DI wiring (AppState), OpenAPI, observability, optional SPA
│           └── src/
│               ├── config.rs         # Declarative YAML + env configuration
│               ├── state.rs          # Dependency injection container (ArcSwap<RuntimeConfig> for hot-reloadable settings)
│               ├── http/             # Trusted-proxy client IP extraction & hybrid Valkey/governor rate limiter
│               ├── observability/    # Structured JSON tracing, Prometheus /metrics, Sentry scrubbing
│               └── routes/           # Independent routers: health, jwks, oidc, v1/auth, v1/profile, v1/sessions, v1/admin, internal, ui
│
├── frontend/                         # Optional React + Vite TypeScript SPA (bundled when SERVE_UI=true)
│   └── src/
│       ├── api/                      # Auto-generated TypeScript types from OpenAPI 3.1 (openapi-typescript)
│       ├── pages/                    # /login, /consent, /profile, /admin
│       └── ...
│
├── docs/                             # Progressive-disclosure documentation (read on demand)
│   ├── architecture.md               # This blueprint
│   └── roadmap.md                    # Incremental release roadmap (v0.1 -> v1.0 -> v2.0+)
│
├── docker-compose.yml                # Default isolated stack (idwick + dedicated postgres:18-alpine + valkey:9-alpine)
├── docker-compose.external.yml       # Optional override for external PostgreSQL 16+ / Valkey/Redis
└── Dockerfile                        # Multi-stage hardened distroless image (non-root, read-only, zero Node.js runtime)
```

---

## 2. Nine Core Architectural Rules (Anti-Legacy Invariants)

1. **Explicit Transaction Boundary (`Unit of Work` / `Tx`):**
   - Storage exposes a transactional context (`Storage::begin()`) so multi-table mutations (e.g., creating `users` + `user_identities` + `audit_logs`, or rotating `refresh_tokens` + revoking `family_id`) execute atomically in a single SQL transaction.
2. **Strict Newtype IDs & `secrecy` Everywhere:**
   - Use zero-cost Newtypes (`UserId(Uuid)`, `SessionId(Uuid)`, `ClientId(String)`, `KeyId(String)`) instead of raw `Uuid`/`String`.
   - Wrap all secrets, tokens, KEKs, client secrets, and bot tokens in `secrecy::SecretString` / `SecretBox` so `Debug`/`Display` always prints `[REDACTED]` and memory is zeroized on drop.
3. **In-Process Domain Event Bus (`DomainEvent`):**
   - Core services publish typed events (`UserCreated`, `LoginSucceeded`, `RefreshTokenReused`, `SessionRevoked`, `ClientUpdated`).
   - Side effects (`AuditSubscriber`, `MetricsSubscriber`, future `BackChannelLogoutSubscriber`) subscribe independently without coupling into OIDC/provider logic.
4. **Strict Layer Separation (`DB Row` ≠ `Domain Model` ≠ `HTTP DTO v1`):**
   - Never expose `sqlx::FromRow` structs directly in HTTP responses. Map database rows to domain models inside `idwick-storage`, and serialize explicit versioned DTOs (`routes::v1::dto`) in `idwick-server`.
5. **Contract Test Suites for All Ports:**
   - Every core port (`CacheStore`, `Storage`, `KeyCipher`, `IdentityProvider`) has a shared contract test suite run against both `memory` adapters and real `PostgreSQL`/`Valkey` containers in CI.
6. **Cargo Feature Flags & Extension Hooks (`ClaimsEnricher`, `AuthPolicy`):**
   - Providers (`provider-google`, `provider-telegram`, `provider-webauthn`, `provider-password`) and integrations (`obs-sentry`, `obs-otlp`, `bundled-ui`) are gated behind Cargo features (enabled by default in standard releases) to prevent accidental cross-module coupling.
   - `idwick-core` exposes `ClaimsEnricher` and `AuthPolicy` extension traits (wired to `Noop` defaults in `v0.1`) so per-client RBAC claims, Adaptive MFA, Organizations, or future CEL/Lua/Wasm policies plug in without refactoring `idwick-oidc`.
7. **Injectable `Clock` Trait:**
   - Never call `Utc::now()` directly inside domain logic. Inject `Clock` (`SystemClock` in production, `FakeClock` in tests) so all token expiration, JWKS rotation, and rate-limit tests are deterministic and instantaneous.
8. **OpenAPI-First Contract & Standardized Error Format:**
   - `utoipa` generates OpenAPI 3.1 (`/openapi.json`, `/docs`), and the frontend generates its TypeScript client types automatically (`openapi-typescript`).
   - `/oauth/*` returns standard OAuth2 errors (`{"error", "error_description"}`).
   - `/api/v1/*` returns **RFC 9457 Problem Details** (`application/problem+json`) with stable machine-readable error `code` values for UI localization.
9. **Versioned Key Encryption (`kek_version`) & Graceful Shutdown:**
   - Encrypted private keys in `signing_keys` store `kek_version` (`SMALLINT`) to enable zero-downtime rotation of `MASTER_ENCRYPTION_KEY`.
   - `idwick-server` handles `SIGTERM`/`SIGINT` with graceful HTTP draining and clean pool shutdown for zero-downtime rolling deploys.

---

## 3. Storage, Cache & Deployment Defaults

- **Recommended Default (Security-First):** `docker-compose.yml` runs **dedicated, isolated** `postgres:18-alpine` and `valkey/valkey:9-alpine` (`--save "" --appendonly no`) inside an `internal: true` Docker network with no host port exposure.
- **External Infrastructure Support:** Setting `DATABASE_URL` and `VALKEY_URL` allows connecting to existing **PostgreSQL 16+** (UUIDv7 generated in Rust via `uuid::Uuid::now_v7()`) and any **RESP-compatible** cache (Valkey 8/9, Redis 7/8, Dragonfly, Garnet).
- **Zero Phone-Home Telemetry:** `idwick` makes no outbound telemetry calls. Operational visibility is provided via internal `Prometheus /metrics` (no PII labels), `audit_logs`, structured JSON logs, and optional Sentry/GlitchTip integration with secret scrubbing.

---

## 4. System Design & Operational Invariants

- **Trusted Reverse Proxy & Client IP Extraction:** Configure explicit `TRUSTED_PROXIES` (CIDR list) and `CLIENT_IP_HEADER` (e.g. `X-Forwarded-For` / `CF-Connecting-IP`). Never trust forwarded IP headers from untrusted peers (prevents rate-limit bypass and proxy-IP lockout).
- **Concurrency & Atomic State Transitions:**
  - Consume OAuth `auth_code` in Valkey via a single atomic **`GETDEL`** (never `GET` + `DEL`).
  - Rotate `refresh_tokens` via atomic `UPDATE ... WHERE id = $1 AND used_at IS NULL RETURNING *` inside a transaction.
  - Guard startup migrations, initial `signing_key` bootstrap, and `oauth_clients` sync with **`pg_advisory_lock`**, backed by a partial unique index `UNIQUE (algorithm) WHERE status = 'active'` (safe for concurrent rolling deploys).
- **Storage Growth & Retention:** Index `expires_at` / `created_at` on `sessions`, `refresh_tokens`, and `audit_logs`; run a periodic background cleanup task for expired sessions/tokens and configurable `AUDIT_RETENTION_DAYS`. Enforce `CHECK (octet_length(preferences::text) <= 4096)` on `users.preferences`.
- **Caching & Degraded Resilience:** Cache public JWKS in-process (`Arc<RwLock<...>>`, invalidated on rotation) to prevent database stampedes on `/.well-known/jwks.json`. Fall back to local in-memory rate limiting (`governor` via `HybridRateLimiter`) if Valkey is temporarily unavailable.
- **External HTTP Timeouts:** Share a single configured `reqwest::Client` with strict timeouts (`connect: 3s`, `request: 10s`) and cache upstream OIDC Discovery/JWKS (e.g. Google) instead of fetching per login.
- **Event Durability Split:** Persist `audit_logs` synchronously inside the same `UnitOfWork` SQL transaction as the auth action. Keep `DomainEvent` in-process for metrics/observability, and use a PostgreSQL **Outbox** table (`v0.6`) with retry/backoff for outbound Webhooks and Back-Channel Logout.
- **Backpressure & Limits:** Enforce explicit Axum request body size limits (`DefaultBodyLimit::max(64 KiB)`) and bounded `sqlx` pool settings (`max_connections`, configurable `connect_timeout_secs`, default `5s`).
