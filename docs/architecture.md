# Architecture blueprint

**idwick** uses a hexagonal (ports and adapters) architecture in a Rust Cargo workspace, with an optional React + Vite SPA frontend.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/architecture-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="../assets/architecture-light.svg" />
  <img src="../assets/architecture-light.svg" alt="idwick architecture: browser, mobile, backend SDKs, and homelab proxies connect to idwick-server (Axum) over OIDC, REST, ForwardAuth, and real-time SSE; core crates handle OIDC 1.0, pluggable auth providers, and Ed25519/AES-256-GCM crypto, backed by PostgreSQL 16+ or single-file SQLite WAL, Valkey 9 or MemoryCache, async Outbox delivery, and optional offline MaxMind GeoIP." width="100%" />
</picture>

---

## 1. Repository and workspace layout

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
│       │   ├── migrations_sqlite/    # Consolidated SQLx migrations (embedded SQLite WAL)
│       │   └── src/
│       │       ├── postgres/         # SQLx PostgreSQL repositories + UnitOfWork transactions
│       │       ├── sqlite/           # SQLx SQLite WAL adapter (single-writer BEGIN IMMEDIATE + concurrent reader pool)
│       │       ├── valkey/           # redis-rs Valkey/Redis CacheStore + sliding-window rate limiter
│       │       └── memory/           # In-memory adapters for fast tests & single-instance SQLite mode
│       │
│       ├── idwick-oidc/              # Pure OIDC Provider domain service (depends only on idwick-core + idwick-crypto)
│       │   └── src/                  # Discovery, JWKS, Authorize, Token, Refresh Reuse Detection, UserInfo, Revoke
│       │
│       ├── idwick-mcp-gateway/       # Optional Unified MCP Gateway (POST /mcp Streamable HTTP proxy, RBAC, bundles)
│       │
│       ├── idwick-providers/         # Pluggable authentication providers (Cargo features + runtime registry)
│       │   └── src/
│       │       ├── registry.rs       # ProviderRegistry (config-driven enable/disable)
│       │       ├── google.rs         # Google OAuth2/OIDC
│       │       ├── telegram.rs       # Multi-bot Telegram Mini App + Login Widget
│       │       ├── webauthn.rs       # Passkeys (webauthn-rs)
│       │       ├── email/            # Pluggable SMTP EmailSender, Magic Links, Email OTP
│       │       └── password.rs       # Optional Email + Password (Argon2id) & HIBP k-Anonymity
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
│       ├── api/                      # Auto-generated TypeScript types and Fetch client from OpenAPI 3.1 (orval)
│       ├── pages/                    # /login, /consent, /profile, /admin
│       └── ...
│
├── docs/                             # Documentation (read on demand)
│   ├── architecture.md               # This document
│   ├── benchmarks.md                 # k6 load, latency, and RAM benchmarks
│   ├── headless-api.md               # Headless OpenAPI 3.1 integration guide
│   ├── operations.md                 # CLI, key rotation, and GitOps operations
│   ├── production-hardening.md       # Production security checklist
│   ├── roadmap.md                    # Release roadmap
│   ├── upgrading.md                  # Upgrade and migration guide
│   └── windows-quickstart.md         # Native Windows local testing & setup guide
│
├── docker-compose.yml                # Default isolated stack (idwick + dedicated postgres:18-alpine + valkey:9-alpine)
├── docker-compose.external.yml       # Optional override for external PostgreSQL 16+ / Valkey/Redis
├── docker-compose.sqlite.yml         # Single-container zero-dependency stack (embedded SQLite WAL + in-memory cache)
└── Dockerfile                        # Multi-stage distroless image (non-root, read-only, no Node.js runtime)
```

---

## 2. Core architectural rules

1. **Explicit transaction boundary (`UnitOfWork` / `Tx`).** Storage exposes `Storage::begin()` so multi-table writes (such as creating `users`, `user_identities`, and `audit_logs`, or rotating `refresh_tokens` and revoking `family_id`) run in one SQL transaction.
2. **Newtype IDs and `secrecy` for secrets.** Use zero-cost Newtypes (`UserId(Uuid)`, `SessionId(Uuid)`, `ClientId(String)`, `KeyId(String)`) instead of raw `Uuid` or `String`. Wrap secrets, tokens, KEKs, client secrets, and bot tokens in `secrecy::SecretString` or `SecretBox` so `Debug` and `Display` print `[REDACTED]` and memory is zeroized on drop.
3. **In-process domain event bus (`DomainEvent`).** Core services publish typed events (`UserCreated`, `LoginSucceeded`, `RefreshTokenReused`, `SessionRevoked`, `ClientUpdated`). Subscribers (`AuditSubscriber`, `MetricsSubscriber`, future `BackChannelLogoutSubscriber`) handle side effects without coupling into OIDC or provider code.
4. **Layer separation (`DB Row` != `Domain Model` != `HTTP DTO v1`).** Do not return `sqlx::FromRow` structs from HTTP handlers. Map rows to domain types in `idwick-storage` and serialize versioned DTOs (`routes::v1::dto`) in `idwick-server`.
5. **Shared contract tests for ports.** Each core port (`CacheStore`, `Storage`, `KeyCipher`, `IdentityProvider`) has a contract test suite that runs against both `memory` adapters and real PostgreSQL/Valkey containers in CI.
6. **Cargo feature flags and extension hooks (`ClaimsEnricher`, `AuthPolicy`).** Providers (`provider-google`, `provider-telegram`, `provider-webauthn`, `provider-password`) and integrations (`obs-sentry`, `obs-otlp`, `bundled-ui`) sit behind Cargo features (enabled by default in standard builds) to keep module boundaries clear. `idwick-core` defines `ClaimsEnricher` and `AuthPolicy` traits so per-client RBAC claims, Adaptive MFA, Organizations, or CEL/Lua/Wasm policies can plug in without changing `idwick-oidc`.
7. **Injectable `Clock` trait.** Do not call `Utc::now()` in domain logic. Inject `Clock` (`SystemClock` in production, `FakeClock` in tests) so token expiration, JWKS rotation, and rate-limit tests are deterministic.
8. **OpenAPI contract and error format.** `utoipa` generates OpenAPI 3.1 (`/openapi.json`, `/docs`), and the frontend and TypeScript SDK generate TypeScript types/clients via `orval`. `/oauth/*` returns standard OAuth2 errors (`{"error", "error_description"}`). `/api/v1/*` returns RFC 9457 Problem Details (`application/problem+json`) with stable error `code` values for UI localization.
9. **Versioned key encryption (`kek_version`) and graceful shutdown.** Encrypted private keys in `signing_keys` store `kek_version` (`SMALLINT`) for zero-downtime `MASTER_ENCRYPTION_KEY` rotation. `idwick-server` handles `SIGTERM` and `SIGINT` by draining HTTP connections and closing pools cleanly.

---

## 3. Storage, cache, and deployment defaults

- **Default Compose stack:** `docker-compose.yml` runs dedicated `postgres:18-alpine` and `valkey/valkey:9-alpine` (`--save "" --appendonly no`) inside an `internal: true` Docker network with no host ports exposed.
- **Single-container SQLite WAL mode:** `docker-compose.sqlite.yml` runs a single `idwick` container with `DATABASE_URL=sqlite:///data/idwick.db` using `idwick-storage::sqlite` (bundled `libsqlite3-sys`, `journal_mode = WAL`, `foreign_keys = ON`, `busy_timeout = 5000`, `synchronous = NORMAL`, `temp_store = MEMORY`, dedicated single-writer `BEGIN IMMEDIATE` pool + concurrent read-only pool). When `VALKEY_URL` is unset with `sqlite://`, idwick automatically selects `MemoryCache`, local `governor` rate limiting, and in-process `SessionEventHub` broadcast (single-instance only; `postgres://` without `VALKEY_URL` still fails fast unless `CACHE_BACKEND=memory` is explicitly set).
- **External infrastructure:** Set `DATABASE_URL` and `VALKEY_URL` to connect to existing PostgreSQL 16+ (UUIDv7 generated in Rust via `uuid::Uuid::now_v7()`) and any RESP-compatible cache (Valkey 8/9, Redis 7/8, Dragonfly, Garnet).
- **No telemetry:** `idwick` sends no outbound telemetry. Observability comes from internal Prometheus `/metrics` (no PII labels), `audit_logs`, JSON logs, and optional Sentry/GlitchTip reporting with secret scrubbing.

---

## 4. Operational invariants

- **Trusted reverse proxy and client IP extraction:** Configure `TRUSTED_PROXIES` (CIDR list) and `CLIENT_IP_HEADER` (e.g. `X-Forwarded-For` or `CF-Connecting-IP`). Forwarded IP headers from untrusted peers are ignored to prevent rate-limit bypass and proxy-IP lockout.
- **Atomic state transitions:**
  - Consume OAuth `auth_code` in Valkey with a single `GETDEL` (never `GET` then `DEL`).
  - Rotate `refresh_tokens` with `UPDATE ... WHERE id = $1 AND used_at IS NULL RETURNING *` inside a transaction.
  - Guard startup migrations, initial `signing_key` bootstrap, and `oauth_clients` sync with `pg_advisory_lock`, backed by a partial unique index `UNIQUE (algorithm) WHERE status = 'active'`.
- **Storage retention:** Index `expires_at` and `created_at` on `sessions`, `refresh_tokens`, and `audit_logs`. A background task deletes expired sessions/tokens and old audit entries per `AUDIT_RETENTION_DAYS`. `users.preferences` has `CHECK (octet_length(preferences::text) <= 4096)`.
- **Caching and fallback:** Public JWKS is cached in-process (`Arc<RwLock<...>>`, invalidated on rotation) to avoid database load on `/.well-known/jwks.json`. If Valkey is unreachable, `HybridRateLimiter` falls back to local in-memory `governor` limits.
- **External HTTP timeouts:** A shared `reqwest::Client` enforces `connect: 3s` and `request: 10s` timeouts and caches upstream OIDC Discovery/JWKS (e.g. Google) across logins.
- **Event durability & instant session kickout:** `audit_logs` are written synchronously inside the same `UnitOfWork` transaction as the auth action. `DomainEvent` stays in-process for metrics and tracing; outbound Webhooks and Back-Channel Logout use an Outbox table woken immediately via `tokio::sync::Notify` on enqueue (with retry and exponential backoff). Real-time browser session kickout fans out `SessionInvalidationEvent` over Valkey Pub/Sub (`idwick:session_events`, with automatic in-process broadcast fallback) to `GET /api/v1/auth/session/events` SSE streams (`Cache-Control: no-store`, `X-Accel-Buffering: no`, bounded per-session and global connection caps). Interactive `access_token` JWTs carry the OIDC `sid` claim so `POST /oauth/introspect` verifies `oidc_client_sessions.revoked_at IS NULL` in real time per device without affecting other active devices or M2M `client_credentials` tokens.
- **Backpressure and limits:** Axum enforces `DefaultBodyLimit::max(64 KiB)`, SSE streams enforce bounded per-session (5) and global (10,000) connection caps, and `sqlx` uses bounded pool settings (`max_connections`, configurable `connect_timeout_secs`, default `5s`).
