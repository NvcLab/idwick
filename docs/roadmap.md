# idwick roadmap

> **Status:** `v1.0.0` stable released.
> Scope evolves under SemVer `v1.x` compatibility while keeping the core small (~18 MB RSS) and auditable.

---

## `v0.1` — Foundation and OIDC core (released as `v0.1.0`)

- [x] **Workspace and CLI:** 6-crate Rust Cargo workspace (`docs/architecture.md`), `ClaimsEnricher` and `AuthPolicy` hooks (`Noop` defaults), `ArcSwap<RuntimeConfig>`, and `clap` CLI (`serve`, `doctor`, `keys generate-kek`, `keys rotate`).
- [x] **Deployment defaults:** Isolated `docker-compose.yml` (`postgres:18-alpine` + `valkey/valkey:9-alpine` on an `internal: true` network), external PostgreSQL 16+ / RESP cache override, multi-stage distroless `Dockerfile`, and CI (`fmt`, `clippy`, `test`, `cargo-audit`/`cargo-deny`, `Gitleaks`).
- [x] **Storage and migrations:** PostgreSQL 16+ schema (`users` with `locale`/`zoneinfo`/`preferences JSONB <= 4 KiB`, `user_identities`, `user_credentials`, `oauth_clients`, `sessions`, `refresh_tokens`, `signing_keys` with `kek_version`, `audit_logs`), transactional `UnitOfWork`, `pg_advisory_lock`, periodic retention cleanup, and port contract tests.
- [x] **Cryptography and JWKS:** `EdDSA` (`Ed25519`), `AES-256-GCM` KEK encryption (`kek_version`), zero-downtime key rotation (`active` -> `verify_only` -> `retired`), in-process JWKS cache, `Cache-Control` + `ETag`.
- [x] **OIDC core:** Discovery, `/oauth/authorize` (exact `redirect_uri`, mandatory PKCE `S256`, `state`/`nonce`, atomic `GETDEL` `auth_code`), `/oauth/token` (15m JWT + 30d rotating refresh tokens with family reuse detection), `/oauth/userinfo`, `/oauth/revoke`, `/oauth/logout` (RP-Initiated Logout), `TRUSTED_PROXIES`, Valkey/local-fallback rate limiting, and security test suite.

## `v0.2` — Google auth, headless API, admin, and SPA UI (released as `v0.2.0`)

- [x] **Authentication and sessions:** `IdentityProvider` trait + Google OAuth2/OIDC (`provider_user_id` matching, JIT provisioning, cached upstream Discovery/JWKS, `reqwest` timeouts), `HttpOnly; Secure; SameSite=Lax` SSO sessions.
- [x] **Headless API:** OpenAPI 3.1 (`utoipa` + `/docs`), RFC 9457 Problem Details errors, generated TypeScript types/clients (`orval`), `/api/v1/profile`, and `/api/v1/sessions`.
- [x] **Admin API and UI (`/admin`):** RBAC `admin` role, `idwick admin promote`, OIDC client management (copy-paste integration snippets + built-in OIDC tester and JWT decoder), user/session management, and `audit_logs` viewer.
- [x] **Optional React + Vite SPA (`SERVE_UI=true/false`):** `/login`, `/consent`, `/profile`, `/admin` with branding customization (logo, colors, dark mode) and `i18n`.
- [x] **Integrations:** ForwardAuth (`GET /api/v1/auth/forward` for Caddy/Nginx/Traefik), internal batch profile lookup (`POST /internal/users/batch`), `idwick serve --dev` sandbox mode, and `examples/`.
- [x] **Observability and distribution:** Internal Prometheus `/metrics` (no PII labels), transactional `audit_logs`, JSON logs, optional Sentry/GlitchTip with secret scrubbing, and GHCR release workflow.

## `v0.3` — Telegram auth, multi-provider linking, and thin SDKs (released as `v0.3.0`)

- [x] Multi-bot Telegram registry (`bot_id` -> encrypted `bot_token`), internal `POST /internal/auth/telegram-miniapp` (constant-time HMAC-SHA256 `initData` + `auth_date`), Telegram Login Widget, Telegram OIDC, and Telegram OTP.
- [x] Explicit authenticated account linking and unlinking (Google, Telegram, GitHub, Discord, Apple) in `/profile` with conflict checks (no silent email auto-merge).
- [x] External OAuth2/OIDC providers: GitHub, Discord, Apple, and custom OIDC IdP.
- [x] Official thin SDKs (OpenAPI-generated types + helpers): Python (`idwick[fastapi]`) and TypeScript (`@idwick/sdk`).

## `v0.4` — Passkeys / WebAuthn (released as `v0.4.0`)

- [x] Passkey / YubiKey registration and management in `/profile` (`webauthn-rs`).
- [x] Passwordless sign-in (Conditional UI / discoverable credentials) and WebAuthn security tests.

## `v0.5` — Email, password, magic links, and 2FA (released as `v0.5.0`)

- [x] Optional Email + Password (`Argon2id`, disabled by default) with Have I Been Pwned k-Anonymity breach check.
- [x] `EmailSender` (SMTP via env or Admin UI), Magic Links, Email OTP, email verification, and password reset emails.
- [x] Anti-abuse checks (Cloudflare Turnstile, hCaptcha, SHA-256 PoW, optional disposable-email blocking).
- [x] 2FA: TOTP (encrypted with `kek_version`), Email OTP, WebAuthn second factor, and single-use backup codes with `amr` claim propagation.

## `v0.6` — Advanced OIDC, RBAC, webhooks, and observability (released as `v0.6.0`)

- [x] Client Credentials flow (M2M), `/oauth/introspect` (RFC 7662), Device Authorization Grant (RFC 8628), and `ES256`/`RS256` signing alongside `EdDSA`.
- [x] Custom claims (`ClaimsEnricher`), per-client RBAC roles (`user_client_roles`), and audited impersonation (configurable consent mode + short TTL + mandatory `audit_logs` entry).
- [x] PostgreSQL Outbox for OIDC Back-Channel Logout, HMAC-SHA256 webhooks with retries, and `audit_logs` export (Webhook / Syslog).
- [x] Optional OpenTelemetry (`OTLP`) export, Rust SDK crate (`idwick-sdk`), unified `/admin` & `/profile` SPA shell, route code-splitting, and Brotli/gzip precompressed static assets.

## `v0.7` — Account governance, security alerts, and privacy (released as `v0.7.0`)

- [x] **Registration policies and moderation:** invite-only & closed registration (single-use invite codes in `/admin/invites` with optional Outbox email delivery), email domain allowlist, `/admin/settings` typed runtime overrides, and user suspend/ban (`AccountStatusAuthPolicy`, real-time `/oauth/introspect`, instant revocation of sessions and refresh-token families).
- [x] **Real-time instant session kickout:** SSE push (`GET /api/v1/auth/session/events`) over Valkey Pub/Sub with in-process broadcast fallback, global SPA `401`/`403` guard + `BroadcastChannel` tab sync, `sid`-aware `/oauth/introspect`, and immediate `Notify`-driven Outbox Back-Channel Logout.
- [x] **Step-up authentication:** OIDC `acr_values` (`urn:idwick:aal:1`/`aal:2`) and `max_age` enforcement with mandatory `session_hash` rotation, on-the-fly AAL2 enrollment, OAuth-only re-auth, built-in `/profile` sensitive-action re-verification, and full support across TypeScript, Python, and Rust SDKs.
- [x] **Security alerts and activity feed:** new-device / new-IP (`/24`, `/64`) login alerts via Email and Telegram (Outbox + KEK-encrypted revoke tokens) with prefetch-safe `POST` one-click session revoke, plus a sanitized personal security activity feed in `/profile/activity`.
- [x] **GDPR self-service:** allowlisted JSON personal data export ("Download my data") and self-service account deletion (`disabled` by default, configurable `grace_period` with restricted `/profile` cancellation screen or `immediate` cascade).

## `v0.8` — Self-host presets and SQLite mode (released as `v0.8.0`)

- [x] **Single-file SQLite WAL mode:** embedded SQLite WAL (`idwick-storage::sqlite`, bundled `libsqlite3-sys` enabled by default in the official image) + automatic in-memory cache and rate limiter for zero-dependency single-container deployments (`docker-compose.sqlite.yml`, ~15 MB RAM), covered by the full `idwick-storage` contract suite and E2E tests.
- [x] **Admin app presets and RFC 8252 native redirect URIs:** headless catalog & template renderer (`GET /api/v1/admin/clients/presets`, `POST /api/v1/admin/clients/presets/{id}/render`) and `/admin/clients` wizard for Grafana, Forgejo, Nextcloud, OpenCloud, Immich, Outline, Portainer, and Caddy/Nginx/Traefik ForwardAuth, plus safe reverse-DNS native redirect URI validation (e.g. `app.immich:///oauth-callback`).
- [x] **Ops CLI (`rotate-kek` and `config export`/`import`):** zero-downtime `idwick keys rotate-kek` across all 6 KEK-encrypted stores (signing keys, Telegram bots, SMTP password, webhook secrets, TOTP seeds, and active/dead-letter Outbox payloads) with `idwick doctor` posture checks, plus declarative non-secret `idwick config export` / `import` (fail-closed secrets, `client_secret_env`, `--generate-missing-secrets`, `--dry-run`, `--prune`).
- [x] **Optional offline MaxMind `.mmdb` GeoIP:** safe pure-Rust `maxminddb::Reader::open_readfile` (zero `unsafe`, zero `mmap`, zero outbound network calls) with `GEOIP_MMDB_PATH` fail-fast validation, localized EN/RU read-time enrichment on `/sessions`, `/profile/activity`, `/profile/export`, `/admin/users/{id}`, and Email/Telegram login alerts, and `idwick doctor` metadata checks.

## `v0.9` — OAuth 2.1, PATs, MCP Auth & Unified MCP Gateway (released as `v0.9.0`)

- [x] **Pushed Authorization Requests (PAR, RFC 9126) and RFC 8414 Discovery:** server-side `POST /oauth/par` with single-use `GETDEL` consumption on `/oauth/authorize`, per-client & global `require_pushed_authorization_requests`, and `GET /.well-known/oauth-authorization-server`.
- [x] **Personal Access Tokens (PATs):** scoped, expiring user API tokens (`idw_pat_...`) in `/profile` and `UserInspectorDialog`, validated via `/oauth/introspect` (opt-in `allow_pat_introspection` per confidential client) and revocable via `/oauth/revoke`.
- [x] **MCP OAuth 2.1 & Guarded DCR:** RFC 8707 `resource` indicators (`aud` binding), RFC 9728 `/.well-known/oauth-protected-resource`, `mcp-server` Admin preset, and guarded RFC 7591 `POST /oauth/register` (`disabled` / `initial_access_token` / `open` with privilege ceiling).
- [x] **Optional Unified MCP Gateway (`idwick-mcp-gateway`):** Streamable HTTP `POST /mcp` proxy, external MCP server registry & AES-256-GCM credential vault, SSRF protection, tool-level RBAC & Access Bundles, per-user delegated OAuth connectors, rate-limit & AAL2 step-up guardrails, and `/admin/mcp` + `/profile/mcp` UI.
- [x] **DX, CLI & UX Ergonomics:** `GET /api/v1/meta/capabilities`, actionable RFC 7807 OIDC error hints, `idwick init` / extended `doctor` / `client` / `token inspect` CLI, universal `?` `<FieldHelp />` tooltips, OIDC scope checkboxes & URI list builder, Admin Audit/SMTP/Readiness UX, and full v0.9 + `AuthFlow` + TS middleware parity across `@idwick/sdk`, `idwick[fastapi]`, and `idwick-sdk` (+ `examples/mcp-resource-server/`).

## `v1.0` — Stable release (released as `v1.0.0`)

- [x] Production dogfooding complete; green `CodeQL`, `cargo-audit`, `cargo-deny`, and security regression suite.
- [x] Complete self-hosting, headless API, production hardening, and upgrade docs, published RAM/RPS benchmarks, and removal of the `v0.x` WIP notice.

## `v1.1+` & Community Ideas

Future features and security/architecture proposals are tracked and voted on in **[GitHub Discussions → Ideas](https://github.com/NvcLab/idwick/discussions/categories/ideas)** (filtered by `idea:module`, `idea:provider`, `idea:security`, `idea:reliability`, `idea:architecture`, `idea:ux`).

Key planned directions:
- **Standalone MCP Gateway (`NvcLab/mcpwick`):** spin out `idwick-mcp-gateway` into a dedicated, OIDC-agnostic MCP Gateway product (supporting idwick, Auth0, Keycloak, Clerk, Entra ID, etc.), while keeping full MCP OAuth 2.1 Identity Provider support (RFC 8707/9728, PAR, Guarded DCR, PATs) in `idwick`.
- **Modular Registry Architecture:** `ModuleRegistry` (`trait IdwickModule`), `NotificationRegistry`, `FactorRegistry`, and `PolicyRegistry`.
- **User & Admin Ergonomics:** Authorized Apps & persistent OAuth consent (`#253`), Live Visual Branding Editor (`#254`), and Optional Idle Re-Auth / Quick 2FA Unlock (`#252`).
- **Enterprise & Security Hardening:** Organizations, CLI migrators (Keycloak/Authentik/Auth0), Adaptive MFA, DPoP (RFC 9449), CEL policies, External KMS/HSM, Tamper-Evident Audit + SIEM, FAPI 2.0, SCIM 2.0, and optional SAML 2.0.
