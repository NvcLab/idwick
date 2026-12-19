# idwick Roadmap

> **Status:** `v0.5.0` released (`v0.x WIP`) — incremental milestones toward a stable `v1.0.0` release.
> Scope may evolve during early dogfooding while keeping the core minimal (~18 MB RSS) and auditable.

---

## `v0.1` — Foundation & OIDC Core ✅ *(Released as `v0.1.0`)*

- [x] **Modular Workspace:** 6-crate Rust Cargo Workspace (`docs/architecture.md`) with 9 anti-legacy invariants, `ClaimsEnricher` & `AuthPolicy` extension hooks (`Noop` defaults), `ArcSwap<RuntimeConfig>`, and `clap` CLI (`serve`, `doctor`, `keys generate-kek`, `keys rotate`).
- [x] **Self-Host Defaults:** Isolated `docker-compose.yml` (`postgres:18-alpine` + `valkey/valkey:9-alpine` in an `internal: true` network) + external PostgreSQL 16+ / RESP cache override, hardened multi-stage distroless `Dockerfile`, CI (`fmt`, `clippy`, `test`, `cargo-audit`/`cargo-deny`, `Gitleaks`).
- [x] **Storage & Migrations:** Extensible PostgreSQL 16+ schema (`users` with `locale`/`zoneinfo`/`preferences JSONB <= 4 KiB`, `user_identities`, `user_credentials`, `oauth_clients`, `sessions`, `refresh_tokens`, `signing_keys` with `kek_version`, `audit_logs`), transactional `UnitOfWork`, `pg_advisory_lock`, periodic retention cleanup, and port contract tests.
- [x] **Cryptography & JWKS:** `EdDSA` (`Ed25519`), `AES-256-GCM` KEK encryption (`kek_version`), zero-downtime key rotation (`active` → `verify_only` → `retired`), in-process JWKS cache, `Cache-Control` + `ETag`.
- [x] **OIDC Core:** Discovery, `/oauth/authorize` (exact `redirect_uri`, mandatory PKCE `S256`, `state`/`nonce`, atomic `GETDEL` `auth_code`), `/oauth/token` (15m JWT + 30d rotating refresh tokens with family reuse detection), `/oauth/userinfo`, `/oauth/revoke`, `/oauth/logout` (RP-Initiated Logout), `TRUSTED_PROXIES`, Valkey/local-fallback rate limiting, and mandatory Day-1 security test suite.

## `v0.2` — Google Auth, Headless API, Admin & SPA UI ✅ *(Released as `v0.2.1`)*

- [x] **Authentication & Sessions:** Modular `IdentityProvider` trait + Google OAuth2/OIDC (strict `provider_user_id` matching, JIT provisioning, cached upstream Discovery/JWKS, strict `reqwest` timeouts), `HttpOnly; Secure; SameSite=Lax` SSO sessions.
- [x] **Headless API:** OpenAPI 3.1 (`utoipa` + `/docs`), RFC 9457 Problem Details errors, auto-generated TypeScript types (`openapi-typescript`), private `/api/v1/profile` & `/api/v1/sessions`.
- [x] **Admin API & Admin UI (`/admin`):** RBAC `admin` role, CLI `idwick admin promote`, OIDC client management (Quick Copy integration snippets + built-in OIDC client tester & JWT decoder), user/session management, and `audit_logs` viewer.
- [x] **Optional React + Vite SPA (`SERVE_UI=true/false`):** `/login`, `/consent`, `/profile`, `/admin` with branding customization (logo, colors, dark mode) and `i18n`.
- [x] **Developer Experience:** ForwardAuth (`GET /api/v1/auth/forward` for Caddy/Nginx/Traefik), internal batch profile lookup (`POST /internal/users/batch`), `idwick serve --dev` sandbox mode, and copy-paste `examples/`.
- [x] **Observability & Distribution:** Internal `Prometheus /metrics` (zero PII labels), transactional `audit_logs`, JSON logs, optional Sentry/GlitchTip with secret scrubbing, and GHCR release workflow.

## `v0.3` — Telegram Auth, Multi-Provider Linking & Thin SDKs ✅ *(Released as `v0.3.0`)*

- [x] Multi-bot Telegram registry (`bot_id` → encrypted `bot_token`), internal `POST /internal/auth/telegram-miniapp` (constant-time HMAC-SHA256 `initData` + `auth_date`), Telegram Login Widget, Telegram OIDC, and Telegram OTP.
- [x] Explicit authenticated account linking & unlinking (Google ↔ Telegram ↔ GitHub/Discord/Apple) in `/profile` with conflict protection (no silent email auto-merge).
- [x] Additional external OAuth2/OIDC providers (GitHub, Discord, Apple, generic custom OIDC IdP).
- [x] First official thin SDKs (OpenAPI-generated core + ergonomic helpers): **Python (`idwick[fastapi]`)** and **TypeScript (`@idwick/sdk`)**.

## `v0.4` — Passkeys (WebAuthn / FIDO2) ✅ *(Released as `v0.4.0`)*

- [x] Passkey / YubiKey registration and management in `/profile` (`webauthn-rs`).
- [x] Passwordless sign-in (Conditional UI / discoverable credentials) and WebAuthn security test suite.

## `v0.5` — Email, Password, Magic Links & 2FA ✅ *(Released as `v0.5.0`)*

- [x] Optional Email + Password (`Argon2id`, disabled by default) with **Have I Been Pwned** k-Anonymity breach check.
- [x] Pluggable `EmailSender` (SMTP with env + Admin UI config), **Magic Links**, **Email OTP**, email verification, and combined recovery / password reset emails.
- [x] Anti-abuse protection (Cloudflare Turnstile / hCaptcha / SHA-256 PoW, optional disposable-email blocking).
- [x] **2FA:** TOTP (encrypted with `kek_version`), Email OTP, WebAuthn second factor, and single-use Backup Codes with `amr` claim propagation.

## `v0.6` — Advanced OIDC, RBAC, Webhooks & Observability *(Up Next)*

- `Client Credentials Flow` (M2M), `/oauth/introspect` (RFC 7662), `Device Authorization Grant` (RFC 8628), `ES256` & `RS256` signing alongside `EdDSA`.
- **Custom Claims** (via `ClaimsEnricher`), per-client RBAC roles (`user_client_roles`), and audited **Impersonation** (short TTL + mandatory `audit_logs` entry).
- PostgreSQL **Outbox** → **OIDC Back-Channel Logout**, HMAC-SHA256 **Webhooks** with retries, and `audit_logs` export (Webhook / Syslog).
- Optional **OpenTelemetry (`OTLP`)** export and Rust SDK crate (`idwick-sdk`).

## `v0.7` — Account Governance, Security Alerts & Privacy

- **Registration Policies & Moderation:** Invite-Only sign-up (single-use invite codes in `/admin`), email domain allowlist, and **User Suspend / Ban** (reason, optional TTL, instant revocation of sessions & refresh-token families).
- **Step-Up Authentication:** OIDC `acr_values` & `max_age` enforcement requiring fresh Passkey/2FA confirmation before sensitive actions.
- **Security Alerts & Activity Feed:** New-device / new-IP login alerts via existing Email (`v0.5`) or Telegram (`v0.3`) with one-click session revoke, plus a personal security **Activity Feed** in `/profile`.
- **GDPR Self-Service:** One-click JSON personal data export ("Download my data") and self-service account deletion (configurable grace period or immediate cascade).

## `v0.8` — Self-Host Ergonomics, Presets & SQLite Mode

- **Admin App Presets:** One-click OIDC client templates and copy-paste setup guides for popular self-hosted apps (**Grafana, Forgejo/Gitea, Nextcloud/OpenCloud, Immich, Outline, Portainer, Caddy ForwardAuth**).
- **Zero-Config Single-File Mode:** Optional `idwick-storage::sqlite` (WAL) + built-in in-memory cache/rate-limiter for 1-container deployments with zero external database (~15 MB RAM).
- **Ops CLI & Offline GeoIP:** Zero-downtime `idwick keys rotate-kek` (re-encrypts signing keys, Telegram bots, and TOTP seeds across `kek_version`), declarative `idwick config export` / `import`, and optional offline MaxMind `.mmdb` GeoIP enrichment (zero outbound network calls).

## `v0.9` — Modern OAuth 2.1, PATs & MCP Auth

- **Pushed Authorization Requests (PAR, RFC 9126):** Server-side `POST /oauth/par` eliminating URL parameter tampering on `/oauth/authorize`.
- **Personal Access Tokens (PATs):** Self-service scoped, expiring user API keys in `/profile` validated via `/oauth/introspect`.
- **MCP OAuth 2.1 & Dynamic Client Registration (RFC 7591):** `/.well-known/oauth-protected-resource` + guarded `/oauth/register` so `idwick` acts as a turnkey OAuth 2.1 Authorization Server for self-hosted **MCP (Model Context Protocol)** servers and AI agent tools.

## `v1.0` — Stable Public Release

- Production dogfooding complete, green `CodeQL` + `cargo-audit` + `cargo-deny` + full security regression suite.
- Complete self-hosting, headless API, and upgrade documentation, published RAM/RPS benchmarks, and removal of the `v0.x (WIP)` notice.

## `v2.0+` — Post-1.0 Exploration (Community-Driven)

- **Organizations** (Clerk-style `organizations` + `org_memberships` + context switching layered over unified `users`).
- `DPoP` (RFC 9449), `Token Exchange` (RFC 8693), `Adaptive MFA` (via `AuthPolicy`), and `ABAC / Actions` (CEL / Lua / Wasm via `ClaimsEnricher` + `AuthPolicy`).
- Live config Hot Reload (`ArcSwap`), legacy password hash auto-migration (`bcrypt`/`pbkdf2`/`scrypt` → `Argon2id`), and CLI migrator (Keycloak / Auth0 / Authentik).
