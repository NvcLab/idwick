<p align="center">
  <img src="assets/logo.svg" alt="idwick logo" width="96" height="96" />
</p>

<h1 align="center">idwick</h1>

<p align="center">
  <a href="https://idwick.nvclab.com"><img src="https://img.shields.io/badge/website-idwick.nvclab.com-EB550C.svg" alt="Website" /></a>
  <a href="docs/roadmap.md"><img src="https://img.shields.io/badge/release-v0.5.0%20WIP-orange.svg" alt="Release: v0.5.0 WIP" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MPL_2.0-brightgreen.svg" alt="License: MPL 2.0" /></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/backend-Rust%20%28Axum%29-000000.svg?logo=rust" alt="Rust (Axum)" /></a>
</p>

**idwick** is a lightweight, modular, headless-first **OpenID Connect (OIDC) Identity Provider** and user account portal written in **Rust**, designed for self-hosting with a minimal memory footprint (~18 MB RSS, ~3–6 MB container working set), zero Node.js runtime in production, and zero phone-home telemetry.

> [!WARNING]
> ### Status: `v0.5.0` (`v0.x` Work in Progress)
> **idwick** is under active development and **not yet ready for production use**. `v0.5.0` adds pluggable SMTP `EmailSender` (env + Admin UI), **Magic Links**, **Email OTP**, optional **Email + Password** (`Argon2id` + HIBP k-Anonymity), anti-abuse (Turnstile / hCaptcha / PoW + disposable-email filter), and **2FA** (TOTP, Email OTP, WebAuthn second factor, and single-use Backup Codes); M2M Client Credentials, RBAC/Custom Claims, Back-Channel Logout, and HMAC Webhooks arrive in `v0.6`.

---

## Core Design Principles

1. **Headless-First API + Optional Bundled UI**
   - Every authentication, OIDC, and profile flow is exposed via documented **OpenAPI 3.1** REST/OIDC endpoints (`v0.2+`).
   - Run **backend-only** (`SERVE_UI=false`) with your own custom frontend, or run a **single container** with the bundled React + Vite SPA (`SERVE_UI=true`).
2. **Zero Custom Cryptography**
   - OIDC/PKCE (`S256`), JWT/JWKS (`EdDSA` default), versioned KEK key-at-rest encryption (`AES-256-GCM`), `Argon2id`, WebAuthn/Passkeys, and constant-time HMAC rely strictly on vetted libraries (`aws-lc-rs`, `jsonwebtoken`, `aes-gcm`).
3. **Security Tests from Day One**
   - Automated security regression suite covering exact `redirect_uri` matching, mandatory PKCE `S256`, single-use `GETDEL` authorization codes, rotating refresh tokens with family-wide reuse detection, `TRUSTED_PROXIES` rate limiting, and zero secret leakage in logs.
4. **Security-First Self-Hosting**
   - Isolated default `docker-compose.yml` running dedicated `postgres:18-alpine` and `valkey/valkey:9-alpine` inside an `internal: true` network (with zero host port exposure), while keeping full compatibility with external **PostgreSQL 16+** and any RESP-compatible Valkey/Redis server (`docker-compose.external.yml`).

---

## Architecture

6-crate hexagonal Rust Cargo Workspace ([`docs/architecture.md`](docs/architecture.md)):

- **`idwick-core`** — pure domain entities, UUIDv7 IDs, repository/cache/cipher ports, `UnitOfWork`, `ClaimsEnricher`, `AuthPolicy` (zero I/O).
- **`idwick-crypto`** — `EdDSA` (`Ed25519`) JWT/JWKS, versioned `AES-256-GCM` KEK cipher, zero-downtime key rotation (`active` → `verify_only` → `retired`).
- **`idwick-storage`** — PostgreSQL 16+ (`sqlx`) + Valkey 9 (`fred`) + in-memory test adapters, `pg_advisory_lock` client sync, retention cleanup.
- **`idwick-oidc`** — OIDC Discovery, `/oauth/authorize`, `/oauth/token`, `/oauth/userinfo`, `/oauth/revoke`, `/oauth/logout` (RP-Initiated Logout).
- **`idwick-providers`** — pluggable `IdentityProvider` registry (Google, GitHub, Discord, Apple, custom OIDC, multi-bot Telegram Auth, Passkeys / WebAuthn, SMTP Email / Magic Links / OTP, optional `Argon2id` passwords + HIBP, and 2FA).
- **`idwick-server`** — `axum` HTTP server, `ArcSwap<RuntimeConfig>`, hybrid Valkey + local `governor` rate limiter, and `clap` CLI (`serve`, `doctor`, `keys generate-kek`, `keys rotate`).

---

## Quick Start (Local / Self-Host Preview)

```bash
cp .env.example .env

# Generate a 256-bit AES-256-GCM Master Encryption Key (KEK)
cargo run --manifest-path backend/Cargo.toml -- keys generate-kek
# Put the generated key into MASTER_ENCRYPTION_KEY in .env (and set POSTGRES_PASSWORD + OIDC_ISSUER)

# Start the isolated PostgreSQL 18 + Valkey 9 + idwick stack
# Option A: Pull signed multi-arch distroless image from GHCR (linux/amd64, linux/arm64)
docker compose pull && docker compose up -d

# Option B: Build locally from source
docker compose up -d --build

# Run pre-flight diagnostics or rotate OIDC signing keys without downtime
docker compose exec idwick idwick doctor
docker compose exec idwick idwick keys rotate
```

### Observability & Integration Examples

- **Prometheus `/metrics`**: Pull-only internal listener, disabled by default (`METRICS_ENABLED=true`, default `127.0.0.1:9090`) with strictly zero-PII, bounded-cardinality labels.
- **Optional Sentry / GlitchTip**: Disabled by default (`SENTRY_DSN` unset = zero outbound network traffic). When enabled, a strict `before_send` scrubber strips cookies, `Authorization` headers, query strings, KEKs, JWTs, and PII.
- **Official Thin SDKs**: [`@idwick/sdk`](sdks/typescript/README.md) (TypeScript/JS, npm) and [`idwick[fastapi]`](sdks/python/README.md) (Python/FastAPI, PyPI) — see [`sdks/README.md`](sdks/README.md).
- **Copy-paste examples**: See [`examples/`](examples/README.md) for runnable **FastAPI OIDC + PKCE / SDK**, **Browser SPA PKCE (`S256`)**, and **Caddy `forward_auth`** setups.
- **Signed GHCR Images**: Published to `ghcr.io/nvclab/idwick` (`linux/amd64` + `linux/arm64`) with SPDX SBOM and SLSA build provenance attestations (`gh attestation verify oci://ghcr.io/nvclab/idwick:<tag> --owner NvcLab`).

---

## Roadmap

See the complete milestone breakdown in [`docs/roadmap.md`](docs/roadmap.md) and live progress on [GitHub Milestones](https://github.com/NvcLab/idwick/milestones):

| Milestone | Scope | Status |
| :--- | :--- | :--- |
| **`v0.1`** | 6-crate workspace, PG 16+ / Valkey 9, EdDSA JWKS + KEK rotation, OIDC Core, rate limiting, Day-1 security suite, CLI | ✅ Released (`v0.1.0`) |
| **`v0.2`** | Google OAuth2/OIDC, SSO sessions, OpenAPI 3.1, `/profile`, RBAC Admin API & optional React SPA, ForwardAuth, GHCR | ✅ Released (`v0.2.1`) |
| **`v0.3`** | Multi-bot Telegram Mini App / Widget / OTP, explicit account linking, GitHub/Discord/Apple/custom OIDC, Python & TS SDKs | ✅ Released (`v0.3.0`) |
| **`v0.4`** | Passkeys / WebAuthn (`webauthn-rs`), Conditional UI passwordless sign-in | ✅ Released (`v0.4.0`) |
| **`v0.5`** | Optional Email + Password (`Argon2id` + HIBP), Magic Links, Email OTP, anti-abuse, 2FA (TOTP / Email OTP / WebAuthn / Backup Codes) | ✅ Released (`v0.5.0`) |
| **`v0.6`** | M2M Client Credentials, `/oauth/introspect`, Device Flow, RBAC/Custom Claims, Back-Channel Logout, HMAC Webhooks, OTLP | 🔄 Up Next |
| **`v0.7`** | Invite-Only / domain allowlist, user suspend/ban, OIDC step-up auth, new-device alerts, `/profile` activity feed, GDPR export/delete | Planned |
| **`v0.8`** | One-click Admin OIDC presets (Grafana, Forgejo, Immich, Nextcloud), single-file SQLite WAL mode, `keys rotate-kek`, offline GeoIP | Planned |
| **`v0.9`** | Pushed Authorization Requests (`PAR`, RFC 9126), user Personal Access Tokens (PATs), MCP OAuth 2.1 + Dynamic Client Registration | Planned |
| **`v1.0`** | Production dogfooding, full docs, RAM/RPS benchmarks, stable public release | Planned |

---

## Contributing & Security

- Read [`docs/architecture.md`](docs/architecture.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) before opening issues or pull requests.
- To report a security vulnerability, **do not open a public issue** — follow [`SECURITY.md`](SECURITY.md).

## License

Licensed under the **Mozilla Public License 2.0** ([MPL-2.0](LICENSE)). Modifications to existing source files must remain open under MPL-2.0, while you are free to build proprietary frontends, plugins, or commercial integrations alongside idwick.
