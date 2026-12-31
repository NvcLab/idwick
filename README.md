<p align="center">
  <img src="assets/logo.svg" alt="idwick logo" width="96" height="96" />
</p>

<h1 align="center">idwick</h1>

<p align="center">
  <a href="https://idwick.nvclab.com"><img src="https://img.shields.io/badge/website-idwick.nvclab.com-EB550C.svg" alt="Website" /></a>
  <a href="https://id.nvclab.com"><img src="https://img.shields.io/badge/live%20demo-id.nvclab.com-10B981.svg" alt="Live Demo" /></a>
  <a href="docs/roadmap.md"><img src="https://img.shields.io/badge/release-v0.9.0%20WIP-orange.svg" alt="Release: v0.9.0 WIP" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MPL_2.0-brightgreen.svg" alt="License: MPL 2.0" /></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/NvcLab/idwick"><img src="https://api.scorecard.dev/projects/github.com/NvcLab/idwick/badge" alt="OpenSSF Scorecard" /></a>
  <a href="https://www.bestpractices.dev/projects/19011"><img src="https://www.bestpractices.dev/projects/19011/badge" alt="OpenSSF Best Practices" /></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/backend-Rust%20%28Axum%29-000000.svg?logo=rust" alt="Rust (Axum)" /></a>
</p>

**idwick** is a self-hosted **OpenID Connect (OIDC) Identity Provider** and user account portal written in **Rust**. It runs in ~18 MB RSS (~3–6 MB container working set), needs no Node.js runtime in production, and sends no telemetry.

- **Live demo:** [id.nvclab.com](https://id.nvclab.com) (running the latest build in production)

Use it as a headless API behind your own frontend (`SERVE_UI=false`), serve the built-in React UI from the same binary (`SERVE_UI=true`), or put it in front of homelab and internal apps with Caddy, Nginx, or Traefik `forward_auth`.

> [!WARNING]
> ### Status: `v0.9.0` (`v0.x` work in progress)
> **idwick** is under active development and is not ready for production use. `v0.9.0` adds Modern OAuth 2.1, PATs & MCP Auth: Pushed Authorization Requests (`POST /oauth/par`, RFC 9126) and RFC 8414 discovery, scoped user Personal Access Tokens (`idw_pat_...`) with `/oauth/introspect` and `/profile` UI, MCP OAuth 2.1 (RFC 8707 Resource Indicators, RFC 9728 Protected Resource Metadata, `mcp-server` preset, and guarded RFC 7591 Dynamic Client Registration), an optional Unified MCP Gateway (`idwick-mcp-gateway`, `POST /mcp`, AES-GCM credential vault, tool-level RBAC, Access Bundles, and per-user OAuth connectors), interactive `idwick init` & `idwick client` CLI commands, Admin/Profile UX overhaul with `?` contextual help tooltips and OIDC scope checkboxes, and full v0.9 parity across `@idwick/sdk`, `idwick[fastapi]`, and `idwick-sdk`. Production dogfooding and stability hardening are scheduled for `v1.0`.

---

## How it works

1. **API first, optional UI.** Every authentication, OIDC, and profile flow has an OpenAPI 3.1 endpoint (`v0.2+`). Run backend-only (`SERVE_UI=false`) behind your own frontend, or serve the built-in React + Vite SPA from the same container (`SERVE_UI=true`).
2. **No custom cryptography.** OIDC/PKCE (`S256`), JWT/JWKS (`EdDSA` default), versioned KEK encryption at rest (`AES-256-GCM`), `Argon2id`, WebAuthn/Passkeys, and constant-time HMAC use vetted Rust crates (`aws-lc-rs`, `jsonwebtoken`, `aes-gcm`).
3. **Automated security tests.** The test suite covers exact `redirect_uri` matching, required PKCE `S256`, single-use `GETDEL` authorization codes, rotating refresh tokens with family-wide reuse detection, `TRUSTED_PROXIES` rate limiting, and log scrubbing.
4. **Homelab-ready deployment.** Run the single-container zero-dependency `docker-compose.sqlite.yml` (~15 MB RAM, embedded SQLite WAL + in-memory cache, single-instance), start the default `docker-compose.yml` isolated `postgres:18-alpine` + `valkey/valkey:9-alpine` stack on an `internal: true` network with no exposed database ports, or point `DATABASE_URL` and `VALKEY_URL` at existing infrastructure with `docker-compose.external.yml`.

---

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/architecture-light.svg" />
  <img src="assets/architecture-light.svg" alt="idwick architecture: browser, mobile, backend SDKs, and homelab proxies connect to idwick-server (Axum) over OIDC, REST, ForwardAuth, and real-time SSE; core crates handle OIDC 1.0, pluggable auth providers, and Ed25519/AES-256-GCM crypto, backed by PostgreSQL 16+ or single-file SQLite WAL, Valkey 9 or MemoryCache, async Outbox delivery, and optional offline MaxMind GeoIP." width="100%" />
</picture>

idwick is a 6-crate hexagonal Rust Cargo workspace (see [`docs/architecture.md`](docs/architecture.md)):

- `idwick-core`: domain types, UUIDv7 IDs, repository/cache/cipher ports, `UnitOfWork`, `ClaimsEnricher`, `AuthPolicy` (no I/O).
- `idwick-crypto`: `EdDSA` (`Ed25519`) JWT/JWKS, versioned `AES-256-GCM` KEK cipher, key rotation (`active` -> `verify_only` -> `retired`).
- `idwick-storage`: PostgreSQL 16+ (`sqlx`), embedded SQLite WAL (`sqlx` with bundled `libsqlite3-sys`), Valkey 9 (`redis-rs`), and in-memory adapters; transactional client sync and retention cleanup.
- `idwick-oidc`: OIDC Discovery, `/oauth/authorize`, `/oauth/token`, `/oauth/userinfo`, `/oauth/revoke`, and `/oauth/logout` (RP-Initiated Logout).
- `idwick-providers`: `IdentityProvider` registry for Google, GitHub, Discord, Apple, custom OIDC, multi-bot Telegram Auth, Passkeys/WebAuthn, SMTP Email (Magic Links, OTP), optional `Argon2id` passwords with HIBP checks, and 2FA.
- `idwick-server`: `axum` HTTP server, `ArcSwap<RuntimeConfig>`, hybrid Valkey + local `governor` rate limiter, and `clap` CLI (`serve`, `doctor`, `keys generate-kek`, `keys rotate`, `keys rotate-kek`, `config export`, `config import`). See [`docs/operations.md`](docs/operations.md).

---

## Quick start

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

# Option C: Zero-dependency single-container SQLite WAL stack (single-instance, no Postgres/Valkey)
# Only MASTER_ENCRYPTION_KEY and OIDC_ISSUER are required in .env
docker compose -f docker-compose.sqlite.yml pull && docker compose -f docker-compose.sqlite.yml up -d

# Run pre-flight diagnostics or rotate OIDC signing keys without downtime
docker compose exec idwick idwick doctor
docker compose exec idwick idwick keys rotate
```

### Observability and integrations

- Prometheus `/metrics` listens on a separate internal interface (`127.0.0.1:9090`), disabled by default (`METRICS_ENABLED=true`). Labels exclude PII and have bounded cardinality.
- Sentry / GlitchTip reporting is off when `SENTRY_DSN` is unset (no outbound requests). When enabled, a `before_send` scrubber strips cookies, `Authorization` headers, query strings, KEKs, JWTs, and PII.
- Thin SDKs: [`@idwick/sdk`](sdks/typescript/README.md) (TypeScript/JS on npm), [`idwick[fastapi]`](sdks/python/README.md) (Python/FastAPI on PyPI), and [`idwick-sdk`](sdks/rust/README.md) (Rust/Axum on crates.io). See [`sdks/README.md`](sdks/README.md).
- Examples: [`examples/`](examples/README.md) contains runnable setups for FastAPI OIDC + PKCE / SDK, a browser SPA using PKCE (`S256`), and Caddy `forward_auth`.
- Signed GHCR images are published to `ghcr.io/nvclab/idwick` (`linux/amd64` and `linux/arm64`) with SPDX SBOM and SLSA build provenance attestations (`gh attestation verify oci://ghcr.io/nvclab/idwick:<tag> --owner NvcLab`).

---

## Roadmap

See [`docs/roadmap.md`](docs/roadmap.md) for the full milestone breakdown and [GitHub Milestones](https://github.com/NvcLab/idwick/milestones) for current progress:

| Milestone | Scope | Status |
| :--- | :--- | :--- |
| `v0.1` | 6-crate workspace, PG 16+ / Valkey 9, EdDSA JWKS + KEK rotation, OIDC Core, rate limiting, security test suite, CLI | Released (`v0.1.0`) |
| `v0.2` | Google OAuth2/OIDC, SSO sessions, OpenAPI 3.1, `/profile`, RBAC Admin API & optional React SPA, ForwardAuth, GHCR | Released (`v0.2.0`) |
| `v0.3` | Multi-bot Telegram Mini App / Widget / OTP, explicit account linking, GitHub/Discord/Apple/custom OIDC, Python & TS SDKs | Released (`v0.3.0`) |
| `v0.4` | Passkeys / WebAuthn (`webauthn-rs`), Conditional UI passwordless sign-in | Released (`v0.4.0`) |
| `v0.5` | Optional Email + Password (`Argon2id` + HIBP), Magic Links, Email OTP, anti-abuse, 2FA (TOTP / Email OTP / WebAuthn / Backup Codes) | Released (`v0.5.0`) |
| `v0.6` | M2M Client Credentials, `/oauth/introspect`, Device Flow, RBAC/Custom Claims, Back-Channel Logout, HMAC Webhooks, OTLP, Rust SDK | Released (`v0.6.0`) |
| `v0.7` | Invite-only / domain allowlist, user suspend/ban, instant SSE session kickout, OIDC step-up auth, new-device alerts, `/profile/activity`, GDPR export/delete | Released (`v0.7.0`) |
| `v0.8` | One-click Admin OIDC presets (Grafana, Forgejo, Immich, Nextcloud, OpenCloud, Outline, Portainer, ForwardAuth), single-file SQLite WAL mode, `keys rotate-kek`, `config export`/`import`, offline GeoIP | Released (`v0.8.0`) |
| `v0.9` | Pushed Authorization Requests (`PAR`, RFC 9126), user Personal Access Tokens (PATs), MCP OAuth 2.1 + guarded DCR, optional Unified MCP Gateway, CLI `init`/`client`, Admin/Profile UX & SDKs v0.9 | Released (`v0.9.0`) |
| `v1.0` | Production dogfooding, full docs, RAM/RPS benchmarks, stable release | Planned |

---

## Contributing and security

- Read [`docs/architecture.md`](docs/architecture.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) before opening issues or pull requests.
- Do not report security vulnerabilities in public issues. Follow [`SECURITY.md`](SECURITY.md).

## License

Licensed under the **Mozilla Public License 2.0** ([MPL-2.0](LICENSE)). Changes to existing source files must stay open under MPL-2.0; you can still build proprietary frontends, plugins, or commercial integrations alongside idwick.
