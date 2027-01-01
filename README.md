<p align="center">
  <img src="assets/logo.svg" alt="idwick logo" width="96" height="96" />
</p>

<h1 align="center">idwick</h1>

<p align="center">
  <a href="https://idwick.nvclab.com"><img src="https://img.shields.io/badge/website-idwick.nvclab.com-EB550C.svg" alt="Website" /></a>
  <a href="https://id.nvclab.com"><img src="https://img.shields.io/badge/live%20demo-id.nvclab.com-10B981.svg" alt="Live Demo" /></a>
  <a href="docs/roadmap.md"><img src="https://img.shields.io/badge/release-v1.0.0-brightgreen.svg" alt="Release: v1.0.0" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MPL_2.0-brightgreen.svg" alt="License: MPL 2.0" /></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/NvcLab/idwick"><img src="https://api.scorecard.dev/projects/github.com/NvcLab/idwick/badge" alt="OpenSSF Scorecard" /></a>
  <a href="https://www.bestpractices.dev/projects/19011"><img src="https://www.bestpractices.dev/projects/19011/badge" alt="OpenSSF Best Practices" /></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/backend-Rust%20%28Axum%29-000000.svg?logo=rust" alt="Rust (Axum)" /></a>
</p>

**idwick** is a self-hosted **OpenID Connect (OIDC) 1.0 & OAuth 2.1 Identity Provider** written in **Rust**. It runs in **~18 MB RAM** (59k req/s on local SQLite WAL), needs no Node.js or JVM runtime in production, and sends zero telemetry.

- **Live demo:** [id.nvclab.com](https://id.nvclab.com) (running the latest build in production)
- **Full documentation:** [docs.nvclab.com/idwick](https://docs.nvclab.com/idwick/1.0.0/overview/)

Use it as a lightweight replacement for Keycloak/Authentik, a headless OAuth 2.1 / MCP Identity Provider behind your own frontend (`SERVE_UI=false`), an all-in-one binary with built-in React UI (`SERVE_UI=true`), or a reverse-proxy `forward_auth` portal for Caddy, Nginx, and Traefik.

> [!NOTE]
> ### Stable release: `v1.0.0`
> **idwick `v1.0.0`** is production-ready under SemVer `v1.x` stability guarantees, with automated security backports across the latest 3 minor lines. See the [Upgrading & Migration Guide](docs/upgrading.md), [Production Hardening Checklist](docs/production-hardening.md), [Headless API Guide](docs/headless-api.md), and [Benchmarks](docs/benchmarks.md).

---

## Why idwick?

| Capability | **idwick** | Keycloak | Authentik | Pocket ID |
| :--- | :---: | :---: | :---: | :---: |
| **Runtime & Idle RAM** | Rust (~18–28 MB) | Java (~600–1200 MB) | Python/Go (~500–900 MB) | Go (~30–50 MB) |
| **Zero-dependency SQLite WAL mode** | Yes (1 container / 1 binary) | No | No | Yes |
| **OIDC 1.0 + OAuth 2.1 (PAR, PKCE S256, M2M)** | Yes | Yes | Yes | Basic OIDC |
| **Passkeys + 2FA + Passwords + OAuth + Telegram** | Yes | Partial (no Telegram) | Partial (no Telegram) | Passkeys only |
| **Reverse-proxy ForwardAuth + App Presets** | Yes (8 built-in presets) | No | Yes | No |
| **MCP OAuth 2.1 (RFC 8707/9728, DCR, PATs)** | Yes | Partial | No | No |
| **Headless OpenAPI 3.1 + TS/Python/Rust SDKs** | Yes | Admin API only | Partial | No |

---

## How it works

1. **API first, optional UI.** Every authentication, OIDC, and profile flow has an OpenAPI 3.1 endpoint. Run backend-only (`SERVE_UI=false`) behind your own frontend, or serve the built-in React + Vite SPA from the same container (`SERVE_UI=true`).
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

idwick is a 7-crate hexagonal Rust Cargo workspace (see [`docs/architecture.md`](docs/architecture.md)):

- `idwick-core`: domain types, UUIDv7 IDs, repository/cache/cipher ports, `UnitOfWork`, `ClaimsEnricher`, `AuthPolicy` (no I/O).
- `idwick-crypto`: `EdDSA` (`Ed25519`) JWT/JWKS, versioned `AES-256-GCM` KEK cipher, key rotation (`active` -> `verify_only` -> `retired`).
- `idwick-mcp-gateway`: optional Unified MCP Gateway (`POST /mcp` Streamable HTTP proxy), upstream credential vault, SSRF defense, tool-level RBAC, Access Bundles, and per-user OAuth connectors.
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

### Native binaries (Linux, macOS, Windows)

Pre-built, provenance-attested native binaries (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-pc-windows-msvc`) and `SHA256SUMS.txt` are published on [GitHub Releases](https://github.com/NvcLab/idwick/releases).

For zero-config local OIDC testing on `127.0.0.1` (with automatic free port selection if `8080` is busy):

```bash
idwick serve --dev
```

See the [Windows Quickstart & Local Testing Guide](docs/windows-quickstart.md) for PowerShell download, checksum verification, and SDK connection examples.

### Observability and integrations

- Prometheus `/metrics` listens on a separate internal interface (`127.0.0.1:9090`), disabled by default (`METRICS_ENABLED=true`). Labels exclude PII and have bounded cardinality.
- Sentry / GlitchTip reporting is off when `SENTRY_DSN` is unset (no outbound requests). When enabled, a `before_send` scrubber strips cookies, `Authorization` headers, query strings, KEKs, JWTs, and PII.
- Thin SDKs: [`@idwick/sdk`](sdks/typescript/README.md) (TypeScript/JS on npm), [`idwick[fastapi]`](sdks/python/README.md) (Python/FastAPI on PyPI), and [`idwick-sdk`](sdks/rust/README.md) (Rust/Axum on crates.io). See [`sdks/README.md`](sdks/README.md).
- Examples: [`examples/`](examples/README.md) contains runnable setups for FastAPI OIDC + PKCE / SDK, a browser SPA using PKCE (`S256`), and Caddy `forward_auth`.
- Signed GHCR images are published to `ghcr.io/nvclab/idwick` (`linux/amd64` and `linux/arm64`) with SPDX SBOM and SLSA build provenance attestations (`gh attestation verify oci://ghcr.io/nvclab/idwick:<tag> --owner NvcLab`).

---

## Releases & Roadmap

- **Current stable release:** [`v1.0.0`](https://github.com/NvcLab/idwick/releases/tag/v1.0.0) (SemVer `v1.x` compatibility guarantees).
- **Documentation:** [docs.nvclab.com](https://docs.nvclab.com/idwick/1.0.0/overview/), [`docs/architecture.md`](docs/architecture.md), [`docs/headless-api.md`](docs/headless-api.md), [`docs/operations.md`](docs/operations.md), [`docs/production-hardening.md`](docs/production-hardening.md), [`docs/windows-quickstart.md`](docs/windows-quickstart.md), [`docs/upgrading.md`](docs/upgrading.md), and [`docs/benchmarks.md`](docs/benchmarks.md).
- **Full milestone history & community ideas:** see [`docs/roadmap.md`](docs/roadmap.md), [GitHub Discussions → Ideas](https://github.com/NvcLab/idwick/discussions/categories/ideas), and [GitHub Milestones](https://github.com/NvcLab/idwick/milestones).
- **MCP Gateway spin-out:** MCP OAuth 2.1 Identity Provider support (RFC 8707/9728, PAR, Guarded DCR, PATs) stays core to `idwick`; the Unified MCP Gateway proxy (`idwick-mcp-gateway`) is planned to spin out into a standalone OIDC-agnostic project (`NvcLab/mcpwick`).

---

## Contributing and security

- Read [`docs/architecture.md`](docs/architecture.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) before opening issues or pull requests.
- Do not report security vulnerabilities in public issues. Follow [`SECURITY.md`](SECURITY.md).

## License

Licensed under the **Mozilla Public License 2.0** ([MPL-2.0](LICENSE)). Changes to existing source files must stay open under MPL-2.0; you can still build proprietary frontends, plugins, or commercial integrations alongside idwick.
