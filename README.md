<p align="center">
  <img src="assets/logo.svg" alt="idwick logo" width="96" height="96" />
</p>

<h1 align="center">idwick</h1>

<p align="center">
  <a href="#status"><img src="https://img.shields.io/badge/status-v0.x%20WIP-orange.svg" alt="Status: v0.x WIP" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MPL_2.0-brightgreen.svg" alt="License: MPL 2.0" /></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/backend-Rust%20%28Axum%29-000000.svg?logo=rust" alt="Rust (Axum)" /></a>
</p>

**idwick** is a lightweight, headless-first **OpenID Connect (OIDC) Identity Provider** and user account portal written in **Rust**, designed for self-hosting with a minimal memory footprint (~25–35 MB RAM) and zero Node.js runtime in production.

> [!WARNING]
> ### Status: `v0.x` (Work in Progress)
> **idwick** is currently in early design and active development. It is **not yet ready for production use**. The architecture, database schema, and APIs may change before `v1.0`.

---

## Core Design Principles

1. **Headless-First API + Optional Bundled UI**
   - Every authentication, OIDC, and profile flow is exposed via a documented **OpenAPI 3.1** REST/OIDC API.
   - Run **backend-only** (`SERVE_UI=false`) and build your own custom frontend against the API docs, or run the **single-container** distribution with the bundled React + Vite SPA (`SERVE_UI=true`).
2. **Zero Custom Cryptography**
   - OIDC/PKCE (`S256`), JWT/JWKS (`EdDSA` / `RS256`), key-at-rest encryption (`AES-256-GCM`), password hashing (`Argon2id`), WebAuthn/Passkeys, and constant-time HMAC verification rely strictly on audited, battle-tested libraries.
3. **Security Tests from Day One**
   - Automated security test suite covering `redirect_uri` open-redirect attacks, PKCE/`state`/`nonce` validation, authorization code single-use enforcement, refresh-token reuse detection, rate limiting, and zero secret leakage in logs.
4. **GitOps & Self-Host Friendly**
   - Declarative YAML/environment configuration for OAuth2/OIDC clients and service keys synced on startup, backed by PostgreSQL 17 and Valkey 9 (Redis-compatible).

---

## Planned Architecture

- **Backend:** Rust (`axum`, `tokio`, `sqlx` + PostgreSQL, `fred` + Valkey, `jsonwebtoken` with `EdDSA` default and `RS256` support, `openidconnect`, `aes-gcm`, `utoipa` OpenAPI, `tracing`).
- **Frontend (optional):** React + Vite TypeScript SPA compiled into static assets and served directly by `axum` (single container, no Node.js runtime).
- **JWKS & Token Security:**
  - `EdDSA` (`Ed25519`) default signing with zero-downtime key rotation (`active` → `verify_only` → `retired`) and KEK-encrypted private keys at rest.
  - Short-lived stateless JWT access tokens (15 min) + rotating opaque refresh tokens (30 days) with family-wide reuse detection.
  - Strict `(provider, provider_user_id)` identity matching — no silent email auto-merging (prevents account takeover).

---

## Roadmap

- [ ] **`v0.1` (MVP)**
  - Core Rust OIDC Provider (`/.well-known/openid-configuration`, `/.well-known/jwks.json`, `/oauth/authorize`, `/oauth/token`, `/oauth/userinfo`, `/oauth/revoke`, Authorization Code + PKCE `S256`).
  - Google OAuth2 sign-in via modular `IdentityProvider` trait.
  - Headless OpenAPI 3.1 REST API + optional React/Vite SPA (`/login`, `/consent`, private `/profile` with display name, username, avatar URL, linked identities, and active session management).
  - Declarative YAML/env config for `oauth_clients` and internal service keys.
  - Security test suite + self-host `docker-compose.yml`.
- [ ] **`v0.2` (Telegram & Multi-Provider Linking)**
  - Multi-bot Telegram Mini App `initData` internal exchange + Telegram Login Widget.
  - Explicit authenticated account linking/unlinking in `/profile`.
- [ ] **`v0.3` / `v1.0` (Full Auth & Production Release)**
  - Passkeys / WebAuthn (`webauthn-rs`), optional Email + Password (`Argon2id` + SMTP/API), and 2FA (TOTP + recovery codes).
  - OIDC Back-Channel Logout.
  - Optional Admin API/UI and public profile pages.

---

## Contributing & Security

- Please read [CONTRIBUTING.md](CONTRIBUTING.md) and our [Code of Conduct](CODE_OF_CONDUCT.md) before opening issues or pull requests.
- To report a security vulnerability, **do not open a public issue** — follow [SECURITY.md](SECURITY.md).

## License

Licensed under the **Mozilla Public License 2.0** ([MPL-2.0](LICENSE)). Modifications to existing source files must remain open under MPL-2.0, while you are free to build proprietary frontends, plugins, or commercial integrations alongside idwick.
