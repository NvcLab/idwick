# `idwick-sdk`

[![crates.io](https://img.shields.io/crates/v/idwick-sdk.svg)](https://crates.io/crates/idwick-sdk)
[![docs.rs](https://docs.rs/idwick-sdk/badge.svg)](https://docs.rs/idwick-sdk)
[![MSRV](https://img.shields.io/badge/MSRV-1.89+-000000.svg?logo=rust)](https://crates.io/crates/idwick-sdk)
[![License: MPL 2.0](https://img.shields.io/badge/License-MPL_2.0-brightgreen.svg)](https://github.com/NvcLab/idwick/blob/main/LICENSE)
[![Website](https://img.shields.io/badge/website-idwick.nvclab.com-EB550C.svg)](https://idwick.nvclab.com)

Thin, stateless async Rust SDK for **[idwick](https://idwick.nvclab.com)** (`MPL-2.0`, `#![forbid(unsafe_code)]`) — a self-hosted OpenID Connect (OIDC) Identity Provider.

## Features

- **OIDC Discovery & JWKS Caching:** Fetches `/.well-known/openid-configuration` (strictly validating `issuer` and `jwks_uri` with TTL & single-flight coalescing) and caches pre-parsed JWKS keys in memory (`std::sync::RwLock`) with `ETag` / `Cache-Control` support, 1 MiB response size cap, and rate-limited unknown-`kid` refresh (anti-DoS cooldown).
- **Strict Asymmetric JWT Verification:** Uses `jsonwebtoken` (`aws-lc-rs`) with an explicit `EdDSA`, `ES256`, `RS256` allowlist. Rejects `alg: none`, `HS*`, and `logout_token` (`typ: "logout+jwt"` / `events`), validates `iss`/`aud`/`azp`/`exp`/`nbf`/`acr`/`max_age`, and prevents access/ID token type confusion.
- **PKCE (`S256`):** Cryptographically random `generate_pkce()` helper backed by `aws-lc-rs` OS CSPRNG with RFC 7636 verifier validation and constant-time verification.
- **Typed Async Client:** `reqwest` (rustls) with strict connect/request timeouts, redirects disabled, optional split-horizon `base_url`, and `secrecy::SecretString` for secrets, covering `/oauth/token` (auth code, refresh, `client_credentials`, Device Flow), `/oauth/revoke`, `/oauth/device_authorization`, `/oauth/userinfo`, `/oauth/introspect`, `/api/v1/ui/config`, `/api/v1/auth/providers`, `/internal/users/batch`, and `/internal/auth/telegram-miniapp`.
- **Optional Axum 0.8 Integration (`axum` feature):** Drop-in `FromRequestParts` extractor for `IdwickClaims` and `require_auth` middleware.

## Installation

```bash
# With Axum 0.8 extractor & middleware
cargo add idwick-sdk --features axum

# Standalone (JWKS/JWT verification, PKCE, typed HTTP client)
cargo add idwick-sdk
```

Or in `Cargo.toml`:

```toml
[dependencies]
axum = "0.8"
idwick-sdk = { version = "0.8", features = ["axum"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

## Quickstart (Axum 0.8)

```rust
use axum::extract::FromRef;
use axum::routing::get;
use axum::{Json, Router};
use idwick_sdk::{IdwickClaims, IdwickClient, IdwickClientConfig};
use serde_json::{Value, json};

#[derive(Clone)]
struct AppState {
    idwick: IdwickClient,
}

impl FromRef<AppState> for IdwickClient {
    fn from_ref(state: &AppState) -> Self {
        state.idwick.clone()
    }
}

async fn me(claims: IdwickClaims) -> Json<Value> {
    Json(json!({
        "sub": claims.sub,
        "preferred_username": claims.preferred_username,
        "name": claims.name,
        "email": claims.email,
        "roles": claims.roles,
        "is_admin": claims.is_admin(),
    }))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let idwick = IdwickClient::new(IdwickClientConfig::new(
        "https://auth.example.com",
        "my-api-client",
    ))?;

    let app = Router::new()
        .route("/api/me", get(me))
        .with_state(AppState { idwick });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(listener, app).await?;
    Ok(())
}
```

## Security & links

- **Website:** [idwick.nvclab.com](https://idwick.nvclab.com)
- **Repository:** [github.com/NvcLab/idwick](https://github.com/NvcLab/idwick)
- **API Docs:** [docs.rs/idwick-sdk](https://docs.rs/idwick-sdk)
- **Releases & Changelog:** [GitHub Releases](https://github.com/NvcLab/idwick/releases)
- **Security Policy:** Report vulnerabilities privately via [GitHub Private Vulnerability Reporting](https://github.com/NvcLab/idwick/blob/main/SECURITY.md) (never open public issues for security bugs).
- **Maintainers:** Maintained by [NvcLab](https://github.com/NvcLab) ([@Nuncvc1v0](https://github.com/Nuncvc1v0)).

## License

Licensed under the **Mozilla Public License 2.0** ([MPL-2.0](https://github.com/NvcLab/idwick/blob/main/LICENSE)).
