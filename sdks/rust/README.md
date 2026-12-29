# `idwick-sdk` (Rust)

Thin, stateless async Rust SDK for **[idwick](../../README.md)** (MPL-2.0).

## Features

- **OIDC Discovery & JWKS Caching:** Fetches `/.well-known/openid-configuration` (strictly validating `issuer` and `jwks_uri` with TTL & single-flight coalescing) and caches pre-parsed JWKS keys in memory (`std::sync::RwLock`) with `ETag` / `Cache-Control` support, 1 MiB response size cap, and rate-limited unknown-`kid` refresh.
- **Strict Asymmetric JWT Verification:** Uses `jsonwebtoken` (`aws-lc-rs`) with an explicit `EdDSA`, `ES256`, `RS256` allowlist. Rejects `alg: none`, `HS*`, and `logout_token` (`typ: "logout+jwt"` / `events`), validates `iss`/`aud`/`azp`/`exp`/`nbf`, and prevents access/ID token type confusion.
- **PKCE (`S256`):** Cryptographically random `generate_pkce()` helper backed by `aws-lc-rs` OS CSPRNG with RFC 7636 verifier validation and constant-time verification.
- **Typed Async Client:** `reqwest` (rustls) with strict connect/request timeouts, redirects disabled, optional split-horizon `base_url`, and `secrecy::SecretString` for secrets, covering `/oauth/token` (auth code, refresh, `client_credentials`, Device Flow), `/oauth/revoke`, `/oauth/device_authorization`, `/oauth/userinfo`, `/oauth/introspect`, `/api/v1/ui/config`, `/api/v1/auth/providers`, `/internal/users/batch`, and `/internal/auth/telegram-miniapp`.
- **Optional Axum Integration (`axum` feature):** Drop-in `FromRequestParts` extractor for `IdwickClaims` and `require_auth` middleware.

## Quickstart (Axum)

Install from crates.io (`cargo add idwick-sdk --features axum`) or add `idwick-sdk` to your `Cargo.toml`:

```toml
[dependencies]
axum = "0.8"
idwick-sdk = { version = "0.8", features = ["axum"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

Copy-paste Axum server with `IdwickClaims` extraction:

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

## Development & Testing

```bash
cargo fmt --manifest-path sdks/rust/idwick-sdk/Cargo.toml -- --check
cargo clippy --manifest-path sdks/rust/idwick-sdk/Cargo.toml --all-targets --all-features -- -D warnings
cargo test --manifest-path sdks/rust/idwick-sdk/Cargo.toml --all-features
```
