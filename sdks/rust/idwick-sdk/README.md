# `idwick-sdk`

Thin, stateless async Rust SDK for **[idwick](https://github.com/NvcLab/idwick)** (MPL-2.0) — a self-hosted OpenID Connect (OIDC) Identity Provider.

## Features

- **OIDC Discovery & JWKS Caching:** Fetches `/.well-known/openid-configuration` and caches JWKS keys in memory (`tokio::sync::RwLock`) with `ETag` / `Cache-Control` support and rate-limited unknown-`kid` refresh (anti-DoS cooldown).
- **Strict Asymmetric JWT Verification:** Uses `jsonwebtoken` (`aws-lc-rs`) with an explicit `EdDSA`, `ES256`, `RS256` allowlist. Rejects `alg: none` and `HS*`, validates `iss`/`aud`/`exp`/`nbf`, and prevents access/ID token type confusion.
- **PKCE (`S256`):** Cryptographically random `generate_pkce()` helper backed by `aws-lc-rs` OS CSPRNG.
- **Typed Async Client:** `reqwest` (rustls) with strict connect/request timeouts and `secrecy::SecretString` for secrets, covering `/oauth/token`, `/oauth/userinfo`, `/oauth/introspect`, `/internal/users/batch`, and `/internal/auth/telegram-miniapp`.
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
idwick-sdk = { version = "0.5", features = ["axum"] }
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

## License

Licensed under [MPL-2.0](https://github.com/NvcLab/idwick/blob/main/LICENSE).
