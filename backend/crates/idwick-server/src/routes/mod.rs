pub mod health;
pub mod jwks;
pub mod oidc;

use axum::Router;
use axum::routing::{get, post};

use crate::state::AppState;

/// Assembles all HTTP routes into a single Axum `Router`.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health::health))
        .route("/ready", get(health::ready))
        .route("/.well-known/jwks.json", get(jwks::jwks))
        .route("/.well-known/openid-configuration", get(oidc::discovery))
        .route("/oauth/authorize", get(oidc::authorize))
        .route("/oauth/token", post(oidc::token))
        .route("/oauth/userinfo", get(oidc::userinfo).post(oidc::userinfo))
        .route("/oauth/revoke", post(oidc::revoke))
        .route(
            "/oauth/logout",
            get(oidc::logout_get).post(oidc::logout_post),
        )
        .with_state(state)
}
