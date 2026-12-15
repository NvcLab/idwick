pub mod health;
pub mod jwks;

use axum::Router;
use axum::routing::get;

use crate::state::AppState;

/// Assembles all HTTP routes into a single Axum `Router`.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health::health))
        .route("/ready", get(health::ready))
        .route("/.well-known/jwks.json", get(jwks::jwks))
        .with_state(state)
}
