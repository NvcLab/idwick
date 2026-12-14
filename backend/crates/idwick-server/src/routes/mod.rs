pub mod health;

use axum::Router;
use axum::routing::get;

use crate::state::AppState;

/// Assembles all HTTP routes into a single Axum `Router`.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health::health))
        .route("/ready", get(health::ready))
        .with_state(state)
}
