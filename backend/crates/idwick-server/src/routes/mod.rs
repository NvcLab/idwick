pub mod health;
pub mod internal;
pub mod jwks;
pub mod oidc;
pub mod openapi;
pub mod v1;

use axum::Router;
use axum::routing::{get, post};
use utoipa::OpenApi;
use utoipa_scalar::{Scalar, Servable};

use crate::state::AppState;

/// Assembles all HTTP routes into a single Axum `Router`.
pub fn router(state: AppState) -> Router {
    let enable_docs = state.runtime_config.load().enable_docs;

    let mut router = Router::new()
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
        .route("/openapi.json", get(openapi::openapi_json))
        .merge(v1::router(state.clone()))
        .merge(internal::router(state.clone()));

    if enable_docs {
        router = router.merge(Scalar::with_url("/docs", openapi::ApiDoc::openapi()));
    }

    router.with_state(state)
}
