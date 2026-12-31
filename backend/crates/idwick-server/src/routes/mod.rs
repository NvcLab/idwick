pub mod dcr;
pub mod health;
pub mod internal;
pub mod jwks;
pub mod mcp_gateway;
pub mod oidc;
pub mod openapi;
#[cfg(feature = "bundled-ui")]
pub mod ui;
pub mod v1;

use std::sync::Arc;

use axum::routing::{get, post};
use axum::{Extension, Router};
use utoipa::OpenApi;
use utoipa_scalar::{Scalar, Servable};

use crate::state::AppState;

/// Assembles all HTTP routes into a single Axum `Router`.
pub fn router(state: AppState) -> Router {
    let runtime = state.runtime_config.load();
    let enable_docs = runtime.enable_docs;
    let serve_ui = runtime.serve_ui;

    let readiness_cache = Arc::new(health::ReadinessCache::new());

    let mut router = Router::new()
        .route("/health", get(health::health))
        .route(
            "/ready",
            get(health::ready).layer(Extension(readiness_cache)),
        )
        .route("/.well-known/jwks.json", get(jwks::jwks))
        .route("/.well-known/openid-configuration", get(oidc::discovery))
        .route(
            "/.well-known/oauth-authorization-server",
            get(oidc::oauth_authorization_server_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(oidc::oauth_protected_resource_metadata),
        )
        .route("/oauth/register", post(dcr::register_client))
        .route("/mcp", post(mcp_gateway::handle_mcp))
        .route("/oauth/par", post(oidc::pushed_authorization_request))
        .route("/oauth/authorize", get(oidc::authorize))
        .route(
            "/oauth/device_authorization",
            post(oidc::device_authorization),
        )
        .route("/oauth/token", post(oidc::token))
        .route("/oauth/userinfo", get(oidc::userinfo).post(oidc::userinfo))
        .route("/oauth/revoke", post(oidc::revoke))
        .route("/oauth/introspect", post(oidc::introspect))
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

    #[cfg(feature = "bundled-ui")]
    if serve_ui {
        router = router.merge(ui::router());
    }
    #[cfg(not(feature = "bundled-ui"))]
    let _ = serve_ui;

    router.with_state(state)
}
