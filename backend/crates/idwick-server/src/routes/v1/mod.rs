pub mod auth;
pub mod dto;
pub mod profile;
pub mod sessions;

use std::net::SocketAddr;

use axum::Router;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::HeaderValue;
use axum::http::header::{CACHE_CONTROL, PRAGMA};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};

use crate::http::client_ip::extract_client_ip;
use crate::http::problem::ApiProblem;
use crate::http::rate_limit::RateLimitBucket;
use crate::state::AppState;

/// Enforces `RateLimitBucket::Auth` BEFORE any handler extractors (including `AuthenticatedSession`)
/// touch PostgreSQL, and stamps `Cache-Control: no-store` / `Pragma: no-cache` on all `/api/v1/*` responses.
async fn v1_guard_middleware(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    let runtime = state.runtime_config.load();
    let client_ip = extract_client_ip(
        peer_ip,
        req.headers(),
        &runtime.trusted_proxies,
        &runtime.client_ip_header,
    );
    let outcome = state
        .rate_limiter
        .check(
            state.cache.as_ref(),
            state.clock.as_ref(),
            &runtime.rate_limit,
            RateLimitBucket::Auth,
            client_ip,
        )
        .await;
    if !outcome.allowed {
        return ApiProblem::too_many_requests(outcome.reset_after_secs).into_response();
    }

    let mut response = next.run(req).await;
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

/// Assembles all headless `/api/v1/*` routes with pre-auth rate limiting and no-store cache headers.
pub fn router(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/api/v1/auth/providers", get(auth::list_providers))
        .route("/api/v1/auth/{provider}/login", get(auth::login_start))
        .route(
            "/api/v1/auth/{provider}/callback",
            get(auth::login_callback),
        )
        .route("/api/v1/auth/logout", post(auth::logout))
        .route(
            "/api/v1/profile",
            get(profile::get_profile).patch(profile::patch_profile),
        )
        .route(
            "/api/v1/sessions",
            get(sessions::list_sessions).delete(sessions::revoke_other_sessions),
        )
        .route("/api/v1/sessions/{id}", delete(sessions::revoke_session))
        .layer(middleware::from_fn_with_state(state, v1_guard_middleware))
}
