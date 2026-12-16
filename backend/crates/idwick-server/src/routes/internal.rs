use std::collections::HashSet;
use std::net::SocketAddr;

use axum::extract::rejection::JsonRejection;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, PRAGMA};
use axum::http::{HeaderMap, HeaderValue};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use idwick_core::ids::UserId;
use idwick_core::secrets::ExposeSecret;
use idwick_crypto::{constant_time_eq, sha256_hex};

use crate::http::client_ip::extract_client_ip;
use crate::http::problem::ApiProblem;
use crate::http::rate_limit::RateLimitBucket;
use crate::routes::v1::dto::{
    InternalPublicUserDto, InternalUsersBatchRequest, InternalUsersBatchResponse,
};
use crate::state::AppState;

/// Strict upper bound on user UUIDs resolved in a single `POST /internal/users/batch` request.
pub const MAX_INTERNAL_BATCH_SIZE: usize = 100;

async fn internal_guard_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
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

fn verify_internal_api_key(state: &AppState, headers: &HeaderMap) -> Result<(), ApiProblem> {
    let runtime = state.runtime_config.load();
    let Some(expected) = runtime.internal_api_key.as_ref() else {
        // Fail closed whenever INTERNAL_API_KEY is not configured.
        return Err(ApiProblem::unauthorized(
            "internal_auth_required",
            "internal API authentication required",
        ));
    };

    let provided = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiProblem::unauthorized(
                "internal_auth_required",
                "missing or malformed Authorization Bearer token",
            )
        })?;

    // Hash both inputs to fixed 32-byte (64-hex) digests so comparison does not leak key length.
    let provided_digest = sha256_hex(provided);
    let expected_digest = sha256_hex(expected.expose_secret());
    if !constant_time_eq(provided_digest.as_bytes(), expected_digest.as_bytes()) {
        return Err(ApiProblem::unauthorized(
            "internal_auth_invalid",
            "invalid internal API key",
        ));
    }

    Ok(())
}

/// Resolves minimal public profile fields for up to 100 user UUIDs (internal service key required).
#[utoipa::path(
    post,
    path = "/internal/users/batch",
    tag = "Internal",
    security(("internal_bearer" = [])),
    request_body = InternalUsersBatchRequest,
    responses(
        (status = 200, description = "Resolved minimal public user profiles", body = InternalUsersBatchResponse),
        (status = 400, description = "Batch empty or exceeds 100 UUID limit", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Missing or invalid internal API key", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn batch_users(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<InternalUsersBatchRequest>, JsonRejection>,
) -> Result<Json<InternalUsersBatchResponse>, ApiProblem> {
    verify_internal_api_key(&state, &headers)?;

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;

    if req.user_ids.is_empty() || req.user_ids.len() > MAX_INTERNAL_BATCH_SIZE {
        return Err(ApiProblem::bad_request(
            "invalid_batch_size",
            format!("user_ids must contain between 1 and {MAX_INTERNAL_BATCH_SIZE} UUIDs"),
        ));
    }

    let mut seen = HashSet::with_capacity(req.user_ids.len());
    let ids: Vec<UserId> = req
        .user_ids
        .into_iter()
        .filter(|uuid| seen.insert(*uuid))
        .map(UserId::from_uuid)
        .collect();

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let users = tx
        .find_users_by_ids(&ids)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(InternalUsersBatchResponse {
        users: users.iter().map(InternalPublicUserDto::from).collect(),
    }))
}

/// Assembles all internal service-to-service routes under `/internal/*`.
pub fn router(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/internal/users/batch", post(batch_users))
        .layer(middleware::from_fn_with_state(
            state,
            internal_guard_middleware,
        ))
}
