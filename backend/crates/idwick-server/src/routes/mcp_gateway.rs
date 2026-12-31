//! Unified MCP Gateway Streamable HTTP endpoint (`POST /mcp`).
//!
//! Security invariants:
//! - Disabled by default (`mcp_gateway.enabled = false` -> returns `404 Not Found`).
//! - Authenticates callers via OAuth 2.1 Bearer JWT (strict RFC 8707 `aud` check matching
//!   `<issuer>/mcp` or `<issuer>`) OR valid user PAT (`idw_pat_`).
//! - Returns `401 Unauthorized` with RFC 9728 `WWW-Authenticate: Bearer resource_metadata="<issuer>/.well-known/oauth-protected-resource"`.
//! - Never logs upstream credentials, bearer tokens, or raw tool arguments.

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, PRAGMA, RETRY_AFTER, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use idwick_core::domain::{AuditLogEntry, PAT_LAST_USED_THROTTLE_SECS, PAT_TOKEN_PREFIX};
use idwick_core::ids::{AuditLogId, ClientSessionId, UserId};
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::{constant_time_eq, sha256_hex};
use idwick_mcp_gateway::{
    DEFAULT_TOOLS_CACHE_TTL_SECS, JSONRPC_PARSE_ERROR, JsonRpcRequest, JsonRpcResponse,
    McpCallerContext, McpGatewayConfig, McpGatewayService, McpToolCallStatus,
    McpUpstreamErrorReason,
};
use idwick_oidc::tokens::verify_access_token;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::http::extract_ip_and_ua;
use crate::http::problem::ApiProblem;
use crate::http::rate_limit::RateLimitBucket;
use crate::observability::metrics::{McpToolCallStatusLabel, McpUpstreamErrorReasonLabel};
use crate::routes::oidc::OptionalPeerIp;
use crate::state::AppState;

fn build_unauthorized_response(issuer: &str, error_code: Option<&str>) -> Response {
    let trimmed_issuer = issuer.trim_end_matches('/');
    let metadata_url = format!("{trimmed_issuer}/.well-known/oauth-protected-resource");
    let www_auth = match error_code {
        Some(err) => format!("Bearer resource_metadata=\"{metadata_url}\", error=\"{err}\""),
        None => format!("Bearer resource_metadata=\"{metadata_url}\""),
    };

    let mut response = ApiProblem::unauthorized(
        "mcp_unauthorized",
        "valid OAuth 2.1 access token or personal access token required",
    )
    .into_response();
    if let Ok(val) = HeaderValue::from_str(&www_auth) {
        response.headers_mut().insert(WWW_AUTHENTICATE, val);
    }
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed)
}

fn audience_matches_mcp_gateway(aud: &str, issuer: &str) -> bool {
    let norm_issuer = issuer.trim_end_matches('/');
    let norm_aud = aud.trim_end_matches('/');
    norm_aud == norm_issuer || norm_aud == format!("{norm_issuer}/mcp")
}

async fn authenticate_mcp_caller(
    state: &AppState,
    issuer: &str,
    client_ip: &str,
    token: &str,
) -> Result<McpCallerContext, &'static str> {
    let now = state.clock.now();

    if token.starts_with(PAT_TOKEN_PREFIX) {
        let token_hash = sha256_hex(token);
        let mut tx = state.storage.begin().await.map_err(|_| "invalid_token")?;
        let Some(stored) = tx
            .find_pat_by_hash(&token_hash)
            .await
            .map_err(|_| "invalid_token")?
        else {
            let _ = tx.rollback().await;
            return Err("invalid_token");
        };
        if !constant_time_eq(
            stored.token_hash.expose_secret().as_bytes(),
            token_hash.as_bytes(),
        ) || !stored.is_active(now)
        {
            let _ = tx.rollback().await;
            return Err("invalid_token");
        }
        let Some(user) = tx
            .find_user_by_id(stored.user_id)
            .await
            .map_err(|_| "invalid_token")?
        else {
            let _ = tx.rollback().await;
            return Err("invalid_token");
        };
        if !user.is_active(now) {
            let _ = tx.rollback().await;
            return Err("invalid_token");
        }

        let should_touch = stored
            .last_used_at
            .is_none_or(|last| (now - last).whole_seconds() >= PAT_LAST_USED_THROTTLE_SECS);
        if should_touch {
            let _ = tx
                .touch_pat_last_used(stored.id, now, Some(client_ip))
                .await;
        }
        let _ = tx.commit().await;

        return Ok(McpCallerContext {
            user_id: user.id,
            role: user.role.as_str().to_owned(),
            scopes: stored.scopes,
            acr: None,
            raw_bearer_token: None,
        });
    }

    let claims = verify_access_token(&state.key_manager, state.clock.as_ref(), token, issuer)
        .await
        .map_err(|_| "invalid_token")?;

    if !audience_matches_mcp_gateway(&claims.aud, issuer) {
        return Err("invalid_token");
    }

    let user_uuid = Uuid::parse_str(&claims.sub).map_err(|_| "invalid_token")?;
    let user_id = UserId::from_uuid(user_uuid);

    let mut tx = state.storage.begin().await.map_err(|_| "invalid_token")?;
    let Some(user) = tx
        .find_user_by_id(user_id)
        .await
        .map_err(|_| "invalid_token")?
    else {
        let _ = tx.rollback().await;
        return Err("invalid_token");
    };
    if !user.is_active(now) {
        let _ = tx.rollback().await;
        return Err("invalid_token");
    }

    if let Some(sid_str) = claims.sid.as_deref()
        && let Ok(sid_uuid) = Uuid::parse_str(sid_str)
    {
        let client_session_id = ClientSessionId::from_uuid(sid_uuid);
        if let Ok(Some(client_session)) = tx.find_client_session_by_sid(client_session_id).await
            && client_session.revoked_at.is_some()
        {
            let _ = tx.rollback().await;
            return Err("invalid_token");
        }
    }
    let _ = tx.commit().await;

    let scopes = claims.scope.split_whitespace().map(str::to_owned).collect();

    Ok(McpCallerContext {
        user_id: user.id,
        role: user.role.as_str().to_owned(),
        scopes,
        acr: claims.acr,
        raw_bearer_token: Some(SecretString::from(token.to_owned())),
    })
}

/// `POST /mcp` — Unified MCP Gateway Streamable HTTP JSON-RPC 2.0 endpoint.
pub async fn handle_mcp(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    payload: Result<Json<JsonRpcRequest>, JsonRejection>,
) -> Response {
    let runtime = state.runtime_config.load();
    if !runtime.mcp_gateway.enabled {
        return ApiProblem::not_found("mcp_gateway_disabled", "MCP gateway is disabled")
            .into_response();
    }

    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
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

    let Some(bearer) = extract_bearer_token(&headers) else {
        return build_unauthorized_response(&runtime.oidc.issuer, None);
    };

    let caller =
        match authenticate_mcp_caller(&state, &runtime.oidc.issuer, &client_ip.to_string(), bearer)
            .await
        {
            Ok(c) => c,
            Err(err_code) => {
                return build_unauthorized_response(&runtime.oidc.issuer, Some(err_code));
            }
        };

    let Json(rpc_req) = match payload {
        Ok(req) => req,
        Err(_) => {
            let mut resp = (
                StatusCode::BAD_REQUEST,
                Json(JsonRpcResponse::err(
                    Value::Null,
                    JSONRPC_PARSE_ERROR,
                    "invalid JSON-RPC 2.0 request payload",
                )),
            )
                .into_response();
            resp.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            return resp;
        }
    };

    let gw_config = McpGatewayConfig {
        allow_private_upstreams: runtime.mcp_gateway.allow_private_upstreams,
        default_timeout_secs: runtime.mcp_gateway.default_timeout_secs,
        max_response_bytes: runtime.mcp_gateway.max_response_bytes,
        tools_cache_ttl_secs: DEFAULT_TOOLS_CACHE_TTL_SECS,
        tool_rate_limit_per_minute: runtime.mcp_gateway.tool_rate_limit_per_minute,
        user_rate_limit_per_minute: runtime.mcp_gateway.user_rate_limit_per_minute,
    };
    let gateway = McpGatewayService::new(
        state.storage.clone(),
        state.cache.clone(),
        state.key_manager.cipher_arc(),
        state.clock.clone(),
        gw_config,
    );

    let result = gateway.handle_request(&caller, rpc_req).await;

    if let Some(audit) = result.tool_call_audit {
        let status_label = match audit.status {
            McpToolCallStatus::Ok => McpToolCallStatusLabel::Ok,
            McpToolCallStatus::Denied => McpToolCallStatusLabel::Denied,
            McpToolCallStatus::RateLimited => McpToolCallStatusLabel::RateLimited,
            McpToolCallStatus::StepUpRequired => McpToolCallStatusLabel::StepUpRequired,
            McpToolCallStatus::UpstreamError => McpToolCallStatusLabel::UpstreamError,
        };
        state.metrics.record_mcp_tool_call(status_label);

        if let Some(reason) = audit.upstream_error_reason {
            let reason_label = match reason {
                McpUpstreamErrorReason::Timeout => McpUpstreamErrorReasonLabel::Timeout,
                McpUpstreamErrorReason::Transport => McpUpstreamErrorReasonLabel::Transport,
                McpUpstreamErrorReason::SsrfBlocked => McpUpstreamErrorReasonLabel::SsrfBlocked,
                McpUpstreamErrorReason::ResponseTooLarge => {
                    McpUpstreamErrorReasonLabel::ResponseTooLarge
                }
                McpUpstreamErrorReason::InvalidResponse => {
                    McpUpstreamErrorReasonLabel::InvalidResponse
                }
                McpUpstreamErrorReason::RpcError => McpUpstreamErrorReasonLabel::RpcError,
                McpUpstreamErrorReason::Credentials => McpUpstreamErrorReasonLabel::Credentials,
            };
            state.metrics.record_mcp_upstream_error(reason_label);
        }

        let now = state.clock.now();
        if let Ok(mut tx) = state.storage.begin().await {
            let _ = tx
                .insert_audit_log(&AuditLogEntry {
                    id: AuditLogId::new_at(now),
                    user_id: Some(caller.user_id),
                    event_type: "mcp.tool.called".to_owned(),
                    ip_address: Some(client_ip.to_string()),
                    user_agent,
                    metadata: json!({
                        "server_id": audit.server_id.to_string(),
                        "slug": audit.slug,
                        "tool_name": audit.tool_name,
                        "success": audit.success,
                    }),
                    created_at: now,
                })
                .await;
            let _ = tx.commit().await;
        }
    }

    match result.response {
        Some(rpc_resp) => {
            let status_code = result
                .http_status
                .and_then(|code| StatusCode::from_u16(code).ok())
                .unwrap_or(StatusCode::OK);
            let mut response = (status_code, Json(rpc_resp)).into_response();
            if let Some(retry_after) = result.retry_after_secs
                && let Ok(val) = HeaderValue::from_str(&retry_after.to_string())
            {
                response.headers_mut().insert(RETRY_AFTER, val);
            }
            response
                .headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
                .headers_mut()
                .insert(PRAGMA, HeaderValue::from_static("no-cache"));
            response
        }
        None => StatusCode::ACCEPTED.into_response(),
    }
}
