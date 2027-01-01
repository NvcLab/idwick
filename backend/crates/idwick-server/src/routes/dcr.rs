//! Guarded RFC 7591 Dynamic Client Registration endpoint (`POST /oauth/register`).
//!
//! Enforces the active `mcp.dcr_mode` (`disabled` | `initial_access_token` | `open`),
//! strict IP rate limits, global active DCR client caps, strict SSRF/wildcard-free
//! redirect URI validation, and a non-negotiable DCR privilege ceiling.

use std::collections::BTreeMap;
use std::time::Duration as StdDuration;

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, PRAGMA, RETRY_AFTER, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use idwick_core::domain::{
    AuditLogEntry, DcrMode, GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN, OAuthClient,
    SigningAlgorithm,
};
use idwick_core::ids::{AuditLogId, ClientId};
use idwick_core::secrets::ExposeSecret;
use idwick_crypto::{generate_opaque_token, hash_client_secret, sha256_hex};
use idwick_oidc::validate_dcr_redirect_uri;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::Duration;

use crate::http::extract_ip_and_ua;
use crate::http::registration::resolve_effective_registration_policy;
use crate::routes::oidc::OptionalPeerIp;
use crate::state::AppState;

const MAX_DCR_REDIRECT_URIS: usize = 10;
const MAX_DCR_CLIENT_NAME_LEN: usize = 100;
const MAX_DCR_SCOPE_LEN: usize = 512;
const SAFE_DCR_SCOPES: &[&str] = &["openid", "profile", "email", "offline_access"];
const FORBIDDEN_DCR_METADATA_KEYS: &[&str] = &[
    "skip_consent",
    "custom_claims",
    "custom_claims_config",
    "allow_pat_introspection",
    "backchannel_logout_uri",
    "backchannel_logout_session_required",
    "impersonation",
    "allowed_grants",
    "default_max_age_secs",
    "default_acr_values",
    "roles",
    "is_admin",
];

#[derive(Debug, Deserialize)]
pub struct DcrRegistrationRequest {
    #[serde(default)]
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    grant_types: Option<Vec<String>>,
    #[serde(default)]
    response_types: Option<Vec<String>>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    /// Capture any extra RFC 7591 fields so we can explicitly block privilege-escalation keys
    /// while remaining compatible with benign MCP client metadata (`software_id`, `client_uri`, etc.).
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

#[derive(Serialize)]
struct DcrRegistrationResponse {
    client_id: String,
    client_id_issued_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret_expires_at: Option<i64>,
    client_name: String,
    redirect_uris: Vec<String>,
    grant_types: Vec<String>,
    response_types: Vec<String>,
    token_endpoint_auth_method: String,
    scope: String,
}

impl std::fmt::Debug for DcrRegistrationResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DcrRegistrationResponse")
            .field("client_id", &self.client_id)
            .field("client_id_issued_at", &self.client_id_issued_at)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("client_secret_expires_at", &self.client_secret_expires_at)
            .field("client_name", &self.client_name)
            .field("redirect_uris", &self.redirect_uris)
            .field("grant_types", &self.grant_types)
            .field("response_types", &self.response_types)
            .field(
                "token_endpoint_auth_method",
                &self.token_endpoint_auth_method,
            )
            .field("scope", &self.scope)
            .finish()
    }
}

#[derive(Serialize)]
struct DcrErrorBody<'a> {
    error: &'a str,
    error_description: &'a str,
}

fn dcr_error(status: StatusCode, error: &str, description: &str) -> Response {
    let mut response = (
        status,
        Json(DcrErrorBody {
            error,
            error_description: description,
        }),
    )
        .into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, value) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = value.trim();
    if token.is_empty() || token.len() > 256 {
        return None;
    }
    Some(token.to_owned())
}

/// `POST /oauth/register` (RFC 7591 Guarded Dynamic Client Registration)
pub async fn register_client(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    body: Result<Json<DcrRegistrationRequest>, JsonRejection>,
) -> Response {
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let now = state.clock.now();

    let policy = match resolve_effective_registration_policy(&state).await {
        Ok(p) => p,
        Err(_) => {
            return dcr_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "failed to load dynamic client registration policy",
            );
        }
    };

    if policy.mcp_dcr_mode == DcrMode::Disabled {
        return dcr_error(
            StatusCode::NOT_FOUND,
            "registration_disabled",
            "dynamic client registration is disabled",
        );
    }

    // Enforce strict per-IP hourly rate limit before doing expensive work or DB mutations.
    let rl_key = format!("dcr:ip:{client_ip}");
    match state
        .cache
        .check_rate_limit(
            &rl_key,
            u64::from(policy.mcp_dcr_rate_limit_per_hour),
            StdDuration::from_secs(3600),
            now,
        )
        .await
    {
        Ok(outcome) if !outcome.allowed => {
            let mut resp = dcr_error(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limit_exceeded",
                "dynamic client registration rate limit exceeded",
            );
            if let Ok(val) = HeaderValue::from_str(&outcome.reset_after_secs.to_string()) {
                resp.headers_mut().insert(RETRY_AFTER, val);
            }
            return resp;
        }
        Ok(_) => {}
        Err(err) => {
            tracing::error!(error = %err, "DCR rate-limit check failed");
            return dcr_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "rate limiter unavailable",
            );
        }
    }

    // In `initial_access_token` mode, require a Bearer Initial Access Token upfront.
    let iat_hash = if policy.mcp_dcr_mode == DcrMode::InitialAccessToken {
        let Some(raw_bearer) = extract_bearer_token(&headers) else {
            let mut resp = dcr_error(
                StatusCode::UNAUTHORIZED,
                "invalid_token",
                "an Initial Access Token is required for dynamic client registration",
            );
            resp.headers_mut().insert(
                WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer error=\"invalid_token\""),
            );
            return resp;
        };
        Some(sha256_hex(&raw_bearer))
    } else {
        None
    };

    let Json(req) = match body {
        Ok(j) => j,
        Err(_) => {
            return dcr_error(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                "expected valid JSON client registration metadata",
            );
        }
    };

    // Non-negotiable privilege ceiling: block any attempt to pass privileged metadata keys.
    for forbidden_key in FORBIDDEN_DCR_METADATA_KEYS {
        if let Some(val) = req.extra.get(*forbidden_key) {
            let is_benign_false = *forbidden_key == "skip_consent" && val.as_bool() == Some(false);
            if !is_benign_false {
                return dcr_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_client_metadata",
                    &format!(
                        "metadata field '{forbidden_key}' is not permitted for dynamically registered clients"
                    ),
                );
            }
        }
    }

    // Validate client_name (optional, default "MCP Client").
    let client_name = match req.client_name.as_deref().map(str::trim) {
        None | Some("") => "MCP Client".to_owned(),
        Some(name) => {
            if name.chars().count() > MAX_DCR_CLIENT_NAME_LEN || name.chars().any(char::is_control)
            {
                return dcr_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_client_metadata",
                    "client_name must be 1..=100 characters without control characters",
                );
            }
            name.to_owned()
        }
    };

    // Validate redirect_uris (required, 1..=10, strict DCR allowlist).
    if req.redirect_uris.is_empty() || req.redirect_uris.len() > MAX_DCR_REDIRECT_URIS {
        return dcr_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris must contain between 1 and 10 valid URIs",
        );
    }
    let mut redirect_uris = Vec::with_capacity(req.redirect_uris.len());
    for raw_uri in &req.redirect_uris {
        if let Err(err) = validate_dcr_redirect_uri(raw_uri) {
            return dcr_error(
                StatusCode::BAD_REQUEST,
                "invalid_redirect_uri",
                err.error_description(),
            );
        }
        if !redirect_uris.iter().any(|u: &String| u == raw_uri) {
            redirect_uris.push(raw_uri.clone());
        }
    }

    // Validate grant_types (only authorization_code and refresh_token; never client_credentials).
    let grant_types = match req.grant_types {
        None => vec![
            GRANT_AUTHORIZATION_CODE.to_owned(),
            GRANT_REFRESH_TOKEN.to_owned(),
        ],
        Some(raw_grants) => {
            if raw_grants.is_empty() {
                return dcr_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_client_metadata",
                    "grant_types must not be empty",
                );
            }
            let mut grants = Vec::with_capacity(raw_grants.len());
            for g in raw_grants {
                if g != GRANT_AUTHORIZATION_CODE && g != GRANT_REFRESH_TOKEN {
                    return dcr_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_client_metadata",
                        "dynamically registered clients may only use authorization_code and refresh_token grants",
                    );
                }
                if !grants.iter().any(|existing: &String| existing == &g) {
                    grants.push(g);
                }
            }
            if !grants.iter().any(|g| g == GRANT_AUTHORIZATION_CODE) {
                return dcr_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_client_metadata",
                    "grant_types must include authorization_code",
                );
            }
            grants
        }
    };

    // Validate response_types (only ["code"]).
    let response_types = match req.response_types {
        None => vec!["code".to_owned()],
        Some(raw_rt) => {
            if raw_rt.len() != 1 || raw_rt[0] != "code" {
                return dcr_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_client_metadata",
                    "response_types must be [\"code\"]",
                );
            }
            raw_rt
        }
    };

    // Validate token_endpoint_auth_method.
    let auth_method = req
        .token_endpoint_auth_method
        .as_deref()
        .unwrap_or("none")
        .trim()
        .to_owned();
    let is_public = match (policy.mcp_dcr_mode, auth_method.as_str()) {
        (_, "none") => true,
        (DcrMode::InitialAccessToken, "client_secret_basic" | "client_secret_post") => false,
        (DcrMode::Open, _) => {
            return dcr_error(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                "open dynamic client registration only supports public PKCE clients (token_endpoint_auth_method=none)",
            );
        }
        _ => {
            return dcr_error(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                "unsupported token_endpoint_auth_method; expected none, client_secret_basic, or client_secret_post",
            );
        }
    };

    // Validate scope (subset of safe user scopes; must include openid).
    let allowed_scopes: Vec<String> = match req.scope.as_deref().map(str::trim) {
        None | Some("") => SAFE_DCR_SCOPES.iter().map(|s| (*s).to_owned()).collect(),
        Some(raw_scope) => {
            if raw_scope.len() > MAX_DCR_SCOPE_LEN || raw_scope.chars().any(char::is_control) {
                return dcr_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_client_metadata",
                    "scope exceeds maximum length or contains control characters",
                );
            }
            let mut scopes = Vec::new();
            for token in raw_scope.split_whitespace() {
                if !SAFE_DCR_SCOPES.contains(&token) {
                    return dcr_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_client_metadata",
                        "requested scope is not permitted for dynamically registered clients",
                    );
                }
                if !scopes.iter().any(|existing: &String| existing == token) {
                    scopes.push(token.to_owned());
                }
            }
            if !scopes.iter().any(|s| s == "openid") {
                scopes.insert(0, "openid".to_owned());
            }
            scopes
        }
    };

    // Generate unique client_id (dcr_<opaque>) and optional confidential client secret.
    let opaque_id = match generate_opaque_token(18) {
        Ok(t) => t,
        Err(_) => {
            return dcr_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "failed to generate client identifier",
            );
        }
    };
    let client_id_str = format!("dcr_{}", opaque_id.expose_secret());
    let Ok(client_id) = ClientId::new(&client_id_str) else {
        return dcr_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "failed to construct client identifier",
        );
    };

    let (raw_secret, secret_hash) = if is_public {
        (None, None)
    } else {
        let secret = match generate_opaque_token(32) {
            Ok(s) => s,
            Err(_) => {
                return dcr_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "failed to generate client secret",
                );
            }
        };
        let hash = hash_client_secret(&secret);
        (Some(secret.expose_secret().to_owned()), Some(hash))
    };

    let dcr_expires_at = now + Duration::days(i64::from(policy.mcp_dcr_idle_ttl_days));
    let new_client = OAuthClient {
        client_id: client_id.clone(),
        name: client_name.clone(),
        client_secret_hash: secret_hash,
        redirect_uris: redirect_uris.clone(),
        post_logout_redirect_uris: Vec::new(),
        allowed_scopes: allowed_scopes.clone(),
        allowed_grants: grant_types.clone(),
        signing_algorithm: SigningAlgorithm::EdDsa,
        is_public,
        backchannel_logout_uri: None,
        backchannel_logout_session_required: false,
        custom_claims_config: None,
        default_max_age_secs: None,
        default_acr_values: Vec::new(),
        require_pushed_authorization_requests: false,
        allow_pat_introspection: false,
        allowed_resources: Vec::new(),
        dynamically_registered: true,
        dcr_expires_at: Some(dcr_expires_at),
        created_at: now,
        updated_at: now,
    };

    // Atomic UnitOfWork: verify cap, consume IAT (if applicable), create client, write audit log.
    let mut tx = match state.storage.begin().await {
        Ok(tx) => tx,
        Err(_) => {
            return dcr_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "database unavailable",
            );
        }
    };

    let active_dcr = match tx.count_active_dcr_clients(now).await {
        Ok(n) => n,
        Err(_) => {
            let _ = tx.rollback().await;
            return dcr_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "failed to verify active DCR client capacity",
            );
        }
    };
    if active_dcr >= u64::from(policy.mcp_dcr_max_active_clients) {
        let _ = tx.rollback().await;
        return dcr_error(
            StatusCode::FORBIDDEN,
            "registration_limit_reached",
            "maximum number of active dynamically registered clients has been reached",
        );
    }

    let consumed_iat_id = if let Some(ref hash) = iat_hash {
        match tx.consume_dcr_token(hash, now).await {
            Ok(Some(token)) => Some(token.id),
            Ok(None) => {
                let _ = tx.rollback().await;
                let mut resp = dcr_error(
                    StatusCode::UNAUTHORIZED,
                    "invalid_token",
                    "Initial Access Token is invalid, expired, revoked, or exhausted",
                );
                resp.headers_mut().insert(
                    WWW_AUTHENTICATE,
                    HeaderValue::from_static("Bearer error=\"invalid_token\""),
                );
                return resp;
            }
            Err(_) => {
                let _ = tx.rollback().await;
                return dcr_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "failed to verify Initial Access Token",
                );
            }
        }
    } else {
        None
    };

    if tx.create_oauth_client(&new_client).await.is_err() {
        let _ = tx.rollback().await;
        return dcr_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "failed to persist dynamically registered client",
        );
    }

    let audit_entry = AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: None,
        event_type: "oauth.dcr.registered".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "client_id": client_id.as_str(),
            "client_name": &client_name,
            "dcr_mode": policy.mcp_dcr_mode.as_str(),
            "is_public": is_public,
            "redirect_uris_count": redirect_uris.len(),
            "initial_access_token_id": consumed_iat_id.map(|id| id.to_string()),
            "dcr_expires_at": dcr_expires_at.unix_timestamp(),
        }),
        created_at: now,
    };
    if tx.insert_audit_log(&audit_entry).await.is_err() {
        let _ = tx.rollback().await;
        return dcr_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "failed to record DCR audit event",
        );
    }

    if tx.commit().await.is_err() {
        return dcr_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "failed to commit client registration",
        );
    }

    let resp_body = DcrRegistrationResponse {
        client_id: client_id_str,
        client_id_issued_at: now.unix_timestamp(),
        client_secret_expires_at: raw_secret.as_ref().map(|_| 0),
        client_secret: raw_secret,
        client_name,
        redirect_uris,
        grant_types,
        response_types,
        token_endpoint_auth_method: auth_method,
        scope: allowed_scopes.join(" "),
    };

    let mut response = (StatusCode::CREATED, Json(resp_body)).into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    response
}
