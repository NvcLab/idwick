//! RBAC-protected Admin API for RFC 7591 DCR Initial Access Tokens (`/api/v1/admin/dcr/tokens`).

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::header::{CACHE_CONTROL, PRAGMA};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use idwick_core::domain::{
    AuditLogEntry, DCR_IAT_DISPLAY_PREFIX_LEN, DCR_IAT_TOKEN_PREFIX, DcrInitialAccessToken,
    MAX_DCR_TOKEN_MAX_USES, validate_dcr_token_name,
};
use idwick_core::ids::{AuditLogId, DcrInitialAccessTokenId};
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::{generate_opaque_token, sha256_hex};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::{Duration, OffsetDateTime};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::http::extract_ip_and_ua;
use crate::http::problem::ApiProblem;
use crate::http::session::{AdminSession, reject_if_impersonated, verify_csrf};
use crate::routes::oidc::OptionalPeerIp;
use crate::state::AppState;

const MIN_DCR_TOKEN_TTL_SECS: u64 = 60;
const MAX_DCR_TOKEN_TTL_SECS: u64 = 365 * 86_400;

/// Metadata for a single RFC 7591 DCR Initial Access Token (never exposes token hash).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminDcrTokenDto {
    pub id: Uuid,
    pub name: String,
    pub token_prefix: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_by: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_uses: Option<i32>,
    pub uses_count: i32,
    /// Derived status: `"active" | "used" | "expired" | "revoked"`.
    pub status: String,
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub expires_at: Option<OffsetDateTime>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub revoked_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub last_used_at: Option<OffsetDateTime>,
}

impl AdminDcrTokenDto {
    fn from_domain(token: &DcrInitialAccessToken, now: OffsetDateTime) -> Self {
        Self {
            id: token.id.as_uuid(),
            name: token.name.clone(),
            token_prefix: token.token_prefix.clone(),
            created_by: token.created_by.map(|u| u.as_uuid()),
            max_uses: token.max_uses,
            uses_count: token.uses_count,
            status: token.status_at(now).as_str().to_owned(),
            expires_at: token.expires_at,
            revoked_at: token.revoked_at,
            created_at: token.created_at,
            last_used_at: token.last_used_at,
        }
    }
}

/// Response body for `GET /api/v1/admin/dcr/tokens`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminDcrTokensListResponse {
    pub tokens: Vec<AdminDcrTokenDto>,
}

/// Request body for `POST /api/v1/admin/dcr/tokens`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateAdminDcrTokenRequest {
    /// Human-readable label (1..=100 chars).
    pub name: String,
    /// Optional maximum number of registrations permitted with this token (`1..=1000`, `null` = unlimited).
    #[serde(default)]
    pub max_uses: Option<i32>,
    /// Optional lifetime in seconds (`60..=31536000`, `null` = non-expiring).
    #[serde(default)]
    pub ttl_seconds: Option<u64>,
}

/// Response body for `POST /api/v1/admin/dcr/tokens` (plaintext `token` returned ONCE).
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateAdminDcrTokenResponse {
    pub id: Uuid,
    /// Plaintext RFC 7591 Bearer Initial Access Token (`idw_dcr_...`), returned ONCE.
    pub token: String,
    pub metadata: AdminDcrTokenDto,
}

impl std::fmt::Debug for CreateAdminDcrTokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateAdminDcrTokenResponse")
            .field("id", &self.id)
            .field("token", &"[REDACTED]")
            .field("metadata", &self.metadata)
            .finish()
    }
}

/// Response body for `DELETE /api/v1/admin/dcr/tokens/{token_id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RevokeAdminDcrTokenResponse {
    pub revoked: bool,
    pub id: Uuid,
}

/// Lists all RFC 7591 DCR Initial Access Tokens (admin only).
#[utoipa::path(
    get,
    path = "/api/v1/admin/dcr/tokens",
    tag = "Admin",
    security(("cookie_auth" = [])),
    responses(
        (status = 200, description = "DCR Initial Access Tokens", body = AdminDcrTokensListResponse),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges required", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn list_dcr_tokens(
    State(state): State<AppState>,
    _admin: AdminSession,
) -> Result<Json<AdminDcrTokensListResponse>, ApiProblem> {
    let now = state.clock.now();
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let tokens = tx
        .list_dcr_tokens()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(AdminDcrTokensListResponse {
        tokens: tokens
            .iter()
            .map(|t| AdminDcrTokenDto::from_domain(t, now))
            .collect(),
    }))
}

/// Creates a new RFC 7591 DCR Initial Access Token (plaintext returned once, admin only).
#[utoipa::path(
    post,
    path = "/api/v1/admin/dcr/tokens",
    tag = "Admin",
    security(("cookie_auth" = [])),
    request_body = CreateAdminDcrTokenRequest,
    responses(
        (status = 201, description = "Created DCR Initial Access Token", body = CreateAdminDcrTokenResponse),
        (status = 400, description = "Invalid token parameters", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges or CSRF required", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn create_dcr_token(
    State(state): State<AppState>,
    admin: AdminSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    payload: Result<Json<CreateAdminDcrTokenRequest>, JsonRejection>,
) -> Result<Response, ApiProblem> {
    reject_if_impersonated(&admin.session)?;
    verify_csrf(&state, &headers)?;

    let Json(req) = payload.map_err(|_| {
        ApiProblem::bad_request(
            "invalid_json",
            "expected valid JSON DCR token creation payload",
        )
    })?;

    let name =
        validate_dcr_token_name(&req.name).map_err(|err| ApiProblem::from_core_error(&err))?;

    if let Some(max_uses) = req.max_uses
        && !(1..=MAX_DCR_TOKEN_MAX_USES).contains(&max_uses)
    {
        return Err(ApiProblem::bad_request(
            "invalid_max_uses",
            format!("max_uses must be between 1 and {MAX_DCR_TOKEN_MAX_USES}"),
        ));
    }

    let now = state.clock.now();
    let expires_at = match req.ttl_seconds {
        None => None,
        Some(secs) => {
            if !(MIN_DCR_TOKEN_TTL_SECS..=MAX_DCR_TOKEN_TTL_SECS).contains(&secs) {
                return Err(ApiProblem::bad_request(
                    "invalid_ttl_seconds",
                    format!(
                        "ttl_seconds must be between {MIN_DCR_TOKEN_TTL_SECS} and {MAX_DCR_TOKEN_TTL_SECS}"
                    ),
                ));
            }
            let secs_i64 = i64::try_from(secs).map_err(|_| {
                ApiProblem::bad_request("invalid_ttl_seconds", "ttl_seconds out of range")
            })?;
            Some(now + Duration::seconds(secs_i64))
        }
    };

    let raw_opaque = generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
    let raw_token = format!("{DCR_IAT_TOKEN_PREFIX}{}", raw_opaque.expose_secret());
    let token_prefix: String = raw_token.chars().take(DCR_IAT_DISPLAY_PREFIX_LEN).collect();
    let token_hash = SecretString::from(sha256_hex(&raw_token));

    let record = DcrInitialAccessToken {
        id: DcrInitialAccessTokenId::new_at(now),
        name,
        token_prefix,
        token_hash,
        created_by: Some(admin.user.id),
        max_uses: req.max_uses,
        uses_count: 0,
        expires_at,
        revoked_at: None,
        created_at: now,
        last_used_at: None,
    };

    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.create_dcr_token(&record)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "admin.dcr_token.created".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "token_id": record.id.to_string(),
            "token_prefix": &record.token_prefix,
            "name": &record.name,
            "max_uses": record.max_uses,
            "expires_at": record.expires_at.map(|ts| ts.unix_timestamp()),
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let mut response = (
        StatusCode::CREATED,
        Json(CreateAdminDcrTokenResponse {
            id: record.id.as_uuid(),
            token: raw_token,
            metadata: AdminDcrTokenDto::from_domain(&record, now),
        }),
    )
        .into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    Ok(response)
}

/// Revokes an RFC 7591 DCR Initial Access Token (admin only).
#[utoipa::path(
    delete,
    path = "/api/v1/admin/dcr/tokens/{token_id}",
    tag = "Admin",
    security(("cookie_auth" = [])),
    params(("token_id" = Uuid, Path, description = "DCR Initial Access Token UUID")),
    responses(
        (status = 200, description = "Revoked DCR Initial Access Token", body = RevokeAdminDcrTokenResponse),
        (status = 400, description = "Invalid token_id", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges or CSRF required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Token not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn revoke_dcr_token(
    State(state): State<AppState>,
    admin: AdminSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
) -> Result<Json<RevokeAdminDcrTokenResponse>, ApiProblem> {
    reject_if_impersonated(&admin.session)?;
    verify_csrf(&state, &headers)?;

    let uuid = Uuid::parse_str(&raw_id).map_err(|_| {
        ApiProblem::bad_request("invalid_token_id", "token_id must be a valid UUID")
    })?;
    let token_id = DcrInitialAccessTokenId::from_uuid(uuid);
    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let Some(existing) = tx
        .find_dcr_token_by_id(token_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "dcr_token_not_found",
            "DCR Initial Access Token not found",
        ));
    };

    let revoked = tx
        .revoke_dcr_token(token_id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if revoked {
        tx.insert_audit_log(&AuditLogEntry {
            id: AuditLogId::new_at(now),
            user_id: Some(admin.user.id),
            event_type: "admin.dcr_token.revoked".to_owned(),
            ip_address: Some(client_ip.to_string()),
            user_agent,
            metadata: json!({
                "token_id": existing.id.to_string(),
                "token_prefix": &existing.token_prefix,
                "name": &existing.name,
            }),
            created_at: now,
        })
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    }
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(RevokeAdminDcrTokenResponse { revoked, id: uuid }))
}
