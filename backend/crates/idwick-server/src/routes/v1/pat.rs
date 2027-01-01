//! Headless REST API for scoped user Personal Access Tokens (PATs):
//! - `GET    /api/v1/profile/tokens`
//! - `POST   /api/v1/profile/tokens`
//! - `DELETE /api/v1/profile/tokens/{id}`
//! - `POST   /api/v1/profile/tokens/revoke-all`
//! - `GET    /api/v1/admin/users/{id}/tokens`
//! - `DELETE /api/v1/admin/users/{id}/tokens/{token_id}`

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Path, State};
use axum::http::header::{CACHE_CONTROL, PRAGMA};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use idwick_core::domain::{
    AuditLogEntry, PAT_TOKEN_PREFIX, PersonalAccessToken, available_pat_scopes,
    format_pat_display_prefix, validate_pat_name, validate_requested_pat_scopes,
};
use idwick_core::ids::{AuditLogId, PersonalAccessTokenId, UserId};
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::{generate_opaque_token, sha256_hex};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::{Duration, OffsetDateTime};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::http::extract_ip_and_ua;
use crate::http::problem::ApiProblem;
use crate::http::registration::{
    resolve_effective_registration_policy, resolve_effective_registration_policy_in_tx,
};
use crate::http::session::{
    AdminSession, AuthenticatedSession, reject_if_impersonated, require_fresh_step_up, verify_csrf,
};
use crate::routes::oidc::OptionalPeerIp;
use crate::state::AppState;

/// Non-secret Personal Access Token metadata returned by profile and admin APIs.
///
/// Never contains `token_hash` or the plaintext token secret.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PersonalAccessTokenDto {
    pub id: Uuid,
    pub name: String,
    pub token_prefix: String,
    pub scopes: Vec<String>,
    /// Derived status: `"active" | "expired" | "revoked"`.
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
    pub last_used_at: Option<OffsetDateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_location: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub revoked_at: Option<OffsetDateTime>,
}

impl PersonalAccessTokenDto {
    fn from_domain(
        pat: &PersonalAccessToken,
        now: OffsetDateTime,
        last_used_location: Option<String>,
    ) -> Self {
        let status = if pat.revoked_at.is_some() {
            "revoked"
        } else if pat.expires_at.is_some_and(|exp| exp <= now) {
            "expired"
        } else {
            "active"
        };
        Self {
            id: pat.id.as_uuid(),
            name: pat.name.clone(),
            token_prefix: pat.token_prefix.clone(),
            scopes: pat.scopes.clone(),
            status: status.to_owned(),
            expires_at: pat.expires_at,
            last_used_at: pat.last_used_at,
            last_used_ip: pat.last_used_ip.clone(),
            last_used_location,
            created_at: pat.created_at,
            revoked_at: pat.revoked_at,
        }
    }
}

/// Response body for `GET /api/v1/profile/tokens`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProfilePersonalAccessTokensResponse {
    pub enabled: bool,
    pub max_active_per_user: u32,
    pub max_ttl_days: u32,
    pub allow_non_expiring: bool,
    pub available_scopes: Vec<String>,
    pub tokens: Vec<PersonalAccessTokenDto>,
}

/// Request body for `POST /api/v1/profile/tokens`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreatePersonalAccessTokenRequest {
    pub name: String,
    pub scopes: Vec<String>,
    /// Token lifetime in days (`1..=max_ttl_days`). Omit (`null`) only when
    /// `allow_non_expiring` is enabled by the server administrator.
    #[serde(default)]
    pub expires_in_days: Option<u32>,
}

/// Response body for `POST /api/v1/profile/tokens` (returns `plaintext_token` ONCE).
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct CreatePersonalAccessTokenResponse {
    pub token: PersonalAccessTokenDto,
    /// Full `idw_pat_<...>` secret returned ONCE upon creation and never stored in plaintext.
    pub plaintext_token: String,
}

impl std::fmt::Debug for CreatePersonalAccessTokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreatePersonalAccessTokenResponse")
            .field("token", &self.token)
            .field("plaintext_token", &"[REDACTED]")
            .finish()
    }
}

/// Response body for `DELETE /api/v1/profile/tokens/{id}` and
/// `DELETE /api/v1/admin/users/{id}/tokens/{token_id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RevokePersonalAccessTokenResponse {
    pub revoked: bool,
    pub id: Uuid,
}

/// Response body for `POST /api/v1/profile/tokens/revoke-all`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RevokeAllPersonalAccessTokensResponse {
    pub revoked_count: u64,
}

/// Response body for `GET /api/v1/admin/users/{id}/tokens`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminUserPersonalAccessTokensResponse {
    pub tokens: Vec<PersonalAccessTokenDto>,
}

fn parse_uuid_path(
    path: Result<Path<String>, PathRejection>,
    field: &str,
) -> Result<Uuid, ApiProblem> {
    let Path(raw) =
        path.map_err(|_| ApiProblem::bad_request("invalid_path", format!("invalid {field}")))?;
    Uuid::parse_str(&raw).map_err(|_| {
        ApiProblem::bad_request("invalid_uuid", format!("{field} must be a valid UUID"))
    })
}

fn parse_user_and_token_uuid_path(
    path: Result<Path<(String, String)>, PathRejection>,
) -> Result<(UserId, PersonalAccessTokenId), ApiProblem> {
    let Path((raw_user, raw_token)) =
        path.map_err(|_| ApiProblem::bad_request("invalid_path", "invalid path parameters"))?;
    let user_uuid = Uuid::parse_str(&raw_user)
        .map_err(|_| ApiProblem::bad_request("invalid_uuid", "user id must be a valid UUID"))?;
    let token_uuid = Uuid::parse_str(&raw_token)
        .map_err(|_| ApiProblem::bad_request("invalid_uuid", "token id must be a valid UUID"))?;
    Ok((
        UserId::from_uuid(user_uuid),
        PersonalAccessTokenId::from_uuid(token_uuid),
    ))
}

/// Lists the authenticated user's Personal Access Tokens along with effective PAT policy and
/// available scope catalog. Never returns `token_hash` or plaintext token secrets.
#[utoipa::path(
    get,
    path = "/api/v1/profile/tokens",
    tag = "Profile",
    security(("cookie_auth" = [])),
    responses(
        (status = 200, description = "User personal access tokens and effective PAT policy", body = ProfilePersonalAccessTokensResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn list_profile_tokens(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
    headers: HeaderMap,
) -> Result<Json<ProfilePersonalAccessTokensResponse>, ApiProblem> {
    let now = state.clock.now();
    let locale =
        crate::geoip::extract_accept_language_tag(&headers).or(auth.user.locale.as_deref());

    let policy = resolve_effective_registration_policy(&state).await?;
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let tokens = tx
        .list_pats_for_user(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let token_dtos = tokens
        .iter()
        .map(|pat| {
            let location = crate::geoip::lookup_ip_label(
                state.geoip.as_ref(),
                pat.last_used_ip.as_deref(),
                locale,
            );
            PersonalAccessTokenDto::from_domain(pat, now, location)
        })
        .collect();

    Ok(Json(ProfilePersonalAccessTokensResponse {
        enabled: policy.pat_enabled,
        max_active_per_user: policy.pat_max_active_per_user,
        max_ttl_days: policy.pat_max_ttl_days,
        allow_non_expiring: policy.pat_allow_non_expiring,
        available_scopes: available_pat_scopes(&policy.pat_custom_scopes),
        tokens: token_dtos,
    }))
}

/// Creates a new scoped Personal Access Token for the authenticated user and returns the
/// plaintext `idw_pat_<...>` secret ONCE.
#[utoipa::path(
    post,
    path = "/api/v1/profile/tokens",
    tag = "Profile",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = CreatePersonalAccessTokenRequest,
    responses(
        (status = 201, description = "Personal access token created (plaintext returned once)", body = CreatePersonalAccessTokenResponse),
        (status = 400, description = "Invalid token name, scopes, or expiration", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "PATs disabled, step-up authentication required, impersonation forbidden, or CSRF invalid", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "Per-user active PAT limit reached", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn create_profile_token(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    payload: Result<Json<CreatePersonalAccessTokenRequest>, JsonRejection>,
) -> Result<Response, ApiProblem> {
    verify_csrf(&state, &headers)?;
    reject_if_impersonated(&auth.session)?;

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;

    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if let Err(problem) = require_fresh_step_up(&state, tx.as_mut(), &auth.session).await {
        let _ = tx.rollback().await;
        return Err(problem);
    }

    let policy = resolve_effective_registration_policy_in_tx(&state, tx.as_mut()).await?;
    if !policy.pat_enabled {
        let _ = tx.rollback().await;
        return Err(ApiProblem::forbidden(
            "pat_disabled",
            "personal access tokens are disabled by server policy",
        ));
    }

    let name = validate_pat_name(&req.name).map_err(|err| ApiProblem::from_core_error(&err))?;
    let catalog = available_pat_scopes(&policy.pat_custom_scopes);
    let scopes = validate_requested_pat_scopes(&req.scopes, &catalog)
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let expires_at = match req.expires_in_days {
        None => {
            if !policy.pat_allow_non_expiring {
                let _ = tx.rollback().await;
                return Err(ApiProblem::bad_request(
                    "pat_expiration_required",
                    "non-expiring personal access tokens are disabled by server policy",
                ));
            }
            None
        }
        Some(days) => {
            if days == 0 || days > policy.pat_max_ttl_days {
                let _ = tx.rollback().await;
                return Err(ApiProblem::bad_request(
                    "invalid_pat_ttl",
                    format!(
                        "expires_in_days must be between 1 and {}",
                        policy.pat_max_ttl_days
                    ),
                ));
            }
            Some(now + Duration::days(i64::from(days)))
        }
    };

    let active_count = tx
        .count_active_pats_for_user(auth.user.id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    if active_count >= u64::from(policy.pat_max_active_per_user) {
        let _ = tx.rollback().await;
        return Err(ApiProblem::conflict(
            "pat_limit_reached",
            format!(
                "maximum of {} active personal access tokens reached",
                policy.pat_max_active_per_user
            ),
        ));
    }

    let secret_body = generate_opaque_token(32)
        .map_err(|_| ApiProblem::internal("failed to generate personal access token"))?;
    let plaintext_token = format!("{PAT_TOKEN_PREFIX}{}", secret_body.expose_secret());
    let token_prefix = format_pat_display_prefix(&plaintext_token);
    let token_hash = sha256_hex(&plaintext_token);

    let pat = PersonalAccessToken {
        id: PersonalAccessTokenId::new_at(now),
        user_id: auth.user.id,
        name,
        token_prefix: token_prefix.clone(),
        token_hash: SecretString::from(token_hash),
        scopes: scopes.clone(),
        expires_at,
        last_used_at: None,
        last_used_ip: None,
        created_at: now,
        revoked_at: None,
    };

    tx.create_pat(&pat)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(auth.user.id),
        event_type: "pat.created".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "pat_id": pat.id.to_string(),
            "token_prefix": token_prefix,
            "scopes": scopes,
            "expires_at": expires_at.and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok()),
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
        Json(CreatePersonalAccessTokenResponse {
            token: PersonalAccessTokenDto::from_domain(&pat, now, None),
            plaintext_token,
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

/// Revokes a single Personal Access Token owned by the authenticated user.
#[utoipa::path(
    delete,
    path = "/api/v1/profile/tokens/{id}",
    tag = "Profile",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Personal Access Token UUID")),
    responses(
        (status = 200, description = "Personal access token revoked", body = RevokePersonalAccessTokenResponse),
        (status = 400, description = "Invalid token UUID", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF invalid or impersonation forbidden", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Token not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn revoke_profile_token(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<RevokePersonalAccessTokenResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    reject_if_impersonated(&auth.session)?;

    let token_uuid = parse_uuid_path(path, "token id")?;
    let pat_id = PersonalAccessTokenId::from_uuid(token_uuid);
    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let Some(existing) = tx
        .find_pat_by_id(pat_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "pat_not_found",
            "personal access token not found",
        ));
    };

    // Strict ownership check — return identical 404 on cross-user IDOR to avoid existence oracle.
    if existing.user_id != auth.user.id {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "pat_not_found",
            "personal access token not found",
        ));
    }

    let revoked = tx
        .revoke_pat(pat_id, auth.user.id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if revoked {
        tx.insert_audit_log(&AuditLogEntry {
            id: AuditLogId::new_at(now),
            user_id: Some(auth.user.id),
            event_type: "pat.revoked".to_owned(),
            ip_address: Some(client_ip.to_string()),
            user_agent,
            metadata: json!({
                "pat_id": pat_id.to_string(),
                "token_prefix": existing.token_prefix,
                "via": "profile",
            }),
            created_at: now,
        })
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    }

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(RevokePersonalAccessTokenResponse {
        revoked,
        id: token_uuid,
    }))
}

/// Revokes all active Personal Access Tokens belonging to the authenticated user.
#[utoipa::path(
    post,
    path = "/api/v1/profile/tokens/revoke-all",
    tag = "Profile",
    security(("cookie_auth" = [], "csrf_token" = [])),
    responses(
        (status = 200, description = "All active personal access tokens revoked", body = RevokeAllPersonalAccessTokensResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF invalid or impersonation forbidden", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn revoke_all_profile_tokens(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
) -> Result<Json<RevokeAllPersonalAccessTokensResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    reject_if_impersonated(&auth.session)?;

    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let revoked_count = tx
        .revoke_all_pats_for_user(auth.user.id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(auth.user.id),
        event_type: "pat.revoked_all".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "revoked_count": revoked_count,
            "via": "profile",
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(RevokeAllPersonalAccessTokensResponse {
        revoked_count,
    }))
}

/// Lists all Personal Access Tokens for a specific user (Admin RBAC).
#[utoipa::path(
    get,
    path = "/api/v1/admin/users/{id}/tokens",
    tag = "Admin",
    security(("cookie_auth" = [])),
    params(("id" = Uuid, Path, description = "Target user UUID")),
    responses(
        (status = 200, description = "Target user's personal access tokens", body = AdminUserPersonalAccessTokensResponse),
        (status = 400, description = "Invalid user UUID", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "User not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn admin_list_user_tokens(
    State(state): State<AppState>,
    admin: AdminSession,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<AdminUserPersonalAccessTokensResponse>, ApiProblem> {
    let user_uuid = parse_uuid_path(path, "user id")?;
    let target_user_id = UserId::from_uuid(user_uuid);
    let now = state.clock.now();
    let locale =
        crate::geoip::extract_accept_language_tag(&headers).or(admin.user.locale.as_deref());

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if tx
        .find_user_by_id(target_user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .is_none()
    {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found("user_not_found", "user not found"));
    }

    let tokens = tx
        .list_pats_for_user(target_user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let token_dtos = tokens
        .iter()
        .map(|pat| {
            let location = crate::geoip::lookup_ip_label(
                state.geoip.as_ref(),
                pat.last_used_ip.as_deref(),
                locale,
            );
            PersonalAccessTokenDto::from_domain(pat, now, location)
        })
        .collect();

    Ok(Json(AdminUserPersonalAccessTokensResponse {
        tokens: token_dtos,
    }))
}

/// Revokes a specific Personal Access Token belonging to a target user (Admin RBAC).
#[utoipa::path(
    delete,
    path = "/api/v1/admin/users/{id}/tokens/{token_id}",
    tag = "Admin",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(
        ("id" = Uuid, Path, description = "Target user UUID"),
        ("token_id" = Uuid, Path, description = "Personal Access Token UUID"),
    ),
    responses(
        (status = 200, description = "Personal access token revoked", body = RevokePersonalAccessTokenResponse),
        (status = 400, description = "Invalid UUID parameter", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges, non-impersonated session, and valid CSRF token required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "User or token not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn admin_revoke_user_token(
    State(state): State<AppState>,
    admin: AdminSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    path: Result<Path<(String, String)>, PathRejection>,
) -> Result<Json<RevokePersonalAccessTokenResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    reject_if_impersonated(&admin.session)?;

    let (target_user_id, pat_id) = parse_user_and_token_uuid_path(path)?;
    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let Some(existing) = tx
        .find_pat_by_id(pat_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "pat_not_found",
            "personal access token not found",
        ));
    };

    if existing.user_id != target_user_id {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "pat_not_found",
            "personal access token not found",
        ));
    }

    let revoked = tx
        .revoke_pat(pat_id, target_user_id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if revoked {
        tx.insert_audit_log(&AuditLogEntry {
            id: AuditLogId::new_at(now),
            user_id: Some(target_user_id),
            event_type: "pat.revoked".to_owned(),
            ip_address: Some(client_ip.to_string()),
            user_agent,
            metadata: json!({
                "pat_id": pat_id.to_string(),
                "token_prefix": existing.token_prefix,
                "revoked_by_admin": admin.user.id.to_string(),
                "via": "admin",
            }),
            created_at: now,
        })
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    }

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(RevokePersonalAccessTokenResponse {
        revoked,
        id: pat_id.as_uuid(),
    }))
}
