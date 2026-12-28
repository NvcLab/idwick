//! RBAC-protected Admin Invites API (`/api/v1/admin/invites`) and rate-limited public invite
//! validation endpoint (`/api/v1/auth/invite/validate`).

use std::str::FromStr;
use std::time::Duration;

use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use idwick_core::domain::{
    AuditLogEntry, DEFAULT_OUTBOX_MAX_ATTEMPTS, InviteStatus, MAX_INVITE_USES,
    OUTBOX_TOPIC_EMAIL_INVITE, OutboxEvent, OutboxStatus, RegistrationInvite,
    normalize_and_validate_email, normalize_invite_code, validate_invite_note,
};
use idwick_core::ids::{AuditLogId, InviteId, OutboxEventId};
use idwick_core::ports::InviteListFilter;
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::{generate_opaque_token, sha256_hex};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::http::extract_ip_and_ua;
use crate::http::problem::ApiProblem;
use crate::http::rate_limit::normalize_rate_limit_ip;
use crate::http::session::{AdminSession, reject_if_impersonated, verify_csrf};
use crate::routes::oidc::OptionalPeerIp;
use crate::routes::v1::email::resolve_email_capabilities;
use crate::state::AppState;

/// Minimum allowed invite expiration duration (1 minute).
const MIN_INVITE_EXPIRES_IN_SECS: u64 = 60;
/// Maximum allowed invite expiration duration (365 days).
const MAX_INVITE_EXPIRES_IN_SECS: u64 = 365 * 24 * 60 * 60;
/// Strict per-IP rate limit for public `POST /api/v1/auth/invite/validate`.
const INVITE_VALIDATE_RATE_LIMIT_MAX: u64 = 20;
const INVITE_VALIDATE_RATE_LIMIT_WINDOW_SECS: u64 = 60;

/// Admin view of a registration invite (never contains the raw invite code or its hash).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminInviteDto {
    pub id: Uuid,
    pub code_prefix: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bound_email: Option<String>,
    pub max_uses: i32,
    pub uses_count: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_by: Option<Uuid>,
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
}

impl AdminInviteDto {
    #[must_use]
    pub fn from_domain(inv: &RegistrationInvite, now: OffsetDateTime) -> Self {
        Self {
            id: inv.id.as_uuid(),
            code_prefix: inv.code_prefix.clone(),
            status: inv.status_at(now).as_str().to_owned(),
            bound_email: inv.bound_email.clone(),
            max_uses: inv.max_uses,
            uses_count: inv.uses_count,
            note: inv.note.clone(),
            created_by: inv.created_by.map(|u| u.as_uuid()),
            expires_at: inv.expires_at,
            revoked_at: inv.revoked_at,
            created_at: inv.created_at,
        }
    }
}

/// Query parameters for `GET /api/v1/admin/invites`.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AdminInvitesListQuery {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: u64,
    #[serde(default)]
    pub offset: u64,
}

const fn default_limit() -> u64 {
    50
}

/// Paginated response for `GET /api/v1/admin/invites`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminInviteListResponse {
    pub items: Vec<AdminInviteDto>,
    pub total: u64,
    pub limit: u64,
    pub offset: u64,
}

/// Request body for `POST /api/v1/admin/invites`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateAdminInviteRequest {
    #[serde(default)]
    pub bound_email: Option<String>,
    #[serde(default = "default_max_uses")]
    pub max_uses: i32,
    #[serde(default)]
    pub expires_in_secs: Option<u64>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub send_email: bool,
    #[serde(default)]
    pub locale: Option<String>,
}

const fn default_max_uses() -> i32 {
    1
}

/// Response body for `POST /api/v1/admin/invites` (raw `code` and `invite_url` are returned ONCE).
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateAdminInviteResponse {
    pub invite: AdminInviteDto,
    pub code: String,
    pub invite_url: String,
    pub email_queued: bool,
}

impl std::fmt::Debug for CreateAdminInviteResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateAdminInviteResponse")
            .field("invite", &self.invite)
            .field("code", &"[REDACTED]")
            .field("invite_url", &"[REDACTED]")
            .field("email_queued", &self.email_queued)
            .finish()
    }
}

/// Response body for `DELETE /api/v1/admin/invites/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RevokeAdminInviteResponse {
    pub invite: AdminInviteDto,
}

/// Request body for public `POST /api/v1/auth/invite/validate`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct ValidateInviteRequest {
    pub code: String,
}

impl std::fmt::Debug for ValidateInviteRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValidateInviteRequest")
            .field("code", &"[REDACTED]")
            .finish()
    }
}

/// Response body for public `POST /api/v1/auth/invite/validate`.
///
/// Intentionally omits `bound_email` and any failure reason to prevent enumeration.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ValidateInviteResponse {
    pub valid: bool,
    pub email_bound: bool,
}

/// Lists registration invites with optional derived status filter (`active` | `used` | `expired` | `revoked`).
#[utoipa::path(
    get,
    path = "/api/v1/admin/invites",
    tag = "Admin",
    security(("cookie_auth" = [])),
    params(AdminInvitesListQuery),
    responses(
        (status = 200, description = "Paginated registration invites", body = AdminInviteListResponse),
        (status = 400, description = "Invalid query parameters", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges required", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn list_admin_invites(
    State(state): State<AppState>,
    _admin: AdminSession,
    query: Result<Query<AdminInvitesListQuery>, QueryRejection>,
) -> Result<Json<AdminInviteListResponse>, ApiProblem> {
    let Query(q) = query.map_err(|_| {
        ApiProblem::bad_request("invalid_query", "malformed invite list query parameters")
    })?;

    let status = match q.status.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            Some(InviteStatus::from_str(raw).map_err(|e| ApiProblem::from_core_error(&e))?)
        }
        None => None,
    };

    let limit = q.limit.clamp(1, 200);
    let now = state.clock.now();
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let page = tx
        .list_invites(&InviteListFilter {
            status,
            now,
            limit,
            offset: q.offset,
        })
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(AdminInviteListResponse {
        items: page
            .items
            .iter()
            .map(|inv| AdminInviteDto::from_domain(inv, now))
            .collect(),
        total: page.total,
        limit,
        offset: q.offset,
    }))
}

/// Creates a new single-use or bounded registration invite. Returns the raw code and invite URL
/// exactly once; only its SHA-256 hash and short prefix are stored in the database.
#[utoipa::path(
    post,
    path = "/api/v1/admin/invites",
    tag = "Admin",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = CreateAdminInviteRequest,
    responses(
        (status = 201, description = "Registration invite created", body = CreateAdminInviteResponse),
        (status = 400, description = "Invalid invite parameters or email delivery unavailable", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges, non-impersonated session, and valid CSRF token required", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn create_admin_invite(
    State(state): State<AppState>,
    admin: AdminSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    payload: Result<Json<CreateAdminInviteRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<CreateAdminInviteResponse>), ApiProblem> {
    verify_csrf(&state, &headers)?;
    reject_if_impersonated(&admin.session)?;

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;

    if !(1..=MAX_INVITE_USES).contains(&req.max_uses) {
        return Err(ApiProblem::bad_request(
            "invalid_max_uses",
            format!("max_uses must be between 1 and {MAX_INVITE_USES}"),
        ));
    }

    let bound_email = match req.bound_email.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => Some(
            normalize_and_validate_email(raw).map_err(|err| ApiProblem::from_core_error(&err))?,
        ),
        _ => None,
    };

    let note = validate_invite_note(req.note.as_deref())
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let now = state.clock.now();
    let expires_at = match req.expires_in_secs {
        Some(secs) => {
            if !(MIN_INVITE_EXPIRES_IN_SECS..=MAX_INVITE_EXPIRES_IN_SECS).contains(&secs) {
                return Err(ApiProblem::bad_request(
                    "invalid_expires_in_secs",
                    format!(
                        "expires_in_secs must be between {MIN_INVITE_EXPIRES_IN_SECS} and {MAX_INVITE_EXPIRES_IN_SECS}"
                    ),
                ));
            }
            let secs_i64 = i64::try_from(secs).map_err(|_| {
                ApiProblem::bad_request("invalid_expires_in_secs", "invalid expiry")
            })?;
            Some(now + time::Duration::seconds(secs_i64))
        }
        None => None,
    };

    if req.send_email {
        if bound_email.is_none() {
            return Err(ApiProblem::bad_request(
                "bound_email_required",
                "bound_email is required when send_email is true",
            ));
        }
        let email_caps = resolve_email_capabilities(&state).await;
        if !email_caps.verification_enabled {
            return Err(ApiProblem::bad_request(
                "email_not_configured",
                "cannot send invite email because email delivery is not configured",
            ));
        }
    }

    let raw_token = generate_opaque_token(24).map_err(|err| ApiProblem::from_core_error(&err))?;
    let raw_code = SecretString::from(format!("inv_{}", raw_token.expose_secret()));
    let code_hash = sha256_hex(raw_code.expose_secret());
    let code_prefix: String = raw_code.expose_secret().chars().take(8).collect();

    let invite = RegistrationInvite {
        id: InviteId::new_at(now),
        code_hash,
        code_prefix: code_prefix.clone(),
        bound_email: bound_email.clone(),
        max_uses: req.max_uses,
        uses_count: 0,
        note,
        created_by: Some(admin.user.id),
        expires_at,
        revoked_at: None,
        created_at: now,
    };

    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let created = tx
        .create_invite(&invite)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let mut email_queued = false;
    if req.send_email
        && let Some(ref target_email) = bound_email
    {
        let (kek_version, ciphertext) = state
            .key_manager
            .cipher()
            .encrypt(raw_code.expose_secret().as_bytes())
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let expires_rfc3339 = expires_at.and_then(|ts| {
            ts.format(&time::format_description::well_known::Rfc3339)
                .ok()
        });
        tx.enqueue_outbox_event(&OutboxEvent {
            id: OutboxEventId::new_at(now),
            topic: OUTBOX_TOPIC_EMAIL_INVITE.to_owned(),
            payload: json!({
                "invite_id": created.id.as_uuid(),
                "to": target_email,
                "locale": req.locale,
                "code_encrypted": BASE64_STANDARD.encode(&ciphertext),
                "kek_version": kek_version,
                "expires_at": expires_rfc3339,
            }),
            status: OutboxStatus::Pending,
            attempts: 0,
            max_attempts: DEFAULT_OUTBOX_MAX_ATTEMPTS,
            next_attempt_at: now,
            last_error: None,
            created_at: now,
            delivered_at: None,
        })
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
        email_queued = true;
    }

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "invite.created".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "invite_id": created.id.as_uuid(),
            "code_prefix": code_prefix,
            "max_uses": created.max_uses,
            "has_bound_email": created.bound_email.is_some(),
            "has_expiry": created.expires_at.is_some(),
            "email_queued": email_queued,
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if email_queued {
        state.notify_outbox();
    }

    let runtime = state.runtime_config.load();
    let invite_url = format!(
        "{}?invite={}",
        runtime.oidc.endpoint("/login"),
        raw_code.expose_secret()
    );

    Ok((
        StatusCode::CREATED,
        Json(CreateAdminInviteResponse {
            invite: AdminInviteDto::from_domain(&created, now),
            code: raw_code.expose_secret().to_owned(),
            invite_url,
            email_queued,
        }),
    ))
}

/// Revokes a registration invite so it can no longer be redeemed.
#[utoipa::path(
    delete,
    path = "/api/v1/admin/invites/{id}",
    tag = "Admin",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Registration invite UUID")),
    responses(
        (status = 200, description = "Registration invite revoked", body = RevokeAdminInviteResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges, non-impersonated session, and valid CSRF token required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Invite not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn revoke_admin_invite(
    State(state): State<AppState>,
    admin: AdminSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<RevokeAdminInviteResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    reject_if_impersonated(&admin.session)?;

    let invite_id = InviteId::from_uuid(id);
    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let Some(revoked) = tx
        .revoke_invite(invite_id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "invite_not_found",
            "registration invite not found",
        ));
    };

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "invite.revoked".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "invite_id": revoked.id.as_uuid(),
            "code_prefix": revoked.code_prefix,
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(RevokeAdminInviteResponse {
        invite: AdminInviteDto::from_domain(&revoked, now),
    }))
}

/// Validates a registration invite code without consuming it.
///
/// Strictly per-IP rate-limited and intentionally returns only `{ valid, email_bound }` without
/// ever leaking the bound email address or the reason an invite is invalid.
#[utoipa::path(
    post,
    path = "/api/v1/auth/invite/validate",
    tag = "Auth",
    request_body = ValidateInviteRequest,
    responses(
        (status = 200, description = "Invite validation result", body = ValidateInviteResponse),
        (status = 400, description = "Malformed JSON body", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn validate_invite(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    payload: Result<Json<ValidateInviteRequest>, JsonRejection>,
) -> Result<Json<ValidateInviteResponse>, ApiProblem> {
    let (client_ip, _) = extract_ip_and_ua(&state, peer_ip, &headers);
    let norm_ip = normalize_rate_limit_ip(client_ip);
    let outcome = state
        .cache
        .check_rate_limit(
            &format!("rl:invite:validate:ip:{norm_ip}"),
            INVITE_VALIDATE_RATE_LIMIT_MAX,
            Duration::from_secs(INVITE_VALIDATE_RATE_LIMIT_WINDOW_SECS),
            state.clock.now(),
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    if !outcome.allowed {
        return Err(ApiProblem::too_many_requests(outcome.reset_after_secs));
    }

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;

    let Some(normalized) = normalize_invite_code(&req.code) else {
        return Ok(Json(ValidateInviteResponse {
            valid: false,
            email_bound: false,
        }));
    };

    let code_hash = sha256_hex(&normalized);
    let now = state.clock.now();
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let found = tx
        .find_invite_by_code_hash_for_update(&code_hash)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    match found {
        Some(invite) if invite.is_redeemable_at(now) => Ok(Json(ValidateInviteResponse {
            valid: true,
            email_bound: invite.bound_email.is_some(),
        })),
        _ => Ok(Json(ValidateInviteResponse {
            valid: false,
            email_bound: false,
        })),
    }
}
