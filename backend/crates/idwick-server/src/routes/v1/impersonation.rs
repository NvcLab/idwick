use std::collections::HashMap;
use std::time::Duration as StdDuration;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::header::SET_COOKIE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use idwick_core::domain::{AuditLogEntry, Session, UserRole, validate_impersonation_reason};
use idwick_core::ids::{AuditLogId, SessionId, UserId};
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::{
    constant_time_eq, generate_numeric_otp, generate_opaque_token, sha256_bytes, sha256_hex,
};
use idwick_oidc::enqueue_backchannel_logout_outbox_events;
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::config::{ImpersonationMode, ImpersonationRuntimeConfig};
use crate::http::extract_ip_and_ua;
use crate::http::problem::ApiProblem;
use crate::http::session::{
    AdminSession, AuthenticatedSession, IMPERSONATOR_SESSION_COOKIE_NAME, build_session_cookie,
    clear_session_cookie, extract_cookie, reject_if_impersonated, verify_csrf,
};
use crate::routes::oidc::OptionalPeerIp;
use crate::routes::v1::dto::{
    ActiveSupportCodeSummaryDto, ActiveSupportSessionDto, ApproveImpersonationRequestBody,
    CreateImpersonationRequestBody, CreateImpersonationRequestResponse,
    DirectImpersonationStartRequest, GenerateSupportCodeRequest, GenerateSupportCodeResponse,
    ImpersonationDecisionResponse, ImpersonationRequestStatusResponse,
    ImpersonationRevokedResponse, ImpersonationStartedResponse, ImpersonationStoppedResponse,
    PendingImpersonationRequestDto, ProfileImpersonationStatusResponse, RedeemSupportCodeRequest,
};
use crate::state::AppState;

const IMP_REQ_PREFIX: &str = "impersonation:req:";
const IMP_USER_PENDING_PREFIX: &str = "impersonation:user_pending:";
const IMP_GRANT_PREFIX: &str = "impersonation:grant:";
const IMP_DENIED_PREFIX: &str = "impersonation:denied:";
const IMP_SUPPORT_CODE_PREFIX: &str = "impersonation:support_code:";
const IMP_USER_SUPPORT_META_PREFIX: &str = "impersonation:user_support_meta:";
const IMP_RL_REQ_TARGET_PREFIX: &str = "rl:impersonation:req_target:";
const IMP_RL_REQ_IP_PREFIX: &str = "rl:impersonation:req_ip:";
const IMP_RL_REDEEM_IP_PREFIX: &str = "rl:impersonation:redeem_ip:";

const APPROVED_GRANT_TTL_SECS: u64 = 300;
const DENIED_MARKER_TTL_SECS: u64 = 300;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingImpersonationRecord {
    request_id: String,
    actor_user_id: UserId,
    target_user_id: UserId,
    reason: String,
    duration_minutes: u32,
    code_hash: String,
    attempts: u32,
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ApprovedImpersonationGrant {
    request_id: String,
    actor_user_id: UserId,
    target_user_id: UserId,
    reason: String,
    duration_minutes: u32,
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SupportCodeRecord {
    target_user_id: UserId,
    duration_minutes: u32,
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UserSupportCodeMeta {
    code_hash: String,
    duration_minutes: u32,
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
}

fn ensure_mode(
    cfg: &ImpersonationRuntimeConfig,
    required: ImpersonationMode,
) -> Result<(), ApiProblem> {
    if cfg.mode == ImpersonationMode::Disabled {
        return Err(ApiProblem::forbidden(
            "impersonation_disabled",
            "admin impersonation is disabled on this server",
        ));
    }
    if cfg.mode != required {
        return Err(ApiProblem::forbidden(
            "impersonation_mode_mismatch",
            format!(
                "this endpoint requires impersonation.mode='{}' (active mode is '{}')",
                required.as_str(),
                cfg.mode.as_str()
            ),
        ));
    }
    Ok(())
}

fn resolve_duration_minutes(
    requested: Option<u32>,
    cfg: &ImpersonationRuntimeConfig,
) -> Result<u32, ApiProblem> {
    let mins = requested.unwrap_or(cfg.default_duration_mins);
    if mins < 15 || mins > cfg.max_duration_mins {
        return Err(ApiProblem::bad_request(
            "invalid_duration",
            format!(
                "duration_minutes must be between 15 and {}",
                cfg.max_duration_mins
            ),
        ));
    }
    Ok(mins)
}

fn generate_six_digit_code() -> Result<SecretString, ApiProblem> {
    generate_numeric_otp(6).map_err(|err| ApiProblem::from_core_error(&err))
}

fn generate_support_code() -> Result<SecretString, ApiProblem> {
    // 10-character unambiguous uppercase alphanumeric code (base32-like, ~50 bits entropy)
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let seed = generate_opaque_token(16).map_err(|err| ApiProblem::from_core_error(&err))?;
    let bytes = sha256_bytes(seed.expose_secret().as_bytes());
    let raw: String = bytes[..10]
        .iter()
        .map(|b| ALPHABET[usize::from(*b) % ALPHABET.len()] as char)
        .collect();
    Ok(SecretString::from(format!("{}-{}", &raw[..5], &raw[5..])))
}

fn normalize_support_code(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn ensure_target_allowed(
    actor_id: UserId,
    target_user_id: UserId,
    target_role: UserRole,
    cfg: &ImpersonationRuntimeConfig,
) -> Result<(), ApiProblem> {
    if actor_id == target_user_id {
        return Err(ApiProblem::bad_request(
            "self_impersonation_forbidden",
            "administrators cannot impersonate themselves",
        ));
    }
    if target_role == UserRole::Admin && !cfg.allow_admin_target {
        return Err(ApiProblem::forbidden(
            "admin_target_forbidden",
            "impersonating another administrator is not permitted by server configuration",
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn create_impersonation_session_response(
    state: &AppState,
    headers: &HeaderMap,
    admin: &AdminSession,
    target_user_id: UserId,
    reason: String,
    duration_minutes: u32,
    mode: ImpersonationMode,
    client_ip: std::net::IpAddr,
    user_agent: Option<String>,
) -> Result<Response, ApiProblem> {
    let runtime = state.runtime_config.load();
    let now = state.clock.now();
    let duration_secs = i64::from(duration_minutes) * 60;
    let expires_at = now + Duration::seconds(duration_secs);

    let raw_session_token =
        generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
    let session_hash = SecretString::from(sha256_hex(raw_session_token.expose_secret()));

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let Some(target_user) = tx
        .find_user_by_id(target_user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "user_not_found",
            "target user not found",
        ));
    };

    if let Err(problem) = ensure_target_allowed(
        admin.user.id,
        target_user.id,
        target_user.role,
        &runtime.impersonation,
    ) {
        let _ = tx.rollback().await;
        return Err(problem);
    }
    if let Err(problem) = crate::http::problem::ensure_user_active(&target_user, now) {
        let _ = tx.rollback().await;
        return Err(problem);
    }

    let session = Session {
        id: SessionId::new_at(now),
        user_id: target_user.id,
        session_hash,
        user_agent: user_agent.clone(),
        ip_address: Some(client_ip.to_string()),
        amr: vec!["impersonation".to_owned()],
        auth_time: now,
        acr: idwick_core::domain::ACR_AAL1.to_owned(),
        step_up_at: None,
        impersonated_by: Some(admin.user.id),
        impersonation_reason: Some(reason.clone()),
        last_seen_at: now,
        expires_at,
        revoked_at: None,
        created_at: now,
    };

    let created = tx
        .create_session(&session)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "impersonation.started".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "actor_user_id": admin.user.id.as_uuid(),
            "target_user_id": target_user.id.as_uuid(),
            "mode": mode.as_str(),
            "reason": reason,
            "duration_minutes": duration_minutes,
            "session_id": created.id.as_uuid(),
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let session_cookie = build_session_cookie(
        &runtime.session_cookie_name,
        &raw_session_token,
        duration_secs,
        &runtime.oidc.issuer,
    )?;

    let body = ImpersonationStartedResponse {
        session_id: created.id.as_uuid(),
        target_user_id: target_user.id.as_uuid(),
        actor_user_id: admin.user.id.as_uuid(),
        reason,
        expires_at,
    };
    let mut response = (StatusCode::OK, Json(body)).into_response();
    response.headers_mut().append(SET_COOKIE, session_cookie);

    // Preserve admin's original session token in a short-lived HttpOnly backup cookie so
    // POST /api/v1/auth/impersonation/stop can restore the admin session cleanly.
    if let Some(orig_admin_token) = extract_cookie(headers, &runtime.session_cookie_name) {
        let backup_cookie = build_session_cookie(
            IMPERSONATOR_SESSION_COOKIE_NAME,
            &orig_admin_token,
            duration_secs,
            &runtime.oidc.issuer,
        )?;
        response.headers_mut().append(SET_COOKIE, backup_cookie);
    }

    Ok(response)
}

/// Creates a 5-minute on-site impersonation consent request (`impersonation.mode = "admin_request"`).
#[utoipa::path(
    post,
    path = "/api/v1/admin/impersonation/requests",
    tag = "Impersonation",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = CreateImpersonationRequestBody,
    responses(
        (status = 201, description = "Impersonation request created with 6-digit verification code", body = CreateImpersonationRequestResponse),
        (status = 400, description = "Validation error", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Impersonation disabled, wrong mode, or target forbidden", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Target user not found", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn create_impersonation_request(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    admin: AdminSession,
    payload: Result<Json<CreateImpersonationRequestBody>, JsonRejection>,
) -> Result<(StatusCode, Json<CreateImpersonationRequestResponse>), ApiProblem> {
    verify_csrf(&state, &headers)?;
    let runtime = state.runtime_config.load();
    ensure_mode(&runtime.impersonation, ImpersonationMode::AdminRequest)?;

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;
    let reason = validate_impersonation_reason(&req.reason)
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let duration_minutes = resolve_duration_minutes(req.duration_minutes, &runtime.impersonation)?;
    let target_user_id = UserId::from_uuid(req.target_user_id);

    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    // Per-IP (IPv6 /64 normalized) and per-target rate limiting to prevent consent-request spam.
    let norm_ip = crate::http::rate_limit::normalize_rate_limit_ip(client_ip);
    let ip_rl = state
        .cache
        .check_rate_limit(
            &format!("{IMP_RL_REQ_IP_PREFIX}{norm_ip}"),
            10,
            StdDuration::from_secs(300),
            now,
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    if !ip_rl.allowed {
        return Err(ApiProblem::too_many_requests(ip_rl.reset_after_secs));
    }
    let target_rl = state
        .cache
        .check_rate_limit(
            &format!("{IMP_RL_REQ_TARGET_PREFIX}{}", req.target_user_id),
            3,
            StdDuration::from_secs(300),
            now,
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    if !target_rl.allowed {
        return Err(ApiProblem::too_many_requests(target_rl.reset_after_secs));
    }

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let Some(target_user) = tx
        .find_user_by_id(target_user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "user_not_found",
            "target user not found",
        ));
    };
    if let Err(problem) = ensure_target_allowed(
        admin.user.id,
        target_user.id,
        target_user.role,
        &runtime.impersonation,
    ) {
        let _ = tx.rollback().await;
        return Err(problem);
    }
    if let Err(problem) = crate::http::problem::ensure_user_active(&target_user, now) {
        let _ = tx.rollback().await;
        return Err(problem);
    }

    let request_id = Uuid::now_v7().to_string();
    let verification_code = generate_six_digit_code()?;
    let ttl_secs = runtime.impersonation.request_ttl_secs;
    let expires_at = now + Duration::seconds(i64::try_from(ttl_secs).unwrap_or(300));

    let record = PendingImpersonationRecord {
        request_id: request_id.clone(),
        actor_user_id: admin.user.id,
        target_user_id,
        reason: reason.clone(),
        duration_minutes,
        code_hash: sha256_hex(verification_code.expose_secret()),
        attempts: 0,
        expires_at,
    };
    let serialized = serde_json::to_string(&record)
        .map_err(|_| ApiProblem::internal("failed to serialize impersonation request"))?;

    state
        .cache
        .set_ex(
            &format!("{IMP_REQ_PREFIX}{request_id}"),
            &serialized,
            StdDuration::from_secs(ttl_secs),
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    state
        .cache
        .set_ex(
            &format!("{IMP_USER_PENDING_PREFIX}{}", req.target_user_id),
            &request_id,
            StdDuration::from_secs(ttl_secs),
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "impersonation.requested".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "actor_user_id": admin.user.id.as_uuid(),
            "target_user_id": req.target_user_id,
            "mode": ImpersonationMode::AdminRequest.as_str(),
            "reason": reason,
            "duration_minutes": duration_minutes,
            "request_id": request_id,
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok((
        StatusCode::CREATED,
        Json(CreateImpersonationRequestResponse {
            request_id,
            verification_code: verification_code.expose_secret().to_owned(),
            duration_minutes,
            expires_at,
        }),
    ))
}

/// Polls the status of an impersonation consent request created by the current admin.
#[utoipa::path(
    get,
    path = "/api/v1/admin/impersonation/requests/{request_id}",
    tag = "Impersonation",
    security(("cookie_auth" = [])),
    params(("request_id" = String, Path, description = "Impersonation request identifier")),
    responses(
        (status = 200, description = "Current request status", body = ImpersonationRequestStatusResponse),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Impersonation disabled or wrong mode", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn get_impersonation_request_status(
    State(state): State<AppState>,
    admin: AdminSession,
    Path(request_id): Path<String>,
) -> Result<Json<ImpersonationRequestStatusResponse>, ApiProblem> {
    let runtime = state.runtime_config.load();
    ensure_mode(&runtime.impersonation, ImpersonationMode::AdminRequest)?;
    let now = state.clock.now();

    if let Some(raw_grant) = state
        .cache
        .get(&format!("{IMP_GRANT_PREFIX}{request_id}"))
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        && let Ok(grant) = serde_json::from_str::<ApprovedImpersonationGrant>(&raw_grant)
        && grant.actor_user_id == admin.user.id
        && grant.expires_at > now
    {
        return Ok(Json(ImpersonationRequestStatusResponse {
            request_id,
            status: "approved".to_owned(),
            expires_at: Some(grant.expires_at),
        }));
    }

    if let Some(raw_req) = state
        .cache
        .get(&format!("{IMP_REQ_PREFIX}{request_id}"))
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        && let Ok(record) = serde_json::from_str::<PendingImpersonationRecord>(&raw_req)
        && record.actor_user_id == admin.user.id
        && record.expires_at > now
    {
        return Ok(Json(ImpersonationRequestStatusResponse {
            request_id,
            status: "pending".to_owned(),
            expires_at: Some(record.expires_at),
        }));
    }

    if let Some(actor_str) = state
        .cache
        .get(&format!("{IMP_DENIED_PREFIX}{request_id}"))
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        && actor_str == admin.user.id.to_string()
    {
        return Ok(Json(ImpersonationRequestStatusResponse {
            request_id,
            status: "denied".to_owned(),
            expires_at: None,
        }));
    }

    Ok(Json(ImpersonationRequestStatusResponse {
        request_id,
        status: "expired".to_owned(),
        expires_at: None,
    }))
}

/// Atomically consumes an approved consent grant (`GETDEL`) and starts the impersonation session.
#[utoipa::path(
    post,
    path = "/api/v1/admin/impersonation/requests/{request_id}/start",
    tag = "Impersonation",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(("request_id" = String, Path, description = "Approved impersonation request identifier")),
    responses(
        (status = 200, description = "Impersonation session started", body = ImpersonationStartedResponse),
        (status = 400, description = "Request not approved or expired", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Impersonation disabled, wrong mode, or actor mismatch", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn start_approved_impersonation(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    admin: AdminSession,
    Path(request_id): Path<String>,
) -> Result<Response, ApiProblem> {
    verify_csrf(&state, &headers)?;
    let runtime = state.runtime_config.load();
    ensure_mode(&runtime.impersonation, ImpersonationMode::AdminRequest)?;

    let grant_key = format!("{IMP_GRANT_PREFIX}{request_id}");
    // Peek ownership first so another admin cannot burn the grant via GETDEL.
    let Some(peek_raw) = state
        .cache
        .get(&grant_key)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        return Err(ApiProblem::bad_request(
            "impersonation_not_approved",
            "impersonation request has not been approved or has expired",
        ));
    };
    let peek: ApprovedImpersonationGrant = serde_json::from_str(&peek_raw)
        .map_err(|_| ApiProblem::internal("corrupted impersonation grant payload"))?;
    if peek.actor_user_id != admin.user.id {
        return Err(ApiProblem::forbidden(
            "impersonation_actor_mismatch",
            "only the requesting administrator can start this impersonation session",
        ));
    }

    let Some(consumed_raw) = state
        .cache
        .get_del(&grant_key)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        return Err(ApiProblem::bad_request(
            "impersonation_not_approved",
            "impersonation grant was already consumed or expired",
        ));
    };
    let grant: ApprovedImpersonationGrant = serde_json::from_str(&consumed_raw)
        .map_err(|_| ApiProblem::internal("corrupted impersonation grant payload"))?;
    if grant.expires_at <= state.clock.now() {
        return Err(ApiProblem::bad_request(
            "impersonation_expired",
            "impersonation grant has expired",
        ));
    }

    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    create_impersonation_session_response(
        &state,
        &headers,
        &admin,
        grant.target_user_id,
        grant.reason,
        grant.duration_minutes,
        ImpersonationMode::AdminRequest,
        client_ip,
        user_agent,
    )
    .await
}

/// Redeems a user-generated single-use support code (`impersonation.mode = "user_code"`) via atomic `GETDEL`.
#[utoipa::path(
    post,
    path = "/api/v1/admin/impersonation/redeem-code",
    tag = "Impersonation",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = RedeemSupportCodeRequest,
    responses(
        (status = 200, description = "Impersonation session started", body = ImpersonationStartedResponse),
        (status = 400, description = "Invalid or expired support code", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Impersonation disabled, wrong mode, or target forbidden", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Too many redemption attempts", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn redeem_support_code(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    admin: AdminSession,
    payload: Result<Json<RedeemSupportCodeRequest>, JsonRejection>,
) -> Result<Response, ApiProblem> {
    verify_csrf(&state, &headers)?;
    let runtime = state.runtime_config.load();
    ensure_mode(&runtime.impersonation, ImpersonationMode::UserCode)?;

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;
    let reason = validate_impersonation_reason(&req.reason)
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    // Strict per-IP (IPv6 /64 normalized) attempt limit (max_code_attempts per 10-minute window).
    let norm_ip = crate::http::rate_limit::normalize_rate_limit_ip(client_ip);
    let rl = state
        .cache
        .check_rate_limit(
            &format!("{IMP_RL_REDEEM_IP_PREFIX}{norm_ip}"),
            u64::from(runtime.impersonation.max_code_attempts),
            StdDuration::from_secs(600),
            now,
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    if !rl.allowed {
        return Err(ApiProblem::too_many_requests(rl.reset_after_secs));
    }

    let normalized = normalize_support_code(&req.code);
    if normalized.len() < 8 || normalized.len() > 32 {
        return Err(ApiProblem::bad_request(
            "invalid_support_code",
            "support code is invalid or expired",
        ));
    }
    let code_hash = sha256_hex(&normalized);
    let code_key = format!("{IMP_SUPPORT_CODE_PREFIX}{code_hash}");

    // Atomic single-use consumption via GETDEL.
    let Some(raw) = state
        .cache
        .get_del(&code_key)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        return Err(ApiProblem::bad_request(
            "invalid_support_code",
            "support code is invalid, expired, or already used",
        ));
    };
    let record: SupportCodeRecord = serde_json::from_str(&raw)
        .map_err(|_| ApiProblem::internal("corrupted support code payload"))?;

    let _ = state
        .cache
        .delete(&format!(
            "{IMP_USER_SUPPORT_META_PREFIX}{}",
            record.target_user_id.as_uuid()
        ))
        .await;

    if record.expires_at <= now {
        return Err(ApiProblem::bad_request(
            "invalid_support_code",
            "support code has expired",
        ));
    }

    create_impersonation_session_response(
        &state,
        &headers,
        &admin,
        record.target_user_id,
        reason,
        record.duration_minutes,
        ImpersonationMode::UserCode,
        client_ip,
        user_agent,
    )
    .await
}

/// Directly starts an audited impersonation session without pre-consent (`impersonation.mode = "admin_only"`).
#[utoipa::path(
    post,
    path = "/api/v1/admin/impersonation/start",
    tag = "Impersonation",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = DirectImpersonationStartRequest,
    responses(
        (status = 200, description = "Impersonation session started", body = ImpersonationStartedResponse),
        (status = 400, description = "Validation error", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Impersonation disabled, wrong mode, or target forbidden", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Target user not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn start_direct_impersonation(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    admin: AdminSession,
    payload: Result<Json<DirectImpersonationStartRequest>, JsonRejection>,
) -> Result<Response, ApiProblem> {
    verify_csrf(&state, &headers)?;
    let runtime = state.runtime_config.load();
    ensure_mode(&runtime.impersonation, ImpersonationMode::AdminOnly)?;

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;
    let reason = validate_impersonation_reason(&req.reason)
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let duration_minutes = resolve_duration_minutes(req.duration_minutes, &runtime.impersonation)?;
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    create_impersonation_session_response(
        &state,
        &headers,
        &admin,
        UserId::from_uuid(req.target_user_id),
        reason,
        duration_minutes,
        ImpersonationMode::AdminOnly,
        client_ip,
        user_agent,
    )
    .await
}

/// Stops the active impersonation session, writes an `impersonation.ended` audit log, and restores
/// the acting admin's original session cookie when a valid backup cookie is present.
#[utoipa::path(
    post,
    path = "/api/v1/auth/impersonation/stop",
    tag = "Impersonation",
    security(("cookie_auth" = [], "csrf_token" = [])),
    responses(
        (status = 200, description = "Impersonation session stopped", body = ImpersonationStoppedResponse),
        (status = 400, description = "Current session is not an impersonation session", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn stop_impersonation(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    auth: AuthenticatedSession,
) -> Result<Response, ApiProblem> {
    verify_csrf(&state, &headers)?;

    let Some(actor_id) = auth.session.impersonated_by else {
        return Err(ApiProblem::bad_request(
            "not_impersonating",
            "current session is not an impersonation session",
        ));
    };

    let runtime = state.runtime_config.load();
    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.revoke_session(auth.session.id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let revoked_client_sessions = tx
        .revoke_client_sessions_for_sso_session(auth.session.id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    enqueue_backchannel_logout_outbox_events(tx.as_mut(), &revoked_client_sessions, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(actor_id),
        event_type: "impersonation.ended".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "actor_user_id": actor_id.as_uuid(),
            "target_user_id": auth.user.id.as_uuid(),
            "session_id": auth.session.id.as_uuid(),
            "reason": auth.session.impersonation_reason,
            "terminated_by": "actor",
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    // Validate optional admin backup cookie before restoring it.
    let mut restored_cookie: Option<axum::http::HeaderValue> = None;
    if let Some(backup_token) = extract_cookie(&headers, IMPERSONATOR_SESSION_COOKIE_NAME) {
        let backup_hash = sha256_hex(backup_token.expose_secret());
        if let Some(orig_session) = tx
            .find_session_by_hash(&backup_hash)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?
            && orig_session.user_id == actor_id
            && orig_session.revoked_at.is_none()
            && orig_session.expires_at > now
            && !orig_session.is_impersonated()
            && let Some(actor_user) = tx
                .find_user_by_id(actor_id)
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?
            && actor_user.role == UserRole::Admin
        {
            let remaining_secs = (orig_session.expires_at - now).whole_seconds().max(1);
            restored_cookie = Some(build_session_cookie(
                &runtime.session_cookie_name,
                &backup_token,
                remaining_secs,
                &runtime.oidc.issuer,
            )?);
        }
    }

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    state
        .publish_session_invalidation(
            idwick_core::events::SessionInvalidationEvent::SessionRevoked {
                session_id: auth.session.id,
                reason: idwick_core::events::SessionInvalidationReason::ImpersonationEnded,
            },
        )
        .await;
    state.notify_outbox();

    let restored_admin_session = restored_cookie.is_some();
    let clear_backup =
        clear_session_cookie(IMPERSONATOR_SESSION_COOKIE_NAME, &runtime.oidc.issuer)?;
    let main_cookie = match restored_cookie {
        Some(cookie) => cookie,
        None => clear_session_cookie(&runtime.session_cookie_name, &runtime.oidc.issuer)?,
    };

    let mut response = (
        StatusCode::OK,
        Json(ImpersonationStoppedResponse {
            stopped: true,
            restored_admin_session,
        }),
    )
        .into_response();
    response.headers_mut().append(SET_COOKIE, main_cookie);
    response.headers_mut().append(SET_COOKIE, clear_backup);
    Ok(response)
}

/// Returns pending impersonation requests, active support code metadata, and active support sessions
/// for the authenticated user (`/profile`).
#[utoipa::path(
    get,
    path = "/api/v1/profile/impersonation",
    tag = "Impersonation",
    security(("cookie_auth" = [])),
    responses(
        (status = 200, description = "Current user's impersonation and support access status", body = ProfileImpersonationStatusResponse),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn get_profile_impersonation_status(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
) -> Result<Json<ProfileImpersonationStatusResponse>, ApiProblem> {
    let runtime = state.runtime_config.load();
    let now = state.clock.now();

    let mut pending_records = Vec::new();
    if runtime.impersonation.mode == ImpersonationMode::AdminRequest
        && let Some(req_id) = state
            .cache
            .get(&format!(
                "{IMP_USER_PENDING_PREFIX}{}",
                auth.user.id.as_uuid()
            ))
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?
        && let Some(raw_req) = state
            .cache
            .get(&format!("{IMP_REQ_PREFIX}{req_id}"))
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?
        && let Ok(record) = serde_json::from_str::<PendingImpersonationRecord>(&raw_req)
        && record.target_user_id == auth.user.id
        && record.expires_at > now
    {
        pending_records.push(record);
    }

    let active_support_code = if runtime.impersonation.mode == ImpersonationMode::UserCode
        && let Some(raw_meta) = state
            .cache
            .get(&format!(
                "{IMP_USER_SUPPORT_META_PREFIX}{}",
                auth.user.id.as_uuid()
            ))
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?
        && let Ok(meta) = serde_json::from_str::<UserSupportCodeMeta>(&raw_meta)
        && meta.expires_at > now
    {
        Some(ActiveSupportCodeSummaryDto {
            duration_minutes: meta.duration_minutes,
            expires_at: meta.expires_at,
        })
    } else {
        None
    };

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let active_imp_sessions = tx
        .list_active_impersonation_sessions_for_user(auth.user.id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let mut actor_ids: Vec<UserId> = pending_records.iter().map(|r| r.actor_user_id).collect();
    for s in &active_imp_sessions {
        if let Some(actor_id) = s.impersonated_by {
            actor_ids.push(actor_id);
        }
    }
    let actors = tx
        .find_users_by_ids(&actor_ids)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let actors_by_id: HashMap<UserId, _> = actors.into_iter().map(|u| (u.id, u)).collect();

    let pending_requests = pending_records
        .into_iter()
        .map(|r| {
            let actor = actors_by_id.get(&r.actor_user_id);
            PendingImpersonationRequestDto {
                request_id: r.request_id,
                actor_user_id: r.actor_user_id.as_uuid(),
                actor_display_name: actor.and_then(|u| u.display_name.clone()),
                actor_email: actor.and_then(|u| u.email.clone()),
                reason: r.reason,
                duration_minutes: r.duration_minutes,
                expires_at: r.expires_at,
            }
        })
        .collect();

    let active_sessions = active_imp_sessions
        .into_iter()
        .filter_map(|s| {
            let actor_id = s.impersonated_by?;
            let actor = actors_by_id.get(&actor_id);
            Some(ActiveSupportSessionDto {
                session_id: s.id.as_uuid(),
                actor_user_id: actor_id.as_uuid(),
                actor_display_name: actor.and_then(|u| u.display_name.clone()),
                actor_email: actor.and_then(|u| u.email.clone()),
                reason: s.impersonation_reason,
                created_at: s.created_at,
                expires_at: s.expires_at,
            })
        })
        .collect();

    Ok(Json(ProfileImpersonationStatusResponse {
        mode: runtime.impersonation.mode.as_str().to_owned(),
        pending_requests,
        active_support_code,
        active_sessions,
    }))
}

/// Approves a pending `admin_request` impersonation by verifying the 6-digit code (atomic `GETDEL`,
/// max 5 attempts before invalidating the request).
#[utoipa::path(
    post,
    path = "/api/v1/profile/impersonation/requests/{request_id}/approve",
    tag = "Impersonation",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(("request_id" = String, Path, description = "Pending impersonation request identifier")),
    request_body = ApproveImpersonationRequestBody,
    responses(
        (status = 200, description = "Request approved", body = ImpersonationDecisionResponse),
        (status = 400, description = "Invalid verification code or expired request", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Impersonation disabled, wrong mode, or forbidden during impersonation", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn approve_impersonation_request(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    auth: AuthenticatedSession,
    Path(request_id): Path<String>,
    payload: Result<Json<ApproveImpersonationRequestBody>, JsonRejection>,
) -> Result<Json<ImpersonationDecisionResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    reject_if_impersonated(&auth.session)?;

    let runtime = state.runtime_config.load();
    ensure_mode(&runtime.impersonation, ImpersonationMode::AdminRequest)?;

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;
    let submitted_code = req.verification_code.trim();
    if submitted_code.len() != 6 || !submitted_code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ApiProblem::bad_request(
            "invalid_verification_code",
            "verification_code must be a 6-digit code",
        ));
    }

    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let req_key = format!("{IMP_REQ_PREFIX}{request_id}");

    let Some(raw) = state
        .cache
        .get(&req_key)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        return Err(ApiProblem::bad_request(
            "impersonation_request_expired",
            "impersonation request is invalid or expired",
        ));
    };
    let mut record: PendingImpersonationRecord = serde_json::from_str(&raw)
        .map_err(|_| ApiProblem::internal("corrupted impersonation request payload"))?;

    if record.target_user_id != auth.user.id || record.expires_at <= now {
        return Err(ApiProblem::bad_request(
            "impersonation_request_expired",
            "impersonation request is invalid or expired",
        ));
    }

    let submitted_hash = sha256_hex(submitted_code);
    if !constant_time_eq(submitted_hash.as_bytes(), record.code_hash.as_bytes()) {
        // Atomic attempt counter prevents concurrent brute-force races even if CAS collides.
        let attempt_rl = state
            .cache
            .check_rate_limit(
                &format!("rl:imp:approve:{}", record.request_id),
                u64::from(
                    runtime
                        .impersonation
                        .max_code_attempts
                        .saturating_sub(1)
                        .max(1),
                ),
                StdDuration::from_secs(600),
                now,
            )
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        record.attempts = record.attempts.saturating_add(1);
        if !attempt_rl.allowed || record.attempts >= runtime.impersonation.max_code_attempts {
            let _ = state.cache.delete(&req_key).await;
            let _ = state
                .cache
                .delete(&format!(
                    "{IMP_USER_PENDING_PREFIX}{}",
                    auth.user.id.as_uuid()
                ))
                .await;
            return Err(ApiProblem::bad_request(
                "verification_code_locked",
                "too many failed attempts; impersonation request has been invalidated",
            ));
        }
        let remaining_secs =
            u64::try_from((record.expires_at - now).whole_seconds().max(1)).unwrap_or(1);
        let updated = serde_json::to_string(&record)
            .map_err(|_| ApiProblem::internal("failed to serialize impersonation request"))?;
        let _ = state
            .cache
            .compare_and_swap(
                &req_key,
                &raw,
                &updated,
                StdDuration::from_secs(remaining_secs),
            )
            .await;
        return Err(ApiProblem::bad_request(
            "invalid_verification_code",
            "verification code does not match",
        ));
    }

    // Atomic single-use consume via GETDEL.
    let Some(consumed_raw) = state
        .cache
        .get_del(&req_key)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        return Err(ApiProblem::bad_request(
            "impersonation_request_expired",
            "impersonation request was already resolved or expired",
        ));
    };
    let consumed: PendingImpersonationRecord = serde_json::from_str(&consumed_raw)
        .map_err(|_| ApiProblem::internal("corrupted impersonation request payload"))?;
    let _ = state
        .cache
        .delete(&format!(
            "{IMP_USER_PENDING_PREFIX}{}",
            auth.user.id.as_uuid()
        ))
        .await;

    let grant = ApprovedImpersonationGrant {
        request_id: consumed.request_id.clone(),
        actor_user_id: consumed.actor_user_id,
        target_user_id: consumed.target_user_id,
        reason: consumed.reason.clone(),
        duration_minutes: consumed.duration_minutes,
        expires_at: now + Duration::seconds(i64::try_from(APPROVED_GRANT_TTL_SECS).unwrap_or(300)),
    };
    let grant_payload = serde_json::to_string(&grant)
        .map_err(|_| ApiProblem::internal("failed to serialize impersonation grant"))?;
    state
        .cache
        .set_ex(
            &format!("{IMP_GRANT_PREFIX}{}", consumed.request_id),
            &grant_payload,
            StdDuration::from_secs(APPROVED_GRANT_TTL_SECS),
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(auth.user.id),
        event_type: "impersonation.approved".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "actor_user_id": consumed.actor_user_id.as_uuid(),
            "target_user_id": auth.user.id.as_uuid(),
            "mode": ImpersonationMode::AdminRequest.as_str(),
            "reason": consumed.reason,
            "duration_minutes": consumed.duration_minutes,
            "request_id": consumed.request_id,
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(ImpersonationDecisionResponse {
        status: "approved".to_owned(),
    }))
}

/// Denies a pending `admin_request` impersonation.
#[utoipa::path(
    post,
    path = "/api/v1/profile/impersonation/requests/{request_id}/deny",
    tag = "Impersonation",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(("request_id" = String, Path, description = "Pending impersonation request identifier")),
    responses(
        (status = 200, description = "Request denied", body = ImpersonationDecisionResponse),
        (status = 400, description = "Invalid or expired request", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Impersonation disabled, wrong mode, or forbidden during impersonation", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn deny_impersonation_request(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    auth: AuthenticatedSession,
    Path(request_id): Path<String>,
) -> Result<Json<ImpersonationDecisionResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    reject_if_impersonated(&auth.session)?;

    let runtime = state.runtime_config.load();
    ensure_mode(&runtime.impersonation, ImpersonationMode::AdminRequest)?;

    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let req_key = format!("{IMP_REQ_PREFIX}{request_id}");

    let Some(peek_raw) = state
        .cache
        .get(&req_key)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        return Err(ApiProblem::bad_request(
            "impersonation_request_expired",
            "impersonation request is invalid or expired",
        ));
    };
    let peek: PendingImpersonationRecord = serde_json::from_str(&peek_raw)
        .map_err(|_| ApiProblem::internal("corrupted impersonation request payload"))?;
    if peek.target_user_id != auth.user.id {
        return Err(ApiProblem::bad_request(
            "impersonation_request_expired",
            "impersonation request is invalid or expired",
        ));
    }

    let Some(consumed_raw) = state
        .cache
        .get_del(&req_key)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        return Err(ApiProblem::bad_request(
            "impersonation_request_expired",
            "impersonation request was already resolved or expired",
        ));
    };
    let consumed: PendingImpersonationRecord = serde_json::from_str(&consumed_raw)
        .map_err(|_| ApiProblem::internal("corrupted impersonation request payload"))?;
    let _ = state
        .cache
        .delete(&format!(
            "{IMP_USER_PENDING_PREFIX}{}",
            auth.user.id.as_uuid()
        ))
        .await;
    let _ = state
        .cache
        .set_ex(
            &format!("{IMP_DENIED_PREFIX}{}", consumed.request_id),
            &consumed.actor_user_id.to_string(),
            StdDuration::from_secs(DENIED_MARKER_TTL_SECS),
        )
        .await;

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(auth.user.id),
        event_type: "impersonation.denied".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "actor_user_id": consumed.actor_user_id.as_uuid(),
            "target_user_id": auth.user.id.as_uuid(),
            "mode": ImpersonationMode::AdminRequest.as_str(),
            "reason": consumed.reason,
            "request_id": consumed.request_id,
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(ImpersonationDecisionResponse {
        status: "denied".to_owned(),
    }))
}

/// Generates a single-use 10-minute support code for the authenticated user (`impersonation.mode = "user_code"`).
#[utoipa::path(
    post,
    path = "/api/v1/profile/impersonation/support-code",
    tag = "Impersonation",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = GenerateSupportCodeRequest,
    responses(
        (status = 201, description = "Single-use support code generated", body = GenerateSupportCodeResponse),
        (status = 400, description = "Invalid duration", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Impersonation disabled, wrong mode, or forbidden during impersonation", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn generate_user_support_code(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth: AuthenticatedSession,
    raw_body: axum::body::Bytes,
) -> Result<(StatusCode, Json<GenerateSupportCodeResponse>), ApiProblem> {
    verify_csrf(&state, &headers)?;
    reject_if_impersonated(&auth.session)?;

    let runtime = state.runtime_config.load();
    ensure_mode(&runtime.impersonation, ImpersonationMode::UserCode)?;

    let req: GenerateSupportCodeRequest = if raw_body.is_empty() {
        GenerateSupportCodeRequest::default()
    } else {
        serde_json::from_slice(&raw_body).map_err(|_| {
            ApiProblem::bad_request("invalid_json", "request body must be valid JSON")
        })?
    };
    let duration_minutes = resolve_duration_minutes(req.duration_minutes, &runtime.impersonation)?;
    let now = state.clock.now();
    let ttl_secs = runtime.impersonation.support_code_ttl_secs;
    let expires_at = now + Duration::seconds(i64::try_from(ttl_secs).unwrap_or(600));

    // Invalidate any previous unused support code owned by this user.
    let meta_key = format!("{IMP_USER_SUPPORT_META_PREFIX}{}", auth.user.id.as_uuid());
    if let Some(old_raw) = state
        .cache
        .get(&meta_key)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        && let Ok(old_meta) = serde_json::from_str::<UserSupportCodeMeta>(&old_raw)
    {
        let _ = state
            .cache
            .delete(&format!("{IMP_SUPPORT_CODE_PREFIX}{}", old_meta.code_hash))
            .await;
    }

    let raw_code = generate_support_code()?;
    let code_hash = sha256_hex(&normalize_support_code(raw_code.expose_secret()));
    let record = SupportCodeRecord {
        target_user_id: auth.user.id,
        duration_minutes,
        expires_at,
    };
    let meta = UserSupportCodeMeta {
        code_hash: code_hash.clone(),
        duration_minutes,
        expires_at,
    };

    state
        .cache
        .set_ex(
            &format!("{IMP_SUPPORT_CODE_PREFIX}{code_hash}"),
            &serde_json::to_string(&record)
                .map_err(|_| ApiProblem::internal("failed to serialize support code"))?,
            StdDuration::from_secs(ttl_secs),
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    state
        .cache
        .set_ex(
            &meta_key,
            &serde_json::to_string(&meta)
                .map_err(|_| ApiProblem::internal("failed to serialize support code metadata"))?,
            StdDuration::from_secs(ttl_secs),
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok((
        StatusCode::CREATED,
        Json(GenerateSupportCodeResponse {
            code: raw_code.expose_secret().to_owned(),
            duration_minutes,
            expires_at,
        }),
    ))
}

/// Revokes the authenticated user's currently active unused support code.
#[utoipa::path(
    delete,
    path = "/api/v1/profile/impersonation/support-code",
    tag = "Impersonation",
    security(("cookie_auth" = [], "csrf_token" = [])),
    responses(
        (status = 200, description = "Support code revoked", body = ImpersonationRevokedResponse),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed or forbidden during impersonation", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn revoke_user_support_code(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth: AuthenticatedSession,
) -> Result<Json<ImpersonationRevokedResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    reject_if_impersonated(&auth.session)?;

    let meta_key = format!("{IMP_USER_SUPPORT_META_PREFIX}{}", auth.user.id.as_uuid());
    let revoked = if let Some(raw_meta) = state
        .cache
        .get_del(&meta_key)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        && let Ok(meta) = serde_json::from_str::<UserSupportCodeMeta>(&raw_meta)
    {
        let _ = state
            .cache
            .delete(&format!("{IMP_SUPPORT_CODE_PREFIX}{}", meta.code_hash))
            .await;
        true
    } else {
        false
    };

    Ok(Json(ImpersonationRevokedResponse { revoked }))
}

/// One-click target-user kill switch: immediately revokes an active impersonation session targeting
/// the authenticated user and records `impersonation.ended` in `audit_logs`.
#[utoipa::path(
    post,
    path = "/api/v1/profile/impersonation/sessions/{session_id}/terminate",
    tag = "Impersonation",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(("session_id" = Uuid, Path, description = "Active impersonation session UUID to terminate")),
    responses(
        (status = 200, description = "Impersonation session terminated", body = ImpersonationRevokedResponse),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed or forbidden during impersonation", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Active impersonation session not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn terminate_impersonation_session(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    auth: AuthenticatedSession,
    Path(raw_session_id): Path<Uuid>,
) -> Result<Json<ImpersonationRevokedResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    reject_if_impersonated(&auth.session)?;

    let session_id = SessionId::from_uuid(raw_session_id);
    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let Some(target_session) = tx
        .find_session_by_id(session_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "session_not_found",
            "impersonation session not found",
        ));
    };

    if target_session.user_id != auth.user.id || target_session.impersonated_by.is_none() {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "session_not_found",
            "impersonation session not found",
        ));
    }

    let revoked = tx
        .revoke_session(session_id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if revoked {
        let revoked_client_sessions = tx
            .revoke_client_sessions_for_sso_session(session_id, now)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        enqueue_backchannel_logout_outbox_events(tx.as_mut(), &revoked_client_sessions, now)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        tx.insert_audit_log(&AuditLogEntry {
            id: AuditLogId::new_at(now),
            user_id: Some(auth.user.id),
            event_type: "impersonation.ended".to_owned(),
            ip_address: Some(client_ip.to_string()),
            user_agent,
            metadata: json!({
                "actor_user_id": target_session.impersonated_by.map(|id| id.as_uuid()),
                "target_user_id": auth.user.id.as_uuid(),
                "session_id": raw_session_id,
                "reason": target_session.impersonation_reason,
                "terminated_by": "target_user",
            }),
            created_at: now,
        })
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    }

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if revoked {
        state
            .publish_session_invalidation(
                idwick_core::events::SessionInvalidationEvent::SessionRevoked {
                    session_id,
                    reason: idwick_core::events::SessionInvalidationReason::ImpersonationEnded,
                },
            )
            .await;
        state.notify_outbox();
    }

    Ok(Json(ImpersonationRevokedResponse { revoked }))
}
