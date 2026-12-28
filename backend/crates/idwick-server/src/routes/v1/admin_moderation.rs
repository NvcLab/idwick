use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use idwick_core::domain::{AuditLogEntry, UserAccountStatus, UserRole, validate_suspended_reason};
use idwick_core::ids::{AuditLogId, UserId};
use idwick_oidc::enqueue_backchannel_logout_outbox_events;
use serde_json::json;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::http::extract_ip_and_ua;
use crate::http::problem::ApiProblem;
use crate::http::session::{AdminSession, reject_if_impersonated, verify_csrf};
use crate::outbox::{enqueue_audit_export_if_enabled, enqueue_webhook_event};
use crate::routes::oidc::OptionalPeerIp;
use crate::routes::v1::dto::{AdminSuspendUserRequest, AdminUserSummaryDto};
use crate::state::AppState;

/// Maximum temporary suspension duration (10 years).
const MAX_SUSPEND_DURATION_SECS: u64 = 10 * 365 * 86_400;

fn extract_user_id_path(path: Result<Path<Uuid>, PathRejection>) -> Result<UserId, ApiProblem> {
    let Path(uuid) = path.map_err(|_| ApiProblem::bad_request("invalid_id", "invalid UUID"))?;
    Ok(UserId::from_uuid(uuid))
}

fn resolve_suspension_expiry(
    req: &AdminSuspendUserRequest,
    now: OffsetDateTime,
) -> Result<Option<OffsetDateTime>, ApiProblem> {
    if req.permanent {
        if req.duration_secs.is_some() || req.expires_at.is_some() {
            return Err(ApiProblem::bad_request(
                "invalid_suspension_expiry",
                "permanent bans cannot specify duration_secs or expires_at",
            ));
        }
        return Ok(None);
    }

    if req.duration_secs.is_some() && req.expires_at.is_some() {
        return Err(ApiProblem::bad_request(
            "invalid_suspension_expiry",
            "specify either duration_secs or expires_at, not both",
        ));
    }

    if let Some(secs) = req.duration_secs {
        if secs == 0 || secs > MAX_SUSPEND_DURATION_SECS {
            return Err(ApiProblem::bad_request(
                "invalid_suspension_expiry",
                format!("duration_secs must be between 1 and {MAX_SUSPEND_DURATION_SECS}"),
            ));
        }
        let delta = i64::try_from(secs).map_err(|_| {
            ApiProblem::bad_request("invalid_suspension_expiry", "duration_secs out of range")
        })?;
        return Ok(Some(now + Duration::seconds(delta)));
    }

    if let Some(raw_exp) = req.expires_at.as_deref() {
        let trimmed = raw_exp.trim();
        if trimmed.is_empty() {
            return Err(ApiProblem::bad_request(
                "invalid_suspension_expiry",
                "expires_at must be a valid RFC 3339 timestamp",
            ));
        }
        let parsed = OffsetDateTime::parse(trimmed, &Rfc3339).map_err(|_| {
            ApiProblem::bad_request(
                "invalid_suspension_expiry",
                "expires_at must be a valid RFC 3339 timestamp",
            )
        })?;
        if parsed <= now {
            return Err(ApiProblem::bad_request(
                "invalid_suspension_expiry",
                "expires_at must be strictly in the future",
            ));
        }
        return Ok(Some(parsed));
    }

    Ok(None)
}

/// Suspends (temporarily or indefinitely) or permanently bans a user account, immediately
/// revoking all SSO sessions, refresh tokens, and OIDC client sessions inside one transaction
/// and enqueueing Back-Channel Logout + webhook outbox events (admin only).
#[utoipa::path(
    post,
    path = "/api/v1/admin/users/{id}/suspend",
    tag = "Admin",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(("id" = Uuid, Path, description = "User UUID")),
    request_body = AdminSuspendUserRequest,
    responses(
        (status = 200, description = "User suspended or banned", body = AdminUserSummaryDto),
        (status = 400, description = "Invalid moderation parameters or self-suspension attempt", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges, CSRF, or impersonation check failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "User not found", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "Cannot suspend or ban the last active administrator", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn suspend_user(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    admin: AdminSession,
    path: Result<Path<Uuid>, PathRejection>,
    payload: Result<Json<AdminSuspendUserRequest>, JsonRejection>,
) -> Result<Json<AdminUserSummaryDto>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    reject_if_impersonated(&admin.session)?;

    let target_id = extract_user_id_path(path)?;
    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;

    if target_id == admin.user.id {
        return Err(ApiProblem::bad_request(
            "cannot_suspend_self",
            "administrators cannot suspend or ban their own account",
        ));
    }

    let now = state.clock.now();
    let suspended_until = resolve_suspension_expiry(&req, now)?;
    let validated_reason = validate_suspended_reason(req.reason.as_deref())
        .map_err(|err| ApiProblem::bad_request("invalid_reason", err.to_string()))?;
    let show_reason_to_user = req.show_reason_to_user && validated_reason.is_some();

    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.lock_admin_role_changes()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let actor_still_active_admin = tx
        .find_user_by_id(admin.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .is_some_and(|u| u.role == UserRole::Admin && u.is_active(now));
    if !actor_still_active_admin {
        let _ = tx.rollback().await;
        return Err(ApiProblem::forbidden(
            "admin_required",
            "administrator privileges are required for this endpoint",
        ));
    }

    let Some(target) = tx
        .find_user_by_id_for_update(target_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found("user_not_found", "user not found"));
    };

    if target.role == UserRole::Admin && target.is_active(now) {
        let active_admins = tx
            .count_active_admins(now)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        if active_admins <= 1 {
            let _ = tx.rollback().await;
            return Err(ApiProblem::conflict(
                "last_admin_cannot_be_suspended",
                "cannot suspend or ban the last remaining active administrator",
            ));
        }
    }

    let updated = if req.permanent {
        tx.ban_user(
            target_id,
            validated_reason.as_deref(),
            show_reason_to_user,
            Some(admin.user.id),
            now,
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    } else {
        tx.suspend_user(
            target_id,
            suspended_until,
            validated_reason.as_deref(),
            show_reason_to_user,
            Some(admin.user.id),
            now,
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    };

    let revoked_sessions = tx
        .revoke_all_user_sessions(target_id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let revoked_refresh_tokens = tx
        .revoke_all_user_refresh_tokens(target_id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let revoked_client_sessions = tx
        .revoke_client_sessions_for_user(target_id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    enqueue_backchannel_logout_outbox_events(tx.as_mut(), &revoked_client_sessions, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let event_type = if req.permanent {
        "user.banned"
    } else {
        "user.suspended"
    };
    let suspended_until_str = updated
        .suspended_until
        .and_then(|ts| ts.format(&Rfc3339).ok());

    enqueue_webhook_event(
        tx.as_mut(),
        event_type,
        json!({
            "user_id": updated.id.as_uuid(),
            "status": updated.status.as_str(),
            "suspended_until": suspended_until_str,
            "actor_user_id": admin.user.id.as_uuid(),
            "revoked_sessions": revoked_sessions,
            "revoked_refresh_tokens": revoked_refresh_tokens,
        }),
        now,
    )
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    let audit = AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: event_type.to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "actor_user_id": admin.user.id.as_uuid(),
            "target_user_id": updated.id.as_uuid(),
            "status": updated.status.as_str(),
            "reason": validated_reason,
            "show_reason_to_user": show_reason_to_user,
            "suspended_until": suspended_until_str,
            "revoked_sessions": revoked_sessions,
            "revoked_refresh_tokens": revoked_refresh_tokens,
        }),
        created_at: now,
    };
    tx.insert_audit_log(&audit)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let runtime = state.runtime_config.load();
    enqueue_audit_export_if_enabled(tx.as_mut(), &runtime.audit_export, &audit, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    state
        .publish_session_invalidation(
            idwick_core::events::SessionInvalidationEvent::UserStatusChanged {
                user_id: updated.id,
                status: updated.status,
            },
        )
        .await;
    state.notify_outbox();

    tracing::info!(
        actor_user_id = %admin.user.id,
        target_user_id = %updated.id,
        status = updated.status.as_str(),
        revoked_sessions,
        revoked_refresh_tokens,
        "moderated user account status"
    );

    Ok(Json(AdminUserSummaryDto::from_domain_at(&updated, now)))
}

/// Restores a suspended or banned user account back to `active`, clearing all moderation fields
/// and emitting `user.unsuspended` audit and webhook events (admin only).
#[utoipa::path(
    post,
    path = "/api/v1/admin/users/{id}/unsuspend",
    tag = "Admin",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(("id" = Uuid, Path, description = "User UUID")),
    responses(
        (status = 200, description = "User restored to active status", body = AdminUserSummaryDto),
        (status = 400, description = "Invalid UUID", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges, CSRF, or impersonation check failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "User not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn unsuspend_user(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    admin: AdminSession,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Json<AdminUserSummaryDto>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    reject_if_impersonated(&admin.session)?;

    let target_id = extract_user_id_path(path)?;
    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let Some(target) = tx
        .find_user_by_id_for_update(target_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found("user_not_found", "user not found"));
    };

    let previous_status = target.effective_status(now);
    let updated = tx
        .unsuspend_user(target_id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    enqueue_webhook_event(
        tx.as_mut(),
        "user.unsuspended",
        json!({
            "user_id": updated.id.as_uuid(),
            "previous_status": previous_status.as_str(),
            "status": UserAccountStatus::Active.as_str(),
            "actor_user_id": admin.user.id.as_uuid(),
        }),
        now,
    )
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    let audit = AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "user.unsuspended".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "actor_user_id": admin.user.id.as_uuid(),
            "target_user_id": updated.id.as_uuid(),
            "previous_status": previous_status.as_str(),
        }),
        created_at: now,
    };
    tx.insert_audit_log(&audit)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let runtime = state.runtime_config.load();
    enqueue_audit_export_if_enabled(tx.as_mut(), &runtime.audit_export, &audit, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    state.notify_outbox();

    tracing::info!(
        actor_user_id = %admin.user.id,
        target_user_id = %updated.id,
        previous_status = previous_status.as_str(),
        "restored user account to active status"
    );

    Ok(Json(AdminUserSummaryDto::from_domain_at(&updated, now)))
}
