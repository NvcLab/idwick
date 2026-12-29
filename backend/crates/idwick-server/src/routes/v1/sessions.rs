use axum::Json;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::header::{CACHE_CONTROL, PRAGMA, SET_COOKIE, USER_AGENT};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use idwick_core::domain::AuditLogEntry;
use idwick_core::events::DomainEvent;
use idwick_core::ids::{AuditLogId, SessionId};
use idwick_oidc::enqueue_backchannel_logout_outbox_events;
use serde_json::json;
use uuid::Uuid;

use crate::http::client_ip::extract_client_ip;
use crate::http::problem::ApiProblem;
use crate::http::session::{
    AuthenticatedSession, clear_csrf_cookie, clear_session_cookie, verify_csrf,
};
use crate::outbox::{enqueue_audit_export_if_enabled, enqueue_webhook_event};
use crate::routes::oidc::OptionalPeerIp;
use crate::routes::v1::dto::{
    RevokeOtherSessionsResponse, RevokeSessionResponse, SessionDto, SessionsListResponse,
};
use crate::state::AppState;

/// Lists all active (non-revoked, non-expired) SSO sessions for the authenticated user.
#[utoipa::path(
    get,
    path = "/api/v1/sessions",
    tag = "Sessions",
    security(("cookie_auth" = [])),
    responses(
        (status = 200, description = "Active user sessions", body = SessionsListResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn list_sessions(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
    headers: HeaderMap,
) -> Result<Json<SessionsListResponse>, ApiProblem> {
    let now = state.clock.now();
    let locale =
        crate::geoip::extract_accept_language_tag(&headers).or(auth.user.locale.as_deref());
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let all_sessions = tx
        .list_sessions_for_user(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let active_sessions = all_sessions
        .into_iter()
        .filter(|s| s.revoked_at.is_none() && s.expires_at > now)
        .map(|s| {
            let is_current = s.id == auth.session.id;
            let location = crate::geoip::lookup_ip_label(
                state.geoip.as_ref(),
                s.ip_address.as_deref(),
                locale,
            );
            SessionDto::from_domain(&s, is_current).with_location(location)
        })
        .collect();

    Ok(Json(SessionsListResponse {
        sessions: active_sessions,
    }))
}

/// Revokes a specific active SSO session belonging to the authenticated user.
#[utoipa::path(
    delete,
    path = "/api/v1/sessions/{id}",
    tag = "Sessions",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(
        ("id" = Uuid, Path, description = "Session UUID to revoke"),
    ),
    responses(
        (status = 200, description = "Session revoked", body = RevokeSessionResponse),
        (status = 400, description = "Invalid session UUID", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Session not found", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn revoke_session(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    raw_id: Result<Path<Uuid>, PathRejection>,
    auth: AuthenticatedSession,
    headers: HeaderMap,
) -> Result<Response, ApiProblem> {
    verify_csrf(&state, &headers)?;
    crate::http::session::reject_if_impersonated(&auth.session)?;

    let Path(raw_id) = raw_id.map_err(|_| {
        ApiProblem::bad_request("invalid_session_id", "session id must be a valid UUID")
    })?;

    let runtime = state.runtime_config.load();
    let client_ip = extract_client_ip(
        peer_ip,
        &headers,
        &runtime.trusted_proxies,
        &runtime.client_ip_header,
    );

    let target_id = SessionId::from_uuid(raw_id);
    let now = state.clock.now();
    let user_agent = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let Some(target) = tx
        .find_session_by_id(target_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "session_not_found",
            "session not found",
        ));
    };

    // Never reveal whether a session ID exists for a different user, or revoke already-expired sessions.
    if target.user_id != auth.user.id || target.revoked_at.is_some() || target.expires_at <= now {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "session_not_found",
            "session not found",
        ));
    }

    let revoked = tx
        .revoke_session(target_id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    if !revoked {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "session_not_found",
            "session not found",
        ));
    }

    let revoked_client_sessions = tx
        .revoke_client_sessions_for_sso_session(target_id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    enqueue_backchannel_logout_outbox_events(tx.as_mut(), &revoked_client_sessions, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    enqueue_webhook_event(
        tx.as_mut(),
        "session.revoked",
        json!({
            "session_id": target_id.as_uuid(),
            "user_id": auth.user.id.as_uuid(),
            "source": "user.sessions",
        }),
        now,
    )
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    let audit = AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(auth.user.id),
        event_type: "session.revoked".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "session_id": target_id.as_uuid(),
            "revoked_by_session_id": auth.session.id.as_uuid(),
        }),
        created_at: now,
    };
    tx.insert_audit_log(&audit)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    enqueue_audit_export_if_enabled(tx.as_mut(), &runtime.audit_export, &audit, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let _ = state
        .events
        .publish(DomainEvent::SessionRevoked {
            session_id: target_id,
            user_id: auth.user.id,
            occurred_at: now,
        })
        .await;
    state
        .publish_session_invalidation(
            idwick_core::events::SessionInvalidationEvent::SessionRevoked {
                session_id: target_id,
                reason: idwick_core::events::SessionInvalidationReason::Revoked,
            },
        )
        .await;
    state.notify_outbox();

    let mut response = (
        StatusCode::OK,
        Json(RevokeSessionResponse {
            revoked: true,
            session_id: raw_id,
        }),
    )
        .into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));

    if target_id == auth.session.id {
        let clear_sess = clear_session_cookie(&runtime.session_cookie_name, &runtime.oidc.issuer)?;
        let clear_csrf = clear_csrf_cookie(&runtime.csrf_cookie_name, &runtime.oidc.issuer)?;
        response.headers_mut().append(SET_COOKIE, clear_sess);
        response.headers_mut().append(SET_COOKIE, clear_csrf);
    }

    Ok(response)
}

/// Revokes all other active SSO sessions of the authenticated user while keeping the current session alive.
#[utoipa::path(
    delete,
    path = "/api/v1/sessions",
    tag = "Sessions",
    security(("cookie_auth" = [], "csrf_token" = [])),
    responses(
        (status = 200, description = "All other sessions revoked", body = RevokeOtherSessionsResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn revoke_other_sessions(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    auth: AuthenticatedSession,
    headers: HeaderMap,
) -> Result<Json<RevokeOtherSessionsResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    crate::http::session::reject_if_impersonated(&auth.session)?;

    let runtime = state.runtime_config.load();
    let client_ip = extract_client_ip(
        peer_ip,
        &headers,
        &runtime.trusted_proxies,
        &runtime.client_ip_header,
    );

    let now = state.clock.now();
    let user_agent = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let revoked_count = tx
        .revoke_other_user_sessions(auth.user.id, auth.session.id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let revoked_client_sessions = tx
        .revoke_other_client_sessions_for_user(auth.user.id, auth.session.id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    enqueue_backchannel_logout_outbox_events(tx.as_mut(), &revoked_client_sessions, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    if revoked_count > 0 {
        enqueue_webhook_event(
            tx.as_mut(),
            "session.revoked",
            json!({
                "user_id": auth.user.id.as_uuid(),
                "kept_session_id": auth.session.id.as_uuid(),
                "revoked_count": revoked_count,
                "source": "user.sessions_others",
            }),
            now,
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    }

    let audit = AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(auth.user.id),
        event_type: "session.revoked_others".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "kept_session_id": auth.session.id.as_uuid(),
            "revoked_count": revoked_count,
        }),
        created_at: now,
    };
    tx.insert_audit_log(&audit)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    enqueue_audit_export_if_enabled(tx.as_mut(), &runtime.audit_export, &audit, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if revoked_count > 0 {
        state
            .publish_session_invalidation(
                idwick_core::events::SessionInvalidationEvent::UserSessionsRevoked {
                    user_id: auth.user.id,
                    except_session_id: Some(auth.session.id),
                    reason: idwick_core::events::SessionInvalidationReason::Revoked,
                },
            )
            .await;
    }
    state.notify_outbox();

    Ok(Json(RevokeOtherSessionsResponse { revoked_count }))
}

/// Alias endpoint `DELETE /api/v1/sessions/others` revoking all other active SSO sessions.
#[utoipa::path(
    delete,
    path = "/api/v1/sessions/others",
    tag = "Sessions",
    security(("cookie_auth" = [], "csrf_token" = [])),
    responses(
        (status = 200, description = "All other sessions revoked", body = RevokeOtherSessionsResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn revoke_other_sessions_alias(
    state: State<AppState>,
    peer_ip: OptionalPeerIp,
    auth: AuthenticatedSession,
    headers: HeaderMap,
) -> Result<Json<RevokeOtherSessionsResponse>, ApiProblem> {
    revoke_other_sessions(state, peer_ip, auth, headers).await
}
