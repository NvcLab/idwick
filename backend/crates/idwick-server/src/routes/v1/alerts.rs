//! Security alerts, prefetch-safe one-click session revocation, and personal security activity
//! feed endpoints:
//! - `POST /api/v1/auth/sessions/revoke-by-token`
//! - `GET /api/v1/profile/activity`
//! - `GET /api/v1/profile/alerts`
//! - `PATCH /api/v1/profile/alerts`

use std::time::Duration;

use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Query, State};
use axum::http::header::{CACHE_CONTROL, PRAGMA};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use idwick_core::domain::{AuditLogEntry, UserAlertPreferences, parse_user_agent};
use idwick_core::events::{DomainEvent, SessionInvalidationEvent, SessionInvalidationReason};
use idwick_core::ids::AuditLogId;
use idwick_crypto::sha256_hex;
use idwick_oidc::enqueue_backchannel_logout_outbox_events;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::http::alerts::{ALERT_REVOKE_CACHE_PREFIX, StoredAlertRevokeToken};
use crate::http::extract_ip_and_ua;
use crate::http::problem::ApiProblem;
use crate::http::rate_limit::normalize_rate_limit_ip;
use crate::http::registration::resolve_effective_registration_policy_in_tx;
use crate::http::session::{AuthenticatedSession, reject_if_impersonated, verify_csrf};
use crate::outbox::{enqueue_audit_export_if_enabled, enqueue_webhook_event};
use crate::routes::oidc::OptionalPeerIp;
use crate::state::AppState;

const REVOKE_BY_TOKEN_RATE_LIMIT_MAX: u64 = 10;
const REVOKE_BY_TOKEN_RATE_LIMIT_WINDOW_SECS: u64 = 60;
const MIN_REVOKE_TOKEN_LEN: usize = 16;
const MAX_REVOKE_TOKEN_LEN: usize = 256;

const AUTH_ACTIVITY_EVENTS: &[&str] = &[
    "auth.login.succeeded",
    "auth.email_magic_link_login",
    "auth.email_otp_login",
    "password.login.succeeded",
    "password.login.failed",
    "auth.step_up_succeeded",
    "auth.step_up_failed",
    "mfa.challenge.issued",
    "mfa.verify.succeeded",
    "mfa.verify.failed",
    "mfa.challenge.locked",
];

const SECURITY_ACTIVITY_EVENTS: &[&str] = &[
    "password.registered",
    "password.set",
    "password.changed",
    "password.removed",
    "password.reset.completed",
    "passkey.registered",
    "passkey.renamed",
    "passkey.deleted",
    "mfa.totp.enabled",
    "mfa.totp.disabled",
    "mfa.backup_codes.regenerated",
    "mfa.preferences.updated",
    "profile.alert_preferences_updated",
    "session.revoked_by_alert",
    "impersonation.requested",
    "impersonation.approved",
    "impersonation.denied",
    "impersonation.started",
    "impersonation.ended",
    "pat.created",
    "pat.revoked",
    "pat.revoked_all",
];

const SESSIONS_ACTIVITY_EVENTS: &[&str] = &["session.revoked", "session.revoked_others"];

const ACCOUNT_ACTIVITY_EVENTS: &[&str] = &[
    "user.created",
    "profile.updated",
    "profile.data_exported",
    "identity.linked",
    "identity.unlinked",
    "user.email_verified",
    "invite.redeemed",
    "user.suspended",
    "user.banned",
    "user.unsuspended",
    "user.deletion_scheduled",
    "user.deletion_cancelled",
];

pub(crate) const ALL_USER_ACTIVITY_EVENTS: &[&str] = &[
    // auth
    "auth.login.succeeded",
    "auth.email_magic_link_login",
    "auth.email_otp_login",
    "password.login.succeeded",
    "password.login.failed",
    "auth.step_up_succeeded",
    "auth.step_up_failed",
    "mfa.challenge.issued",
    "mfa.verify.succeeded",
    "mfa.verify.failed",
    "mfa.challenge.locked",
    // security
    "password.registered",
    "password.set",
    "password.changed",
    "password.removed",
    "password.reset.completed",
    "passkey.registered",
    "passkey.renamed",
    "passkey.deleted",
    "mfa.totp.enabled",
    "mfa.totp.disabled",
    "mfa.backup_codes.regenerated",
    "mfa.preferences.updated",
    "profile.alert_preferences_updated",
    "session.revoked_by_alert",
    "impersonation.requested",
    "impersonation.approved",
    "impersonation.denied",
    "impersonation.started",
    "impersonation.ended",
    "pat.created",
    "pat.revoked",
    "pat.revoked_all",
    // sessions
    "session.revoked",
    "session.revoked_others",
    // account
    "user.created",
    "profile.updated",
    "profile.data_exported",
    "identity.linked",
    "identity.unlinked",
    "user.email_verified",
    "invite.redeemed",
    "user.suspended",
    "user.banned",
    "user.unsuspended",
    "user.deletion_scheduled",
    "user.deletion_cancelled",
];

fn classify_activity_category(event_type: &str) -> &'static str {
    if AUTH_ACTIVITY_EVENTS.contains(&event_type) {
        "auth"
    } else if SECURITY_ACTIVITY_EVENTS.contains(&event_type) {
        "security"
    } else if SESSIONS_ACTIVITY_EVENTS.contains(&event_type) {
        "sessions"
    } else {
        "account"
    }
}

/// Extracts a safe short identifier-like metadata string (`1..=64` ASCII `[A-Za-z0-9_.:+-]`),
/// rejecting arbitrary free-form admin notes, internal details, or secrets.
fn extract_safe_metadata_code(metadata: &Value, key: &str) -> Option<String> {
    let raw = metadata.get(key)?.as_str()?.trim();
    if raw.is_empty() || raw.len() > 64 {
        return None;
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'+' | b'-'))
    {
        return None;
    }
    Some(raw.to_owned())
}

/// Request body for `POST /api/v1/auth/sessions/revoke-by-token`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct RevokeSessionByTokenRequest {
    /// Single-use opaque revoke token delivered via login alert Email or Telegram message.
    pub token: String,
    /// When `true`, revokes all active SSO sessions and refresh tokens for the account instead of
    /// only the session referenced by the alert.
    #[serde(default)]
    pub revoke_all_other_sessions: bool,
}

/// Response body for `POST /api/v1/auth/sessions/revoke-by-token`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RevokeSessionByTokenResponse {
    pub revoked: bool,
    pub revoked_sessions_count: u64,
}

/// Query parameters for `GET /api/v1/profile/activity`.
#[derive(Debug, Clone, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ProfileActivityQuery {
    /// Maximum number of entries to return (default `20`, max `100`).
    pub limit: Option<u32>,
    /// Zero-based pagination offset (default `0`).
    pub offset: Option<u64>,
    /// Optional category filter: `"auth" | "security" | "sessions" | "account"`.
    pub category: Option<String>,
}

/// Sanitized personal security activity log entry returned by `GET /api/v1/profile/activity`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProfileActivityEntryDto {
    pub id: Uuid,
    pub event_type: String,
    /// Event category: `"auth" | "security" | "sessions" | "account"`.
    pub category: String,
    #[serde(with = "time::serde::rfc3339")]
    pub occurred_at: OffsetDateTime,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
}

impl From<AuditLogEntry> for ProfileActivityEntryDto {
    fn from(entry: AuditLogEntry) -> Self {
        let device_summary = entry
            .user_agent
            .as_deref()
            .filter(|ua| !ua.trim().is_empty())
            .map(|ua| parse_user_agent(Some(ua)).device_summary());
        let provider = extract_safe_metadata_code(&entry.metadata, "provider");
        let method = extract_safe_metadata_code(&entry.metadata, "method");
        let reason_code = extract_safe_metadata_code(&entry.metadata, "reason_code");
        let category = classify_activity_category(&entry.event_type).to_owned();

        Self {
            id: entry.id.as_uuid(),
            event_type: entry.event_type,
            category,
            occurred_at: entry.created_at,
            ip_address: entry.ip_address,
            location: None,
            device_summary,
            provider,
            method,
            reason_code,
        }
    }
}

impl ProfileActivityEntryDto {
    #[must_use]
    pub fn with_location(mut self, location: Option<String>) -> Self {
        self.location = location;
        self
    }
}

/// Paginated response for `GET /api/v1/profile/activity`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ProfileActivityListResponse {
    pub items: Vec<ProfileActivityEntryDto>,
    pub total: u64,
    pub limit: u32,
    pub offset: u64,
}

/// Response body for `GET` and `PATCH /api/v1/profile/alerts`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ProfileAlertPreferencesResponse {
    pub new_login_email: bool,
    pub new_login_telegram: bool,
    pub has_verified_email: bool,
    pub has_telegram_identity: bool,
    pub alerts_globally_enabled: bool,
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub updated_at: Option<OffsetDateTime>,
}

/// Request body for `PATCH /api/v1/profile/alerts`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpdateProfileAlertPreferencesRequest {
    pub new_login_email: Option<bool>,
    pub new_login_telegram: Option<bool>,
}

/// Atomically consumes a single-use login alert revoke token (`GETDEL`) and revokes the target
/// session (or all active sessions and refresh tokens for the account when
/// `revoke_all_other_sessions` is `true`), triggering instant SSE kickout and Back-Channel Logout.
#[utoipa::path(
    post,
    path = "/api/v1/auth/sessions/revoke-by-token",
    tag = "Sessions",
    request_body = RevokeSessionByTokenRequest,
    responses(
        (status = 200, description = "Session(s) revoked", body = RevokeSessionByTokenResponse),
        (status = 400, description = "Malformed request body", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Revoke token is invalid, expired, or already used", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn revoke_session_by_token(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    payload: Result<Json<RevokeSessionByTokenRequest>, JsonRejection>,
) -> Result<Response, ApiProblem> {
    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let rl_key = format!("rl:alert:revoke:{}", normalize_rate_limit_ip(client_ip));
    let rl = state
        .cache
        .check_rate_limit(
            &rl_key,
            REVOKE_BY_TOKEN_RATE_LIMIT_MAX,
            Duration::from_secs(REVOKE_BY_TOKEN_RATE_LIMIT_WINDOW_SECS),
            now,
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    if !rl.allowed {
        return Err(ApiProblem::too_many_requests(rl.reset_after_secs));
    }

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;

    let token = req.token.trim();
    if token.len() < MIN_REVOKE_TOKEN_LEN
        || token.len() > MAX_REVOKE_TOKEN_LEN
        || !token.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(ApiProblem::not_found(
            "invalid_or_expired_revoke_token",
            "revoke link is invalid, expired, or has already been used",
        ));
    }

    let cache_key = format!("{ALERT_REVOKE_CACHE_PREFIX}{}", sha256_hex(token));
    let Some(raw_stored) = state
        .cache
        .get_del(&cache_key)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        return Err(ApiProblem::not_found(
            "invalid_or_expired_revoke_token",
            "revoke link is invalid, expired, or has already been used",
        ));
    };

    let stored: StoredAlertRevokeToken = serde_json::from_str(&raw_stored)
        .map_err(|_| ApiProblem::internal("corrupted alert revoke token payload"))?;

    let runtime = state.runtime_config.load();
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let revoked_sessions_count = if req.revoke_all_other_sessions {
        let count = tx
            .revoke_all_user_sessions(stored.user_id, now)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let _revoked_refresh_tokens = tx
            .revoke_all_user_refresh_tokens(stored.user_id, now)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let revoked_client_sessions = tx
            .revoke_client_sessions_for_user(stored.user_id, now)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        enqueue_backchannel_logout_outbox_events(tx.as_mut(), &revoked_client_sessions, now)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        count
    } else {
        let revoked = tx
            .revoke_session(stored.session_id, now)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let revoked_client_sessions = tx
            .revoke_client_sessions_for_sso_session(stored.session_id, now)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        enqueue_backchannel_logout_outbox_events(tx.as_mut(), &revoked_client_sessions, now)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        u64::from(revoked)
    };

    enqueue_webhook_event(
        tx.as_mut(),
        "session.revoked",
        json!({
            "session_id": stored.session_id.as_uuid(),
            "user_id": stored.user_id.as_uuid(),
            "revoke_all_other_sessions": req.revoke_all_other_sessions,
            "revoked_sessions_count": revoked_sessions_count,
            "source": "security_alert.revoke_by_token",
        }),
        now,
    )
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    let audit = AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(stored.user_id),
        event_type: "session.revoked_by_alert".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "session_id": stored.session_id.as_uuid(),
            "revoke_all_other_sessions": req.revoke_all_other_sessions,
            "revoked_sessions_count": revoked_sessions_count,
            "reason_code": "unrecognized_sign_in",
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
            session_id: stored.session_id,
            user_id: stored.user_id,
            occurred_at: now,
        })
        .await;

    let invalidation = if req.revoke_all_other_sessions {
        SessionInvalidationEvent::UserSessionsRevoked {
            user_id: stored.user_id,
            except_session_id: None,
            reason: SessionInvalidationReason::Revoked,
        }
    } else {
        SessionInvalidationEvent::SessionRevoked {
            session_id: stored.session_id,
            reason: SessionInvalidationReason::Revoked,
        }
    };
    state.publish_session_invalidation(invalidation).await;
    state.notify_outbox();

    let mut response = (
        StatusCode::OK,
        Json(RevokeSessionByTokenResponse {
            revoked: true,
            revoked_sessions_count,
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

/// Returns the authenticated user's personal, sanitized security activity feed.
#[utoipa::path(
    get,
    path = "/api/v1/profile/activity",
    tag = "Profile",
    security(("cookie_auth" = [])),
    params(ProfileActivityQuery),
    responses(
        (status = 200, description = "Paginated personal security activity feed", body = ProfileActivityListResponse),
        (status = 400, description = "Invalid query parameters", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn get_profile_activity(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
    headers: HeaderMap,
    query: Result<Query<ProfileActivityQuery>, QueryRejection>,
) -> Result<Json<ProfileActivityListResponse>, ApiProblem> {
    let locale =
        crate::geoip::extract_accept_language_tag(&headers).or(auth.user.locale.as_deref());
    let Query(params) = query.map_err(|_| {
        ApiProblem::bad_request("invalid_query", "invalid activity query parameters")
    })?;

    let limit = params.limit.unwrap_or(20).clamp(1, 100);
    let offset = params.offset.unwrap_or(0);
    let event_types = match params
        .category
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => ALL_USER_ACTIVITY_EVENTS,
        Some(cat) if cat.eq_ignore_ascii_case("auth") => AUTH_ACTIVITY_EVENTS,
        Some(cat) if cat.eq_ignore_ascii_case("security") => SECURITY_ACTIVITY_EVENTS,
        Some(cat) if cat.eq_ignore_ascii_case("sessions") => SESSIONS_ACTIVITY_EVENTS,
        Some(cat) if cat.eq_ignore_ascii_case("account") => ACCOUNT_ACTIVITY_EVENTS,
        Some(_) => {
            return Err(ApiProblem::bad_request(
                "invalid_activity_category",
                "category must be one of 'auth', 'security', 'sessions', or 'account'",
            ));
        }
    };

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let page = tx
        .list_user_activity_logs(auth.user.id, event_types, limit, offset)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(ProfileActivityListResponse {
        items: page
            .items
            .into_iter()
            .map(|entry| {
                let location = crate::geoip::lookup_ip_label(
                    state.geoip.as_ref(),
                    entry.ip_address.as_deref(),
                    locale,
                );
                ProfileActivityEntryDto::from(entry).with_location(location)
            })
            .collect(),
        total: page.total,
        limit,
        offset,
    }))
}

/// Returns the authenticated user's login security alert preferences and channel availability.
#[utoipa::path(
    get,
    path = "/api/v1/profile/alerts",
    tag = "Profile",
    security(("cookie_auth" = [])),
    responses(
        (status = 200, description = "User login alert preferences", body = ProfileAlertPreferencesResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn get_profile_alerts(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
) -> Result<Json<ProfileAlertPreferencesResponse>, ApiProblem> {
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let prefs = tx
        .get_alert_preferences(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let identities = tx
        .list_identities_for_user(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let policy = resolve_effective_registration_policy_in_tx(&state, tx.as_mut()).await?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(ProfileAlertPreferencesResponse {
        new_login_email: prefs.as_ref().is_none_or(|p| p.new_login_email),
        new_login_telegram: prefs.as_ref().is_none_or(|p| p.new_login_telegram),
        has_verified_email: auth.user.email.is_some() && auth.user.email_verified_at.is_some(),
        has_telegram_identity: identities.iter().any(|i| i.provider == "telegram"),
        alerts_globally_enabled: policy.security_alerts_enabled,
        updated_at: prefs.map(|p| p.updated_at),
    }))
}

/// Updates the authenticated user's login alert preferences (CSRF + non-impersonated session required).
#[utoipa::path(
    patch,
    path = "/api/v1/profile/alerts",
    tag = "Profile",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = UpdateProfileAlertPreferencesRequest,
    responses(
        (status = 200, description = "Updated user login alert preferences", body = ProfileAlertPreferencesResponse),
        (status = 400, description = "Malformed request body", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed or impersonated session blocked", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn patch_profile_alerts(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    auth: AuthenticatedSession,
    headers: HeaderMap,
    payload: Result<Json<UpdateProfileAlertPreferencesRequest>, JsonRejection>,
) -> Result<Json<ProfileAlertPreferencesResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    reject_if_impersonated(&auth.session)?;

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;

    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let runtime = state.runtime_config.load();

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let current = tx
        .get_alert_preferences(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .unwrap_or_else(|| UserAlertPreferences::default_for_user(auth.user.id, now));

    let next = UserAlertPreferences {
        user_id: auth.user.id,
        new_login_email: req.new_login_email.unwrap_or(current.new_login_email),
        new_login_telegram: req.new_login_telegram.unwrap_or(current.new_login_telegram),
        updated_at: now,
    };
    let saved = tx
        .upsert_alert_preferences(&next)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let identities = tx
        .list_identities_for_user(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let policy = resolve_effective_registration_policy_in_tx(&state, tx.as_mut()).await?;

    let audit = AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(auth.user.id),
        event_type: "profile.alert_preferences_updated".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "new_login_email": saved.new_login_email,
            "new_login_telegram": saved.new_login_telegram,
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

    Ok(Json(ProfileAlertPreferencesResponse {
        new_login_email: saved.new_login_email,
        new_login_telegram: saved.new_login_telegram,
        has_verified_email: auth.user.email.is_some() && auth.user.email_verified_at.is_some(),
        has_telegram_identity: identities.iter().any(|i| i.provider == "telegram"),
        alerts_globally_enabled: policy.security_alerts_enabled,
        updated_at: Some(saved.updated_at),
    }))
}
