//! GDPR personal data export (`GET /api/v1/profile/export`), self-service account deletion
//! (`POST /api/v1/profile/delete`, `POST /api/v1/profile/delete/cancel`), admin deletion
//! overrides (`POST /api/v1/admin/users/{id}/deletion/cancel`,
//! `POST /api/v1/admin/users/{id}/deletion/execute`), and the periodic pending-deletion cleanup
//! worker.

use std::time::Duration;

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Path, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE, PRAGMA, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use idwick_core::CoreError;
use idwick_core::domain::{
    AccountDeletionMode, AuditLogEntry, CREDENTIAL_KIND_PASSWORD,
    OUTBOX_TOPIC_EMAIL_ACCOUNT_DELETION_SCHEDULED, OutboxEvent, OutboxStatus, UserAccountStatus,
    UserAlertPreferences, UserRole, parse_user_agent, sanitize_user_agent,
};
use idwick_core::events::{SessionInvalidationEvent, SessionInvalidationReason};
use idwick_core::ids::{AuditLogId, OutboxEventId, UserId};
use idwick_core::ports::UnitOfWork;
use idwick_oidc::enqueue_backchannel_logout_outbox_events;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::http::extract_ip_and_ua;
use crate::http::problem::ApiProblem;
use crate::http::registration::resolve_effective_registration_policy_in_tx;
use crate::http::session::{
    AdminSession, AllowPendingDeletionSession, AuthenticatedSession, clear_csrf_cookie,
    clear_session_cookie, reject_if_impersonated, require_fresh_step_up, verify_csrf,
};
use crate::outbox::{enqueue_audit_export_if_enabled, enqueue_webhook_event};
use crate::routes::oidc::OptionalPeerIp;
use crate::routes::v1::alerts::{ALL_USER_ACTIVITY_EVENTS, ProfileActivityEntryDto};
use crate::routes::v1::dto::{AdminUserSummaryDto, ProfileResponse};
use crate::routes::v1::email::resolve_email_capabilities;
use crate::state::AppState;

/// Export payload schema version.
pub const DATA_EXPORT_SCHEMA_VERSION: &str = "1.0";
/// Maximum personal data export requests per user per rolling hour.
const DATA_EXPORT_RATE_LIMIT_MAX: u64 = 3;
/// Rolling rate-limit window for personal data exports (1 hour).
const DATA_EXPORT_RATE_LIMIT_WINDOW_SECS: u64 = 3600;
/// Maximum number of sessions returned by storage and included in the data export.
const DATA_EXPORT_SESSIONS_LIMIT: u32 = 500;
/// Maximum number of sanitized personal activity entries included in the data export.
const DATA_EXPORT_ACTIVITY_LIMIT: u32 = 500;
/// Maximum number of known devices included in the data export.
const DATA_EXPORT_KNOWN_DEVICES_LIMIT: u32 = 200;
/// Batch size processed by each background pending-deletion sweep.
const DUE_DELETIONS_BATCH_LIMIT: u32 = 100;

/// Strict allowlisted profile snapshot inside `PersonalDataExportResponse`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ExportedProfileDto {
    pub id: Uuid,
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub avatar_url: Option<String>,
    pub email: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub email_verified_at: Option<OffsetDateTime>,
    pub role: String,
    pub status: String,
    pub locale: Option<String>,
    pub zoneinfo: Option<String>,
    pub preferences: Value,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub deletion_requested_at: Option<OffsetDateTime>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub scheduled_deletion_at: Option<OffsetDateTime>,
}

/// Allowlisted linked identity entry inside `PersonalDataExportResponse`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ExportedIdentityDto {
    pub provider: String,
    pub provider_user_id: String,
    #[serde(with = "time::serde::rfc3339")]
    pub linked_at: OffsetDateTime,
}

/// Allowlisted credential metadata summary (NEVER contains secret hashes, keys, or raw bytes).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ExportedCredentialSummaryDto {
    pub id: Uuid,
    pub kind: String,
    pub label: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used_at: Option<OffsetDateTime>,
}

/// Allowlisted MFA summary (NEVER contains TOTP secret or backup code hashes).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ExportedMfaSummaryDto {
    pub totp_enabled: bool,
    pub backup_codes_remaining: u64,
}

/// Allowlisted session history entry (NEVER contains `session_hash`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ExportedSessionDto {
    pub id: Uuid,
    pub user_agent: Option<String>,
    pub device_summary: String,
    pub ip_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    pub acr: String,
    pub amr: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub revoked_at: Option<OffsetDateTime>,
}

/// Allowlisted per-client role assignment entry.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ExportedClientRoleDto {
    pub client_id: String,
    pub role: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Allowlisted known device entry (NEVER contains `device_fingerprint_hash`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ExportedKnownDeviceDto {
    pub device_summary: String,
    pub ip_prefix: String,
    #[serde(with = "time::serde::rfc3339")]
    pub first_seen_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen_at: OffsetDateTime,
}

/// Allowlisted login security alert preferences entry.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ExportedAlertPreferencesDto {
    pub new_login_email: bool,
    pub new_login_telegram: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// Export cap and truncation metadata inside `PersonalDataExportResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ExportLimitsSummaryDto {
    #[serde(default)]
    pub max_sessions: u32,
    #[serde(default)]
    pub max_activity_entries: u32,
    #[serde(default)]
    pub max_known_devices: u32,
    #[serde(default)]
    pub sessions_truncated: bool,
    #[serde(default)]
    pub activity_truncated: bool,
    #[serde(default)]
    pub known_devices_truncated: bool,
    #[serde(default)]
    pub truncated: bool,
}

/// Strictly allowlisted non-secret Personal Access Token metadata in GDPR export.
/// Never includes `token_hash` or plaintext token values.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ExportedPersonalAccessTokenDto {
    pub id: Uuid,
    pub name: String,
    pub token_prefix: String,
    pub scopes: Vec<String>,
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
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub revoked_at: Option<OffsetDateTime>,
}

/// Strictly allowlisted GDPR personal data export payload (`GET /api/v1/profile/export`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PersonalDataExportResponse {
    #[serde(with = "time::serde::rfc3339")]
    pub exported_at: OffsetDateTime,
    pub schema_version: String,
    pub profile: ExportedProfileDto,
    pub identities: Vec<ExportedIdentityDto>,
    pub credentials_summary: Vec<ExportedCredentialSummaryDto>,
    pub mfa: ExportedMfaSummaryDto,
    pub sessions: Vec<ExportedSessionDto>,
    pub client_roles: Vec<ExportedClientRoleDto>,
    pub known_devices: Vec<ExportedKnownDeviceDto>,
    pub alert_preferences: ExportedAlertPreferencesDto,
    #[serde(default)]
    pub personal_access_tokens: Vec<ExportedPersonalAccessTokenDto>,
    pub activity: Vec<ProfileActivityEntryDto>,
    #[serde(default)]
    #[schema(inline)]
    pub export_limits: ExportLimitsSummaryDto,
}

/// Request body for `POST /api/v1/profile/delete`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DeleteAccountRequest {
    /// Explicit confirmation string — must match `"DELETE"` exactly.
    pub confirm: String,
}

/// Response body for `POST /api/v1/profile/delete`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DeleteAccountResponse {
    /// Active deletion mode that was executed: `"immediate"` or `"grace_period"`.
    pub mode: String,
    /// `true` when the account was permanently deleted immediately; `false` when scheduled.
    pub deleted: bool,
    /// Scheduled permanent deletion timestamp (UTC) when `mode == "grace_period"`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub scheduled_deletion_at: Option<OffsetDateTime>,
}

/// Response body for `POST /api/v1/admin/users/{id}/deletion/execute`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminExecuteDeletionResponse {
    pub deleted: bool,
}

fn extract_user_id_path(path: Result<Path<Uuid>, PathRejection>) -> Result<UserId, ApiProblem> {
    let Path(raw) =
        path.map_err(|_| ApiProblem::bad_request("invalid_user_id", "invalid user UUID"))?;
    Ok(UserId::from_uuid(raw))
}

struct FinalDeletionContext<'a> {
    mode: &'a str,
    actor_user_id: Option<UserId>,
    client_ip: Option<String>,
    user_agent: Option<String>,
    now: OffsetDateTime,
}

/// Permanently deletes `user_id` inside an active `UnitOfWork` transaction:
/// 1. Revokes all SSO sessions, refresh tokens, and OIDC client sessions.
/// 2. Enqueues Back-Channel Logout outbox events and the `user.deleted` webhook.
/// 3. Executes cascading `delete_user(user_id)`.
/// 4. Records an anonymized `user.deleted` audit log (`user_id = None`, carrying `deleted_user_id`
///    and `mode` in metadata) and optional audit export event.
async fn execute_final_user_deletion_in_tx(
    state: &AppState,
    tx: &mut dyn UnitOfWork,
    user_id: UserId,
    ctx: FinalDeletionContext<'_>,
) -> Result<(u64, u64, bool), ApiProblem> {
    let FinalDeletionContext {
        mode,
        actor_user_id,
        client_ip,
        user_agent,
        now,
    } = ctx;
    let revoked_sessions = tx
        .revoke_all_user_sessions(user_id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let revoked_refresh_tokens = tx
        .revoke_all_user_refresh_tokens(user_id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let revoked_client_sessions = tx
        .revoke_client_sessions_for_user(user_id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    enqueue_backchannel_logout_outbox_events(tx, &revoked_client_sessions, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let mut webhook_data = json!({
        "user_id": user_id.as_uuid().to_string(),
        "mode": mode,
        "revoked_sessions": revoked_sessions,
        "revoked_refresh_tokens": revoked_refresh_tokens,
    });
    if let Some(actor) = actor_user_id
        && let Some(obj) = webhook_data.as_object_mut()
    {
        obj.insert("actor_user_id".to_owned(), json!(actor.as_uuid()));
    }
    enqueue_webhook_event(tx, "user.deleted", webhook_data, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let deleted = tx
        .delete_user(user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let mut metadata = json!({
        "deleted_user_id": user_id.as_uuid().to_string(),
        "mode": mode,
        "revoked_sessions": revoked_sessions,
        "revoked_refresh_tokens": revoked_refresh_tokens,
    });
    if let Some(actor) = actor_user_id
        && let Some(obj) = metadata.as_object_mut()
    {
        obj.insert("actor_user_id".to_owned(), json!(actor.as_uuid()));
    }

    let audit = AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: None,
        event_type: "user.deleted".to_owned(),
        ip_address: client_ip,
        user_agent,
        metadata,
        created_at: now,
    };
    tx.insert_audit_log(&audit)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let runtime = state.runtime_config.load();
    enqueue_audit_export_if_enabled(tx, &runtime.audit_export, &audit, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok((revoked_sessions, revoked_refresh_tokens, deleted))
}

/// Sweeps `users` whose `status = 'pending_deletion' AND scheduled_deletion_at <= now` and
/// executes transactional cascading deletion for each due account.
///
/// Exposed publicly for deterministic `FakeClock` integration tests and invoked periodically by
/// [`spawn_account_deletion_worker_task`].
pub async fn execute_due_account_deletions(state: &AppState) -> Result<u64, CoreError> {
    let now = state.clock.now();
    let due_users = {
        let mut tx = state.storage.begin().await?;
        let users = tx
            .find_users_due_for_deletion(now, DUE_DELETIONS_BATCH_LIMIT)
            .await?;
        tx.commit().await?;
        users
    };

    if due_users.is_empty() {
        return Ok(0);
    }

    let mut deleted_count = 0_u64;
    for candidate in due_users {
        let mut tx = state.storage.begin().await?;
        let Some(current) = tx.find_user_by_id_for_update(candidate.id).await? else {
            tx.commit().await?;
            continue;
        };
        if current.status != UserAccountStatus::PendingDeletion
            || current
                .scheduled_deletion_at
                .is_none_or(|scheduled| scheduled > now)
        {
            tx.commit().await?;
            continue;
        }

        let outcome = execute_final_user_deletion_in_tx(
            state,
            tx.as_mut(),
            current.id,
            FinalDeletionContext {
                mode: "grace_period_expired",
                actor_user_id: None,
                client_ip: None,
                user_agent: None,
                now,
            },
        )
        .await;

        match outcome {
            Ok((_revoked_sessions, _revoked_refresh, deleted)) => {
                tx.commit().await?;
                if deleted {
                    deleted_count = deleted_count.saturating_add(1);
                    state
                        .publish_session_invalidation(
                            SessionInvalidationEvent::UserSessionsRevoked {
                                user_id: current.id,
                                except_session_id: None,
                                reason: SessionInvalidationReason::PendingDeletion,
                            },
                        )
                        .await;
                    state.notify_outbox();
                }
            }
            Err(problem) => {
                let _ = tx.rollback().await;
                tracing::warn!(
                    user_id = %current.id,
                    code = %problem.code,
                    "failed to finalize scheduled account deletion"
                );
            }
        }
    }

    Ok(deleted_count)
}

/// Spawns a periodic background task that finalizes `pending_deletion` accounts once their
/// `scheduled_deletion_at` deadline has passed.
pub fn spawn_account_deletion_worker_task(
    state: AppState,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval.max(Duration::from_secs(1)));
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        // Consume immediate first tick so startup does not block on a deletion sweep.
        ticker.tick().await;

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    match execute_due_account_deletions(&state).await {
                        Ok(deleted) if deleted > 0 => {
                            tracing::info!(
                                deleted_accounts = deleted,
                                "account deletion worker finalized scheduled account deletions"
                            );
                        }
                        Ok(_) => {
                            tracing::debug!("account deletion worker completed with zero due accounts");
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "account deletion worker pass failed");
                        }
                    }
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        tracing::debug!("account deletion worker received shutdown signal");
                        break;
                    }
                }
            }
        }
    })
}

/// Exports an allowlisted JSON archive of the authenticated user's personal data (GDPR Art. 15/20).
///
/// Permitted for both `Active` and `PendingDeletion` accounts. Requires a non-impersonated
/// session, fresh step-up authentication, `privacy_data_export_enabled == true`, and obeys a
/// strict per-user rate limit of 3 requests per hour.
#[utoipa::path(
    get,
    path = "/api/v1/profile/export",
    tag = "Profile",
    security(("cookie_auth" = [])),
    responses(
        (status = 200, description = "Allowlisted personal data JSON attachment", body = PersonalDataExportResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Data export disabled, impersonation active, or step-up re-authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded (max 3 exports per hour)", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn export_profile_data(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    auth: AllowPendingDeletionSession,
    headers: HeaderMap,
) -> Result<Response, ApiProblem> {
    reject_if_impersonated(&auth.session)?;

    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let user_id = auth.user.id;
    let locale =
        crate::geoip::extract_accept_language_tag(&headers).or(auth.user.locale.as_deref());

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let policy = resolve_effective_registration_policy_in_tx(&state, tx.as_mut()).await?;
    if !policy.privacy_data_export_enabled {
        let _ = tx.rollback().await;
        return Err(ApiProblem::forbidden(
            "data_export_disabled",
            "personal data export is disabled by the administrator",
        ));
    }

    if let Err(problem) = require_fresh_step_up(&state, tx.as_mut(), &auth.session).await {
        let _ = tx.rollback().await;
        return Err(problem);
    }

    let rl_key = format!("rl:privacy:export:{user_id}");
    let rl = state
        .cache
        .check_rate_limit(
            &rl_key,
            DATA_EXPORT_RATE_LIMIT_MAX,
            Duration::from_secs(DATA_EXPORT_RATE_LIMIT_WINDOW_SECS),
            now,
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    if !rl.allowed {
        let _ = tx.rollback().await;
        return Err(ApiProblem::too_many_requests(rl.reset_after_secs));
    }

    let user = tx
        .find_user_by_id(user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .ok_or_else(|| ApiProblem::unauthorized("session_invalid", "user no longer exists"))?
        .normalized_at(now);

    let identities = tx
        .list_identities_for_user(user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let credentials = tx
        .list_credentials_for_user(user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let mfa_settings = tx
        .get_mfa_settings(user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let backup_codes_remaining = tx
        .count_unused_backup_codes(user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let sessions = tx
        .list_sessions_for_user(user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let client_roles = tx
        .list_user_client_roles(user_id, None)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let known_devices = tx
        .list_known_devices_for_user(user_id, DATA_EXPORT_KNOWN_DEVICES_LIMIT)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let alert_prefs = tx
        .get_alert_preferences(user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .unwrap_or_else(|| UserAlertPreferences::default_for_user(user_id, user.created_at));
    let personal_access_tokens = tx
        .list_pats_for_user(user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let activity_page = tx
        .list_user_activity_logs(
            user_id,
            ALL_USER_ACTIVITY_EVENTS,
            DATA_EXPORT_ACTIVITY_LIMIT,
            0,
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let audit = AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(user_id),
        event_type: "profile.data_exported".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "schema_version": DATA_EXPORT_SCHEMA_VERSION,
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

    let sessions_truncated = sessions.len() >= DATA_EXPORT_SESSIONS_LIMIT as usize;
    let known_devices_truncated = known_devices.len() >= DATA_EXPORT_KNOWN_DEVICES_LIMIT as usize;
    let activity_truncated = activity_page.total > activity_page.items.len() as u64
        || activity_page.items.len() >= DATA_EXPORT_ACTIVITY_LIMIT as usize;
    let export_limits = ExportLimitsSummaryDto {
        max_sessions: DATA_EXPORT_SESSIONS_LIMIT,
        max_activity_entries: DATA_EXPORT_ACTIVITY_LIMIT,
        max_known_devices: DATA_EXPORT_KNOWN_DEVICES_LIMIT,
        sessions_truncated,
        activity_truncated,
        known_devices_truncated,
        truncated: sessions_truncated || activity_truncated || known_devices_truncated,
    };

    let payload = PersonalDataExportResponse {
        exported_at: now,
        schema_version: DATA_EXPORT_SCHEMA_VERSION.to_owned(),
        profile: ExportedProfileDto {
            id: user.id.as_uuid(),
            username: user.username,
            display_name: user.display_name,
            avatar_url: user.avatar_url,
            email: user.email,
            email_verified_at: user.email_verified_at,
            role: user.role.as_str().to_owned(),
            status: user.status.as_str().to_owned(),
            locale: user.locale,
            zoneinfo: user.zoneinfo,
            preferences: user.preferences,
            created_at: user.created_at,
            updated_at: user.updated_at,
            deletion_requested_at: user.deletion_requested_at,
            scheduled_deletion_at: user.scheduled_deletion_at,
        },
        identities: identities
            .into_iter()
            .map(|id| ExportedIdentityDto {
                provider: id.provider,
                provider_user_id: id.provider_user_id,
                linked_at: id.linked_at,
            })
            .collect(),
        credentials_summary: credentials
            .into_iter()
            .map(|cred| ExportedCredentialSummaryDto {
                id: cred.id.as_uuid(),
                kind: cred.kind,
                label: cred.label,
                created_at: cred.created_at,
                last_used_at: cred.last_used_at,
            })
            .collect(),
        mfa: ExportedMfaSummaryDto {
            totp_enabled: mfa_settings.is_some_and(|m| m.totp_enabled),
            backup_codes_remaining,
        },
        sessions: sessions
            .into_iter()
            .map(|s| {
                let sanitized_ua = sanitize_user_agent(s.user_agent.as_deref());
                let device_summary = parse_user_agent(sanitized_ua.as_deref()).device_summary();
                let location = crate::geoip::lookup_ip_label(
                    state.geoip.as_ref(),
                    s.ip_address.as_deref(),
                    locale,
                );
                ExportedSessionDto {
                    id: s.id.as_uuid(),
                    user_agent: sanitized_ua,
                    device_summary,
                    ip_address: s.ip_address,
                    location,
                    acr: s.acr,
                    amr: s.amr,
                    created_at: s.created_at,
                    last_seen_at: s.last_seen_at,
                    expires_at: s.expires_at,
                    revoked_at: s.revoked_at,
                }
            })
            .collect(),
        client_roles: client_roles
            .into_iter()
            .map(|r| ExportedClientRoleDto {
                client_id: r.client_id.as_str().to_owned(),
                role: r.role,
                created_at: r.created_at,
            })
            .collect(),
        known_devices: known_devices
            .into_iter()
            .map(|d| ExportedKnownDeviceDto {
                device_summary: d.device_summary,
                ip_prefix: d.ip_prefix,
                first_seen_at: d.first_seen_at,
                last_seen_at: d.last_seen_at,
            })
            .collect(),
        alert_preferences: ExportedAlertPreferencesDto {
            new_login_email: alert_prefs.new_login_email,
            new_login_telegram: alert_prefs.new_login_telegram,
            updated_at: alert_prefs.updated_at,
        },
        personal_access_tokens: personal_access_tokens
            .into_iter()
            .map(|t| ExportedPersonalAccessTokenDto {
                id: t.id.as_uuid(),
                name: t.name,
                token_prefix: t.token_prefix,
                scopes: t.scopes,
                expires_at: t.expires_at,
                last_used_at: t.last_used_at,
                last_used_ip: t.last_used_ip,
                created_at: t.created_at,
                revoked_at: t.revoked_at,
            })
            .collect(),
        activity: activity_page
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
        export_limits,
    };

    let body = serde_json::to_string_pretty(&payload)
        .map_err(|_| ApiProblem::internal("failed to serialize personal data export"))?;

    let mut response = (StatusCode::OK, body).into_response();
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response.headers_mut().insert(
        CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"idwick-data-export.json\""),
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    Ok(response)
}

/// Self-service account deletion (`POST /api/v1/profile/delete`).
///
/// Requires CSRF verification, non-impersonated session, fresh step-up authentication, exact
/// `confirm == "DELETE"`, `privacy_account_deletion_mode != "disabled"`, and guarantees that the
/// last active administrator can never delete their own account.
#[utoipa::path(
    post,
    path = "/api/v1/profile/delete",
    tag = "Profile",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = DeleteAccountRequest,
    responses(
        (status = 200, description = "Account deleted immediately or scheduled for deletion", body = DeleteAccountResponse),
        (status = 400, description = "Invalid confirmation string", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Account deletion disabled, CSRF invalid, impersonation active, or step-up required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "Last remaining active administrator cannot delete their account", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn delete_account(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    auth: AuthenticatedSession,
    headers: HeaderMap,
    payload: Result<Json<DeleteAccountRequest>, JsonRejection>,
) -> Result<Response, ApiProblem> {
    verify_csrf(&state, &headers)?;
    reject_if_impersonated(&auth.session)?;

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;
    if req.confirm != "DELETE" {
        return Err(ApiProblem::bad_request(
            "invalid_confirmation",
            "confirmation must match 'DELETE' exactly",
        ));
    }

    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let user_id = auth.user.id;
    let current_session_id = auth.session.id;
    let email_caps = resolve_email_capabilities(&state).await;

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let policy = resolve_effective_registration_policy_in_tx(&state, tx.as_mut()).await?;
    if policy.privacy_account_deletion_mode == AccountDeletionMode::Disabled {
        let _ = tx.rollback().await;
        return Err(ApiProblem::forbidden(
            "account_deletion_disabled",
            "self-service account deletion is disabled by the administrator",
        ));
    }

    if let Err(problem) = require_fresh_step_up(&state, tx.as_mut(), &auth.session).await {
        let _ = tx.rollback().await;
        return Err(problem);
    }

    if auth.user.role == UserRole::Admin {
        tx.lock_admin_role_changes()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
    }

    let Some(current_user) = tx
        .find_user_by_id_for_update(user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::unauthorized(
            "session_invalid",
            "user no longer exists",
        ));
    };

    if current_user.role == UserRole::Admin {
        if auth.user.role != UserRole::Admin {
            tx.lock_admin_role_changes()
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;
        }
        let active_admins = tx
            .count_active_admins(now)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        if active_admins <= 1 {
            let _ = tx.rollback().await;
            return Err(ApiProblem::conflict(
                "last_admin_cannot_delete",
                "cannot delete the last remaining active administrator",
            ));
        }
    }

    match policy.privacy_account_deletion_mode {
        AccountDeletionMode::Disabled => {
            let _ = tx.rollback().await;
            Err(ApiProblem::forbidden(
                "account_deletion_disabled",
                "self-service account deletion is disabled by the administrator",
            ))
        }
        AccountDeletionMode::Immediate => {
            let (_revoked_sessions, _revoked_refresh, _deleted) =
                execute_final_user_deletion_in_tx(
                    &state,
                    tx.as_mut(),
                    user_id,
                    FinalDeletionContext {
                        mode: "immediate",
                        actor_user_id: None,
                        client_ip: Some(client_ip.to_string()),
                        user_agent,
                        now,
                    },
                )
                .await?;

            tx.commit()
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;

            state
                .publish_session_invalidation(SessionInvalidationEvent::UserSessionsRevoked {
                    user_id,
                    except_session_id: None,
                    reason: SessionInvalidationReason::PendingDeletion,
                })
                .await;
            state.notify_outbox();

            let runtime = state.runtime_config.load();
            let clear_sess =
                clear_session_cookie(&runtime.session_cookie_name, &runtime.oidc.issuer)?;
            let clear_csrf = clear_csrf_cookie(&runtime.csrf_cookie_name, &runtime.oidc.issuer)?;

            let mut response = Json(DeleteAccountResponse {
                mode: "immediate".to_owned(),
                deleted: true,
                scheduled_deletion_at: None,
            })
            .into_response();
            response
                .headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
                .headers_mut()
                .insert(PRAGMA, HeaderValue::from_static("no-cache"));
            response.headers_mut().append(SET_COOKIE, clear_sess);
            response.headers_mut().append(SET_COOKIE, clear_csrf);
            Ok(response)
        }
        AccountDeletionMode::GracePeriod => {
            let grace_days = i64::from(policy.privacy_deletion_grace_period_days);
            let scheduled_deletion_at = now + time::Duration::days(grace_days);

            let updated = tx
                .schedule_user_deletion(user_id, now, scheduled_deletion_at, now)
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;

            let revoked_other_sessions = tx
                .revoke_other_user_sessions(user_id, current_session_id, now)
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;
            let revoked_refresh_tokens = tx
                .revoke_all_user_refresh_tokens(user_id, now)
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;
            let revoked_client_sessions = tx
                .revoke_client_sessions_for_user(user_id, now)
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;
            enqueue_backchannel_logout_outbox_events(tx.as_mut(), &revoked_client_sessions, now)
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;

            let scheduled_str = scheduled_deletion_at.format(&Rfc3339).unwrap_or_default();
            enqueue_webhook_event(
                tx.as_mut(),
                "user.deletion_scheduled",
                json!({
                    "user_id": updated.id.as_uuid().to_string(),
                    "scheduled_deletion_at": scheduled_str,
                    "grace_period_days": policy.privacy_deletion_grace_period_days,
                    "revoked_other_sessions": revoked_other_sessions,
                    "revoked_refresh_tokens": revoked_refresh_tokens,
                }),
                now,
            )
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

            if updated.email_verified_at.is_some()
                && email_caps.verification_enabled
                && let Some(ref target_email) = updated.email
            {
                let max_attempts = state
                    .runtime_config
                    .load()
                    .outbound
                    .outbox_max_attempts
                    .max(1);
                tx.enqueue_outbox_event(&OutboxEvent {
                    id: OutboxEventId::new_at(now),
                    topic: OUTBOX_TOPIC_EMAIL_ACCOUNT_DELETION_SCHEDULED.to_owned(),
                    payload: json!({
                        "to": target_email,
                        "locale": updated.locale,
                        "scheduled_deletion_at": scheduled_str,
                    }),
                    status: OutboxStatus::Pending,
                    attempts: 0,
                    max_attempts,
                    next_attempt_at: now,
                    last_error: None,
                    created_at: now,
                    delivered_at: None,
                })
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;
            }

            let audit = AuditLogEntry {
                id: AuditLogId::new_at(now),
                user_id: Some(user_id),
                event_type: "user.deletion_scheduled".to_owned(),
                ip_address: Some(client_ip.to_string()),
                user_agent,
                metadata: json!({
                    "scheduled_deletion_at": scheduled_str,
                    "grace_period_days": policy.privacy_deletion_grace_period_days,
                    "revoked_other_sessions": revoked_other_sessions,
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
                .publish_session_invalidation(SessionInvalidationEvent::UserSessionsRevoked {
                    user_id,
                    except_session_id: Some(current_session_id),
                    reason: SessionInvalidationReason::PendingDeletion,
                })
                .await;
            state.notify_outbox();

            let mut response = Json(DeleteAccountResponse {
                mode: "grace_period".to_owned(),
                deleted: false,
                scheduled_deletion_at: Some(scheduled_deletion_at),
            })
            .into_response();
            response
                .headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
                .headers_mut()
                .insert(PRAGMA, HeaderValue::from_static("no-cache"));
            Ok(response)
        }
    }
}

/// Cancels a pending self-service account deletion and restores the account to `active`.
#[utoipa::path(
    post,
    path = "/api/v1/profile/delete/cancel",
    tag = "Profile",
    security(("cookie_auth" = [], "csrf_token" = [])),
    responses(
        (status = 200, description = "Pending deletion cancelled; full account access restored", body = ProfileResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed or impersonation active", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "Account is not pending deletion", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn cancel_account_deletion(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    auth: AllowPendingDeletionSession,
    headers: HeaderMap,
) -> Result<Json<ProfileResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    reject_if_impersonated(&auth.session)?;

    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let user_id = auth.user.id;

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let Some(current) = tx
        .find_user_by_id_for_update(user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::unauthorized(
            "session_invalid",
            "user no longer exists",
        ));
    };

    if current.status != UserAccountStatus::PendingDeletion {
        let _ = tx.rollback().await;
        return Err(ApiProblem::conflict(
            "account_not_pending_deletion",
            "account does not have a pending deletion request",
        ));
    }

    let restored = tx
        .cancel_user_deletion(user_id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let identities = tx
        .list_identities_for_user(user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let credentials = tx
        .list_credentials_for_user(user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let has_password = credentials
        .iter()
        .any(|c| c.kind == CREDENTIAL_KIND_PASSWORD);

    enqueue_webhook_event(
        tx.as_mut(),
        "user.deletion_cancelled",
        json!({
            "user_id": restored.id.as_uuid().to_string(),
            "cancelled_by": "self",
        }),
        now,
    )
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    let audit = AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(user_id),
        event_type: "user.deletion_cancelled".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "cancelled_by": "self",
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

    Ok(Json(
        ProfileResponse::from_domain(&restored, &identities).with_has_password(has_password),
    ))
}

/// Cancels a pending deletion request for a target user and restores `active` status (admin only).
#[utoipa::path(
    post,
    path = "/api/v1/admin/users/{id}/deletion/cancel",
    tag = "Admin",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Target user UUID")),
    responses(
        (status = 200, description = "Pending deletion cancelled", body = AdminUserSummaryDto),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges, non-impersonated session, and CSRF token required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "User not found", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "User is not pending deletion", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn admin_cancel_user_deletion(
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

    if target.status != UserAccountStatus::PendingDeletion {
        let _ = tx.rollback().await;
        return Err(ApiProblem::conflict(
            "account_not_pending_deletion",
            "user account is not pending deletion",
        ));
    }

    let restored = tx
        .cancel_user_deletion(target_id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    enqueue_webhook_event(
        tx.as_mut(),
        "user.deletion_cancelled",
        json!({
            "user_id": restored.id.as_uuid().to_string(),
            "actor_user_id": admin.user.id.as_uuid(),
            "cancelled_by": "admin",
        }),
        now,
    )
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    let audit = AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "user.deletion_cancelled".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "actor_user_id": admin.user.id.as_uuid(),
            "target_user_id": restored.id.as_uuid(),
            "cancelled_by": "admin",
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

    Ok(Json(AdminUserSummaryDto::from_domain_at(&restored, now)))
}

/// Immediately executes cascading deletion for a target `pending_deletion` user (admin only).
///
/// Enforces self-deletion and last-admin guards, revokes all sessions/tokens, triggers
/// Back-Channel Logout + SSE kickout, enqueues the `user.deleted` webhook, and writes an
/// anonymized `user.deleted` audit log.
#[utoipa::path(
    post,
    path = "/api/v1/admin/users/{id}/deletion/execute",
    tag = "Admin",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Target user UUID")),
    responses(
        (status = 200, description = "Account permanently deleted", body = AdminExecuteDeletionResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges, non-impersonated session, and CSRF token required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "User not found", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "Self-deletion, last-admin guard, or user not pending deletion", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn admin_execute_user_deletion(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    admin: AdminSession,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Json<AdminExecuteDeletionResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    reject_if_impersonated(&admin.session)?;
    let target_id = extract_user_id_path(path)?;

    if target_id == admin.user.id {
        return Err(ApiProblem::conflict(
            "cannot_delete_self",
            "administrators cannot execute deletion on their own account via the admin endpoint",
        ));
    }

    let now = state.clock.now();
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

    if target.status != UserAccountStatus::PendingDeletion {
        let _ = tx.rollback().await;
        return Err(ApiProblem::conflict(
            "account_not_pending_deletion",
            "user account is not pending deletion",
        ));
    }

    if target.role == UserRole::Admin {
        let active_admins = tx
            .count_active_admins(now)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        if active_admins == 0 {
            let _ = tx.rollback().await;
            return Err(ApiProblem::conflict(
                "last_admin_cannot_delete",
                "cannot delete an administrator when no active administrator remains",
            ));
        }
    }

    let (_revoked_sessions, _revoked_refresh, deleted) = execute_final_user_deletion_in_tx(
        &state,
        tx.as_mut(),
        target_id,
        FinalDeletionContext {
            mode: "admin_executed",
            actor_user_id: Some(admin.user.id),
            client_ip: Some(client_ip.to_string()),
            user_agent,
            now,
        },
    )
    .await?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    state
        .publish_session_invalidation(SessionInvalidationEvent::UserSessionsRevoked {
            user_id: target_id,
            except_session_id: None,
            reason: SessionInvalidationReason::PendingDeletion,
        })
        .await;
    state.notify_outbox();

    Ok(Json(AdminExecuteDeletionResponse { deleted }))
}
