//! Unified workspace summary endpoint (`GET /api/v1/workspace/summary`) powering
//! the role-aware Console Overview for both regular users and administrators.

use axum::Json;
use axum::extract::State;
use axum::http::HeaderMap;
use idwick_core::domain::{
    CREDENTIAL_KIND_PASSKEY, CREDENTIAL_KIND_PASSWORD, CREDENTIAL_KIND_TOTP, InviteStatus, UserRole,
};
use idwick_core::ports::{AuditLogFilter, InviteListFilter, UserListFilter};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::http::problem::ApiProblem;
use crate::http::registration::resolve_effective_registration_policy_in_tx;
use crate::http::session::AuthenticatedSession;
use crate::routes::v1::alerts::{ALL_USER_ACTIVITY_EVENTS, ProfileActivityEntryDto};
use crate::routes::v1::dto::AuditLogEntryDto;
use crate::routes::v1::email::resolve_email_capabilities;
use crate::routes::v1::ui_config::resolve_deployment_environment;
use crate::state::AppState;

/// Personal account security posture and recent activity summary.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AccountWorkspaceSummaryDto {
    pub email_verified: bool,
    pub has_password: bool,
    pub mfa_enabled: bool,
    pub passkeys_count: u64,
    pub active_sessions_count: u64,
    pub connected_identities_count: u64,
    /// Deterministic 0..=100 security posture score.
    pub security_score: u8,
    /// Machine-readable recommendation codes (localized by the UI):
    /// `"verify_email" | "enable_mfa" | "add_passkey" | "review_sessions" | "add_backup_method"`.
    pub recommendations: Vec<String>,
    /// Up to 5 most recent sanitized personal security events.
    pub recent_activity: Vec<ProfileActivityEntryDto>,
}

/// Platform-wide operational summary returned strictly to non-impersonated administrators.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PlatformWorkspaceSummaryDto {
    pub users_total: u64,
    pub clients_total: u64,
    pub telegram_bots_total: u64,
    pub webhooks_total: u64,
    pub active_invites_total: u64,
    pub audit_events_total: u64,
    pub registration_mode: String,
    pub impersonation_mode: String,
    pub step_up_enabled: bool,
    /// Up to 8 most recent platform audit log entries.
    pub recent_audit: Vec<AuditLogEntryDto>,
}

/// Unified workspace overview payload for `GET /api/v1/workspace/summary`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct WorkspaceSummaryResponse {
    /// Server-authoritative deployment environment: `"production" | "staging" | "development"`.
    pub environment: String,
    pub account: AccountWorkspaceSummaryDto,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<PlatformWorkspaceSummaryDto>,
}

/// Computes a deterministic 0..=100 account security posture score and actionable recommendations.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn compute_security_posture(
    email_verified: bool,
    has_password: bool,
    mfa_enabled: bool,
    passkeys_count: u64,
    active_sessions_count: u64,
    connected_identities_count: u64,
    passkeys_supported: bool,
    email_verification_supported: bool,
) -> (u8, Vec<String>) {
    let mut score: u8 = 0;
    let mut recommendations = Vec::new();

    if email_verified {
        score = score.saturating_add(20);
    } else if email_verification_supported {
        recommendations.push("verify_email".to_owned());
    }

    if mfa_enabled {
        score = score.saturating_add(35);
    } else {
        recommendations.push("enable_mfa".to_owned());
    }

    if passkeys_count > 0 {
        score = score.saturating_add(25);
    } else {
        if has_password || connected_identities_count > 0 {
            score = score.saturating_add(15);
        }
        if passkeys_supported {
            recommendations.push("add_passkey".to_owned());
        }
    }

    let login_methods =
        u64::from(has_password) + connected_identities_count + u64::from(passkeys_count > 0);
    if login_methods >= 2 {
        score = score.saturating_add(20);
    } else {
        score = score.saturating_add(10);
        recommendations.push("add_backup_method".to_owned());
    }

    if active_sessions_count > 5 {
        recommendations.push("review_sessions".to_owned());
    }

    (score.min(100), recommendations)
}

/// Returns the unified workspace overview for the signed-in user (including platform
/// metrics strictly for non-impersonated administrators).
#[utoipa::path(
    get,
    path = "/api/v1/workspace/summary",
    tag = "Workspace",
    security(("cookie_auth" = [])),
    responses(
        (status = 200, description = "Unified account and platform workspace summary", body = WorkspaceSummaryResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn get_workspace_summary(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
    headers: HeaderMap,
) -> Result<Json<WorkspaceSummaryResponse>, ApiProblem> {
    let runtime = state.runtime_config.load();
    let now = state.clock.now();
    let locale =
        crate::geoip::extract_accept_language_tag(&headers).or(auth.user.locale.as_deref());
    let include_platform =
        auth.user.role == UserRole::Admin && auth.session.impersonated_by.is_none();
    let email_caps = resolve_email_capabilities(&state).await;

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let identities = tx
        .list_identities_for_user(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let credentials = tx
        .list_credentials_for_user(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let sessions = tx
        .list_active_sessions_for_user(auth.user.id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let mfa_settings = tx
        .get_mfa_settings(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let activity_page = tx
        .list_user_activity_logs(auth.user.id, ALL_USER_ACTIVITY_EVENTS, 5, 0)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let email_verified = auth.user.email.is_some() && auth.user.email_verified_at.is_some();
    let has_password = credentials
        .iter()
        .any(|c| c.kind == CREDENTIAL_KIND_PASSWORD);
    let has_totp_cred = credentials.iter().any(|c| c.kind == CREDENTIAL_KIND_TOTP);
    let mfa_enabled = mfa_settings.as_ref().is_some_and(|s| {
        (s.totp_enabled && has_totp_cred) || s.email_otp_enabled || s.webauthn_enabled
    });
    let passkeys_count = credentials
        .iter()
        .filter(|c| c.kind == CREDENTIAL_KIND_PASSKEY)
        .count() as u64;
    let active_sessions_count = sessions
        .iter()
        .filter(|s| s.revoked_at.is_none() && s.expires_at > now)
        .count() as u64;
    let connected_identities_count = identities.len() as u64;

    let (security_score, recommendations) = compute_security_posture(
        email_verified,
        has_password,
        mfa_enabled,
        passkeys_count,
        active_sessions_count,
        connected_identities_count,
        runtime.webauthn.enabled,
        email_caps.verification_enabled,
    );

    let recent_activity = activity_page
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
        .collect();

    let platform = if include_platform {
        let users_page = tx
            .list_users(&UserListFilter {
                limit: 1,
                offset: 0,
                ..Default::default()
            })
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let clients = tx
            .list_oauth_clients()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let bots = tx
            .list_telegram_bots()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let webhooks = tx
            .list_webhook_endpoints()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let invites_page = tx
            .list_invites(&InviteListFilter {
                status: Some(InviteStatus::Active),
                now,
                limit: 1,
                offset: 0,
            })
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let audit_page = tx
            .list_audit_logs(&AuditLogFilter {
                limit: 8,
                offset: 0,
                ..Default::default()
            })
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        let effective_policy =
            resolve_effective_registration_policy_in_tx(&state, tx.as_mut()).await?;

        let registration_mode = effective_policy.registration_mode.as_str().to_owned();
        let step_up_enabled = effective_policy.sensitive_action_max_age_secs > 0;

        Some(PlatformWorkspaceSummaryDto {
            users_total: users_page.total,
            clients_total: clients.len() as u64,
            telegram_bots_total: bots.len() as u64,
            webhooks_total: webhooks.len() as u64,
            active_invites_total: invites_page.total,
            audit_events_total: audit_page.total,
            registration_mode,
            impersonation_mode: runtime.impersonation.mode.as_str().to_owned(),
            step_up_enabled,
            recent_audit: audit_page
                .items
                .iter()
                .map(AuditLogEntryDto::from)
                .collect(),
        })
    } else {
        None
    };

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(WorkspaceSummaryResponse {
        environment: resolve_deployment_environment(&runtime.oidc.issuer).to_owned(),
        account: AccountWorkspaceSummaryDto {
            email_verified,
            has_password,
            mfa_enabled,
            passkeys_count,
            active_sessions_count,
            connected_identities_count,
            security_score,
            recommendations,
            recent_activity,
        },
        platform,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routes::v1::ui_config::classify_environment_from_issuer;

    #[test]
    fn posture_reaches_100_when_fully_hardened() {
        let (score, recs) = compute_security_posture(true, true, true, 1, 2, 1, true, true);
        assert_eq!(score, 100);
        assert!(recs.is_empty());
    }

    #[test]
    fn posture_flags_missing_email_mfa_and_passkey() {
        let (score, recs) = compute_security_posture(false, true, false, 0, 7, 0, true, true);
        assert!(score < 50);
        assert!(recs.contains(&"verify_email".to_owned()));
        assert!(recs.contains(&"enable_mfa".to_owned()));
        assert!(recs.contains(&"add_passkey".to_owned()));
        assert!(recs.contains(&"add_backup_method".to_owned()));
        assert!(recs.contains(&"review_sessions".to_owned()));
    }

    #[test]
    fn posture_omits_verify_email_when_email_verification_disabled() {
        let (_score, recs) = compute_security_posture(false, true, true, 1, 1, 1, true, false);
        assert!(!recs.contains(&"verify_email".to_owned()));
    }

    #[test]
    fn environment_resolution_classifies_standard_issuers_and_overrides() {
        assert_eq!(
            classify_environment_from_issuer("http://localhost:8080", None),
            "development"
        );
        assert_eq!(
            classify_environment_from_issuer("https://staging.example.com", None),
            "staging"
        );
        assert_eq!(
            classify_environment_from_issuer("https://id.example.com", None),
            "production"
        );
        // Explicit overrides take precedence over issuer hostname
        assert_eq!(
            classify_environment_from_issuer("http://localhost:8080", Some("prod")),
            "production"
        );
        assert_eq!(
            classify_environment_from_issuer("https://id.example.com", Some("STAGING")),
            "staging"
        );
        assert_eq!(
            classify_environment_from_issuer("https://id.example.com", Some("local")),
            "development"
        );
        // Invalid or blank overrides fall back to issuer classification
        assert_eq!(
            classify_environment_from_issuer("https://staging.example.com", Some("invalid")),
            "staging"
        );
        assert_eq!(
            classify_environment_from_issuer("http://localhost:8080", Some("   ")),
            "development"
        );
    }
}
