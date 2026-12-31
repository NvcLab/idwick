//! RBAC-protected Admin API for runtime governance settings (`/api/v1/admin/settings/governance`)
//! with PostgreSQL singleton override and `DELETE` reset back to YAML/env defaults.

use std::str::FromStr;

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::HeaderMap;
use idwick_core::domain::{
    AccountDeletionMode, AuditLogEntry, DcrMode, RegistrationMode, StoredGovernanceSettings,
    normalize_allowed_email_domains, normalize_and_validate_pat_custom_scopes,
    validate_dcr_idle_ttl_days, validate_dcr_max_active_clients, validate_dcr_rate_limit_per_hour,
    validate_pat_max_active_per_user, validate_pat_max_ttl_days,
    validate_privacy_deletion_grace_period_days, validate_security_alerts_cooldown_secs,
    validate_security_alerts_revoke_link_ttl_secs, validate_sensitive_action_max_age_secs,
};
use idwick_core::ids::AuditLogId;
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use utoipa::ToSchema;

use crate::http::extract_ip_and_ua;
use crate::http::problem::ApiProblem;
use crate::http::registration::{
    EffectiveRegistrationPolicy, resolve_effective_registration_policy,
};
use crate::http::session::{AdminSession, reject_if_impersonated, verify_csrf};
use crate::routes::oidc::OptionalPeerIp;
use crate::state::AppState;

/// Effective governance settings returned by `GET`/`PUT`/`DELETE /api/v1/admin/settings/governance`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminGovernanceSettingsResponse {
    /// Active source: `"database"` when an admin runtime override exists, or `"config"` when
    /// YAML/env defaults are active.
    pub source: String,
    /// Active registration mode: `"open" | "invite_only" | "closed"`.
    pub registration_mode: String,
    /// Normalized lowercase exact email domains permitted for open registration (empty = unrestricted).
    pub allowed_email_domains: Vec<String>,
    /// Whether existing users outside `allowed_email_domains` may still sign in.
    pub allow_existing_users_outside_domains: bool,
    /// Maximum elapsed seconds since active authentication for sensitive `/profile` actions (`0` disables).
    pub sensitive_action_max_age_secs: u64,
    /// Whether new-device / new-IP login security alerts are globally enabled.
    pub security_alerts_enabled: bool,
    /// Lifetime (in seconds) of single-use one-click session revoke links (`300..=604800`).
    pub security_alerts_revoke_link_ttl_secs: u64,
    /// Per-user cooldown (in seconds) between consecutive new-login alerts (`0..=86400`).
    pub security_alerts_cooldown_secs: u64,
    /// Whether GDPR personal data export (`GET /api/v1/profile/export`) is enabled.
    pub privacy_data_export_enabled: bool,
    /// Self-service account deletion mode: `"disabled" | "grace_period" | "immediate"`.
    pub privacy_account_deletion_mode: String,
    /// Grace period in days before scheduled account deletion executes (`1..=90`).
    pub privacy_deletion_grace_period_days: u32,
    /// Whether user Personal Access Tokens (PATs) are globally enabled.
    pub pat_enabled: bool,
    /// Maximum number of active PATs per user (`1..=500`).
    pub pat_max_active_per_user: u32,
    /// Maximum lifetime in days for expiring PATs (`1..=3650`).
    pub pat_max_ttl_days: u32,
    /// Whether users may create non-expiring PATs (default `false`).
    pub pat_allow_non_expiring: bool,
    /// Admin-configured custom API scopes beyond built-in scopes (`^[a-z0-9:._-]{1,64}$`).
    pub pat_custom_scopes: Vec<String>,
    /// Guarded MCP Dynamic Client Registration mode: `"disabled" | "initial_access_token" | "open"`.
    pub mcp_dcr_mode: String,
    /// Global cap on active dynamically registered OAuth clients (`1..=10000`).
    pub mcp_dcr_max_active_clients: u32,
    /// Idle TTL in days before dynamically registered OAuth clients expire (`1..=365`).
    pub mcp_dcr_idle_ttl_days: u32,
    /// Per-IP hourly rate limit for `POST /oauth/register` (`1..=1000`).
    pub mcp_dcr_rate_limit_per_hour: u32,
    /// Whether `GET /.well-known/oauth-protected-resource` (RFC 9728) is enabled.
    pub mcp_protected_resource_metadata_enabled: bool,
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub updated_at: Option<OffsetDateTime>,
}

impl From<EffectiveRegistrationPolicy> for AdminGovernanceSettingsResponse {
    fn from(policy: EffectiveRegistrationPolicy) -> Self {
        Self {
            source: policy.source.to_owned(),
            registration_mode: policy.registration_mode.as_str().to_owned(),
            allowed_email_domains: policy.allowed_email_domains,
            allow_existing_users_outside_domains: policy.allow_existing_users_outside_domains,
            sensitive_action_max_age_secs: policy.sensitive_action_max_age_secs,
            security_alerts_enabled: policy.security_alerts_enabled,
            security_alerts_revoke_link_ttl_secs: policy.security_alerts_revoke_link_ttl_secs,
            security_alerts_cooldown_secs: policy.security_alerts_cooldown_secs,
            privacy_data_export_enabled: policy.privacy_data_export_enabled,
            privacy_account_deletion_mode: policy.privacy_account_deletion_mode.as_str().to_owned(),
            privacy_deletion_grace_period_days: policy.privacy_deletion_grace_period_days,
            pat_enabled: policy.pat_enabled,
            pat_max_active_per_user: policy.pat_max_active_per_user,
            pat_max_ttl_days: policy.pat_max_ttl_days,
            pat_allow_non_expiring: policy.pat_allow_non_expiring,
            pat_custom_scopes: policy.pat_custom_scopes,
            mcp_dcr_mode: policy.mcp_dcr_mode.as_str().to_owned(),
            mcp_dcr_max_active_clients: policy.mcp_dcr_max_active_clients,
            mcp_dcr_idle_ttl_days: policy.mcp_dcr_idle_ttl_days,
            mcp_dcr_rate_limit_per_hour: policy.mcp_dcr_rate_limit_per_hour,
            mcp_protected_resource_metadata_enabled: policy.mcp_protected_resource_metadata_enabled,
            updated_at: policy.updated_at,
        }
    }
}

/// Request body for `PUT /api/v1/admin/settings/governance`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UpsertAdminGovernanceSettingsRequest {
    /// Registration mode: `"open" | "invite_only" | "closed"`.
    pub registration_mode: String,
    /// Exact email domains permitted for open registration (empty = unrestricted).
    #[serde(default)]
    pub allowed_email_domains: Vec<String>,
    /// Whether existing users outside `allowed_email_domains` may still sign in (default `true`).
    #[serde(default = "default_true")]
    pub allow_existing_users_outside_domains: bool,
    /// Optional override for built-in `/profile` sensitive-action re-auth max age in seconds (`0` disables, max `86400`).
    /// When omitted, preserves the current effective value.
    #[serde(default)]
    pub sensitive_action_max_age_secs: Option<u64>,
    /// Optional override enabling or disabling new-device/new-IP login security alerts globally.
    /// When omitted, preserves the current effective value.
    #[serde(default)]
    pub security_alerts_enabled: Option<bool>,
    /// Optional override for single-use revoke link TTL in seconds (`300..=604800`).
    /// When omitted, preserves the current effective value.
    #[serde(default)]
    pub security_alerts_revoke_link_ttl_secs: Option<u64>,
    /// Optional override for per-user alert cooldown in seconds (`0..=86400`).
    /// When omitted, preserves the current effective value.
    #[serde(default)]
    pub security_alerts_cooldown_secs: Option<u64>,
    /// Optional override enabling or disabling GDPR personal data export.
    /// When omitted, preserves the current effective value.
    #[serde(default)]
    pub privacy_data_export_enabled: Option<bool>,
    /// Optional override for self-service account deletion mode: `"disabled" | "grace_period" | "immediate"`.
    /// When omitted, preserves the current effective value.
    #[serde(default)]
    pub privacy_account_deletion_mode: Option<String>,
    /// Optional override for account deletion grace period in days (`1..=90`).
    /// When omitted, preserves the current effective value.
    #[serde(default)]
    pub privacy_deletion_grace_period_days: Option<u32>,
    /// Optional override enabling or disabling Personal Access Tokens globally.
    #[serde(default)]
    pub pat_enabled: Option<bool>,
    /// Optional override for maximum active PATs per user (`1..=500`).
    #[serde(default)]
    pub pat_max_active_per_user: Option<u32>,
    /// Optional override for maximum PAT TTL in days (`1..=3650`).
    #[serde(default)]
    pub pat_max_ttl_days: Option<u32>,
    /// Optional override allowing or disallowing non-expiring PATs.
    #[serde(default)]
    pub pat_allow_non_expiring: Option<bool>,
    /// Optional override for admin-configured custom PAT scopes (`^[a-z0-9:._-]{1,64}$`).
    #[serde(default)]
    pub pat_custom_scopes: Option<Vec<String>>,
    /// Optional override for guarded MCP DCR mode: `"disabled" | "initial_access_token" | "open"`.
    #[serde(default)]
    pub mcp_dcr_mode: Option<String>,
    /// Optional override for global active DCR client cap (`1..=10000`).
    #[serde(default)]
    pub mcp_dcr_max_active_clients: Option<u32>,
    /// Optional override for idle TTL in days for DCR clients (`1..=365`).
    #[serde(default)]
    pub mcp_dcr_idle_ttl_days: Option<u32>,
    /// Optional override for per-IP hourly DCR rate limit (`1..=1000`).
    #[serde(default)]
    pub mcp_dcr_rate_limit_per_hour: Option<u32>,
    /// Optional override enabling or disabling RFC 9728 Protected Resource Metadata.
    #[serde(default)]
    pub mcp_protected_resource_metadata_enabled: Option<bool>,
}

const fn default_true() -> bool {
    true
}

/// Returns the effective runtime governance settings (DB override if set, else YAML/env defaults).
#[utoipa::path(
    get,
    path = "/api/v1/admin/settings/governance",
    tag = "Admin",
    security(("cookie_auth" = [])),
    responses(
        (status = 200, description = "Effective governance settings", body = AdminGovernanceSettingsResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges required", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn get_admin_governance_settings(
    State(state): State<AppState>,
    _admin: AdminSession,
) -> Result<Json<AdminGovernanceSettingsResponse>, ApiProblem> {
    let policy = resolve_effective_registration_policy(&state).await?;
    Ok(Json(AdminGovernanceSettingsResponse::from(policy)))
}

/// Creates or updates the database-backed governance settings override. Takes effect immediately
/// without server restart.
#[utoipa::path(
    put,
    path = "/api/v1/admin/settings/governance",
    tag = "Admin",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = UpsertAdminGovernanceSettingsRequest,
    responses(
        (status = 200, description = "Governance settings saved", body = AdminGovernanceSettingsResponse),
        (status = 400, description = "Invalid governance settings", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges, non-impersonated session, and valid CSRF token required", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn upsert_admin_governance_settings(
    State(state): State<AppState>,
    admin: AdminSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    payload: Result<Json<UpsertAdminGovernanceSettingsRequest>, JsonRejection>,
) -> Result<Json<AdminGovernanceSettingsResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    reject_if_impersonated(&admin.session)?;

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;

    let registration_mode = RegistrationMode::from_str(&req.registration_mode)
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let allowed_email_domains = normalize_allowed_email_domains(&req.allowed_email_domains)
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let current_policy =
        crate::http::registration::resolve_effective_registration_policy_in_tx(&state, tx.as_mut())
            .await?;

    let sensitive_action_max_age_secs = match req.sensitive_action_max_age_secs {
        Some(secs) => validate_sensitive_action_max_age_secs(secs)
            .map_err(|err| ApiProblem::from_core_error(&err))?,
        None => current_policy.sensitive_action_max_age_secs,
    };
    let security_alerts_enabled = req
        .security_alerts_enabled
        .unwrap_or(current_policy.security_alerts_enabled);
    let security_alerts_revoke_link_ttl_secs = match req.security_alerts_revoke_link_ttl_secs {
        Some(secs) => validate_security_alerts_revoke_link_ttl_secs(secs)
            .map_err(|err| ApiProblem::from_core_error(&err))?,
        None => current_policy.security_alerts_revoke_link_ttl_secs,
    };
    let security_alerts_cooldown_secs = match req.security_alerts_cooldown_secs {
        Some(secs) => validate_security_alerts_cooldown_secs(secs)
            .map_err(|err| ApiProblem::from_core_error(&err))?,
        None => current_policy.security_alerts_cooldown_secs,
    };
    let privacy_data_export_enabled = req
        .privacy_data_export_enabled
        .unwrap_or(current_policy.privacy_data_export_enabled);
    let privacy_account_deletion_mode = match req.privacy_account_deletion_mode.as_deref() {
        Some(raw) => {
            AccountDeletionMode::from_str(raw).map_err(|err| ApiProblem::from_core_error(&err))?
        }
        None => current_policy.privacy_account_deletion_mode,
    };
    let privacy_deletion_grace_period_days = match req.privacy_deletion_grace_period_days {
        Some(days) => validate_privacy_deletion_grace_period_days(days)
            .map_err(|err| ApiProblem::from_core_error(&err))?,
        None => current_policy.privacy_deletion_grace_period_days,
    };
    let pat_enabled = req.pat_enabled.unwrap_or(current_policy.pat_enabled);
    let pat_max_active_per_user = match req.pat_max_active_per_user {
        Some(limit) => validate_pat_max_active_per_user(limit)
            .map_err(|err| ApiProblem::from_core_error(&err))?,
        None => current_policy.pat_max_active_per_user,
    };
    let pat_max_ttl_days = match req.pat_max_ttl_days {
        Some(days) => {
            validate_pat_max_ttl_days(days).map_err(|err| ApiProblem::from_core_error(&err))?
        }
        None => current_policy.pat_max_ttl_days,
    };
    let pat_allow_non_expiring = req
        .pat_allow_non_expiring
        .unwrap_or(current_policy.pat_allow_non_expiring);
    let pat_custom_scopes = match req.pat_custom_scopes.as_deref() {
        Some(scopes) => normalize_and_validate_pat_custom_scopes(scopes)
            .map_err(|err| ApiProblem::from_core_error(&err))?,
        None => current_policy.pat_custom_scopes,
    };
    let mcp_dcr_mode = match req.mcp_dcr_mode.as_deref() {
        Some(raw) => DcrMode::from_str(raw).map_err(|err| ApiProblem::from_core_error(&err))?,
        None => current_policy.mcp_dcr_mode,
    };
    let mcp_dcr_max_active_clients = match req.mcp_dcr_max_active_clients {
        Some(limit) => validate_dcr_max_active_clients(limit)
            .map_err(|err| ApiProblem::from_core_error(&err))?,
        None => current_policy.mcp_dcr_max_active_clients,
    };
    let mcp_dcr_idle_ttl_days = match req.mcp_dcr_idle_ttl_days {
        Some(days) => {
            validate_dcr_idle_ttl_days(days).map_err(|err| ApiProblem::from_core_error(&err))?
        }
        None => current_policy.mcp_dcr_idle_ttl_days,
    };
    let mcp_dcr_rate_limit_per_hour = match req.mcp_dcr_rate_limit_per_hour {
        Some(limit) => validate_dcr_rate_limit_per_hour(limit)
            .map_err(|err| ApiProblem::from_core_error(&err))?,
        None => current_policy.mcp_dcr_rate_limit_per_hour,
    };
    let mcp_protected_resource_metadata_enabled = req
        .mcp_protected_resource_metadata_enabled
        .unwrap_or(current_policy.mcp_protected_resource_metadata_enabled);

    let stored = StoredGovernanceSettings {
        registration_mode,
        allowed_email_domains,
        allow_existing_users_outside_domains: req.allow_existing_users_outside_domains,
        sensitive_action_max_age_secs,
        security_alerts_enabled,
        security_alerts_revoke_link_ttl_secs,
        security_alerts_cooldown_secs,
        privacy_data_export_enabled,
        privacy_account_deletion_mode,
        privacy_deletion_grace_period_days,
        pat_enabled,
        pat_max_active_per_user,
        pat_max_ttl_days,
        pat_allow_non_expiring,
        pat_custom_scopes,
        mcp_dcr_mode,
        mcp_dcr_max_active_clients,
        mcp_dcr_idle_ttl_days,
        mcp_dcr_rate_limit_per_hour,
        mcp_protected_resource_metadata_enabled,
        updated_at: now,
    };

    let saved = tx
        .upsert_governance_settings(&stored)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "governance.settings_updated".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "registration_mode": saved.registration_mode.as_str(),
            "allowed_email_domains_count": saved.allowed_email_domains.len(),
            "allow_existing_users_outside_domains": saved.allow_existing_users_outside_domains,
            "sensitive_action_max_age_secs": saved.sensitive_action_max_age_secs,
            "security_alerts_enabled": saved.security_alerts_enabled,
            "security_alerts_revoke_link_ttl_secs": saved.security_alerts_revoke_link_ttl_secs,
            "security_alerts_cooldown_secs": saved.security_alerts_cooldown_secs,
            "privacy_data_export_enabled": saved.privacy_data_export_enabled,
            "privacy_account_deletion_mode": saved.privacy_account_deletion_mode.as_str(),
            "privacy_deletion_grace_period_days": saved.privacy_deletion_grace_period_days,
            "pat_enabled": saved.pat_enabled,
            "pat_max_active_per_user": saved.pat_max_active_per_user,
            "pat_max_ttl_days": saved.pat_max_ttl_days,
            "pat_allow_non_expiring": saved.pat_allow_non_expiring,
            "pat_custom_scopes_count": saved.pat_custom_scopes.len(),
            "mcp_dcr_mode": saved.mcp_dcr_mode.as_str(),
            "mcp_dcr_max_active_clients": saved.mcp_dcr_max_active_clients,
            "mcp_dcr_idle_ttl_days": saved.mcp_dcr_idle_ttl_days,
            "mcp_dcr_rate_limit_per_hour": saved.mcp_dcr_rate_limit_per_hour,
            "mcp_protected_resource_metadata_enabled": saved.mcp_protected_resource_metadata_enabled,
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(AdminGovernanceSettingsResponse {
        source: "database".to_owned(),
        registration_mode: saved.registration_mode.as_str().to_owned(),
        allowed_email_domains: saved.allowed_email_domains,
        allow_existing_users_outside_domains: saved.allow_existing_users_outside_domains,
        sensitive_action_max_age_secs: saved.sensitive_action_max_age_secs,
        security_alerts_enabled: saved.security_alerts_enabled,
        security_alerts_revoke_link_ttl_secs: saved.security_alerts_revoke_link_ttl_secs,
        security_alerts_cooldown_secs: saved.security_alerts_cooldown_secs,
        privacy_data_export_enabled: saved.privacy_data_export_enabled,
        privacy_account_deletion_mode: saved.privacy_account_deletion_mode.as_str().to_owned(),
        privacy_deletion_grace_period_days: saved.privacy_deletion_grace_period_days,
        pat_enabled: saved.pat_enabled,
        pat_max_active_per_user: saved.pat_max_active_per_user,
        pat_max_ttl_days: saved.pat_max_ttl_days,
        pat_allow_non_expiring: saved.pat_allow_non_expiring,
        pat_custom_scopes: saved.pat_custom_scopes,
        mcp_dcr_mode: saved.mcp_dcr_mode.as_str().to_owned(),
        mcp_dcr_max_active_clients: saved.mcp_dcr_max_active_clients,
        mcp_dcr_idle_ttl_days: saved.mcp_dcr_idle_ttl_days,
        mcp_dcr_rate_limit_per_hour: saved.mcp_dcr_rate_limit_per_hour,
        mcp_protected_resource_metadata_enabled: saved.mcp_protected_resource_metadata_enabled,
        updated_at: Some(saved.updated_at),
    }))
}

/// Deletes the database governance settings override so YAML/env defaults take effect immediately.
#[utoipa::path(
    delete,
    path = "/api/v1/admin/settings/governance",
    tag = "Admin",
    security(("cookie_auth" = [], "csrf_token" = [])),
    responses(
        (status = 200, description = "Database override removed; YAML/env defaults restored", body = AdminGovernanceSettingsResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges, non-impersonated session, and valid CSRF token required", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn delete_admin_governance_settings(
    State(state): State<AppState>,
    admin: AdminSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
) -> Result<Json<AdminGovernanceSettingsResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    reject_if_impersonated(&admin.session)?;

    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let deleted = tx
        .delete_governance_settings()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "governance.settings_reset".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({ "had_override": deleted }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let effective = resolve_effective_registration_policy(&state).await?;
    Ok(Json(AdminGovernanceSettingsResponse::from(effective)))
}
