//! Unified registration governance policy resolution and atomic invite redemption guard.
//!
//! Enforces `registration_mode` (`open` | `invite_only` | `closed`), `allowed_email_domains`,
//! `allow_existing_users_outside_domains`, and single-use / bounded `registration_invites`
//! consistently across Password, Email Magic Link/OTP, OAuth/OIDC JIT, and Telegram auth flows.

use idwick_core::CoreError;
use idwick_core::domain::{
    AccountDeletionMode, AuditLogEntry, DcrMode, RegistrationInviteRedemption, RegistrationMode,
    is_email_domain_allowed, normalize_invite_code,
};
use idwick_core::ids::{AuditLogId, InviteId, InviteRedemptionId, UserId};
use idwick_core::ports::UnitOfWork;
use idwick_crypto::sha256_hex;
use serde_json::json;
use time::OffsetDateTime;

use crate::http::problem::ApiProblem;
use crate::state::AppState;

/// Effective registration governance policy resolved from PostgreSQL `governance_settings`
/// (when an admin override is present) or YAML/env defaults in `RuntimeConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveRegistrationPolicy {
    pub source: &'static str,
    pub registration_mode: RegistrationMode,
    pub allowed_email_domains: Vec<String>,
    pub allow_existing_users_outside_domains: bool,
    pub sensitive_action_max_age_secs: u64,
    pub security_alerts_enabled: bool,
    pub security_alerts_revoke_link_ttl_secs: u64,
    pub security_alerts_cooldown_secs: u64,
    pub privacy_data_export_enabled: bool,
    pub privacy_account_deletion_mode: AccountDeletionMode,
    pub privacy_deletion_grace_period_days: u32,
    pub pat_enabled: bool,
    pub pat_max_active_per_user: u32,
    pub pat_max_ttl_days: u32,
    pub pat_allow_non_expiring: bool,
    pub pat_custom_scopes: Vec<String>,
    pub mcp_dcr_mode: DcrMode,
    pub mcp_dcr_max_active_clients: u32,
    pub mcp_dcr_idle_ttl_days: u32,
    pub mcp_dcr_rate_limit_per_hour: u32,
    pub mcp_protected_resource_metadata_enabled: bool,
    pub updated_at: Option<OffsetDateTime>,
}

/// Resolves the effective registration policy inside an already-open `UnitOfWork` transaction.
pub async fn resolve_effective_registration_policy_in_tx(
    state: &AppState,
    tx: &mut dyn UnitOfWork,
) -> Result<EffectiveRegistrationPolicy, ApiProblem> {
    if let Some(db) = tx
        .get_governance_settings()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    {
        return Ok(EffectiveRegistrationPolicy {
            source: "database",
            registration_mode: db.registration_mode,
            allowed_email_domains: db.allowed_email_domains,
            allow_existing_users_outside_domains: db.allow_existing_users_outside_domains,
            sensitive_action_max_age_secs: db.sensitive_action_max_age_secs,
            security_alerts_enabled: db.security_alerts_enabled,
            security_alerts_revoke_link_ttl_secs: db.security_alerts_revoke_link_ttl_secs,
            security_alerts_cooldown_secs: db.security_alerts_cooldown_secs,
            privacy_data_export_enabled: db.privacy_data_export_enabled,
            privacy_account_deletion_mode: db.privacy_account_deletion_mode,
            privacy_deletion_grace_period_days: db.privacy_deletion_grace_period_days,
            pat_enabled: db.pat_enabled,
            pat_max_active_per_user: db.pat_max_active_per_user,
            pat_max_ttl_days: db.pat_max_ttl_days,
            pat_allow_non_expiring: db.pat_allow_non_expiring,
            pat_custom_scopes: db.pat_custom_scopes,
            mcp_dcr_mode: db.mcp_dcr_mode,
            mcp_dcr_max_active_clients: db.mcp_dcr_max_active_clients,
            mcp_dcr_idle_ttl_days: db.mcp_dcr_idle_ttl_days,
            mcp_dcr_rate_limit_per_hour: db.mcp_dcr_rate_limit_per_hour,
            mcp_protected_resource_metadata_enabled: db.mcp_protected_resource_metadata_enabled,
            updated_at: Some(db.updated_at),
        });
    }

    let runtime = state.runtime_config.load();
    Ok(EffectiveRegistrationPolicy {
        source: "config",
        registration_mode: runtime.registration.mode,
        allowed_email_domains: runtime.registration.allowed_email_domains.clone(),
        allow_existing_users_outside_domains: runtime
            .registration
            .allow_existing_users_outside_domains,
        sensitive_action_max_age_secs: runtime.security.sensitive_action_max_age_secs,
        security_alerts_enabled: runtime.security_alerts.enabled,
        security_alerts_revoke_link_ttl_secs: runtime.security_alerts.revoke_link_ttl_secs,
        security_alerts_cooldown_secs: runtime.security_alerts.cooldown_secs,
        privacy_data_export_enabled: runtime.privacy.data_export_enabled,
        privacy_account_deletion_mode: runtime.privacy.account_deletion_mode,
        privacy_deletion_grace_period_days: runtime.privacy.deletion_grace_period_days,
        pat_enabled: runtime.pat.enabled,
        pat_max_active_per_user: runtime.pat.max_active_per_user,
        pat_max_ttl_days: runtime.pat.max_ttl_days,
        pat_allow_non_expiring: runtime.pat.allow_non_expiring,
        pat_custom_scopes: runtime.pat.custom_scopes.clone(),
        mcp_dcr_mode: runtime.mcp.dcr_mode,
        mcp_dcr_max_active_clients: runtime.mcp.dcr_max_active_clients,
        mcp_dcr_idle_ttl_days: runtime.mcp.dcr_idle_ttl_days,
        mcp_dcr_rate_limit_per_hour: runtime.mcp.dcr_rate_limit_per_hour,
        mcp_protected_resource_metadata_enabled: runtime.mcp.protected_resource_metadata_enabled,
        updated_at: None,
    })
}

/// Resolves the effective registration policy using a short read-only transaction.
pub async fn resolve_effective_registration_policy(
    state: &AppState,
) -> Result<EffectiveRegistrationPolicy, ApiProblem> {
    let mut tx = state
        .storage
        .begin_read()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let policy = resolve_effective_registration_policy_in_tx(state, tx.as_mut()).await?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    Ok(policy)
}

/// Enforces `allow_existing_users_outside_domains` for an already-registered user signing in.
///
/// By default (`allow_existing_users_outside_domains = true`), existing users are ALWAYS allowed
/// to sign in regardless of `registration_mode` or `allowed_email_domains`.
pub async fn ensure_existing_user_allowed_in_tx(
    state: &AppState,
    tx: &mut dyn UnitOfWork,
    user_email: Option<&str>,
) -> Result<(), ApiProblem> {
    let policy = resolve_effective_registration_policy_in_tx(state, tx).await?;
    if policy.allow_existing_users_outside_domains || policy.allowed_email_domains.is_empty() {
        return Ok(());
    }
    if !is_email_domain_allowed(user_email, &policy.allowed_email_domains) {
        return Err(ApiProblem::forbidden(
            "registration_email_domain_not_allowed",
            "sign-in is restricted to approved email domains",
        ));
    }
    Ok(())
}

/// Normalizes and SHA-256 hashes an optional raw invite code for safe server-side cache storage.
///
/// Returns `Ok(None)` when absent or blank, `Err(400 invalid_invite_code)` when syntactically
/// malformed, or `Ok(Some(sha256_hex))` otherwise. Never returns or logs the raw invite code.
pub fn hash_optional_invite_code(raw: Option<&str>) -> Result<Option<String>, ApiProblem> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw.trim().is_empty() {
        return Ok(None);
    }
    let normalized = normalize_invite_code(raw).ok_or_else(|| {
        ApiProblem::bad_request(
            "invalid_invite_code",
            "invite code is invalid, expired, revoked, or already used",
        )
    })?;
    Ok(Some(sha256_hex(&normalized)))
}

/// Invite code reference passed into the unified new-user registration guard.
#[derive(Debug, Clone, Copy)]
pub enum InviteCodeInput<'a> {
    None,
    Raw(&'a str),
    Hash(&'a str),
}

/// Result of Phase 1 (`prepare_new_user_registration`) holding the locked invite reference to be
/// consumed in Phase 2 (`finalize_new_user_registration`) within the same SQL transaction.
#[derive(Debug, Clone)]
pub struct PreparedRegistration {
    pub invite_id: Option<InviteId>,
    pub invite_prefix: Option<String>,
}

/// Phase 1 of atomic new-user registration enforcement inside an active `UnitOfWork` transaction.
///
/// Acquires `SELECT ... FOR UPDATE` on any supplied invite so concurrent registrations against a
/// single-use invite serialize cleanly in PostgreSQL and only one succeeds.
pub async fn prepare_new_user_registration(
    state: &AppState,
    tx: &mut dyn UnitOfWork,
    email: Option<&str>,
    invite_input: InviteCodeInput<'_>,
    now: OffsetDateTime,
) -> Result<PreparedRegistration, ApiProblem> {
    let policy = resolve_effective_registration_policy_in_tx(state, tx).await?;

    // 1. Closed mode ALWAYS blocks new registrations (even with a valid invite code).
    if policy.registration_mode == RegistrationMode::Closed {
        return Err(ApiProblem::forbidden(
            "registration_closed",
            "new user registration is currently closed",
        ));
    }

    let invite_hash = match invite_input {
        InviteCodeInput::None => None,
        InviteCodeInput::Raw(raw) => hash_optional_invite_code(Some(raw))?,
        InviteCodeInput::Hash(hash) if hash.trim().is_empty() => None,
        InviteCodeInput::Hash(hash) => Some(hash.to_owned()),
    };

    // 2. When an invite code is supplied (in either InviteOnly or Open mode), validate it under
    //    `FOR UPDATE`. A valid invite explicitly bypasses `allowed_email_domains`.
    if let Some(code_hash) = invite_hash {
        let Some(invite) = tx
            .find_invite_by_code_hash_for_update(&code_hash)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?
        else {
            return Err(ApiProblem::bad_request(
                "invalid_invite_code",
                "invite code is invalid, expired, revoked, or already used",
            ));
        };

        if invite.revoked_at.is_some() || invite.expires_at.is_some_and(|exp| exp <= now) {
            return Err(ApiProblem::bad_request(
                "invalid_invite_code",
                "invite code is invalid, expired, revoked, or already used",
            ));
        }

        if invite.uses_count >= invite.max_uses {
            return Err(ApiProblem::conflict(
                "invalid_invite_code",
                "invite code has already reached its maximum number of uses",
            ));
        }

        if let Some(bound_email) = invite.bound_email.as_deref() {
            let matches_bound = email.is_some_and(|e| e.eq_ignore_ascii_case(bound_email));
            if !matches_bound {
                return Err(ApiProblem::forbidden(
                    "invite_email_mismatch",
                    "this invite code is bound to a different email address",
                ));
            }
        }

        return Ok(PreparedRegistration {
            invite_id: Some(invite.id),
            invite_prefix: Some(invite.code_prefix),
        });
    }

    // 3. No invite supplied in InviteOnly mode -> reject.
    if policy.registration_mode == RegistrationMode::InviteOnly {
        return Err(ApiProblem::forbidden(
            "invite_required",
            "a valid invite code is required to register",
        ));
    }

    // 4. Open mode without invite -> strictly enforce `allowed_email_domains` if configured.
    if !policy.allowed_email_domains.is_empty()
        && !is_email_domain_allowed(email, &policy.allowed_email_domains)
    {
        return Err(ApiProblem::forbidden(
            "registration_email_domain_not_allowed",
            "registration is restricted to approved email domains",
        ));
    }

    Ok(PreparedRegistration {
        invite_id: None,
        invite_prefix: None,
    })
}

/// Phase 2 of atomic new-user registration enforcement: increments `uses_count`, inserts a
/// `registration_invite_redemptions` row, and records an audit log entry inside the SAME
/// `UnitOfWork` transaction as `create_user`.
pub async fn finalize_new_user_registration(
    tx: &mut dyn UnitOfWork,
    prepared: &PreparedRegistration,
    user_id: UserId,
    ip_address: Option<String>,
    user_agent: Option<String>,
    now: OffsetDateTime,
) -> Result<(), ApiProblem> {
    let Some(invite_id) = prepared.invite_id else {
        return Ok(());
    };

    tx.increment_invite_uses(invite_id)
        .await
        .map_err(|err| match err {
            CoreError::Conflict(_) => ApiProblem::conflict(
                "invalid_invite_code",
                "invite code has already reached its maximum number of uses",
            ),
            other => ApiProblem::from_core_error(&other),
        })?;

    tx.record_invite_redemption(&RegistrationInviteRedemption {
        id: InviteRedemptionId::new_at(now),
        invite_id,
        user_id,
        redeemed_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(user_id),
        event_type: "invite.redeemed".to_owned(),
        ip_address,
        user_agent,
        metadata: json!({
            "invite_id": invite_id.as_uuid(),
            "code_prefix": prepared.invite_prefix,
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(())
}

/// Returns `true` when an `ApiProblem` code should redirect interactive browser OAuth callbacks
/// cleanly back to `/login?error=<code>`.
#[must_use]
pub fn is_registration_redirect_error(code: &str) -> bool {
    matches!(
        code,
        "registration_closed"
            | "invite_required"
            | "invalid_invite_code"
            | "registration_email_domain_not_allowed"
            | "invite_email_mismatch"
    )
}
