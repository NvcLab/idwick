use std::time::Duration;

use idwick_core::domain::{
    AuditLogEntry, CREDENTIAL_KIND_PASSKEY, CREDENTIAL_KIND_TOTP, User, UserCredential,
    UserMfaBackupCode, UserMfaSettings,
};
use idwick_core::ids::{AuditLogId, MfaBackupCodeId, UserId};
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::{
    BACKUP_CODE_COUNT, generate_backup_codes, generate_opaque_token, hash_backup_code, sha256_hex,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;

use crate::http::problem::ApiProblem;
use crate::routes::v1::dto::MfaStatusResponse;
use crate::routes::v1::email::resolve_effective_email;
use crate::state::AppState;

pub(super) const MFA_TOTP_ENROLL_PREFIX: &str = "mfa:totp:enroll:";
pub(super) const MFA_CHALLENGE_PREFIX: &str = "mfa:challenge:";
pub(super) const MFA_EMAIL_OTP_PREFIX: &str = "mfa:email_otp:";
pub(super) const MFA_WEBAUTHN_PREFIX: &str = "mfa:webauthn:";
pub(super) const MFA_TOTP_STEP_CACHE_PREFIX: &str = "mfa:totp:step:";

pub(super) const MFA_ENROLL_TTL_SECS: u64 = 600;
pub(crate) const MFA_CHALLENGE_TTL_SECS: u64 = 300;
pub(super) const MFA_EMAIL_OTP_TTL_SECS: u64 = 300;
pub(super) const MFA_MAX_ATTEMPTS: u32 = 5;
pub(super) const MFA_VERIFY_RL_MAX: u64 = 20;
pub(super) const MFA_VERIFY_RL_WINDOW_SECS: u64 = 300;
pub(super) const MFA_EMAIL_SEND_RL_MAX: u64 = 5;
pub(super) const MFA_EMAIL_SEND_RL_WINDOW_SECS: u64 = 300;

#[derive(Serialize, Deserialize)]
pub(super) struct PendingTotpEnrollment {
    pub(super) user_id: UserId,
    pub(super) encrypted_secret: Vec<u8>,
    pub(super) attempts: u32,
    pub(super) expires_at_unix: i64,
}

#[derive(Serialize, Deserialize)]
pub(super) struct StoredMfaChallenge {
    pub(super) user_id: UserId,
    pub(super) methods: Vec<String>,
    pub(super) primary_amr: String,
    pub(super) return_to: Option<String>,
    pub(super) attempts: u32,
    pub(super) expires_at_unix: i64,
}

#[derive(Serialize, Deserialize)]
pub(super) struct StoredMfaEmailOtp {
    pub(super) code_hash: String,
    pub(super) expires_at_unix: i64,
}

#[cfg(feature = "provider-webauthn")]
#[derive(Serialize, Deserialize)]
pub(super) struct StoredMfaWebAuthn {
    pub(super) state: idwick_providers::WebAuthnPasskeyAuthentication,
    pub(super) expires_at_unix: i64,
}

/// Sign-in flow context used to evaluate per-user MFA policy toggles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MfaTriggerContext {
    Standard,
    MagicLink,
    Passkey,
}

/// Pending MFA challenge returned by [`maybe_start_mfa_challenge`] when a user has 2FA enabled.
#[derive(Debug, Clone)]
pub(crate) struct PendingMfaChallenge {
    pub mfa_challenge: String,
    pub mfa_methods: Vec<String>,
    pub expires_in_secs: u64,
}

pub(super) async fn build_mfa_status(
    state: &AppState,
    user: &User,
    settings: Option<&UserMfaSettings>,
    credentials: &[UserCredential],
    backup_codes_remaining: u64,
) -> Result<MfaStatusResponse, ApiProblem> {
    let runtime = state.runtime_config.load();
    let effective_email = resolve_effective_email(state).await?;

    let has_totp_cred = credentials.iter().any(|c| c.kind == CREDENTIAL_KIND_TOTP);
    let passkey_count = u64::try_from(
        credentials
            .iter()
            .filter(|c| c.kind == CREDENTIAL_KIND_PASSKEY)
            .count(),
    )
    .unwrap_or(0);
    let has_verified_email = user.email.is_some() && user.email_verified_at.is_some();

    let totp_enabled = settings.is_some_and(|s| s.totp_enabled) && has_totp_cred;
    let email_otp_enabled = settings.is_some_and(|s| s.email_otp_enabled);
    let webauthn_enabled = settings.is_some_and(|s| s.webauthn_enabled);
    let require_mfa_on_magic_link = settings.is_none_or(|s| s.require_mfa_on_magic_link);
    let require_mfa_after_passkey = settings.is_some_and(|s| s.require_mfa_after_passkey);

    let can_enable_email_otp =
        has_verified_email && effective_email.capabilities.verification_enabled;
    let can_enable_webauthn = runtime.webauthn.enabled && passkey_count > 0;

    Ok(MfaStatusResponse {
        enabled: totp_enabled || email_otp_enabled || webauthn_enabled,
        totp_enabled,
        email_otp_enabled,
        webauthn_enabled,
        require_mfa_on_magic_link,
        require_mfa_after_passkey,
        backup_codes_remaining,
        can_enable_email_otp,
        can_enable_webauthn,
        passkey_count,
        has_verified_email,
    })
}

pub(super) fn build_backup_code_records(
    user_id: UserId,
    now: OffsetDateTime,
) -> Result<(Vec<String>, Vec<UserMfaBackupCode>), ApiProblem> {
    let raw_codes = generate_backup_codes(BACKUP_CODE_COUNT)
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let mut plaintext = Vec::with_capacity(raw_codes.len());
    let mut records = Vec::with_capacity(raw_codes.len());
    for (idx, secret) in raw_codes.into_iter().enumerate() {
        let code_str = secret.expose_secret().to_owned();
        let hash = hash_backup_code(&code_str);
        plaintext.push(code_str);
        let ts = now + time::Duration::nanoseconds(i64::try_from(idx).unwrap_or(0));
        records.push(UserMfaBackupCode {
            id: MfaBackupCodeId::new_at(ts),
            user_id,
            code_hash: SecretString::from(hash),
            used_at: None,
            created_at: now,
        });
    }
    Ok((plaintext, records))
}

pub(crate) async fn effective_last_totp_step(
    state: &AppState,
    user_id: UserId,
    db_last_step: Option<i64>,
) -> Option<i64> {
    let cache_key = format!("{MFA_TOTP_STEP_CACHE_PREFIX}{user_id}");
    let cached = state
        .cache
        .get(&cache_key)
        .await
        .ok()
        .flatten()
        .and_then(|s| s.parse::<i64>().ok());
    match (db_last_step, cached) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

pub(crate) async fn record_last_totp_step_in_cache(state: &AppState, user_id: UserId, step: i64) {
    let cache_key = format!("{MFA_TOTP_STEP_CACHE_PREFIX}{user_id}");
    let _ = state
        .cache
        .set_ex(&cache_key, &step.to_string(), Duration::from_secs(120))
        .await;
}

/// Atomically claims `(user_id, step)` via `SET NX EX` (120s) to prevent concurrent TOCTOU
/// replay of the same TOTP 6-digit code across parallel requests.
pub(crate) async fn claim_totp_step(
    state: &AppState,
    user_id: UserId,
    step: i64,
) -> Result<bool, ApiProblem> {
    let claim_key = format!("{MFA_TOTP_STEP_CACHE_PREFIX}{user_id}:claim:{step}");
    state
        .cache
        .set_nx_ex(&claim_key, "1", Duration::from_secs(120))
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))
}

/// Checks whether `user` has any active 2FA factor; if so, creates a single-use `mfa_challenge`
/// in `CacheStore`, records an audit log, and returns `Ok(Some(PendingMfaChallenge))`.
///
/// Returns `Ok(None)` when the user does not have any active 2FA method configured.
pub(crate) async fn maybe_start_mfa_challenge(
    state: &AppState,
    user: &User,
    primary_amr: &str,
    trigger: MfaTriggerContext,
    return_to: Option<String>,
    ip_address: Option<String>,
    user_agent: Option<String>,
) -> Result<Option<PendingMfaChallenge>, ApiProblem> {
    let now = state.clock.now();
    let runtime = state.runtime_config.load();
    let effective_email = resolve_effective_email(state).await?;

    let (settings, credentials, unused_backup_codes) = {
        let mut tx = state
            .storage
            .begin()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let settings = tx
            .get_mfa_settings(user.id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let credentials = tx
            .list_credentials_for_user(user.id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let unused = tx
            .count_unused_backup_codes(user.id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        tx.commit()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        (settings, credentials, unused)
    };

    let Some(settings) = settings else {
        return Ok(None);
    };

    match trigger {
        MfaTriggerContext::MagicLink if !settings.require_mfa_on_magic_link => return Ok(None),
        MfaTriggerContext::Passkey if !settings.require_mfa_after_passkey => return Ok(None),
        _ => {}
    }

    // Order strongest-first: Passkey -> TOTP -> Email Code (-> Backup Code).
    let mut methods = Vec::new();
    if trigger != MfaTriggerContext::Passkey
        && settings.webauthn_enabled
        && runtime.webauthn.enabled
        && credentials
            .iter()
            .any(|c| c.kind == CREDENTIAL_KIND_PASSKEY)
    {
        methods.push("webauthn".to_owned());
    }
    if settings.totp_enabled && credentials.iter().any(|c| c.kind == CREDENTIAL_KIND_TOTP) {
        methods.push("totp".to_owned());
    }
    if settings.email_otp_enabled
        && user.email.is_some()
        && user.email_verified_at.is_some()
        && effective_email.capabilities.verification_enabled
    {
        methods.push("email_otp".to_owned());
    }

    if methods.is_empty() {
        return Ok(None);
    }

    if unused_backup_codes > 0 {
        methods.push("backup_code".to_owned());
    }

    let raw_challenge =
        generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
    let challenge_hash = sha256_hex(raw_challenge.expose_secret());
    let cache_key = format!("{MFA_CHALLENGE_PREFIX}{challenge_hash}");
    let expires_at_unix = now
        .unix_timestamp()
        .saturating_add(i64::try_from(MFA_CHALLENGE_TTL_SECS).unwrap_or(300));

    let stored = StoredMfaChallenge {
        user_id: user.id,
        methods: methods.clone(),
        primary_amr: primary_amr.to_owned(),
        return_to,
        attempts: 0,
        expires_at_unix,
    };
    let serialized = serde_json::to_string(&stored)
        .map_err(|_| ApiProblem::internal("failed to serialize MFA challenge"))?;
    state
        .cache
        .set_ex(
            &cache_key,
            &serialized,
            Duration::from_secs(MFA_CHALLENGE_TTL_SECS),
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
        user_id: Some(user.id),
        event_type: "mfa.challenge.issued".to_owned(),
        ip_address,
        user_agent,
        metadata: json!({
            "primary_amr": primary_amr,
            "methods": methods,
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Some(PendingMfaChallenge {
        mfa_challenge: raw_challenge.expose_secret().to_owned(),
        mfa_methods: methods,
        expires_in_secs: MFA_CHALLENGE_TTL_SECS,
    }))
}
