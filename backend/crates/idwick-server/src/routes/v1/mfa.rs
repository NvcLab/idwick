use std::net::IpAddr;
use std::time::Duration;

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::header::{ACCEPT_LANGUAGE, SET_COOKIE, USER_AGENT};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use idwick_core::domain::{
    AuditLogEntry, CREDENTIAL_KIND_PASSKEY, CREDENTIAL_KIND_PASSWORD, CREDENTIAL_KIND_TOTP,
    Session, User, UserCredential, UserMfaBackupCode, UserMfaSettings,
};
use idwick_core::ids::{AuditLogId, CredentialId, MfaBackupCodeId, SessionId, UserId};
use idwick_core::ports::EmailMessage;
use idwick_core::secrets::{ExposeSecret, SecretBox, SecretString};
use idwick_crypto::{
    BACKUP_CODE_COUNT, build_totp_otpauth_uri, constant_time_eq, decrypt_totp_secret,
    encrypt_totp_secret, generate_backup_codes, generate_numeric_otp, generate_opaque_token,
    generate_totp_secret, hash_backup_code, sha256_hex, verify_password, verify_totp_code_at,
};
use idwick_providers::{EmailLocale, render_mfa_email_otp};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;

use crate::http::client_ip::extract_client_ip;
use crate::http::problem::ApiProblem;
use crate::http::rate_limit::normalize_rate_limit_ip;
use crate::http::session::{
    AuthenticatedSession, build_csrf_cookie, build_session_cookie, verify_csrf,
};
use crate::routes::oidc::OptionalPeerIp;
use crate::routes::v1::dto::{
    MfaChallengeInfoRequest, MfaChallengeInfoResponse, MfaDisableTotpRequest, MfaEmailSendRequest,
    MfaEmailSendResponse, MfaRegenerateBackupCodesRequest, MfaRegenerateBackupCodesResponse,
    MfaStatusResponse, MfaTotpEnrollConfirmRequest, MfaTotpEnrollConfirmResponse,
    MfaTotpEnrollStartResponse, MfaVerifyRequest, MfaVerifyResponse, MfaWebAuthnStartRequest,
    MfaWebAuthnStartResponse, ProfileResponse, UpdateMfaPreferencesRequest,
    UpdateMfaPreferencesResponse,
};
use crate::routes::v1::email::resolve_effective_email;
use crate::state::AppState;

const MFA_TOTP_ENROLL_PREFIX: &str = "mfa:totp:enroll:";
const MFA_CHALLENGE_PREFIX: &str = "mfa:challenge:";
const MFA_EMAIL_OTP_PREFIX: &str = "mfa:email_otp:";
const MFA_WEBAUTHN_PREFIX: &str = "mfa:webauthn:";
const MFA_TOTP_STEP_CACHE_PREFIX: &str = "mfa:totp:step:";

const MFA_ENROLL_TTL_SECS: u64 = 600;
pub(crate) const MFA_CHALLENGE_TTL_SECS: u64 = 300;
const MFA_EMAIL_OTP_TTL_SECS: u64 = 300;
const MFA_MAX_ATTEMPTS: u32 = 5;
const MFA_VERIFY_RL_MAX: u64 = 20;
const MFA_VERIFY_RL_WINDOW_SECS: u64 = 300;
const MFA_EMAIL_SEND_RL_MAX: u64 = 5;
const MFA_EMAIL_SEND_RL_WINDOW_SECS: u64 = 300;

#[derive(Serialize, Deserialize)]
struct PendingTotpEnrollment {
    user_id: UserId,
    encrypted_secret: Vec<u8>,
    attempts: u32,
    expires_at_unix: i64,
}

#[derive(Serialize, Deserialize)]
struct StoredMfaChallenge {
    user_id: UserId,
    methods: Vec<String>,
    primary_amr: String,
    return_to: Option<String>,
    attempts: u32,
    expires_at_unix: i64,
}

#[derive(Serialize, Deserialize)]
struct StoredMfaEmailOtp {
    code_hash: String,
    expires_at_unix: i64,
}

#[cfg(feature = "provider-webauthn")]
#[derive(Serialize, Deserialize)]
struct StoredMfaWebAuthn {
    state: idwick_providers::WebAuthnPasskeyAuthentication,
    expires_at_unix: i64,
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

fn extract_ip_and_ua(
    state: &AppState,
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
) -> (IpAddr, Option<String>) {
    let runtime = state.runtime_config.load();
    let client_ip = extract_client_ip(
        peer_ip,
        headers,
        &runtime.trusted_proxies,
        &runtime.client_ip_header,
    );
    let user_agent = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    (client_ip, user_agent)
}

fn resolve_locale(explicit: Option<&str>, headers: &HeaderMap) -> EmailLocale {
    if let Some(hint) = explicit
        && !hint.trim().is_empty()
    {
        return EmailLocale::from_hint(Some(hint));
    }
    let accept_lang = headers
        .get(ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(str::trim);
    EmailLocale::from_hint(accept_lang)
}

async fn build_mfa_status(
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

fn build_backup_code_records(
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

async fn effective_last_totp_step(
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

async fn record_last_totp_step_in_cache(state: &AppState, user_id: UserId, step: i64) {
    let cache_key = format!("{MFA_TOTP_STEP_CACHE_PREFIX}{user_id}");
    let _ = state
        .cache
        .set_ex(&cache_key, &step.to_string(), Duration::from_secs(120))
        .await;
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

/// Returns the authenticated user's MFA (2FA) status and enabled second-factor methods.
#[utoipa::path(
    get,
    path = "/api/v1/profile/mfa",
    tag = "MFA",
    security(("cookie_auth" = [])),
    responses(
        (status = 200, description = "Current MFA status", body = MfaStatusResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn get_mfa_status(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
) -> Result<Json<MfaStatusResponse>, ApiProblem> {
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let settings = tx
        .get_mfa_settings(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let credentials = tx
        .list_credentials_for_user(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let unused = tx
        .count_unused_backup_codes(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let status =
        build_mfa_status(&state, &auth.user, settings.as_ref(), &credentials, unused).await?;
    Ok(Json(status))
}

/// Updates per-user 2FA toggles (`email_otp_enabled`, `webauthn_enabled`).
#[utoipa::path(
    patch,
    path = "/api/v1/profile/mfa/preferences",
    tag = "MFA",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = UpdateMfaPreferencesRequest,
    responses(
        (status = 200, description = "Updated MFA preferences", body = UpdateMfaPreferencesResponse),
        (status = 400, description = "Prerequisite not met or verification required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated or invalid verification code", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn update_mfa_preferences(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    auth: AuthenticatedSession,
    headers: HeaderMap,
    payload: Result<Json<UpdateMfaPreferencesRequest>, JsonRejection>,
) -> Result<Json<UpdateMfaPreferencesResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    crate::http::session::reject_if_impersonated(&auth.session)?;
    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "malformed JSON request body"))?;

    let now = state.clock.now();
    let runtime = state.runtime_config.load();
    let effective_email = resolve_effective_email(&state).await?;
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let current = tx
        .get_mfa_settings(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let credentials = tx
        .list_credentials_for_user(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let mut unused_backup_codes = tx
        .count_unused_backup_codes(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let mut next = current.clone().unwrap_or(UserMfaSettings {
        user_id: auth.user.id,
        totp_enabled: false,
        email_otp_enabled: false,
        webauthn_enabled: false,
        require_mfa_on_magic_link: true,
        require_mfa_after_passkey: false,
        totp_last_step: None,
        updated_at: now,
    });

    if let Some(require_magic) = req.require_mfa_on_magic_link {
        next.require_mfa_on_magic_link = require_magic;
    }
    if let Some(require_passkey) = req.require_mfa_after_passkey {
        next.require_mfa_after_passkey = require_passkey;
    }

    if let Some(enable_email) = req.email_otp_enabled {
        if enable_email {
            if auth.user.email.is_none() || auth.user.email_verified_at.is_none() {
                let _ = tx.rollback().await;
                return Err(ApiProblem::bad_request(
                    "verified_email_required",
                    "a verified email address is required to enable Email 2FA",
                ));
            }
            if !effective_email.capabilities.verification_enabled {
                let _ = tx.rollback().await;
                return Err(ApiProblem::bad_request(
                    "email_delivery_unavailable",
                    "email delivery is not configured on this server",
                ));
            }
        }
        next.email_otp_enabled = enable_email;
    }

    if let Some(enable_webauthn) = req.webauthn_enabled {
        if enable_webauthn {
            let has_passkey = credentials
                .iter()
                .any(|c| c.kind == CREDENTIAL_KIND_PASSKEY);
            if !runtime.webauthn.enabled || !has_passkey {
                let _ = tx.rollback().await;
                return Err(ApiProblem::bad_request(
                    "passkey_required",
                    "at least one registered passkey is required to enable Passkey 2FA",
                ));
            }
        }
        next.webauthn_enabled = enable_webauthn;
    }

    // If disabling the last active 2FA factor when previously enabled, require verification if
    // the user has a password or unused backup codes or TOTP.
    let was_enabled = current.as_ref().is_some_and(UserMfaSettings::any_enabled);
    if was_enabled && !next.any_enabled() {
        let code = req
            .verification_code
            .as_deref()
            .map(str::trim)
            .unwrap_or("");
        let has_password = credentials
            .iter()
            .any(|c| c.kind == CREDENTIAL_KIND_PASSWORD);
        if (has_password || unused_backup_codes > 0) && !code.is_empty() {
            let mut verified = false;
            // Try backup code first
            let backup_hash = hash_backup_code(code);
            if tx
                .consume_backup_code(auth.user.id, &backup_hash, now)
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?
            {
                verified = true;
            }
            // Try password if not verified
            if !verified
                && let Some(pw_cred) = credentials
                    .iter()
                    .find(|c| c.kind == CREDENTIAL_KIND_PASSWORD)
                && let Ok(hash_str) = std::str::from_utf8(pw_cred.secret_data.expose_secret())
            {
                let ok = verify_password(
                    SecretString::from(code.to_owned()),
                    SecretString::from(hash_str.to_owned()),
                )
                .await
                .unwrap_or(false);
                if ok {
                    verified = true;
                }
            }
            if !verified {
                let _ = tx.rollback().await;
                return Err(ApiProblem::unauthorized(
                    "mfa_verification_failed",
                    "invalid verification code or password",
                ));
            }
        }
    }

    next.updated_at = now;
    let saved = tx
        .upsert_mfa_settings(&next)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let mut generated_backup_codes = None;
    if saved.any_enabled() && unused_backup_codes == 0 {
        let (plaintext, records) = build_backup_code_records(auth.user.id, now)?;
        tx.replace_backup_codes(auth.user.id, &records)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        unused_backup_codes = u64::try_from(plaintext.len()).unwrap_or(0);
        generated_backup_codes = Some(plaintext);
    } else if !saved.any_enabled() {
        tx.delete_all_backup_codes(auth.user.id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        unused_backup_codes = 0;
    }

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(auth.user.id),
        event_type: "mfa.preferences.updated".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "totp_enabled": saved.totp_enabled,
            "email_otp_enabled": saved.email_otp_enabled,
            "webauthn_enabled": saved.webauthn_enabled,
            "require_mfa_on_magic_link": saved.require_mfa_on_magic_link,
            "require_mfa_after_passkey": saved.require_mfa_after_passkey,
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    crate::outbox::enqueue_webhook_event(
        tx.as_mut(),
        "mfa.changed",
        json!({
            "user_id": auth.user.id.as_uuid(),
            "action": "preferences_updated",
            "totp_enabled": saved.totp_enabled,
            "email_otp_enabled": saved.email_otp_enabled,
            "webauthn_enabled": saved.webauthn_enabled,
        }),
        now,
    )
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let mfa = build_mfa_status(
        &state,
        &auth.user,
        Some(&saved),
        &credentials,
        unused_backup_codes,
    )
    .await?;

    Ok(Json(UpdateMfaPreferencesResponse {
        mfa,
        backup_codes: generated_backup_codes,
    }))
}

/// Starts TOTP authenticator enrollment by generating an encrypted pending secret and `otpauth://` URI.
#[utoipa::path(
    post,
    path = "/api/v1/profile/mfa/totp/enroll/start",
    tag = "MFA",
    security(("cookie_auth" = [], "csrf_token" = [])),
    responses(
        (status = 200, description = "Pending TOTP enrollment secret and otpauth URI", body = MfaTotpEnrollStartResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn totp_enroll_start(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
    headers: HeaderMap,
) -> Result<Json<MfaTotpEnrollStartResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    crate::http::session::reject_if_impersonated(&auth.session)?;

    let runtime = state.runtime_config.load();
    let now = state.clock.now();
    let secret = generate_totp_secret().map_err(|err| ApiProblem::from_core_error(&err))?;
    let account_name = auth
        .user
        .email
        .as_deref()
        .or(auth.user.username.as_deref())
        .map(str::to_owned)
        .unwrap_or_else(|| auth.user.id.to_string());
    let otpauth_uri = build_totp_otpauth_uri(&runtime.branding.name, &account_name, &secret)
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let encrypted_secret = encrypt_totp_secret(state.key_manager.cipher(), &secret)
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let enrollment_token =
        generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
    let token_hash = sha256_hex(enrollment_token.expose_secret());
    let cache_key = format!("{MFA_TOTP_ENROLL_PREFIX}{token_hash}");
    let expires_at_unix = now
        .unix_timestamp()
        .saturating_add(i64::try_from(MFA_ENROLL_TTL_SECS).unwrap_or(600));

    let pending = PendingTotpEnrollment {
        user_id: auth.user.id,
        encrypted_secret,
        attempts: 0,
        expires_at_unix,
    };
    let serialized = serde_json::to_string(&pending)
        .map_err(|_| ApiProblem::internal("failed to serialize pending TOTP enrollment"))?;
    state
        .cache
        .set_ex(
            &cache_key,
            &serialized,
            Duration::from_secs(MFA_ENROLL_TTL_SECS),
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(MfaTotpEnrollStartResponse {
        enrollment_token: enrollment_token.expose_secret().to_owned(),
        secret: secret.expose_secret().to_owned(),
        otpauth_uri: otpauth_uri.expose_secret().to_owned(),
        expires_in_secs: MFA_ENROLL_TTL_SECS,
    }))
}

/// Confirms TOTP enrollment with the first 6-digit code, activating TOTP and issuing 10 backup codes.
#[utoipa::path(
    post,
    path = "/api/v1/profile/mfa/totp/enroll/confirm",
    tag = "MFA",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = MfaTotpEnrollConfirmRequest,
    responses(
        (status = 200, description = "TOTP activated and single-use backup codes returned once", body = MfaTotpEnrollConfirmResponse),
        (status = 400, description = "Invalid TOTP code or expired enrollment token", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn totp_enroll_confirm(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    auth: AuthenticatedSession,
    headers: HeaderMap,
    payload: Result<Json<MfaTotpEnrollConfirmRequest>, JsonRejection>,
) -> Result<Json<MfaTotpEnrollConfirmResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    crate::http::session::reject_if_impersonated(&auth.session)?;
    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "malformed JSON request body"))?;

    let token = req.enrollment_token.trim();
    if token.is_empty() || token.len() > 256 {
        return Err(ApiProblem::bad_request(
            "invalid_enrollment_token",
            "enrollment_token must not be empty",
        ));
    }

    let now = state.clock.now();
    let now_unix = now.unix_timestamp();
    let cache_key = format!("{MFA_TOTP_ENROLL_PREFIX}{}", sha256_hex(token));
    let Some(raw) = state
        .cache
        .get_del(&cache_key)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        return Err(ApiProblem::bad_request(
            "enrollment_expired",
            "TOTP enrollment session is invalid or expired",
        ));
    };

    let mut pending: PendingTotpEnrollment = serde_json::from_str(&raw)
        .map_err(|_| ApiProblem::internal("corrupted TOTP enrollment entry"))?;
    if pending.user_id != auth.user.id || now_unix > pending.expires_at_unix {
        return Err(ApiProblem::bad_request(
            "enrollment_expired",
            "TOTP enrollment session is invalid or expired",
        ));
    }

    let secret = decrypt_totp_secret(state.key_manager.cipher(), &pending.encrypted_secret)
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let unix_secs = u64::try_from(now_unix).unwrap_or(0);
    let matched_step = verify_totp_code_at(&secret, &req.code, unix_secs, None)
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let Some(step) = matched_step else {
        pending.attempts = pending.attempts.saturating_add(1);
        if pending.attempts < MFA_MAX_ATTEMPTS {
            let remaining_secs =
                u64::try_from((pending.expires_at_unix - now_unix).max(1)).unwrap_or(60);
            if let Ok(re_serialized) = serde_json::to_string(&pending) {
                let _ = state
                    .cache
                    .set_ex(
                        &cache_key,
                        &re_serialized,
                        Duration::from_secs(remaining_secs),
                    )
                    .await;
            }
        }
        return Err(ApiProblem::bad_request(
            "invalid_totp_code",
            "the 6-digit authenticator code is invalid",
        ));
    };

    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let (plaintext_codes, backup_records) = build_backup_code_records(auth.user.id, now)?;

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    // Replace any existing TOTP credential for this user.
    let existing_creds = tx
        .list_credentials_for_user(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    for old_totp in existing_creds
        .iter()
        .filter(|c| c.kind == CREDENTIAL_KIND_TOTP)
    {
        tx.delete_credential(old_totp.id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
    }

    let totp_cred = UserCredential {
        id: CredentialId::new_at(now),
        user_id: auth.user.id,
        kind: CREDENTIAL_KIND_TOTP.to_owned(),
        external_id: None,
        label: Some("Authenticator App".to_owned()),
        transports: Vec::new(),
        backup_eligible: None,
        backup_state: None,
        secret_data: SecretBox::new(pending.encrypted_secret.into_boxed_slice()),
        created_at: now,
        last_used_at: Some(now),
    };
    tx.create_credential(&totp_cred)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let existing_settings = tx
        .get_mfa_settings(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let next_settings = UserMfaSettings {
        user_id: auth.user.id,
        totp_enabled: true,
        email_otp_enabled: existing_settings
            .as_ref()
            .is_some_and(|s| s.email_otp_enabled),
        webauthn_enabled: existing_settings
            .as_ref()
            .is_some_and(|s| s.webauthn_enabled),
        require_mfa_on_magic_link: existing_settings
            .as_ref()
            .is_none_or(|s| s.require_mfa_on_magic_link),
        require_mfa_after_passkey: existing_settings
            .as_ref()
            .is_some_and(|s| s.require_mfa_after_passkey),
        totp_last_step: Some(step),
        updated_at: now,
    };
    let saved_settings = tx
        .upsert_mfa_settings(&next_settings)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.replace_backup_codes(auth.user.id, &backup_records)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(auth.user.id),
        event_type: "mfa.totp.enabled".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({ "backup_codes_issued": plaintext_codes.len() }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    crate::outbox::enqueue_webhook_event(
        tx.as_mut(),
        "mfa.changed",
        json!({
            "user_id": auth.user.id.as_uuid(),
            "action": "totp_enabled",
        }),
        now,
    )
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    let all_creds = tx
        .list_credentials_for_user(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    record_last_totp_step_in_cache(&state, auth.user.id, step).await;

    let mfa = build_mfa_status(
        &state,
        &auth.user,
        Some(&saved_settings),
        &all_creds,
        u64::try_from(plaintext_codes.len()).unwrap_or(0),
    )
    .await?;

    Ok(Json(MfaTotpEnrollConfirmResponse {
        mfa,
        backup_codes: plaintext_codes,
    }))
}

/// Disables TOTP 2FA after verifying a valid TOTP code or single-use backup code.
#[utoipa::path(
    delete,
    path = "/api/v1/profile/mfa/totp",
    tag = "MFA",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = MfaDisableTotpRequest,
    responses(
        (status = 200, description = "TOTP disabled", body = MfaStatusResponse),
        (status = 400, description = "Missing verification code or TOTP not enabled", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated or invalid verification code", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn disable_totp(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    auth: AuthenticatedSession,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Result<Json<MfaStatusResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    crate::http::session::reject_if_impersonated(&auth.session)?;
    let req: MfaDisableTotpRequest = if raw_body.is_empty() {
        MfaDisableTotpRequest::default()
    } else {
        serde_json::from_slice(&raw_body)
            .map_err(|_| ApiProblem::bad_request("invalid_json", "malformed JSON request body"))?
    };

    let now = state.clock.now();
    let unix_secs = u64::try_from(now.unix_timestamp()).unwrap_or(0);
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let Some(mut settings) = tx
        .get_mfa_settings(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::bad_request(
            "totp_not_enabled",
            "authenticator app 2FA is not enabled",
        ));
    };
    if !settings.totp_enabled {
        let _ = tx.rollback().await;
        return Err(ApiProblem::bad_request(
            "totp_not_enabled",
            "authenticator app 2FA is not enabled",
        ));
    }

    let creds = tx
        .list_credentials_for_user(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let totp_cred = creds.iter().find(|c| c.kind == CREDENTIAL_KIND_TOTP);

    let mut verified = false;
    let mut new_step: Option<i64> = None;

    if let Some(code) = req.code.as_deref().map(str::trim).filter(|s| !s.is_empty())
        && let Some(cred) = totp_cred
    {
        let secret =
            decrypt_totp_secret(state.key_manager.cipher(), cred.secret_data.expose_secret())
                .map_err(|err| ApiProblem::from_core_error(&err))?;
        let last_step =
            effective_last_totp_step(&state, auth.user.id, settings.totp_last_step).await;
        if let Some(step) = verify_totp_code_at(&secret, code, unix_secs, last_step)
            .map_err(|err| ApiProblem::from_core_error(&err))?
        {
            verified = true;
            new_step = Some(step);
        }
    }

    if !verified
        && let Some(backup) = req
            .backup_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        let hash = hash_backup_code(backup);
        if tx
            .consume_backup_code(auth.user.id, &hash, now)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?
        {
            verified = true;
        }
    }

    if !verified {
        let _ = tx.rollback().await;
        return Err(ApiProblem::unauthorized(
            "mfa_verification_failed",
            "valid TOTP code or backup code is required to disable authenticator app 2FA",
        ));
    }

    for cred in creds.iter().filter(|c| c.kind == CREDENTIAL_KIND_TOTP) {
        tx.delete_credential(cred.id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
    }

    settings.totp_enabled = false;
    if let Some(step) = new_step {
        settings.totp_last_step = Some(step);
    }
    settings.updated_at = now;
    let saved = tx
        .upsert_mfa_settings(&settings)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let remaining_backup_codes = if !saved.any_enabled() {
        tx.delete_all_backup_codes(auth.user.id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        0
    } else {
        tx.count_unused_backup_codes(auth.user.id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?
    };

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(auth.user.id),
        event_type: "mfa.totp.disabled".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({}),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    crate::outbox::enqueue_webhook_event(
        tx.as_mut(),
        "mfa.changed",
        json!({
            "user_id": auth.user.id.as_uuid(),
            "action": "totp_disabled",
        }),
        now,
    )
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    let remaining_creds = tx
        .list_credentials_for_user(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if let Some(step) = new_step {
        record_last_totp_step_in_cache(&state, auth.user.id, step).await;
    }

    let mfa = build_mfa_status(
        &state,
        &auth.user,
        Some(&saved),
        &remaining_creds,
        remaining_backup_codes,
    )
    .await?;
    Ok(Json(mfa))
}

/// Regenerates all 10 single-use backup codes (requires fresh MFA or password verification).
#[utoipa::path(
    post,
    path = "/api/v1/profile/mfa/backup-codes/regenerate",
    tag = "MFA",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = MfaRegenerateBackupCodesRequest,
    responses(
        (status = 200, description = "New single-use backup codes returned once", body = MfaRegenerateBackupCodesResponse),
        (status = 400, description = "MFA not enabled", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated or invalid verification", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn regenerate_backup_codes(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    auth: AuthenticatedSession,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Result<Json<MfaRegenerateBackupCodesResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    crate::http::session::reject_if_impersonated(&auth.session)?;
    let req: MfaRegenerateBackupCodesRequest = if raw_body.is_empty() {
        MfaRegenerateBackupCodesRequest::default()
    } else {
        serde_json::from_slice(&raw_body)
            .map_err(|_| ApiProblem::bad_request("invalid_json", "malformed JSON request body"))?
    };

    let now = state.clock.now();
    let unix_secs = u64::try_from(now.unix_timestamp()).unwrap_or(0);
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let Some(mut settings) = tx
        .get_mfa_settings(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::bad_request(
            "mfa_not_enabled",
            "two-factor authentication must be enabled to regenerate backup codes",
        ));
    };
    if !settings.any_enabled() {
        let _ = tx.rollback().await;
        return Err(ApiProblem::bad_request(
            "mfa_not_enabled",
            "two-factor authentication must be enabled to regenerate backup codes",
        ));
    }

    let creds = tx
        .list_credentials_for_user(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let mut verified = false;
    let mut new_step: Option<i64> = None;

    if let Some(code) = req.code.as_deref().map(str::trim).filter(|s| !s.is_empty())
        && let Some(totp_cred) = creds.iter().find(|c| c.kind == CREDENTIAL_KIND_TOTP)
    {
        let secret = decrypt_totp_secret(
            state.key_manager.cipher(),
            totp_cred.secret_data.expose_secret(),
        )
        .map_err(|err| ApiProblem::from_core_error(&err))?;
        let last_step =
            effective_last_totp_step(&state, auth.user.id, settings.totp_last_step).await;
        if let Some(step) = verify_totp_code_at(&secret, code, unix_secs, last_step)
            .map_err(|err| ApiProblem::from_core_error(&err))?
        {
            verified = true;
            new_step = Some(step);
        }
    }

    if !verified
        && let Some(backup) = req
            .backup_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        let hash = hash_backup_code(backup);
        if tx
            .consume_backup_code(auth.user.id, &hash, now)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?
        {
            verified = true;
        }
    }

    if !verified
        && let Some(password) = req.password.as_deref().filter(|s| !s.is_empty())
        && let Some(pw_cred) = creds.iter().find(|c| c.kind == CREDENTIAL_KIND_PASSWORD)
        && let Ok(hash_str) = std::str::from_utf8(pw_cred.secret_data.expose_secret())
    {
        let ok = verify_password(
            SecretString::from(password.to_owned()),
            SecretString::from(hash_str.to_owned()),
        )
        .await
        .unwrap_or(false);
        if ok {
            verified = true;
        }
    }

    if !verified {
        let _ = tx.rollback().await;
        return Err(ApiProblem::unauthorized(
            "mfa_verification_failed",
            "valid TOTP code, backup code, or current password is required to regenerate backup codes",
        ));
    }

    if let Some(step) = new_step {
        settings.totp_last_step = Some(step);
        settings.updated_at = now;
        tx.upsert_mfa_settings(&settings)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
    }

    let (plaintext_codes, records) = build_backup_code_records(auth.user.id, now)?;
    tx.replace_backup_codes(auth.user.id, &records)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(auth.user.id),
        event_type: "mfa.backup_codes.regenerated".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({ "count": plaintext_codes.len() }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if let Some(step) = new_step {
        record_last_totp_step_in_cache(&state, auth.user.id, step).await;
    }

    let remaining = u64::try_from(plaintext_codes.len()).unwrap_or(0);
    Ok(Json(MfaRegenerateBackupCodesResponse {
        backup_codes: plaintext_codes,
        backup_codes_remaining: remaining,
    }))
}

/// Returns metadata (available second-factor methods and expiry) for a pending sign-in MFA challenge.
#[utoipa::path(
    post,
    path = "/api/v1/auth/mfa/challenge/info",
    tag = "MFA",
    request_body = MfaChallengeInfoRequest,
    responses(
        (status = 200, description = "Pending MFA challenge metadata", body = MfaChallengeInfoResponse),
        (status = 400, description = "Malformed request", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "MFA challenge invalid or expired", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn mfa_challenge_info(
    State(state): State<AppState>,
    payload: Result<Json<MfaChallengeInfoRequest>, JsonRejection>,
) -> Result<Json<MfaChallengeInfoResponse>, ApiProblem> {
    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "malformed JSON request body"))?;
    let token = req.mfa_challenge.trim();
    if token.is_empty() || token.len() > 256 {
        return Err(ApiProblem::unauthorized(
            "mfa_challenge_invalid",
            "MFA challenge is invalid or expired",
        ));
    }

    let cache_key = format!("{MFA_CHALLENGE_PREFIX}{}", sha256_hex(token));
    let Some(raw) = state
        .cache
        .get(&cache_key)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        return Err(ApiProblem::unauthorized(
            "mfa_challenge_invalid",
            "MFA challenge is invalid or expired",
        ));
    };

    let stored: StoredMfaChallenge =
        serde_json::from_str(&raw).map_err(|_| ApiProblem::internal("corrupted MFA challenge"))?;
    let now_unix = state.clock.now().unix_timestamp();
    if now_unix > stored.expires_at_unix {
        let _ = state.cache.delete(&cache_key).await;
        return Err(ApiProblem::unauthorized(
            "mfa_challenge_invalid",
            "MFA challenge is invalid or expired",
        ));
    }

    let expires_in_secs = u64::try_from((stored.expires_at_unix - now_unix).max(1)).unwrap_or(1);
    Ok(Json(MfaChallengeInfoResponse {
        mfa_methods: stored.methods,
        expires_in_secs,
        redirect_to: stored.return_to,
    }))
}

/// Sends a 6-digit Email 2FA code for an active `mfa_challenge` (rate-limited).
#[utoipa::path(
    post,
    path = "/api/v1/auth/mfa/email/send",
    tag = "MFA",
    request_body = MfaEmailSendRequest,
    responses(
        (status = 200, description = "Email 2FA code dispatched", body = MfaEmailSendResponse),
        (status = 400, description = "Email 2FA not enabled for this challenge", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "MFA challenge invalid or expired", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn mfa_email_send(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    payload: Result<Json<MfaEmailSendRequest>, JsonRejection>,
) -> Result<Json<MfaEmailSendResponse>, ApiProblem> {
    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "malformed JSON request body"))?;
    let token = req.mfa_challenge.trim();
    if token.is_empty() || token.len() > 256 {
        return Err(ApiProblem::unauthorized(
            "mfa_challenge_invalid",
            "MFA challenge is invalid or expired",
        ));
    }

    let now = state.clock.now();
    let (client_ip, _) = extract_ip_and_ua(&state, peer_ip, &headers);
    let norm_ip = normalize_rate_limit_ip(client_ip);
    let challenge_hash = sha256_hex(token);

    for rl_key in [
        format!("rl:mfa:email:ip:{norm_ip}"),
        format!("rl:mfa:email:ch:{challenge_hash}"),
    ] {
        let outcome = state
            .cache
            .check_rate_limit(
                &rl_key,
                MFA_EMAIL_SEND_RL_MAX,
                Duration::from_secs(MFA_EMAIL_SEND_RL_WINDOW_SECS),
                now,
            )
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        if !outcome.allowed {
            return Err(ApiProblem::too_many_requests(outcome.reset_after_secs));
        }
    }

    let cache_key = format!("{MFA_CHALLENGE_PREFIX}{challenge_hash}");
    let Some(raw) = state
        .cache
        .get(&cache_key)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        return Err(ApiProblem::unauthorized(
            "mfa_challenge_invalid",
            "MFA challenge is invalid or expired",
        ));
    };

    let stored: StoredMfaChallenge =
        serde_json::from_str(&raw).map_err(|_| ApiProblem::internal("corrupted MFA challenge"))?;
    if now.unix_timestamp() > stored.expires_at_unix {
        let _ = state.cache.delete(&cache_key).await;
        return Err(ApiProblem::unauthorized(
            "mfa_challenge_invalid",
            "MFA challenge is invalid or expired",
        ));
    }
    if !stored.methods.iter().any(|m| m == "email_otp") {
        return Err(ApiProblem::bad_request(
            "mfa_method_not_available",
            "email 2FA is not enabled for this challenge",
        ));
    }

    let effective_email = resolve_effective_email(&state).await?;
    if !effective_email.capabilities.verification_enabled {
        return Err(ApiProblem::bad_request(
            "email_delivery_unavailable",
            "email delivery is not configured on this server",
        ));
    }

    let user = {
        let mut tx = state
            .storage
            .begin()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let user = tx
            .find_user_by_id(stored.user_id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        tx.commit()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        user
    }
    .ok_or_else(|| ApiProblem::unauthorized("mfa_challenge_invalid", "user no longer exists"))?;

    let Some(email) = user.email.filter(|_| user.email_verified_at.is_some()) else {
        return Err(ApiProblem::bad_request(
            "verified_email_required",
            "user does not have a verified email address",
        ));
    };

    let otp_code = generate_numeric_otp(6).map_err(|err| ApiProblem::from_core_error(&err))?;
    let code_hash = sha256_hex(otp_code.expose_secret());
    let otp_cache_key = format!("{MFA_EMAIL_OTP_PREFIX}{challenge_hash}");
    let otp_entry = StoredMfaEmailOtp {
        code_hash,
        expires_at_unix: now
            .unix_timestamp()
            .saturating_add(i64::try_from(MFA_EMAIL_OTP_TTL_SECS).unwrap_or(300)),
    };
    let serialized = serde_json::to_string(&otp_entry)
        .map_err(|_| ApiProblem::internal("failed to serialize MFA email OTP"))?;
    state
        .cache
        .set_ex(
            &otp_cache_key,
            &serialized,
            Duration::from_secs(MFA_EMAIL_OTP_TTL_SECS),
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let runtime = state.runtime_config.load();
    let locale = resolve_locale(req.locale.as_deref(), &headers);
    let rendered = render_mfa_email_otp(
        locale,
        &runtime.branding.name,
        otp_code.expose_secret(),
        (MFA_EMAIL_OTP_TTL_SECS / 60).max(1),
    );
    effective_email
        .sender
        .send(EmailMessage {
            to: email,
            subject: rendered.subject,
            text_body: rendered.text_body,
            html_body: Some(rendered.html_body),
        })
        .await
        .map_err(|err| {
            tracing::warn!(error = %err, "failed to send MFA email OTP");
            ApiProblem::internal("failed to send verification code email")
        })?;

    Ok(Json(MfaEmailSendResponse {
        sent: true,
        expires_in_secs: MFA_EMAIL_OTP_TTL_SECS,
    }))
}

/// Starts a WebAuthn / Passkey second-factor assertion for an active `mfa_challenge`.
#[utoipa::path(
    post,
    path = "/api/v1/auth/mfa/webauthn/start",
    tag = "MFA",
    request_body = MfaWebAuthnStartRequest,
    responses(
        (status = 200, description = "WebAuthn assertion options for second-factor step-up", body = MfaWebAuthnStartResponse),
        (status = 400, description = "WebAuthn 2FA not enabled for this challenge", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "MFA challenge invalid or expired", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "WebAuthn is disabled", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn mfa_webauthn_start(
    State(state): State<AppState>,
    payload: Result<Json<MfaWebAuthnStartRequest>, JsonRejection>,
) -> Result<Json<MfaWebAuthnStartResponse>, ApiProblem> {
    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "malformed JSON request body"))?;

    #[cfg(not(feature = "provider-webauthn"))]
    {
        let _ = (state, req);
        Err(ApiProblem::not_found(
            "webauthn_disabled",
            "passkey authentication is not enabled on this server",
        ))
    }

    #[cfg(feature = "provider-webauthn")]
    {
        use crate::routes::v1::webauthn::resolve_webauthn_provider;
        use idwick_providers::deserialize_passkey;

        let token = req.mfa_challenge.trim();
        if token.is_empty() || token.len() > 256 {
            return Err(ApiProblem::unauthorized(
                "mfa_challenge_invalid",
                "MFA challenge is invalid or expired",
            ));
        }
        let challenge_hash = sha256_hex(token);
        let cache_key = format!("{MFA_CHALLENGE_PREFIX}{challenge_hash}");
        let Some(raw) = state
            .cache
            .get(&cache_key)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?
        else {
            return Err(ApiProblem::unauthorized(
                "mfa_challenge_invalid",
                "MFA challenge is invalid or expired",
            ));
        };

        let stored: StoredMfaChallenge = serde_json::from_str(&raw)
            .map_err(|_| ApiProblem::internal("corrupted MFA challenge"))?;
        let now_unix = state.clock.now().unix_timestamp();
        if now_unix > stored.expires_at_unix {
            let _ = state.cache.delete(&cache_key).await;
            return Err(ApiProblem::unauthorized(
                "mfa_challenge_invalid",
                "MFA challenge is invalid or expired",
            ));
        }
        if !stored.methods.iter().any(|m| m == "webauthn") {
            return Err(ApiProblem::bad_request(
                "mfa_method_not_available",
                "passkey 2FA is not enabled for this challenge",
            ));
        }

        let (provider, challenge_ttl_secs) = resolve_webauthn_provider(&state)?;
        let passkeys = {
            let mut tx = state
                .storage
                .begin()
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;
            let creds = tx
                .list_credentials_for_user(stored.user_id)
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;
            tx.commit()
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;
            creds
                .iter()
                .filter(|c| c.kind == CREDENTIAL_KIND_PASSKEY)
                .filter_map(|c| deserialize_passkey(c.secret_data.expose_secret()).ok())
                .collect::<Vec<_>>()
        };

        if passkeys.is_empty() {
            return Err(ApiProblem::bad_request(
                "passkey_required",
                "no registered passkeys found for this account",
            ));
        }

        let (rcr, auth_state) = provider
            .start_passkey_authentication(&passkeys)
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let options = serde_json::to_value(&rcr)
            .map_err(|_| ApiProblem::internal("failed to serialize WebAuthn options"))?;

        let webauthn_key = format!("{MFA_WEBAUTHN_PREFIX}{challenge_hash}");
        let entry = StoredMfaWebAuthn {
            state: auth_state,
            expires_at_unix: now_unix
                .saturating_add(i64::try_from(challenge_ttl_secs).unwrap_or(300)),
        };
        let serialized = serde_json::to_string(&entry)
            .map_err(|_| ApiProblem::internal("failed to serialize WebAuthn MFA state"))?;
        state
            .cache
            .set_ex(
                &webauthn_key,
                &serialized,
                Duration::from_secs(challenge_ttl_secs),
            )
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        Ok(Json(MfaWebAuthnStartResponse {
            options,
            expires_in_secs: challenge_ttl_secs,
        }))
    }
}

/// Verifies a second-factor assertion (`totp`, `email_otp`, `webauthn`, or `backup_code`),
/// atomically consumes the `mfa_challenge` via `GETDEL`, creates a full SSO session with `amr`,
/// preserves OIDC `return_to`, and emits audit logs.
#[utoipa::path(
    post,
    path = "/api/v1/auth/mfa/verify",
    tag = "MFA",
    request_body = MfaVerifyRequest,
    responses(
        (status = 200, description = "MFA verified; full SSO session and CSRF cookies set", body = MfaVerifyResponse),
        (status = 400, description = "Malformed request or unsupported MFA method", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Invalid code, expired challenge, or max attempts exceeded", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn mfa_verify(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    payload: Result<Json<MfaVerifyRequest>, JsonRejection>,
) -> Result<Response, ApiProblem> {
    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "malformed JSON request body"))?;

    let token = req.mfa_challenge.trim();
    if token.is_empty() || token.len() > 256 {
        return Err(ApiProblem::unauthorized(
            "mfa_challenge_invalid",
            "MFA challenge is invalid or expired",
        ));
    }

    let now = state.clock.now();
    let now_unix = now.unix_timestamp();
    let unix_secs = u64::try_from(now_unix).unwrap_or(0);
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let norm_ip = normalize_rate_limit_ip(client_ip);

    let rl_outcome = state
        .cache
        .check_rate_limit(
            &format!("rl:mfa:verify:ip:{norm_ip}"),
            MFA_VERIFY_RL_MAX,
            Duration::from_secs(MFA_VERIFY_RL_WINDOW_SECS),
            now,
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    if !rl_outcome.allowed {
        return Err(ApiProblem::too_many_requests(rl_outcome.reset_after_secs));
    }

    let challenge_hash = sha256_hex(token);
    let cache_key = format!("{MFA_CHALLENGE_PREFIX}{challenge_hash}");
    let Some(raw) = state
        .cache
        .get_del(&cache_key)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        return Err(ApiProblem::unauthorized(
            "mfa_challenge_invalid",
            "MFA challenge is invalid or expired",
        ));
    };

    let mut stored: StoredMfaChallenge =
        serde_json::from_str(&raw).map_err(|_| ApiProblem::internal("corrupted MFA challenge"))?;
    if now_unix > stored.expires_at_unix {
        return Err(ApiProblem::unauthorized(
            "mfa_challenge_invalid",
            "MFA challenge is invalid or expired",
        ));
    }

    let method = req.method.trim();
    if !stored.methods.iter().any(|m| m == method) {
        // Restore challenge without burning an attempt if method wasn't enabled.
        let rem = u64::try_from((stored.expires_at_unix - now_unix).max(1)).unwrap_or(1);
        if let Ok(re) = serde_json::to_string(&stored) {
            let _ = state
                .cache
                .set_ex(&cache_key, &re, Duration::from_secs(rem))
                .await;
        }
        return Err(ApiProblem::bad_request(
            "mfa_method_not_available",
            "requested 2FA method is not enabled for this challenge",
        ));
    }

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let Some(user) = tx
        .find_user_by_id(stored.user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::unauthorized(
            "mfa_challenge_invalid",
            "user no longer exists",
        ));
    };

    let mut settings = tx
        .get_mfa_settings(user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let creds = tx
        .list_credentials_for_user(user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let mut verified = false;
    let mut new_totp_step: Option<i64> = None;
    let mut second_factor_amr = "otp";

    match method {
        "totp" => {
            second_factor_amr = "otp";
            if let Some(code) = req.code.as_deref().map(str::trim).filter(|s| !s.is_empty())
                && let Some(totp_cred) = creds.iter().find(|c| c.kind == CREDENTIAL_KIND_TOTP)
            {
                let secret = decrypt_totp_secret(
                    state.key_manager.cipher(),
                    totp_cred.secret_data.expose_secret(),
                )
                .map_err(|err| ApiProblem::from_core_error(&err))?;
                let db_step = settings.as_ref().and_then(|s| s.totp_last_step);
                let last_step = effective_last_totp_step(&state, user.id, db_step).await;
                if let Some(step) = verify_totp_code_at(&secret, code, unix_secs, last_step)
                    .map_err(|err| ApiProblem::from_core_error(&err))?
                {
                    verified = true;
                    new_totp_step = Some(step);
                    let _ = tx
                        .touch_credential_last_used(totp_cred.id, now)
                        .await
                        .map_err(|err| ApiProblem::from_core_error(&err))?;
                }
            }
        }
        "email_otp" => {
            second_factor_amr = "otp";
            if let Some(code) = req.code.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let otp_key = format!("{MFA_EMAIL_OTP_PREFIX}{challenge_hash}");
                if let Some(raw_otp) = state
                    .cache
                    .get_del(&otp_key)
                    .await
                    .map_err(|err| ApiProblem::from_core_error(&err))?
                    && let Ok(otp_entry) = serde_json::from_str::<StoredMfaEmailOtp>(&raw_otp)
                    && now_unix <= otp_entry.expires_at_unix
                {
                    let submitted_hash = sha256_hex(code);
                    if constant_time_eq(submitted_hash.as_bytes(), otp_entry.code_hash.as_bytes()) {
                        verified = true;
                    } else {
                        // Restore OTP entry until challenge locks or expires so user can retry within 5 attempts.
                        let rem = u64::try_from((otp_entry.expires_at_unix - now_unix).max(1))
                            .unwrap_or(1);
                        let _ = state
                            .cache
                            .set_ex(&otp_key, &raw_otp, Duration::from_secs(rem))
                            .await;
                    }
                }
            }
        }
        "backup_code" => {
            second_factor_amr = "kba";
            if let Some(code) = req.code.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let hash = hash_backup_code(code);
                if tx
                    .consume_backup_code(user.id, &hash, now)
                    .await
                    .map_err(|err| ApiProblem::from_core_error(&err))?
                {
                    verified = true;
                }
            }
        }
        "webauthn" => {
            second_factor_amr = "hwk";
            #[cfg(feature = "provider-webauthn")]
            {
                use crate::routes::v1::webauthn::resolve_webauthn_provider;
                use idwick_providers::{
                    WebAuthnPublicKeyCredential, deserialize_passkey, encode_credential_id,
                    serialize_passkey,
                };

                if let Some(cred_val) = req.credential.clone()
                    && let Ok(assertion) =
                        serde_json::from_value::<WebAuthnPublicKeyCredential>(cred_val)
                    && let Ok((provider, _)) = resolve_webauthn_provider(&state)
                {
                    let webauthn_key = format!("{MFA_WEBAUTHN_PREFIX}{challenge_hash}");
                    if let Some(raw_wa) = state
                        .cache
                        .get_del(&webauthn_key)
                        .await
                        .map_err(|err| ApiProblem::from_core_error(&err))?
                        && let Ok(wa_entry) = serde_json::from_str::<StoredMfaWebAuthn>(&raw_wa)
                        && now_unix <= wa_entry.expires_at_unix
                    {
                        let matched_ext_id = encode_credential_id(assertion.raw_id.as_ref());
                        if let Some(passkey_cred) = creds.iter().find(|c| {
                            c.kind == CREDENTIAL_KIND_PASSKEY
                                && c.external_id.as_deref() == Some(matched_ext_id.as_str())
                        }) && let Ok(mut passkey) =
                            deserialize_passkey(passkey_cred.secret_data.expose_secret())
                            && let Ok(auth_result) = provider.finish_passkey_authentication(
                                &assertion,
                                &wa_entry.state,
                                &mut passkey,
                            )
                        {
                            if let Ok(updated_bytes) = serialize_passkey(&passkey) {
                                let _ = tx
                                    .update_credential_secret_and_last_used(
                                        passkey_cred.id,
                                        &updated_bytes,
                                        Some(auth_result.backup_eligible()),
                                        Some(auth_result.backup_state()),
                                        now,
                                    )
                                    .await;
                            }
                            verified = true;
                        }
                    }
                }
            }
        }
        _ => {}
    }

    if !verified {
        stored.attempts = stored.attempts.saturating_add(1);
        let locked = stored.attempts >= MFA_MAX_ATTEMPTS;
        if !locked {
            let rem = u64::try_from((stored.expires_at_unix - now_unix).max(1)).unwrap_or(1);
            if let Ok(re) = serde_json::to_string(&stored) {
                let _ = state
                    .cache
                    .set_ex(&cache_key, &re, Duration::from_secs(rem))
                    .await;
            }
        } else {
            let _ = state
                .cache
                .delete(&format!("{MFA_EMAIL_OTP_PREFIX}{challenge_hash}"))
                .await;
            let _ = state
                .cache
                .delete(&format!("{MFA_WEBAUTHN_PREFIX}{challenge_hash}"))
                .await;
        }

        let event_type = if locked {
            "mfa.challenge.locked"
        } else {
            "mfa.verify.failed"
        };
        let _ = tx
            .insert_audit_log(&AuditLogEntry {
                id: AuditLogId::new_at(now),
                user_id: Some(user.id),
                event_type: event_type.to_owned(),
                ip_address: Some(client_ip.to_string()),
                user_agent,
                metadata: json!({
                    "method": method,
                    "attempts": stored.attempts,
                }),
                created_at: now,
            })
            .await;
        let _ = tx.commit().await;

        return if locked {
            Err(ApiProblem::unauthorized(
                "mfa_challenge_locked",
                "too many failed verification attempts; please sign in again",
            ))
        } else {
            Err(ApiProblem::unauthorized(
                "invalid_mfa_code",
                "invalid two-factor verification code",
            ))
        };
    }

    // Verification succeeded! Update TOTP last_step if applicable.
    if let (Some(step), Some(s)) = (new_totp_step, &mut settings) {
        s.totp_last_step = Some(step);
        s.updated_at = now;
        tx.upsert_mfa_settings(s)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
    }

    let mut amr = vec![stored.primary_amr.clone()];
    if !amr.iter().any(|m| m == second_factor_amr) {
        amr.push(second_factor_amr.to_owned());
    }
    amr.push("mfa".to_owned());

    let runtime = state.runtime_config.load();
    let raw_session_token =
        generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
    let session = Session {
        id: SessionId::new_at(now),
        user_id: user.id,
        session_hash: SecretString::from(sha256_hex(raw_session_token.expose_secret())),
        user_agent: idwick_core::domain::sanitize_user_agent(user_agent.as_deref()),
        ip_address: Some(client_ip.to_string()),
        amr: amr.clone(),
        impersonated_by: None,
        impersonation_reason: None,
        last_seen_at: now,
        expires_at: now + runtime.session_ttl,
        revoked_at: None,
        created_at: now,
    };
    tx.create_session(&session)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let identities = tx
        .list_identities_for_user(user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let has_password = creds.iter().any(|c| c.kind == CREDENTIAL_KIND_PASSWORD);

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(user.id),
        event_type: "mfa.verify.succeeded".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "method": method,
            "amr": amr,
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if let Some(step) = new_totp_step {
        record_last_totp_step_in_cache(&state, user.id, step).await;
    }

    let csrf_token = generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
    let max_age = runtime.session_ttl.whole_seconds().max(1);
    let session_cookie = build_session_cookie(
        &runtime.session_cookie_name,
        &raw_session_token,
        max_age,
        &runtime.oidc.issuer,
    )?;
    let csrf_cookie = build_csrf_cookie(
        &runtime.csrf_cookie_name,
        &csrf_token,
        max_age,
        &runtime.oidc.issuer,
    )?;

    let body = MfaVerifyResponse {
        user: ProfileResponse::from_domain(&user, &identities).with_has_password(has_password),
        session_id: session.id.as_uuid(),
        amr,
        redirect_to: stored.return_to,
    };
    let mut response = (StatusCode::OK, Json(body)).into_response();
    response.headers_mut().append(SET_COOKIE, session_cookie);
    response.headers_mut().append(SET_COOKIE, csrf_cookie);
    Ok(response)
}
