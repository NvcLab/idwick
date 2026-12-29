use std::time::Duration;

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::HeaderMap;
use idwick_core::domain::{
    AuditLogEntry, CREDENTIAL_KIND_PASSKEY, CREDENTIAL_KIND_PASSWORD, CREDENTIAL_KIND_TOTP,
    UserCredential, UserMfaSettings,
};
use idwick_core::ids::{AuditLogId, CredentialId};
use idwick_core::secrets::{ExposeSecret, SecretBox, SecretString};
use idwick_crypto::{
    build_totp_otpauth_uri, decrypt_totp_secret, encrypt_totp_secret, generate_opaque_token,
    generate_totp_secret, hash_backup_code, sha256_hex, verify_password, verify_totp_code_at,
};
use serde_json::json;

use crate::http::extract_ip_and_ua;
use crate::http::problem::ApiProblem;
use crate::http::session::{AuthenticatedSession, verify_csrf};
use crate::routes::oidc::OptionalPeerIp;
use crate::routes::v1::dto::{
    MfaDisableTotpRequest, MfaStatusResponse, MfaTotpEnrollConfirmRequest,
    MfaTotpEnrollConfirmResponse, MfaTotpEnrollStartResponse, UpdateMfaPreferencesRequest,
    UpdateMfaPreferencesResponse,
};
use crate::routes::v1::email::resolve_effective_email;
use crate::state::AppState;

use super::helpers::{
    MFA_ENROLL_TTL_SECS, MFA_MAX_ATTEMPTS, MFA_TOTP_ENROLL_PREFIX, PendingTotpEnrollment,
    build_backup_code_records, build_mfa_status, effective_last_totp_step,
    record_last_totp_step_in_cache,
};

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

    // Enforce fresh step-up when disabling any active 2FA factor or weakening MFA policies.
    let weakening_mfa = current.as_ref().is_some_and(|cur| {
        (cur.email_otp_enabled && !next.email_otp_enabled)
            || (cur.webauthn_enabled && !next.webauthn_enabled)
            || (cur.require_mfa_on_magic_link && !next.require_mfa_on_magic_link)
            || (cur.require_mfa_after_passkey && !next.require_mfa_after_passkey)
    });
    if weakening_mfa
        && let Err(problem) =
            crate::http::session::require_fresh_step_up(&state, tx.as_mut(), &auth.session).await
    {
        let _ = tx.rollback().await;
        return Err(problem);
    }

    // If disabling the last active 2FA factor when previously enabled, require verification
    // (fail-closed) whenever the user has a password or unused backup codes.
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
        if has_password || unused_backup_codes > 0 {
            if code.is_empty() {
                let _ = tx.rollback().await;
                return Err(ApiProblem::unauthorized(
                    "mfa_verification_required",
                    "verification_code (password or backup code) is required to disable 2FA",
                ));
            }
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

    // Always require a fresh AAL1 session before enrolling TOTP, and refuse to silently
    // overwrite an already-active TOTP authenticator.
    {
        let mut tx = state
            .storage
            .begin()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let existing_mfa = tx
            .get_mfa_settings(auth.user.id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        if existing_mfa.as_ref().is_some_and(|s| s.totp_enabled) {
            let _ = tx.rollback().await;
            return Err(ApiProblem::conflict(
                "totp_already_enabled",
                "disable existing TOTP before enrolling a new authenticator",
            ));
        }
        if let Err(problem) =
            crate::http::session::require_fresh_step_up(&state, tx.as_mut(), &auth.session).await
        {
            let _ = tx.rollback().await;
            return Err(problem);
        }
        tx.commit()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
    }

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
) -> Result<axum::response::Response, ApiProblem> {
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

    // Re-check inside transaction: refuse to overwrite an already-enabled TOTP credential,
    // and enforce a fresh AAL1 session before elevating to ACR_AAL2.
    let existing_creds = tx
        .list_credentials_for_user(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let existing_mfa = tx
        .get_mfa_settings(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    if existing_mfa.as_ref().is_some_and(|s| s.totp_enabled) {
        let _ = tx.rollback().await;
        return Err(ApiProblem::conflict(
            "totp_already_enabled",
            "disable existing TOTP before enrolling a new authenticator",
        ));
    }
    if let Err(problem) =
        crate::http::session::require_fresh_step_up(&state, tx.as_mut(), &auth.session).await
    {
        let _ = tx.rollback().await;
        return Err(problem);
    }

    // Remove any stale inactive TOTP credential remnants before inserting the new one.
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

    // On-the-fly AAL2 elevation: rotate session_hash and mark session as AAL2 so a pending
    // OIDC `acr_values=urn:idwick:aal:2` flow succeeds immediately after inline TOTP enrollment.
    let raw_rotated_token =
        generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
    let rotated_hash = sha256_hex(raw_rotated_token.expose_secret());
    let mut elevated_amr = auth.session.amr.clone();
    for factor in ["otp", "mfa"] {
        if !elevated_amr.iter().any(|m| m == factor) {
            elevated_amr.push(factor.to_owned());
        }
    }
    tx.rotate_session_step_up(
        auth.session.id,
        &rotated_hash,
        now,
        now,
        idwick_core::domain::ACR_AAL2,
        &elevated_amr,
    )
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

    crate::http::build_sso_json_response(
        &state,
        &raw_rotated_token,
        MfaTotpEnrollConfirmResponse {
            mfa,
            backup_codes: plaintext_codes,
        },
    )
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
    crate::http::session::require_fresh_step_up_read_only(&state, &auth.session).await?;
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
            && super::helpers::claim_totp_step(&state, auth.user.id, step).await?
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
