use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::HeaderMap;
use axum::response::Response;
#[cfg(feature = "provider-webauthn")]
use idwick_core::domain::CREDENTIAL_KIND_PASSKEY;
use idwick_core::domain::{AuditLogEntry, CREDENTIAL_KIND_PASSWORD, CREDENTIAL_KIND_TOTP, Session};
use idwick_core::ids::{AuditLogId, SessionId};
use idwick_core::ports::EmailMessage;
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::{
    constant_time_eq, decrypt_totp_secret, generate_numeric_otp, generate_opaque_token,
    hash_backup_code, sha256_hex, verify_totp_code_at,
};
use idwick_providers::render_mfa_email_otp;
use serde_json::json;

use crate::http::problem::{ApiProblem, ensure_user_can_login, ensure_user_can_login_or_reset};
use crate::http::rate_limit::normalize_rate_limit_ip;
use crate::http::{build_sso_json_response, extract_ip_and_ua, resolve_locale};
use crate::routes::oidc::OptionalPeerIp;
use crate::routes::v1::dto::{
    MfaChallengeInfoRequest, MfaChallengeInfoResponse, MfaEmailSendRequest, MfaEmailSendResponse,
    MfaVerifyRequest, MfaVerifyResponse, MfaWebAuthnStartRequest, MfaWebAuthnStartResponse,
    ProfileResponse,
};
use crate::routes::v1::email::resolve_effective_email;
use crate::state::AppState;

#[cfg(feature = "provider-webauthn")]
use super::helpers::StoredMfaWebAuthn;
use super::helpers::{
    MFA_CHALLENGE_PREFIX, MFA_EMAIL_OTP_PREFIX, MFA_EMAIL_OTP_TTL_SECS, MFA_EMAIL_SEND_RL_MAX,
    MFA_EMAIL_SEND_RL_WINDOW_SECS, MFA_MAX_ATTEMPTS, MFA_VERIFY_RL_MAX, MFA_VERIFY_RL_WINDOW_SECS,
    MFA_WEBAUTHN_PREFIX, StoredMfaChallenge, StoredMfaEmailOtp, effective_last_totp_step,
    record_last_totp_step_in_cache,
};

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
    ensure_user_can_login(&user, now)?;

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

    let user = match ensure_user_can_login_or_reset(tx.as_mut(), user, now).await {
        Ok(active_user) => active_user,
        Err(problem) => {
            let _ = tx.rollback().await;
            return Err(problem);
        }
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
                    && super::helpers::claim_totp_step(&state, user.id, step).await?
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
        auth_time: now,
        acr: idwick_core::domain::acr_for_amr(&amr).as_str().to_owned(),
        step_up_at: None,
        impersonated_by: None,
        impersonation_reason: None,
        last_seen_at: now,
        expires_at: now + runtime.session_ttl,
        revoked_at: None,
        created_at: now,
    };
    let created_session = tx
        .create_session(&session)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let client_ip_str = client_ip.to_string();
    let sign_in_method = format!("{}+{method}", stored.primary_amr);
    let alert_enqueued = crate::http::alerts::maybe_record_device_and_enqueue_login_alert(
        &state,
        tx.as_mut(),
        crate::http::alerts::LoginAlertContext {
            user_id: user.id,
            session_id: created_session.id,
            ip_address: Some(&client_ip_str),
            user_agent: user_agent.as_deref(),
            sign_in_method: &sign_in_method,
            locale_hint: None,
            is_new_user: false,
            now,
        },
    )
    .await?;

    let identities = tx
        .list_identities_for_user(user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let has_password = creds.iter().any(|c| c.kind == CREDENTIAL_KIND_PASSWORD);

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(user.id),
        event_type: "mfa.verify.succeeded".to_owned(),
        ip_address: Some(client_ip_str),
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

    if alert_enqueued {
        state.notify_outbox();
    }

    if let Some(step) = new_totp_step {
        record_last_totp_step_in_cache(&state, user.id, step).await;
    }

    let body = MfaVerifyResponse {
        user: ProfileResponse::from_domain(&user, &identities).with_has_password(has_password),
        session_id: session.id.as_uuid(),
        amr,
        redirect_to: stored.return_to,
    };
    build_sso_json_response(&state, &raw_session_token, body)
}
