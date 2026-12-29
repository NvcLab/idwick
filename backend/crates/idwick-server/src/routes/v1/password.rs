//! Headless Email + Password (`Argon2id`) authentication, password reset, profile password
//! management, and SHA-256 Proof-of-Work challenge endpoints.
//!
//! Security invariants:
//! - Gated behind Cargo feature `provider-password` and runtime flag `password.enabled` (default `false`).
//! - All Argon2id hashing/verification runs on `tokio::task::spawn_blocking`.
//! - Timing-safe constant-work dummy Argon2id verification on unknown emails prevents timing-based
//!   account enumeration.
//! - HIBP k-Anonymity check transmits ONLY the 5-char SHA-1 prefix with `Add-Padding: true`.
//! - Password reset uses single-use atomic `GETDEL` consumption and revokes ALL active sessions
//!   AND ALL refresh-token families inside the same `UnitOfWork` transaction.
//! - Profile password set/change revokes all other sessions inside the same `UnitOfWork` transaction.
//! - Zero `.unwrap()` / `.expect()` in production paths; all secrets wrapped in `SecretString`.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use idwick_core::domain::{
    AuditLogEntry, CREDENTIAL_KIND_PASSWORD, MAX_DISPLAY_NAME_LEN, PASSWORD_MAX_BYTES, Session,
    User, UserAccountStatus, UserCredential, UserRole, is_disposable_email_domain,
    normalize_and_validate_email, validate_password_policy,
};
use idwick_core::ids::{AuditLogId, CredentialId, SessionId, UserId};
use idwick_core::ports::{AntiAbuseGuard, AntiAbuseVerificationRequest, EmailMessage};
use idwick_core::secrets::{ExposeSecret, SecretBox, SecretString};
use idwick_crypto::{generate_opaque_token, hash_password, sha256_hex, verify_password};
use idwick_oidc::enqueue_backchannel_logout_outbox_events;
#[cfg(feature = "provider-password")]
use idwick_providers::HibpCheckOutcome;
use idwick_providers::render_password_recovery;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::config::AntiAbuseProviderKind;
use crate::http::anti_abuse::{PowAntiAbuseGuard, issue_pow_challenge};
use crate::http::problem::{ApiProblem, ensure_user_can_login_or_reset};
use crate::http::rate_limit::normalize_rate_limit_ip;
use crate::http::registration::{
    InviteCodeInput, ensure_existing_user_allowed_in_tx, finalize_new_user_registration,
    prepare_new_user_registration,
};
use crate::http::session::{AuthenticatedSession, validate_return_to, verify_csrf};
use crate::http::{build_session_json_response, extract_ip_and_ua, resolve_locale};
use crate::routes::oidc::OptionalPeerIp;
use crate::routes::v1::dto::{
    AntiAbusePayloadDto, PasswordLoginRequest, PasswordLoginResponse, PasswordRegisterRequest,
    PasswordRegisterResponse, PasswordResetFinishRequest, PasswordResetFinishResponse,
    PasswordResetStartRequest, PasswordResetStartResponse, PowChallengeResponse,
    ProfilePasswordDeleteRequest, ProfilePasswordDeleteResponse, ProfilePasswordRequest,
    ProfilePasswordResponse, ProfileResponse,
};
use crate::routes::v1::email::{
    MAGIC_LINK_CACHE_PREFIX, StoredMagicLink, resolve_effective_email, resolve_email_capabilities,
    send_verification_email_if_enabled,
};
use crate::routes::v1::mfa::{MfaTriggerContext, maybe_start_mfa_challenge};
use crate::state::AppState;

const PASSWORD_RESET_CACHE_PREFIX: &str = "password:reset:";
const PASSWORD_BACKOFF_IP_PREFIX: &str = "pw:backoff:ip:";
const PASSWORD_BACKOFF_ACCT_PREFIX: &str = "pw:backoff:acct:";

#[derive(Serialize, Deserialize)]
struct StoredPasswordReset {
    user_id: UserId,
    credential_id: CredentialId,
    email: String,
    expires_at_unix: i64,
}

#[derive(Serialize, Deserialize)]
struct BackoffState {
    failures: u64,
    blocked_until_unix: i64,
}

fn ensure_password_enabled(state: &AppState) -> Result<(), ApiProblem> {
    #[cfg(not(feature = "provider-password"))]
    {
        let _ = state;
        Err(ApiProblem::not_found(
            "password_auth_disabled",
            "password authentication is not compiled into this binary",
        ))
    }

    #[cfg(feature = "provider-password")]
    {
        if !state.runtime_config.load().password.enabled {
            return Err(ApiProblem::not_found(
                "password_auth_disabled",
                "password authentication is not enabled",
            ));
        }
        Ok(())
    }
}

async fn verify_anti_abuse(
    state: &AppState,
    payload: Option<&AntiAbusePayloadDto>,
    client_ip: IpAddr,
    action: &str,
) -> Result<(), ApiProblem> {
    let runtime = state.runtime_config.load();
    let req = AntiAbuseVerificationRequest {
        token: payload.and_then(|p| p.token.as_deref()),
        pow_challenge: payload.and_then(|p| p.pow_challenge.as_deref()),
        pow_nonce: payload.and_then(|p| p.pow_nonce.as_deref()),
        client_ip: Some(client_ip),
        action,
    };

    let result = match runtime.anti_abuse.provider {
        AntiAbuseProviderKind::None => Ok(()),
        AntiAbuseProviderKind::Pow => {
            let guard = PowAntiAbuseGuard::new(Arc::clone(&state.cache), Arc::clone(&state.clock));
            guard.verify(&req).await
        }
        AntiAbuseProviderKind::Turnstile | AntiAbuseProviderKind::Hcaptcha => {
            runtime.anti_abuse.guard.verify(&req).await
        }
    };

    result.map_err(|err| match err {
        idwick_core::CoreError::Unauthorized(msg) => {
            ApiProblem::bad_request("anti_abuse_failed", msg)
        }
        other => ApiProblem::from_core_error(&other),
    })
}

async fn check_hibp_if_enabled(
    state: &AppState,
    password: &SecretString,
) -> Result<(), ApiProblem> {
    #[cfg(feature = "provider-password")]
    {
        let hibp = state.runtime_config.load().password.hibp.clone();
        if let Some(client) = hibp
            && client.is_enabled()
        {
            match client
                .check_password(password)
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?
            {
                HibpCheckOutcome::Clear => {}
                HibpCheckOutcome::Breached { .. } => {
                    return Err(ApiProblem::bad_request(
                        "password_breached",
                        "this password has appeared in a known data breach; please choose a different password",
                    ));
                }
            }
        }
    }
    #[cfg(not(feature = "provider-password"))]
    {
        let _ = (state, password);
    }
    Ok(())
}

async fn check_login_backoff(state: &AppState, key: &str) -> Result<(), ApiProblem> {
    let Some(raw) = state
        .cache
        .get(key)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        return Ok(());
    };
    let Ok(entry) = serde_json::from_str::<BackoffState>(&raw) else {
        return Ok(());
    };
    let now_unix = state.clock.now().unix_timestamp();
    if entry.blocked_until_unix > now_unix {
        let retry_after = u64::try_from(entry.blocked_until_unix - now_unix).unwrap_or(1);
        return Err(ApiProblem::too_many_requests(retry_after));
    }
    Ok(())
}

async fn record_login_failure(state: &AppState, key: &str) {
    let runtime = state.runtime_config.load();
    let max_failures = runtime.password.login_max_failures.max(1);
    let base_secs = runtime.password.login_backoff_base_secs.max(1);
    let max_secs = runtime.password.login_backoff_max_secs.max(base_secs);
    let window_secs = runtime.password.login_backoff_window_secs.max(60);

    let prev_failures = state
        .cache
        .get(key)
        .await
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<BackoffState>(&raw).ok())
        .map_or(0, |s| s.failures);

    let failures = prev_failures.saturating_add(1);
    let now_unix = state.clock.now().unix_timestamp();
    let blocked_until_unix = if failures >= max_failures {
        let exponent = u32::try_from(failures - max_failures).unwrap_or(10).min(10);
        let delay = base_secs.saturating_mul(1u64 << exponent).min(max_secs);
        now_unix.saturating_add(i64::try_from(delay).unwrap_or(300))
    } else {
        0
    };

    let state_payload = BackoffState {
        failures,
        blocked_until_unix,
    };
    if let Ok(serialized) = serde_json::to_string(&state_payload) {
        let _ = state
            .cache
            .set_ex(key, &serialized, Duration::from_secs(window_secs))
            .await;
    }
}

/// Issues a single-use SHA-256 Proof-of-Work challenge when `anti_abuse.provider = "pow"`.
#[utoipa::path(
    post,
    path = "/api/v1/auth/anti-abuse/pow/challenge",
    tag = "Auth",
    responses(
        (status = 200, description = "Issued single-use SHA-256 PoW challenge", body = PowChallengeResponse),
        (status = 404, description = "PoW anti-abuse provider is not active", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn create_pow_challenge(
    State(state): State<AppState>,
) -> Result<Json<PowChallengeResponse>, ApiProblem> {
    let runtime = state.runtime_config.load();
    if runtime.anti_abuse.provider != AntiAbuseProviderKind::Pow {
        return Err(ApiProblem::not_found(
            "pow_not_enabled",
            "proof-of-work anti-abuse protection is not enabled",
        ));
    }

    let issued = issue_pow_challenge(
        state.cache.as_ref(),
        state.clock.as_ref(),
        runtime.anti_abuse.pow_difficulty_bits,
        runtime.anti_abuse.pow_challenge_ttl_secs,
    )
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(PowChallengeResponse {
        challenge: issued.challenge,
        difficulty_bits: issued.difficulty_bits,
        expires_in_secs: issued.expires_in_secs,
    }))
}

/// Registers a new Email + Password account using OWASP Argon2id hashing, optional HIBP
/// k-Anonymity breach check, anti-abuse verification, and optional disposable-email blocking.
#[utoipa::path(
    post,
    path = "/api/v1/auth/password/register",
    tag = "Auth",
    request_body = PasswordRegisterRequest,
    responses(
        (status = 201, description = "Account created and authenticated", body = PasswordRegisterResponse),
        (status = 202, description = "Registration accepted; email verification required before sign-in", body = PasswordRegisterResponse),
        (status = 400, description = "Validation, breached password, disposable email, or anti-abuse error", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Password authentication or registration is disabled", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "Email is already registered for password authentication", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn password_register(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    payload: Result<Json<PasswordRegisterRequest>, JsonRejection>,
) -> Result<Response, ApiProblem> {
    ensure_password_enabled(&state)?;
    let runtime = state.runtime_config.load();
    if !runtime.password.registration_enabled {
        return Err(ApiProblem::not_found(
            "password_registration_disabled",
            "password registration is disabled",
        ));
    }

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;

    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    verify_anti_abuse(
        &state,
        req.anti_abuse.as_ref(),
        client_ip,
        "password_register",
    )
    .await?;

    let email = normalize_and_validate_email(&req.email)
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if runtime.anti_abuse.disposable_email_blocking
        && is_disposable_email_domain(
            &email,
            runtime.anti_abuse.disposable_email_use_builtin,
            &runtime.anti_abuse.disposable_email_domains,
        )
    {
        return Err(ApiProblem::bad_request(
            "disposable_email_blocked",
            "disposable or temporary email addresses are not permitted",
        ));
    }

    let password = SecretString::from(req.password);
    validate_password_policy(password.expose_secret())
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let display_name = match req.display_name {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.chars().count() > MAX_DISPLAY_NAME_LEN
                || trimmed.chars().any(char::is_control)
            {
                return Err(ApiProblem::bad_request(
                    "validation_error",
                    format!(
                        "display_name must be 1..={MAX_DISPLAY_NAME_LEN} printable characters without control characters"
                    ),
                ));
            } else {
                Some(trimmed.to_owned())
            }
        }
        None => None,
    };

    let return_to = match req.return_to.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_return_to(raw)?),
        _ => None,
    };

    check_hibp_if_enabled(&state, &password).await?;

    let phc_hash = hash_password(password, runtime.password.argon2_params)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let now = state.clock.now();
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if tx
        .find_credential_by_external_id(CREDENTIAL_KIND_PASSWORD, &email)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .is_some()
    {
        let _ = tx.rollback().await;
        if runtime.password.require_email_verification {
            let email_verification_sent = resolve_email_capabilities(&state)
                .await
                .verification_enabled;
            return Ok((
                StatusCode::ACCEPTED,
                Json(PasswordRegisterResponse {
                    status: "verification_required".to_owned(),
                    user: None,
                    redirect_to: None,
                    email_verification_sent,
                }),
            )
                .into_response());
        }
        return Err(ApiProblem::conflict(
            "email_already_registered",
            "an account with this email already exists",
        ));
    }

    let invite_input = req
        .invite_code
        .as_deref()
        .map(InviteCodeInput::Raw)
        .unwrap_or(InviteCodeInput::None);
    let prepared =
        match prepare_new_user_registration(&state, tx.as_mut(), Some(&email), invite_input, now)
            .await
        {
            Ok(p) => p,
            Err(problem) => {
                let _ = tx.rollback().await;
                return Err(problem);
            }
        };

    let user = User {
        id: UserId::new_at(now),
        username: None,
        display_name,
        avatar_url: None,
        email: Some(email.clone()),
        email_verified_at: None,
        role: UserRole::User,
        status: UserAccountStatus::Active,
        suspended_until: None,
        suspended_reason: None,
        suspended_reason_public: false,
        suspended_by: None,
        suspended_at: None,
        deletion_requested_at: None,
        scheduled_deletion_at: None,
        locale: req.locale.clone(),
        zoneinfo: None,
        preferences: json!({}),
        created_at: now,
        updated_at: now,
    };
    let created_user = tx
        .create_user(&user)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let credential = UserCredential {
        id: CredentialId::new_at(now),
        user_id: created_user.id,
        kind: CREDENTIAL_KIND_PASSWORD.to_owned(),
        external_id: Some(email.clone()),
        label: None,
        transports: Vec::new(),
        backup_eligible: None,
        backup_state: None,
        secret_data: SecretBox::new(
            phc_hash
                .expose_secret()
                .as_bytes()
                .to_vec()
                .into_boxed_slice(),
        ),
        created_at: now,
        last_used_at: None,
    };
    tx.create_credential(&credential)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if let Err(problem) = finalize_new_user_registration(
        tx.as_mut(),
        &prepared,
        created_user.id,
        Some(client_ip.to_string()),
        user_agent.clone(),
        now,
    )
    .await
    {
        let _ = tx.rollback().await;
        return Err(problem);
    }

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(created_user.id),
        event_type: "password.registered".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent: user_agent.clone(),
        metadata: json!({ "provider": "password" }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    if runtime.password.require_email_verification {
        tx.commit()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        let email_verification_sent = resolve_email_capabilities(&state)
            .await
            .verification_enabled;
        if let Err(err) = send_verification_email_if_enabled(
            &state,
            created_user.id,
            &email,
            req.locale.as_deref(),
            &headers,
        )
        .await
        {
            tracing::warn!(error = ?err, "failed to dispatch verification email during registration");
        }

        return Ok((
            StatusCode::ACCEPTED,
            Json(PasswordRegisterResponse {
                status: "verification_required".to_owned(),
                user: None,
                redirect_to: None,
                email_verification_sent,
            }),
        )
            .into_response());
    }

    let raw_session_token =
        generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
    let session = Session {
        id: SessionId::new_at(now),
        user_id: created_user.id,
        session_hash: SecretString::from(sha256_hex(raw_session_token.expose_secret())),
        user_agent: idwick_core::domain::sanitize_user_agent(user_agent.as_deref()),
        ip_address: Some(client_ip.to_string()),
        amr: vec!["pwd".to_owned()],
        auth_time: now,
        acr: idwick_core::domain::ACR_AAL1.to_owned(),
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
    let _ = crate::http::alerts::maybe_record_device_and_enqueue_login_alert(
        &state,
        tx.as_mut(),
        crate::http::alerts::LoginAlertContext {
            user_id: created_user.id,
            session_id: created_session.id,
            ip_address: Some(&client_ip_str),
            user_agent: user_agent.as_deref(),
            sign_in_method: "password",
            locale_hint: req.locale.as_deref(),
            is_new_user: true,
            now,
        },
    )
    .await?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let email_verification_sent = send_verification_email_if_enabled(
        &state,
        created_user.id,
        &email,
        req.locale.as_deref(),
        &headers,
    )
    .await
    .unwrap_or(false);

    let profile = ProfileResponse::from_domain(&created_user, &[]).with_has_password(true);
    build_session_json_response(
        &state,
        StatusCode::CREATED,
        &raw_session_token,
        PasswordRegisterResponse {
            status: "authenticated".to_owned(),
            user: Some(profile),
            redirect_to: return_to,
            email_verification_sent,
        },
    )
}

/// Authenticates an existing Email + Password user with constant-work dummy Argon2id verification
/// for unknown emails and per-IP + per-account exponential backoff.
#[utoipa::path(
    post,
    path = "/api/v1/auth/password/login",
    tag = "Auth",
    request_body = PasswordLoginRequest,
    responses(
        (status = 200, description = "Authenticated with Email + Password", body = PasswordLoginResponse),
        (status = 400, description = "Validation error", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Invalid email or password", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Email verification required before sign-in", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Password authentication is disabled", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit or exponential backoff active", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn password_login(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    payload: Result<Json<PasswordLoginRequest>, JsonRejection>,
) -> Result<Response, ApiProblem> {
    ensure_password_enabled(&state)?;
    let runtime = state.runtime_config.load();

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;

    let email = normalize_and_validate_email(&req.email)
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let password = SecretString::from(req.password);
    if password.expose_secret().is_empty() || password.expose_secret().len() > PASSWORD_MAX_BYTES {
        return Err(ApiProblem::unauthorized(
            "invalid_credentials",
            "invalid email or password",
        ));
    }

    let return_to = match req.return_to.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_return_to(raw)?),
        _ => None,
    };

    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let norm_ip = normalize_rate_limit_ip(client_ip);
    let email_hash = sha256_hex(&email);
    let ip_backoff_key = format!("{PASSWORD_BACKOFF_IP_PREFIX}{norm_ip}");
    let acct_backoff_key = format!("{PASSWORD_BACKOFF_ACCT_PREFIX}{email_hash}");

    check_login_backoff(&state, &ip_backoff_key).await?;
    check_login_backoff(&state, &acct_backoff_key).await?;

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let credential = tx
        .find_credential_by_external_id(CREDENTIAL_KIND_PASSWORD, &email)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let Some(cred) = credential else {
        // Timing-safe constant-work dummy Argon2id verification so unknown emails match real
        // login latency and never leak account existence.
        if let Some(dummy_hash) = runtime.password.dummy_password_hash.clone() {
            let _ = verify_password(password, dummy_hash).await;
        }
        record_login_failure(&state, &ip_backoff_key).await;
        record_login_failure(&state, &acct_backoff_key).await;
        return Err(ApiProblem::unauthorized(
            "invalid_credentials",
            "invalid email or password",
        ));
    };

    let stored_phc = std::str::from_utf8(cred.secret_data.expose_secret())
        .map_err(|_| ApiProblem::internal("stored password hash is corrupted"))?;
    let is_valid = verify_password(password, SecretString::from(stored_phc.to_owned()))
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let now = state.clock.now();
    if !is_valid {
        record_login_failure(&state, &ip_backoff_key).await;
        record_login_failure(&state, &acct_backoff_key).await;
        if let Ok(mut audit_tx) = state.storage.begin().await {
            let _ = audit_tx
                .insert_audit_log(&AuditLogEntry {
                    id: AuditLogId::new_at(now),
                    user_id: Some(cred.user_id),
                    event_type: "password.login.failed".to_owned(),
                    ip_address: Some(client_ip.to_string()),
                    user_agent,
                    metadata: json!({ "provider": "password" }),
                    created_at: now,
                })
                .await;
            let _ = audit_tx.commit().await;
        }
        return Err(ApiProblem::unauthorized(
            "invalid_credentials",
            "invalid email or password",
        ));
    }

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let Some(user) = tx
        .find_user_by_id(cred.user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::unauthorized(
            "invalid_credentials",
            "invalid email or password",
        ));
    };

    let user = match ensure_user_can_login_or_reset(tx.as_mut(), user, now).await {
        Ok(active_user) => active_user,
        Err(problem) => {
            let _ = tx.rollback().await;
            return Err(problem);
        }
    };

    if let Err(problem) =
        ensure_existing_user_allowed_in_tx(&state, tx.as_mut(), user.email.as_deref()).await
    {
        let _ = tx.rollback().await;
        return Err(problem);
    }

    if runtime.password.require_email_verification && user.email_verified_at.is_none() {
        let _ = tx.rollback().await;
        return Err(ApiProblem::forbidden(
            "email_not_verified",
            "please verify your email address before signing in",
        ));
    }

    let identities = tx
        .list_identities_for_user(user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let _ = tx
        .touch_credential_last_used(cred.id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    // Clear account backoff on successful primary credential verification.
    let _ = state.cache.delete(&acct_backoff_key).await;

    if let Some(pending) = maybe_start_mfa_challenge(
        &state,
        &user,
        "pwd",
        MfaTriggerContext::Standard,
        return_to.clone(),
        Some(client_ip.to_string()),
        user_agent.clone(),
    )
    .await?
    {
        return Ok((
            StatusCode::OK,
            Json(PasswordLoginResponse {
                user: None,
                redirect_to: return_to,
                mfa_required: true,
                mfa_challenge: Some(pending.mfa_challenge),
                mfa_methods: pending.mfa_methods,
                mfa_expires_in_secs: Some(pending.expires_in_secs),
            }),
        )
            .into_response());
    }

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let raw_session_token =
        generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
    let session = Session {
        id: SessionId::new_at(now),
        user_id: user.id,
        session_hash: SecretString::from(sha256_hex(raw_session_token.expose_secret())),
        user_agent: idwick_core::domain::sanitize_user_agent(user_agent.as_deref()),
        ip_address: Some(client_ip.to_string()),
        amr: vec!["pwd".to_owned()],
        auth_time: now,
        acr: idwick_core::domain::ACR_AAL1.to_owned(),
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
    let alert_enqueued = crate::http::alerts::maybe_record_device_and_enqueue_login_alert(
        &state,
        tx.as_mut(),
        crate::http::alerts::LoginAlertContext {
            user_id: user.id,
            session_id: created_session.id,
            ip_address: Some(&client_ip_str),
            user_agent: user_agent.as_deref(),
            sign_in_method: "password",
            locale_hint: None,
            is_new_user: false,
            now,
        },
    )
    .await?;

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(user.id),
        event_type: "password.login.succeeded".to_owned(),
        ip_address: Some(client_ip_str),
        user_agent,
        metadata: json!({ "provider": "password" }),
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

    let profile = ProfileResponse::from_domain(&user, &identities).with_has_password(true);
    build_session_json_response(
        &state,
        StatusCode::OK,
        &raw_session_token,
        PasswordLoginResponse {
            user: Some(profile),
            redirect_to: return_to,
            mfa_required: false,
            mfa_challenge: None,
            mfa_methods: Vec::new(),
            mfa_expires_in_secs: None,
        },
    )
}

/// Initiates a password reset flow (always returns uniform `202 Accepted` to prevent enumeration).
#[utoipa::path(
    post,
    path = "/api/v1/auth/password/reset/start",
    tag = "Auth",
    request_body = PasswordResetStartRequest,
    responses(
        (status = 202, description = "Reset request accepted (uniform anti-enumeration response)", body = PasswordResetStartResponse),
        (status = 400, description = "Validation or anti-abuse error", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Password authentication is disabled", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn password_reset_start(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    payload: Result<Json<PasswordResetStartRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<PasswordResetStartResponse>), ApiProblem> {
    ensure_password_enabled(&state)?;
    let runtime = state.runtime_config.load();

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;

    let (client_ip, _) = extract_ip_and_ua(&state, peer_ip, &headers);
    verify_anti_abuse(
        &state,
        req.anti_abuse.as_ref(),
        client_ip,
        "password_reset_start",
    )
    .await?;

    let email = normalize_and_validate_email(&req.email)
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let return_to = match req.return_to.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_return_to(raw)?),
        _ => None,
    };

    let norm_ip = normalize_rate_limit_ip(client_ip);
    let email_hash = sha256_hex(&email);
    let rl_window = Duration::from_secs(runtime.email.rate_limit_window_secs.max(1));
    let rl_max = runtime.email.rate_limit_max_requests.max(1);
    let now = state.clock.now();

    for rl_key in [
        format!("rl:pw:reset:ip:{norm_ip}"),
        format!("rl:pw:reset:email:{email_hash}"),
    ] {
        let outcome = state
            .cache
            .check_rate_limit(&rl_key, rl_max, rl_window, now)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        if !outcome.allowed {
            return Err(ApiProblem::too_many_requests(outcome.reset_after_secs));
        }
    }

    let ttl_secs = runtime.password.reset_token_ttl_secs;
    let effective_email = resolve_effective_email(&state).await?;

    if effective_email.capabilities.verification_enabled {
        let (cred, has_email_identity) = {
            let mut tx = state
                .storage
                .begin()
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;
            let cred = tx
                .find_credential_by_external_id(CREDENTIAL_KIND_PASSWORD, &email)
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;
            let has_email_identity = tx
                .find_identity_by_provider("email", &email)
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?
                .is_some();
            tx.commit()
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;
            (cred, has_email_identity)
        };

        let mut reset_cache_key: Option<String> = None;
        let mut reset_url: Option<String> = None;
        if let Some(cred) = cred {
            let raw_token =
                generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
            let token_hash = sha256_hex(raw_token.expose_secret());
            let cache_key = format!("{PASSWORD_RESET_CACHE_PREFIX}{token_hash}");
            let expires_at_unix = now
                .unix_timestamp()
                .saturating_add(i64::try_from(ttl_secs).unwrap_or(1800));

            let stored = StoredPasswordReset {
                user_id: cred.user_id,
                credential_id: cred.id,
                email: email.clone(),
                expires_at_unix,
            };
            let serialized = serde_json::to_string(&stored).map_err(|_| {
                ApiProblem::internal("failed to serialize password reset challenge")
            })?;
            state
                .cache
                .set_ex(&cache_key, &serialized, Duration::from_secs(ttl_secs))
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;

            reset_url = Some(format!(
                "{}?token={}",
                runtime.oidc.endpoint("/reset-password"),
                raw_token.expose_secret()
            ));
            reset_cache_key = Some(cache_key);
        }

        let mut magic_cache_key: Option<String> = None;
        let mut magic_link_url: Option<String> = None;
        if has_email_identity && effective_email.capabilities.magic_link_enabled {
            let magic_ttl_secs = runtime.email.magic_link_ttl_secs.min(ttl_secs).max(60);
            let raw_magic =
                generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
            let magic_hash = sha256_hex(raw_magic.expose_secret());
            let m_key = format!("{MAGIC_LINK_CACHE_PREFIX}{magic_hash}");
            let magic_expires_at = now
                .unix_timestamp()
                .saturating_add(i64::try_from(magic_ttl_secs).unwrap_or(900));
            let stored_magic = StoredMagicLink {
                email: email.clone(),
                return_to,
                expires_at_unix: magic_expires_at,
                invite_code_hash: None,
            };
            let serialized_magic = serde_json::to_string(&stored_magic)
                .map_err(|_| ApiProblem::internal("failed to serialize recovery magic link"))?;
            state
                .cache
                .set_ex(
                    &m_key,
                    &serialized_magic,
                    Duration::from_secs(magic_ttl_secs),
                )
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;

            magic_link_url = Some(format!(
                "{}?token={}",
                runtime.oidc.endpoint("/login/magic-link"),
                raw_magic.expose_secret()
            ));
            magic_cache_key = Some(m_key);
        }

        if reset_url.is_some() || magic_link_url.is_some() {
            let locale = resolve_locale(req.locale.as_deref(), &headers);
            let rendered = render_password_recovery(
                locale,
                &runtime.branding.name,
                reset_url.as_deref(),
                magic_link_url.as_deref(),
                (ttl_secs / 60).max(1),
            );

            if let Err(err) = effective_email
                .sender
                .send(EmailMessage {
                    to: email,
                    subject: rendered.subject,
                    text_body: rendered.text_body,
                    html_body: Some(rendered.html_body),
                })
                .await
            {
                if let Some(k) = reset_cache_key {
                    let _ = state.cache.delete(&k).await;
                }
                if let Some(k) = magic_cache_key {
                    let _ = state.cache.delete(&k).await;
                }
                tracing::warn!(error = %err, "failed to send password recovery email");
            }
        }
    }

    Ok((
        StatusCode::ACCEPTED,
        Json(PasswordResetStartResponse {
            status: "accepted".to_owned(),
            expires_in_secs: ttl_secs,
        }),
    ))
}

/// Completes a password reset by atomically consuming the single-use `GETDEL` token, updating the
/// Argon2id hash, and revoking ALL active sessions and refresh-token families in one transaction.
#[utoipa::path(
    post,
    path = "/api/v1/auth/password/reset/finish",
    tag = "Auth",
    request_body = PasswordResetFinishRequest,
    responses(
        (status = 200, description = "Password reset completed and all sessions/refresh tokens revoked", body = PasswordResetFinishResponse),
        (status = 400, description = "Invalid password, breached password, or invalid/expired token", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Password authentication is disabled", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn password_reset_finish(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    payload: Result<Json<PasswordResetFinishRequest>, JsonRejection>,
) -> Result<Json<PasswordResetFinishResponse>, ApiProblem> {
    ensure_password_enabled(&state)?;
    let runtime = state.runtime_config.load();

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;

    let token = req.token.trim();
    if token.is_empty() || token.len() > 256 {
        return Err(ApiProblem::bad_request(
            "invalid_reset_token",
            "password reset token is invalid or expired",
        ));
    }

    let new_password = SecretString::from(req.new_password);
    validate_password_policy(new_password.expose_secret())
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    check_hibp_if_enabled(&state, &new_password).await?;

    let token_hash = sha256_hex(token);
    let cache_key = format!("{PASSWORD_RESET_CACHE_PREFIX}{token_hash}");
    let Some(raw_stored) = state
        .cache
        .get_del(&cache_key)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        return Err(ApiProblem::bad_request(
            "invalid_reset_token",
            "password reset token is invalid, expired, or already used",
        ));
    };

    let stored: StoredPasswordReset = serde_json::from_str(&raw_stored).map_err(|_| {
        ApiProblem::bad_request(
            "invalid_reset_token",
            "password reset token is invalid or expired",
        )
    })?;

    let now = state.clock.now();
    if now.unix_timestamp() > stored.expires_at_unix {
        return Err(ApiProblem::bad_request(
            "invalid_reset_token",
            "password reset token has expired",
        ));
    }

    let new_hash = hash_password(new_password, runtime.password.argon2_params)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let Some(mut user) = tx
        .find_user_by_id_for_update(stored.user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::bad_request(
            "invalid_reset_token",
            "password reset token is invalid or expired",
        ));
    };

    let Some(cred) = tx
        .find_credential_by_id_for_update(stored.credential_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::bad_request(
            "invalid_reset_token",
            "password reset token is invalid or expired",
        ));
    };

    if cred.user_id != stored.user_id || cred.kind != CREDENTIAL_KIND_PASSWORD {
        let _ = tx.rollback().await;
        return Err(ApiProblem::bad_request(
            "invalid_reset_token",
            "password reset token is invalid or expired",
        ));
    }

    tx.update_credential_secret_and_last_used(
        cred.id,
        new_hash.expose_secret().as_bytes(),
        None,
        None,
        now,
    )
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    // Proving mailbox control via password reset also verifies the matching email address.
    if user.email.as_deref() == Some(stored.email.as_str()) && user.email_verified_at.is_none() {
        user.email_verified_at = Some(now);
        user.updated_at = now;
        tx.update_user(&user)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
    }

    let revoked_sessions = tx
        .revoke_all_user_sessions(stored.user_id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let revoked_refresh_tokens = tx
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

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(stored.user_id),
        event_type: "password.reset.completed".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "revoked_sessions": revoked_sessions,
            "revoked_refresh_tokens": revoked_refresh_tokens,
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    state
        .publish_session_invalidation(
            idwick_core::events::SessionInvalidationEvent::UserSessionsRevoked {
                user_id: stored.user_id,
                except_session_id: None,
                reason: idwick_core::events::SessionInvalidationReason::PasswordChanged,
            },
        )
        .await;
    state.notify_outbox();

    let acct_backoff_key = format!(
        "{PASSWORD_BACKOFF_ACCT_PREFIX}{}",
        sha256_hex(&stored.email)
    );
    let _ = state.cache.delete(&acct_backoff_key).await;

    Ok(Json(PasswordResetFinishResponse { reset: true }))
}

/// Sets or changes the authenticated user's password (CSRF-protected; revokes all other sessions
/// inside the same `UnitOfWork` transaction).
#[utoipa::path(
    post,
    path = "/api/v1/profile/password",
    tag = "Profile",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = ProfilePasswordRequest,
    responses(
        (status = 200, description = "Password set or updated", body = ProfilePasswordResponse),
        (status = 400, description = "Validation error, breached password, or missing account email", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated or current password is incorrect", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Password authentication is disabled", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "Account email is already bound to another password credential", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn set_or_change_password(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    auth: AuthenticatedSession,
    headers: HeaderMap,
    payload: Result<Json<ProfilePasswordRequest>, JsonRejection>,
) -> Result<Json<ProfilePasswordResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    crate::http::session::reject_if_impersonated(&auth.session)?;
    crate::http::session::require_fresh_step_up_read_only(&state, &auth.session).await?;
    ensure_password_enabled(&state)?;
    let runtime = state.runtime_config.load();

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;

    let new_password = SecretString::from(req.new_password);
    validate_password_policy(new_password.expose_secret())
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    check_hibp_if_enabled(&state, &new_password).await?;

    // Check whether the user already has a password credential before hashing.
    let existing_cred = {
        let mut tx = state
            .storage
            .begin()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let creds = tx
            .list_credentials_for_user(auth.user.id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        tx.commit()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        creds
            .into_iter()
            .find(|c| c.kind == CREDENTIAL_KIND_PASSWORD)
    };

    if let Some(ref existing) = existing_cred {
        let Some(current_raw) = req.current_password.filter(|p| !p.is_empty()) else {
            return Err(ApiProblem::bad_request(
                "current_password_required",
                "current_password is required when changing an existing password",
            ));
        };
        let stored_phc = std::str::from_utf8(existing.secret_data.expose_secret())
            .map_err(|_| ApiProblem::internal("stored password hash is corrupted"))?;
        let valid = verify_password(
            SecretString::from(current_raw),
            SecretString::from(stored_phc.to_owned()),
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
        if !valid {
            return Err(ApiProblem::unauthorized(
                "invalid_credentials",
                "current password is incorrect",
            ));
        }
    } else if auth.user.email.is_none() {
        return Err(ApiProblem::bad_request(
            "email_required_for_password",
            "an email address must be associated with your account before setting a password",
        ));
    }

    let new_hash = hash_password(new_password, runtime.password.argon2_params)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let now = state.clock.now();

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let Some(user) = tx
        .find_user_by_id_for_update(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::unauthorized(
            "session_invalid",
            "authenticated user no longer exists",
        ));
    };

    let creds = tx
        .list_credentials_for_user(user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let current_pw_cred = creds
        .into_iter()
        .find(|c| c.kind == CREDENTIAL_KIND_PASSWORD);

    let event_type = if let Some(cred) = current_pw_cred {
        tx.update_credential_secret_and_last_used(
            cred.id,
            new_hash.expose_secret().as_bytes(),
            None,
            None,
            now,
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
        "password.changed"
    } else {
        let Some(raw_email) = user.email.as_deref() else {
            let _ = tx.rollback().await;
            return Err(ApiProblem::bad_request(
                "email_required_for_password",
                "an email address must be associated with your account before setting a password",
            ));
        };
        let normalized_email = normalize_and_validate_email(raw_email)
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let cred = UserCredential {
            id: CredentialId::new_at(now),
            user_id: user.id,
            kind: CREDENTIAL_KIND_PASSWORD.to_owned(),
            external_id: Some(normalized_email),
            label: None,
            transports: Vec::new(),
            backup_eligible: None,
            backup_state: None,
            secret_data: SecretBox::new(
                new_hash
                    .expose_secret()
                    .as_bytes()
                    .to_vec()
                    .into_boxed_slice(),
            ),
            created_at: now,
            last_used_at: None,
        };
        tx.create_credential(&cred)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        "password.set"
    };

    let revoked_other_sessions = tx
        .revoke_other_user_sessions(user.id, auth.session.id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let revoked_refresh_tokens = tx
        .revoke_all_user_refresh_tokens(user.id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let revoked_client_sessions = tx
        .revoke_other_client_sessions_for_user(user.id, auth.session.id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    enqueue_backchannel_logout_outbox_events(tx.as_mut(), &revoked_client_sessions, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(user.id),
        event_type: event_type.to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "revoked_other_sessions": revoked_other_sessions,
            "revoked_refresh_tokens": revoked_refresh_tokens,
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    state
        .publish_session_invalidation(
            idwick_core::events::SessionInvalidationEvent::UserSessionsRevoked {
                user_id: user.id,
                except_session_id: Some(auth.session.id),
                reason: idwick_core::events::SessionInvalidationReason::PasswordChanged,
            },
        )
        .await;
    state.notify_outbox();

    Ok(Json(ProfilePasswordResponse {
        has_password: true,
        revoked_other_sessions,
    }))
}

/// Removes the authenticated user's password credential while enforcing unified last-login-method
/// lockout protection (`409 Conflict` if no other identity or passkey remains).
#[utoipa::path(
    delete,
    path = "/api/v1/profile/password",
    tag = "Profile",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = ProfilePasswordDeleteRequest,
    responses(
        (status = 200, description = "Password removed", body = ProfilePasswordDeleteResponse),
        (status = 400, description = "Validation error", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated or current password is incorrect", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Password authentication is disabled or user has no password", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "Cannot remove last remaining login method", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn delete_password(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    auth: AuthenticatedSession,
    headers: HeaderMap,
    payload: Result<Json<ProfilePasswordDeleteRequest>, JsonRejection>,
) -> Result<Json<ProfilePasswordDeleteResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    crate::http::session::reject_if_impersonated(&auth.session)?;
    crate::http::session::require_fresh_step_up_read_only(&state, &auth.session).await?;
    ensure_password_enabled(&state)?;

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;

    let existing_cred = {
        let mut tx = state
            .storage
            .begin()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let creds = tx
            .list_credentials_for_user(auth.user.id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        tx.commit()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        creds
            .into_iter()
            .find(|c| c.kind == CREDENTIAL_KIND_PASSWORD)
    };

    let Some(existing) = existing_cred else {
        return Err(ApiProblem::not_found(
            "password_not_set",
            "no password credential is set on this account",
        ));
    };

    let stored_phc = std::str::from_utf8(existing.secret_data.expose_secret())
        .map_err(|_| ApiProblem::internal("stored password hash is corrupted"))?;
    let valid = verify_password(
        SecretString::from(req.current_password),
        SecretString::from(stored_phc.to_owned()),
    )
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;
    if !valid {
        return Err(ApiProblem::unauthorized(
            "invalid_credentials",
            "current password is incorrect",
        ));
    }

    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let now = state.clock.now();

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let Some(_) = tx
        .find_user_by_id_for_update(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::unauthorized(
            "session_invalid",
            "authenticated user no longer exists",
        ));
    };

    let credentials = tx
        .list_credentials_for_user(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let Some(target) = credentials
        .iter()
        .find(|c| c.kind == CREDENTIAL_KIND_PASSWORD)
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "password_not_set",
            "no password credential is set on this account",
        ));
    };

    let identities = tx
        .list_identities_for_user(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let primary_cred_count = credentials
        .iter()
        .filter(|c| {
            c.kind == CREDENTIAL_KIND_PASSWORD
                || c.kind == idwick_core::domain::CREDENTIAL_KIND_PASSKEY
        })
        .count();

    if identities.is_empty() && primary_cred_count <= 1 {
        let _ = tx.rollback().await;
        return Err(ApiProblem::conflict(
            "last_login_method",
            "cannot remove your last remaining login method",
        ));
    }

    tx.delete_credential(target.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(auth.user.id),
        event_type: "password.removed".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({}),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(ProfilePasswordDeleteResponse {
        has_password: false,
    }))
}
