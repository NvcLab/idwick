//! Headless Email Magic Link, Email OTP, and Email Verification endpoints (`/api/v1/auth/email/*`,
//! `/api/v1/profile/email/verify/start`, `/api/v1/email/verify/confirm`).
//!
//! Security invariants:
//! - Anti-enumeration: `start` endpoints always return uniform `202 Accepted` regardless of whether
//!   an account exists for the address.
//! - Single-use atomic consumption via `CacheStore::get_del` (`GETDEL`).
//! - Bounded OTP retry counter (default max 5 attempts) enforced atomically via `check_rate_limit`.
//! - Strict per-IP and per-email rate limits.
//! - Zero silent account merging: email sign-in matches strictly by `("email", normalized_email)`
//!   in `user_identities`, never auto-merging into unverified OAuth/Telegram accounts.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use idwick_core::domain::{
    AuditLogEntry, CREDENTIAL_KIND_PASSWORD, Session, StoredEmailSmtpConfig, User,
    UserAccountStatus, UserIdentity, UserRole, is_disposable_email_domain,
    normalize_and_validate_email,
};
use idwick_core::events::DomainEvent;
use idwick_core::ids::{AuditLogId, IdentityId, SessionId, UserId};
use idwick_core::ports::{EmailMessage, EmailSender};
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::{constant_time_eq, generate_numeric_otp, generate_opaque_token, sha256_hex};
#[cfg(feature = "email-smtp")]
use idwick_providers::{SmtpEmailConfig, SmtpEmailSender};
use idwick_providers::{render_email_otp, render_email_verification, render_magic_link};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::config::EmailProviderKind;
use crate::http::problem::{ApiProblem, ensure_user_can_login_or_reset};
use crate::http::rate_limit::normalize_rate_limit_ip;
use crate::http::registration::{
    InviteCodeInput, ensure_existing_user_allowed_in_tx, finalize_new_user_registration,
    hash_optional_invite_code, prepare_new_user_registration,
};
use crate::http::session::{AuthenticatedSession, validate_return_to, verify_csrf};
use crate::http::{build_sso_json_response, extract_ip_and_ua, resolve_locale};
use crate::routes::oidc::OptionalPeerIp;
use crate::routes::v1::auth::ResolvedUserSession;
use crate::routes::v1::dto::{
    ConfirmEmailIdentityLinkRequest, EmailActionAcceptedResponse, EmailAuthResponse,
    EmailAuthStartRequest, EmailMagicLinkVerifyRequest, EmailOtpVerifyRequest,
    EmailVerifyConfirmRequest, EmailVerifyConfirmResponse, EmailVerifyStartRequest,
    ProfileResponse, StartEmailIdentityLinkRequest, StartEmailIdentityLinkResponse,
};
use crate::routes::v1::mfa::{MfaTriggerContext, maybe_start_mfa_challenge};
use crate::state::AppState;

const EMAIL_PROVIDER_ID: &str = "email";
const EMAIL_OTP_DIGITS: usize = 6;
pub(crate) const MAGIC_LINK_CACHE_PREFIX: &str = "email:magic:";
const EMAIL_OTP_CACHE_PREFIX: &str = "email:otp:";
const EMAIL_OTP_ATTEMPTS_PREFIX: &str = "email:otp:attempts:";
const EMAIL_VERIFY_CACHE_PREFIX: &str = "email:verify:";
const EMAIL_LINK_CACHE_PREFIX: &str = "email:link:";
const EMAIL_LINK_ATTEMPTS_PREFIX: &str = "email:link:attempts:";

/// Effective email feature flags exposed by `/api/v1/ui/config` and enforced by handlers.
#[derive(Debug, Clone, Copy, Default)]
pub struct EmailCapabilities {
    pub magic_link_enabled: bool,
    pub otp_enabled: bool,
    pub verification_enabled: bool,
}

/// Effective email delivery runtime resolved from Admin DB override (if present) or env/YAML config.
pub(crate) struct EffectiveEmailRuntime {
    pub capabilities: EmailCapabilities,
    pub sender: Arc<dyn EmailSender>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct StoredMagicLink {
    pub(crate) email: String,
    pub(crate) return_to: Option<String>,
    pub(crate) expires_at_unix: i64,
    #[serde(default)]
    pub(crate) invite_code_hash: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct StoredEmailOtp {
    challenge_id: String,
    code_hash: String,
    return_to: Option<String>,
    expires_at_unix: i64,
    #[serde(default)]
    invite_code_hash: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct StoredEmailVerification {
    user_id: UserId,
    email: String,
    expires_at_unix: i64,
}

#[derive(Serialize, Deserialize)]
struct StoredEmailIdentityLink {
    user_id: UserId,
    email: String,
    code_hash: String,
    expires_at_unix: i64,
}

fn otp_code_hash(challenge_id: &str, code: &str) -> String {
    sha256_hex(&format!("email-otp:v1:{challenge_id}:{code}"))
}

fn email_link_code_hash(challenge_id: &str, code: &str) -> String {
    sha256_hex(&format!("email-link:v1:{challenge_id}:{code}"))
}

async fn check_email_rate_limit(
    state: &AppState,
    key: &str,
    max_requests: u64,
    window_secs: u64,
) -> Result<(), ApiProblem> {
    let outcome = state
        .cache
        .check_rate_limit(
            key,
            max_requests.max(1),
            Duration::from_secs(window_secs.max(1)),
            state.clock.now(),
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    if !outcome.allowed {
        return Err(ApiProblem::too_many_requests(outcome.reset_after_secs));
    }
    Ok(())
}

/// Builds an `SmtpEmailSender` from a persisted `StoredEmailSmtpConfig` by decrypting the password
/// (if set) under the active `KeyCipher`.
pub(crate) fn build_sender_from_db_config(
    state: &AppState,
    stored: &StoredEmailSmtpConfig,
) -> Result<Arc<dyn EmailSender>, ApiProblem> {
    #[cfg(not(feature = "email-smtp"))]
    {
        let _ = (state, stored);
        Err(ApiProblem::not_found(
            "email_smtp_unsupported",
            "SMTP email support is not compiled into this binary",
        ))
    }

    #[cfg(feature = "email-smtp")]
    {
        let password = match (stored.kek_version, stored.password_encrypted.as_deref()) {
            (Some(kek_version), Some(ciphertext)) => {
                let decrypted = state
                    .key_manager
                    .cipher()
                    .decrypt(kek_version, ciphertext)
                    .map_err(|err| ApiProblem::from_core_error(&err))?;
                let pass_str = std::str::from_utf8(decrypted.expose_secret()).map_err(|_| {
                    ApiProblem::internal("decrypted SMTP password is not valid UTF-8")
                })?;
                Some(idwick_core::SecretString::from(pass_str.to_owned()))
            }
            _ => None,
        };

        let cfg = SmtpEmailConfig {
            host: stored.host.clone(),
            port: stored.port,
            username: stored.username.clone(),
            password,
            tls_mode: stored.tls_mode,
            from_address: stored.from_address.clone(),
            from_name: stored.from_name.clone(),
            timeout_secs: stored.timeout_secs,
        };
        let sender = SmtpEmailSender::new(&cfg).map_err(|err| ApiProblem::from_core_error(&err))?;
        Ok(Arc::new(sender))
    }
}

/// Lightweight capability check for `GET /api/v1/ui/config` (reads singleton DB override if present,
/// falling back to env/YAML config).
pub(crate) async fn resolve_email_capabilities(state: &AppState) -> EmailCapabilities {
    if let Ok(mut tx) = state.storage.begin_read().await {
        let db_cfg = tx.get_email_smtp_config().await.ok().flatten();
        let _ = tx.commit().await;
        if let Some(cfg) = db_cfg {
            return if cfg.enabled {
                EmailCapabilities {
                    magic_link_enabled: cfg.magic_link_enabled,
                    otp_enabled: cfg.otp_enabled,
                    verification_enabled: true,
                }
            } else {
                EmailCapabilities::default()
            };
        }
    }

    let runtime = state.runtime_config.load();
    match runtime.email.provider {
        EmailProviderKind::None => EmailCapabilities::default(),
        EmailProviderKind::Smtp | EmailProviderKind::DevLog => EmailCapabilities {
            magic_link_enabled: runtime.email.magic_link_enabled,
            otp_enabled: runtime.email.otp_enabled,
            verification_enabled: true,
        },
    }
}

/// Resolves the active `EmailSender` and capabilities (DB Admin override takes precedence over env/YAML).
pub(crate) async fn resolve_effective_email(
    state: &AppState,
) -> Result<EffectiveEmailRuntime, ApiProblem> {
    let mut tx = state
        .storage
        .begin_read()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let db_cfg = tx
        .get_email_smtp_config()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if let Some(cfg) = db_cfg {
        if !cfg.enabled {
            return Ok(EffectiveEmailRuntime {
                capabilities: EmailCapabilities::default(),
                sender: Arc::new(idwick_providers::NoopEmailSender),
            });
        }
        let sender = build_sender_from_db_config(state, &cfg)?;
        return Ok(EffectiveEmailRuntime {
            capabilities: EmailCapabilities {
                magic_link_enabled: cfg.magic_link_enabled,
                otp_enabled: cfg.otp_enabled,
                verification_enabled: true,
            },
            sender,
        });
    }

    let runtime = state.runtime_config.load();
    match runtime.email.provider {
        EmailProviderKind::None => Ok(EffectiveEmailRuntime {
            capabilities: EmailCapabilities::default(),
            sender: Arc::clone(&runtime.email.sender),
        }),
        EmailProviderKind::Smtp | EmailProviderKind::DevLog => Ok(EffectiveEmailRuntime {
            capabilities: EmailCapabilities {
                magic_link_enabled: runtime.email.magic_link_enabled,
                otp_enabled: runtime.email.otp_enabled,
                verification_enabled: true,
            },
            sender: Arc::clone(&runtime.email.sender),
        }),
    }
}

#[allow(clippy::too_many_arguments)]
async fn resolve_or_create_email_user_session(
    state: &AppState,
    normalized_email: &str,
    method: &str,
    event_type: &str,
    session_ttl: time::Duration,
    return_to: Option<String>,
    client_ip: IpAddr,
    user_agent: Option<String>,
    invite_code_hash: Option<&str>,
) -> Result<ResolvedUserSession, ApiProblem> {
    let raw_session_token =
        generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
    let session_hash = SecretString::from(sha256_hex(raw_session_token.expose_secret()));
    let ip_str = Some(client_ip.to_string());

    for attempt in 0..2 {
        let now = state.clock.now();
        let mut tx = state
            .storage
            .begin()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        let existing_identity = tx
            .find_identity_by_provider(EMAIL_PROVIDER_ID, normalized_email)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        let (user, created) = if let Some(identity) = existing_identity {
            let user = tx
                .find_user_by_id_for_update(identity.user_id)
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?
                .ok_or_else(|| ApiProblem::internal("linked identity references missing user"))?;
            let mut user = match ensure_user_can_login_or_reset(tx.as_mut(), user, now).await {
                Ok(active_user) => active_user,
                Err(problem) => {
                    let _ = tx.rollback().await;
                    return Err(problem);
                }
            };
            if let Err(problem) =
                ensure_existing_user_allowed_in_tx(state, tx.as_mut(), user.email.as_deref()).await
            {
                let _ = tx.rollback().await;
                return Err(problem);
            }
            if user.email_verified_at.is_none() && user.email.as_deref() == Some(normalized_email) {
                user.email_verified_at = Some(now);
                user.updated_at = now;
                user = tx
                    .update_user(&user)
                    .await
                    .map_err(|err| ApiProblem::from_core_error(&err))?;
            }
            (user, false)
        } else {
            let invite_input = invite_code_hash
                .map(InviteCodeInput::Hash)
                .unwrap_or(InviteCodeInput::None);
            let prepared = match prepare_new_user_registration(
                state,
                tx.as_mut(),
                Some(normalized_email),
                invite_input,
                now,
            )
            .await
            {
                Ok(p) => p,
                Err(problem) => {
                    let _ = tx.rollback().await;
                    return Err(problem);
                }
            };

            // Strict no-silent-account-merging invariant: match strictly by ("email", normalized_email)
            // in user_identities. Existing accounts must link an email identity explicitly via the
            // authenticated `/api/v1/profile/identities/email/*` flow.
            let new_user = User {
                id: UserId::new_at(now),
                username: None,
                display_name: None,
                avatar_url: None,
                email: Some(normalized_email.to_owned()),
                email_verified_at: Some(now),
                role: UserRole::User,
                status: UserAccountStatus::Active,
                suspended_until: None,
                suspended_reason: None,
                suspended_reason_public: false,
                suspended_by: None,
                suspended_at: None,
                deletion_requested_at: None,
                scheduled_deletion_at: None,
                locale: None,
                zoneinfo: None,
                preferences: json!({}),
                created_at: now,
                updated_at: now,
            };
            let created_user = tx
                .create_user(&new_user)
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;

            let identity_res = tx
                .create_identity(&UserIdentity {
                    id: IdentityId::new_at(now),
                    user_id: created_user.id,
                    provider: EMAIL_PROVIDER_ID.to_owned(),
                    provider_user_id: normalized_email.to_owned(),
                    metadata: json!({ "method": method }),
                    linked_at: now,
                })
                .await;
            if let Err(idwick_core::CoreError::Conflict(_)) = identity_res {
                let _ = tx.rollback().await;
                if attempt == 0 {
                    continue;
                }
                return Err(ApiProblem::conflict(
                    "identity_conflict",
                    "concurrent email login conflict; please retry",
                ));
            }
            identity_res.map_err(|err| ApiProblem::from_core_error(&err))?;
            if let Err(problem) = finalize_new_user_registration(
                tx.as_mut(),
                &prepared,
                created_user.id,
                ip_str.clone(),
                user_agent.clone(),
                now,
            )
            .await
            {
                let _ = tx.rollback().await;
                return Err(problem);
            }
            (created_user, true)
        };

        if !created {
            let has_mfa = tx
                .get_mfa_settings(user.id)
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?
                .is_some_and(|s| s.any_enabled());
            if has_mfa {
                tx.commit()
                    .await
                    .map_err(|err| ApiProblem::from_core_error(&err))?;
                let trigger = if method == "magic_link" {
                    MfaTriggerContext::MagicLink
                } else {
                    MfaTriggerContext::Standard
                };
                if let Some(pending) = maybe_start_mfa_challenge(
                    state,
                    &user,
                    "otp",
                    trigger,
                    return_to.clone(),
                    ip_str.clone(),
                    user_agent.clone(),
                )
                .await?
                {
                    return Ok(ResolvedUserSession::MfaRequired { pending, created });
                }
                tx = state
                    .storage
                    .begin()
                    .await
                    .map_err(|err| ApiProblem::from_core_error(&err))?;
            }
        }

        let session = Session {
            id: SessionId::new_at(now),
            user_id: user.id,
            session_hash: session_hash.clone(),
            user_agent: idwick_core::domain::sanitize_user_agent(user_agent.as_deref()),
            ip_address: ip_str.clone(),
            amr: vec!["otp".to_owned()],
            auth_time: now,
            acr: idwick_core::domain::ACR_AAL1.to_owned(),
            step_up_at: None,
            impersonated_by: None,
            impersonation_reason: None,
            last_seen_at: now,
            expires_at: now + session_ttl,
            revoked_at: None,
            created_at: now,
        };
        let created_session = tx
            .create_session(&session)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        let alert_enqueued = crate::http::alerts::maybe_record_device_and_enqueue_login_alert(
            state,
            tx.as_mut(),
            crate::http::alerts::LoginAlertContext {
                user_id: user.id,
                session_id: created_session.id,
                ip_address: ip_str.as_deref(),
                user_agent: user_agent.as_deref(),
                sign_in_method: method,
                locale_hint: None,
                is_new_user: created,
                now,
            },
        )
        .await?;

        let identities = tx
            .list_identities_for_user(user.id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        tx.insert_audit_log(&AuditLogEntry {
            id: AuditLogId::new_at(now),
            user_id: Some(user.id),
            event_type: event_type.to_owned(),
            ip_address: ip_str.clone(),
            user_agent: user_agent.clone(),
            metadata: json!({
                "provider": EMAIL_PROVIDER_ID,
                "method": method,
                "created": created,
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

        if created {
            let _ = state
                .events
                .publish(DomainEvent::UserCreated {
                    user_id: user.id,
                    occurred_at: now,
                })
                .await;
        }
        let _ = state
            .events
            .publish(DomainEvent::LoginSucceeded {
                user_id: user.id,
                session_id: created_session.id,
                provider: EMAIL_PROVIDER_ID.to_owned(),
                occurred_at: now,
            })
            .await;

        return Ok(ResolvedUserSession::Authenticated {
            user,
            identities,
            session: created_session,
            raw_session_token,
            created,
        });
    }

    Err(ApiProblem::internal(
        "failed to resolve or create email user session",
    ))
}

/// Sends a single-use Magic Link email and returns a uniform `202 Accepted` response
/// to prevent email address enumeration.
#[utoipa::path(
    post,
    path = "/api/v1/auth/email/magic-link/start",
    tag = "Auth",
    request_body = EmailAuthStartRequest,
    responses(
        (status = 202, description = "Magic Link request accepted", body = EmailActionAcceptedResponse),
        (status = 400, description = "Invalid email or return_to", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Email Magic Link authentication disabled", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn email_magic_link_start(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    payload: Result<Json<EmailAuthStartRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<EmailActionAcceptedResponse>), ApiProblem> {
    let effective = resolve_effective_email(&state).await?;
    if !effective.capabilities.magic_link_enabled {
        return Err(ApiProblem::not_found(
            "email_magic_link_disabled",
            "email Magic Link authentication is not enabled",
        ));
    }

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;

    let email = normalize_and_validate_email(&req.email)
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let runtime = state.runtime_config.load();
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
    let return_to = match req.return_to.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_return_to(raw)?),
        _ => None,
    };

    let (client_ip, _) = extract_ip_and_ua(&state, peer_ip, &headers);
    let norm_ip = normalize_rate_limit_ip(client_ip);
    let email_hash = sha256_hex(&email);

    check_email_rate_limit(
        &state,
        &format!("rl:email:magic:start:ip:{norm_ip}"),
        runtime.email.rate_limit_max_requests,
        runtime.email.rate_limit_window_secs,
    )
    .await?;
    check_email_rate_limit(
        &state,
        &format!("rl:email:magic:start:email:{email_hash}"),
        runtime.email.rate_limit_max_requests,
        runtime.email.rate_limit_window_secs,
    )
    .await?;

    let raw_token = generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
    let token_hash = sha256_hex(raw_token.expose_secret());
    let cache_key = format!("{MAGIC_LINK_CACHE_PREFIX}{token_hash}");

    let ttl_secs = runtime.email.magic_link_ttl_secs;
    let expires_at_unix = state
        .clock
        .now()
        .unix_timestamp()
        .saturating_add(i64::try_from(ttl_secs).unwrap_or(600));
    let invite_code_hash = hash_optional_invite_code(req.invite_code.as_deref())?;
    let stored = StoredMagicLink {
        email: email.clone(),
        return_to,
        expires_at_unix,
        invite_code_hash,
    };
    let serialized = serde_json::to_string(&stored)
        .map_err(|_| ApiProblem::internal("failed to serialize magic link challenge"))?;
    state
        .cache
        .set_ex(&cache_key, &serialized, Duration::from_secs(ttl_secs))
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let action_url = format!(
        "{}?token={}",
        runtime.oidc.endpoint("/login/magic-link"),
        raw_token.expose_secret()
    );
    let locale = resolve_locale(req.locale.as_deref(), &headers);
    let rendered = render_magic_link(
        locale,
        &runtime.branding.name,
        &action_url,
        (ttl_secs / 60).max(1),
    );

    if let Err(err) = effective
        .sender
        .send(EmailMessage {
            to: email,
            subject: rendered.subject,
            text_body: rendered.text_body,
            html_body: Some(rendered.html_body),
        })
        .await
    {
        let _ = state.cache.delete(&cache_key).await;
        return Err(ApiProblem::from_core_error(&err));
    }

    Ok((
        StatusCode::ACCEPTED,
        Json(EmailActionAcceptedResponse {
            status: "accepted".to_owned(),
            expires_in_secs: ttl_secs,
        }),
    ))
}

/// Atomically consumes a Magic Link token via `GETDEL`, resolves/creates the `("email", email)`
/// identity (without silent account merging), and issues an SSO session.
#[utoipa::path(
    post,
    path = "/api/v1/auth/email/magic-link/verify",
    tag = "Auth",
    request_body = EmailMagicLinkVerifyRequest,
    responses(
        (status = 200, description = "Magic Link verified and SSO session issued", body = EmailAuthResponse),
        (status = 400, description = "Malformed request or invalid return_to", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Invalid, expired, or already-used Magic Link token", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Email Magic Link authentication disabled", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn email_magic_link_verify(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    payload: Result<Json<EmailMagicLinkVerifyRequest>, JsonRejection>,
) -> Result<Response, ApiProblem> {
    let effective = resolve_effective_email(&state).await?;
    if !effective.capabilities.magic_link_enabled {
        return Err(ApiProblem::not_found(
            "email_magic_link_disabled",
            "email Magic Link authentication is not enabled",
        ));
    }

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;
    let raw_token = req.token.trim();
    if raw_token.is_empty() || raw_token.len() > 256 {
        return Err(ApiProblem::bad_request(
            "invalid_magic_link_token",
            "token must not be empty",
        ));
    }
    let override_return_to = match req.return_to.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_return_to(raw)?),
        _ => None,
    };

    let runtime = state.runtime_config.load();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let norm_ip = normalize_rate_limit_ip(client_ip);

    check_email_rate_limit(
        &state,
        &format!("rl:email:magic:verify:ip:{norm_ip}"),
        runtime.email.rate_limit_max_requests.saturating_mul(2),
        runtime.email.rate_limit_window_secs,
    )
    .await?;

    let cache_key = format!("{MAGIC_LINK_CACHE_PREFIX}{}", sha256_hex(raw_token));
    let raw_stored = state
        .cache
        .get_del(&cache_key)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .ok_or_else(|| {
            ApiProblem::unauthorized(
                "magic_link_invalid",
                "invalid, expired, or already used Magic Link",
            )
        })?;

    let stored: StoredMagicLink = serde_json::from_str(&raw_stored)
        .map_err(|_| ApiProblem::internal("corrupted magic link cache entry"))?;
    if state.clock.now().unix_timestamp() > stored.expires_at_unix {
        return Err(ApiProblem::unauthorized(
            "magic_link_invalid",
            "invalid, expired, or already used Magic Link",
        ));
    }

    let redirect_to = override_return_to.or(stored.return_to);
    let invite_code_hash = match stored.invite_code_hash {
        Some(h) => Some(h),
        None => hash_optional_invite_code(req.invite_code.as_deref())?,
    };
    let resolved = resolve_or_create_email_user_session(
        &state,
        &stored.email,
        "magic_link",
        "auth.email_magic_link_login",
        runtime.session_ttl,
        redirect_to.clone(),
        client_ip,
        user_agent,
        invite_code_hash.as_deref(),
    )
    .await?;

    match resolved {
        ResolvedUserSession::Authenticated {
            user,
            identities,
            session,
            raw_session_token,
            created,
        } => build_sso_json_response(
            &state,
            &raw_session_token,
            EmailAuthResponse {
                user: Some(ProfileResponse::from_domain(&user, &identities)),
                session_id: Some(session.id.as_uuid()),
                created,
                redirect_to,
                mfa_required: false,
                mfa_challenge: None,
                mfa_methods: Vec::new(),
                mfa_expires_in_secs: None,
            },
        ),
        ResolvedUserSession::MfaRequired { pending, created } => Ok((
            StatusCode::OK,
            Json(EmailAuthResponse {
                user: None,
                session_id: None,
                created,
                redirect_to,
                mfa_required: true,
                mfa_challenge: Some(pending.mfa_challenge),
                mfa_methods: pending.mfa_methods,
                mfa_expires_in_secs: Some(pending.expires_in_secs),
            }),
        )
            .into_response()),
    }
}

/// Generates a 6-digit CSPRNG Email OTP, stores its hash in `CacheStore`, sends it via `EmailSender`,
/// and returns a uniform `202 Accepted` response.
#[utoipa::path(
    post,
    path = "/api/v1/auth/email/otp/start",
    tag = "Auth",
    request_body = EmailAuthStartRequest,
    responses(
        (status = 202, description = "Email OTP request accepted", body = EmailActionAcceptedResponse),
        (status = 400, description = "Invalid email or return_to", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Email OTP authentication disabled", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn email_otp_start(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    payload: Result<Json<EmailAuthStartRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<EmailActionAcceptedResponse>), ApiProblem> {
    let effective = resolve_effective_email(&state).await?;
    if !effective.capabilities.otp_enabled {
        return Err(ApiProblem::not_found(
            "email_otp_disabled",
            "email OTP authentication is not enabled",
        ));
    }

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;

    let email = normalize_and_validate_email(&req.email)
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let runtime = state.runtime_config.load();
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
    let return_to = match req.return_to.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_return_to(raw)?),
        _ => None,
    };

    let (client_ip, _) = extract_ip_and_ua(&state, peer_ip, &headers);
    let norm_ip = normalize_rate_limit_ip(client_ip);
    let email_hash = sha256_hex(&email);

    check_email_rate_limit(
        &state,
        &format!("rl:email:otp:start:ip:{norm_ip}"),
        runtime.email.rate_limit_max_requests,
        runtime.email.rate_limit_window_secs,
    )
    .await?;
    check_email_rate_limit(
        &state,
        &format!("rl:email:otp:start:email:{email_hash}"),
        runtime.email.rate_limit_max_requests,
        runtime.email.rate_limit_window_secs,
    )
    .await?;

    let otp_code =
        generate_numeric_otp(EMAIL_OTP_DIGITS).map_err(|err| ApiProblem::from_core_error(&err))?;
    let challenge_id = generate_opaque_token(16)
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .expose_secret()
        .to_owned();

    let ttl_secs = runtime.email.otp_ttl_secs;
    let expires_at_unix = state
        .clock
        .now()
        .unix_timestamp()
        .saturating_add(i64::try_from(ttl_secs).unwrap_or(600));
    let invite_code_hash = hash_optional_invite_code(req.invite_code.as_deref())?;
    let stored = StoredEmailOtp {
        code_hash: otp_code_hash(&challenge_id, otp_code.expose_secret()),
        challenge_id,
        return_to,
        expires_at_unix,
        invite_code_hash,
    };
    let serialized = serde_json::to_string(&stored)
        .map_err(|_| ApiProblem::internal("failed to serialize email OTP challenge"))?;

    let cache_key = format!("{EMAIL_OTP_CACHE_PREFIX}{email_hash}");
    state
        .cache
        .set_ex(&cache_key, &serialized, Duration::from_secs(ttl_secs))
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let locale = resolve_locale(req.locale.as_deref(), &headers);
    let rendered = render_email_otp(
        locale,
        &runtime.branding.name,
        otp_code.expose_secret(),
        (ttl_secs / 60).max(1),
    );

    if let Err(err) = effective
        .sender
        .send(EmailMessage {
            to: email,
            subject: rendered.subject,
            text_body: rendered.text_body,
            html_body: Some(rendered.html_body),
        })
        .await
    {
        let _ = state.cache.delete(&cache_key).await;
        return Err(ApiProblem::from_core_error(&err));
    }

    Ok((
        StatusCode::ACCEPTED,
        Json(EmailActionAcceptedResponse {
            status: "accepted".to_owned(),
            expires_in_secs: ttl_secs,
        }),
    ))
}

/// Verifies a 6-digit Email OTP with an atomic bounded retry counter (default max 5 attempts)
/// and atomic `GETDEL` single-use consumption, then issues an SSO session.
#[utoipa::path(
    post,
    path = "/api/v1/auth/email/otp/verify",
    tag = "Auth",
    request_body = EmailOtpVerifyRequest,
    responses(
        (status = 200, description = "Email OTP verified and SSO session issued", body = EmailAuthResponse),
        (status = 400, description = "Malformed request or invalid return_to", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Invalid, expired, or already-used OTP code", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Email OTP authentication disabled", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit or max OTP attempts exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn email_otp_verify(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    payload: Result<Json<EmailOtpVerifyRequest>, JsonRejection>,
) -> Result<Response, ApiProblem> {
    let effective = resolve_effective_email(&state).await?;
    if !effective.capabilities.otp_enabled {
        return Err(ApiProblem::not_found(
            "email_otp_disabled",
            "email OTP authentication is not enabled",
        ));
    }

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;
    let email = normalize_and_validate_email(&req.email)
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let code = req.code.trim();
    if code.len() != EMAIL_OTP_DIGITS || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ApiProblem::bad_request(
            "invalid_otp_code",
            "code must be a 6-digit numeric string",
        ));
    }
    let override_return_to = match req.return_to.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_return_to(raw)?),
        _ => None,
    };

    let runtime = state.runtime_config.load();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let norm_ip = normalize_rate_limit_ip(client_ip);
    let email_hash = sha256_hex(&email);

    check_email_rate_limit(
        &state,
        &format!("rl:email:otp:verify:ip:{norm_ip}"),
        runtime.email.rate_limit_max_requests.saturating_mul(3),
        runtime.email.rate_limit_window_secs,
    )
    .await?;
    check_email_rate_limit(
        &state,
        &format!("rl:email:otp:verify:email:{email_hash}"),
        runtime.email.rate_limit_max_requests.saturating_mul(2),
        runtime.email.rate_limit_window_secs,
    )
    .await?;

    let cache_key = format!("{EMAIL_OTP_CACHE_PREFIX}{email_hash}");
    let raw_stored = state
        .cache
        .get(&cache_key)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .ok_or_else(|| {
            ApiProblem::unauthorized(
                "email_otp_invalid",
                "invalid, expired, or already used email OTP code",
            )
        })?;
    let stored: StoredEmailOtp = serde_json::from_str(&raw_stored)
        .map_err(|_| ApiProblem::internal("corrupted email OTP cache entry"))?;
    if state.clock.now().unix_timestamp() > stored.expires_at_unix {
        let _ = state.cache.delete(&cache_key).await;
        return Err(ApiProblem::unauthorized(
            "email_otp_invalid",
            "invalid, expired, or already used email OTP code",
        ));
    }

    // Atomic per-challenge attempt counter (max `otp_max_attempts`, default 5).
    let attempts_key = format!("{EMAIL_OTP_ATTEMPTS_PREFIX}{}", stored.challenge_id);
    let attempt_outcome = state
        .cache
        .check_rate_limit(
            &attempts_key,
            runtime.email.otp_max_attempts.max(1),
            Duration::from_secs(runtime.email.otp_ttl_secs.max(60)),
            state.clock.now(),
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if !attempt_outcome.allowed {
        let _ = state.cache.delete(&cache_key).await;
        return Err(ApiProblem::too_many_requests(
            attempt_outcome.reset_after_secs,
        ));
    }

    let provided_hash = otp_code_hash(&stored.challenge_id, code);
    if !constant_time_eq(provided_hash.as_bytes(), stored.code_hash.as_bytes()) {
        if attempt_outcome.remaining == 0 {
            let _ = state.cache.delete(&cache_key).await;
        }
        return Err(ApiProblem::unauthorized(
            "email_otp_invalid",
            "invalid, expired, or already used email OTP code",
        ));
    }

    // Atomic single-use consumption via GETDEL to defeat concurrent replay races.
    let consumed_raw = state
        .cache
        .get_del(&cache_key)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .ok_or_else(|| {
            ApiProblem::unauthorized(
                "email_otp_invalid",
                "invalid, expired, or already used email OTP code",
            )
        })?;
    let consumed: StoredEmailOtp = serde_json::from_str(&consumed_raw)
        .map_err(|_| ApiProblem::internal("corrupted email OTP cache entry"))?;
    if consumed.challenge_id != stored.challenge_id {
        return Err(ApiProblem::unauthorized(
            "email_otp_invalid",
            "invalid, expired, or already used email OTP code",
        ));
    }
    let _ = state.cache.delete(&attempts_key).await;

    let redirect_to = override_return_to.or(consumed.return_to);
    let invite_code_hash = match consumed.invite_code_hash {
        Some(h) => Some(h),
        None => hash_optional_invite_code(req.invite_code.as_deref())?,
    };
    let resolved = resolve_or_create_email_user_session(
        &state,
        &email,
        "email_otp",
        "auth.email_otp_login",
        runtime.session_ttl,
        redirect_to.clone(),
        client_ip,
        user_agent,
        invite_code_hash.as_deref(),
    )
    .await?;

    match resolved {
        ResolvedUserSession::Authenticated {
            user,
            identities,
            session,
            raw_session_token,
            created,
        } => build_sso_json_response(
            &state,
            &raw_session_token,
            EmailAuthResponse {
                user: Some(ProfileResponse::from_domain(&user, &identities)),
                session_id: Some(session.id.as_uuid()),
                created,
                redirect_to,
                mfa_required: false,
                mfa_challenge: None,
                mfa_methods: Vec::new(),
                mfa_expires_in_secs: None,
            },
        ),
        ResolvedUserSession::MfaRequired { pending, created } => Ok((
            StatusCode::OK,
            Json(EmailAuthResponse {
                user: None,
                session_id: None,
                created,
                redirect_to,
                mfa_required: true,
                mfa_challenge: Some(pending.mfa_challenge),
                mfa_methods: pending.mfa_methods,
                mfa_expires_in_secs: Some(pending.expires_in_secs),
            }),
        )
            .into_response()),
    }
}

/// Sends a single-use email verification link for the authenticated user's email address
/// (or a newly specified email address). Requires valid session + CSRF token.
#[utoipa::path(
    post,
    path = "/api/v1/profile/email/verify/start",
    tag = "Profile",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = EmailVerifyStartRequest,
    responses(
        (status = 202, description = "Verification email dispatched", body = EmailActionAcceptedResponse),
        (status = 400, description = "Missing or invalid email address", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Email delivery is not enabled", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "Email is already verified", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn profile_email_verify_start(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    auth: AuthenticatedSession,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<(StatusCode, Json<EmailActionAcceptedResponse>), ApiProblem> {
    verify_csrf(&state, &headers)?;
    crate::http::session::reject_if_impersonated(&auth.session)?;

    let effective = resolve_effective_email(&state).await?;
    if !effective.capabilities.verification_enabled {
        return Err(ApiProblem::not_found(
            "email_disabled",
            "transactional email delivery is not enabled",
        ));
    }

    let req: EmailVerifyStartRequest = if body.is_empty() {
        EmailVerifyStartRequest::default()
    } else {
        serde_json::from_slice(&body).map_err(|_| {
            ApiProblem::bad_request("invalid_json", "request body must be valid JSON")
        })?
    };

    let raw_email = req
        .email
        .as_deref()
        .or(auth.user.email.as_deref())
        .ok_or_else(|| {
            ApiProblem::bad_request(
                "missing_email",
                "user has no email address; provide an email in the request body",
            )
        })?;
    let email =
        normalize_and_validate_email(raw_email).map_err(|err| ApiProblem::from_core_error(&err))?;

    if auth.user.email.as_deref() == Some(email.as_str()) && auth.user.email_verified_at.is_some() {
        return Err(ApiProblem::conflict(
            "email_already_verified",
            "this email address is already verified",
        ));
    }

    let runtime = state.runtime_config.load();
    let (client_ip, _) = extract_ip_and_ua(&state, peer_ip, &headers);
    let norm_ip = normalize_rate_limit_ip(client_ip);

    check_email_rate_limit(
        &state,
        &format!("rl:email:verify:start:ip:{norm_ip}"),
        runtime.email.rate_limit_max_requests,
        runtime.email.rate_limit_window_secs,
    )
    .await?;
    check_email_rate_limit(
        &state,
        &format!("rl:email:verify:start:user:{}", auth.user.id.as_uuid()),
        runtime.email.rate_limit_max_requests,
        runtime.email.rate_limit_window_secs,
    )
    .await?;

    let raw_token = generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
    let token_hash = sha256_hex(raw_token.expose_secret());
    let cache_key = format!("{EMAIL_VERIFY_CACHE_PREFIX}{token_hash}");

    let ttl_secs = runtime.email.verification_ttl_secs;
    let expires_at_unix = state
        .clock
        .now()
        .unix_timestamp()
        .saturating_add(i64::try_from(ttl_secs).unwrap_or(3600));
    let stored = StoredEmailVerification {
        user_id: auth.user.id,
        email: email.clone(),
        expires_at_unix,
    };
    let serialized = serde_json::to_string(&stored)
        .map_err(|_| ApiProblem::internal("failed to serialize email verification challenge"))?;
    state
        .cache
        .set_ex(&cache_key, &serialized, Duration::from_secs(ttl_secs))
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let action_url = format!(
        "{}?token={}",
        runtime.oidc.endpoint("/verify-email"),
        raw_token.expose_secret()
    );
    let locale = resolve_locale(auth.user.locale.as_deref(), &headers);
    let rendered = render_email_verification(
        locale,
        &runtime.branding.name,
        &action_url,
        (ttl_secs / 60).max(1),
    );

    if let Err(err) = effective
        .sender
        .send(EmailMessage {
            to: email,
            subject: rendered.subject,
            text_body: rendered.text_body,
            html_body: Some(rendered.html_body),
        })
        .await
    {
        let _ = state.cache.delete(&cache_key).await;
        return Err(ApiProblem::from_core_error(&err));
    }

    Ok((
        StatusCode::ACCEPTED,
        Json(EmailActionAcceptedResponse {
            status: "accepted".to_owned(),
            expires_in_secs: ttl_secs,
        }),
    ))
}

/// Issues a single-use email verification token and sends a verification email if an `EmailSender`
/// is active. Returns `Ok(true)` if an email was sent, `Ok(false)` if email delivery is disabled.
pub(crate) async fn send_verification_email_if_enabled(
    state: &AppState,
    user_id: UserId,
    normalized_email: &str,
    locale_hint: Option<&str>,
    headers: &HeaderMap,
) -> Result<bool, ApiProblem> {
    let effective = resolve_effective_email(state).await?;
    if !effective.capabilities.verification_enabled {
        return Ok(false);
    }

    let runtime = state.runtime_config.load();
    let raw_token = generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
    let token_hash = sha256_hex(raw_token.expose_secret());
    let cache_key = format!("{EMAIL_VERIFY_CACHE_PREFIX}{token_hash}");

    let ttl_secs = runtime.email.verification_ttl_secs;
    let expires_at_unix = state
        .clock
        .now()
        .unix_timestamp()
        .saturating_add(i64::try_from(ttl_secs).unwrap_or(3600));
    let stored = StoredEmailVerification {
        user_id,
        email: normalized_email.to_owned(),
        expires_at_unix,
    };
    let serialized = serde_json::to_string(&stored)
        .map_err(|_| ApiProblem::internal("failed to serialize email verification challenge"))?;
    state
        .cache
        .set_ex(&cache_key, &serialized, Duration::from_secs(ttl_secs))
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let action_url = format!(
        "{}?token={}",
        runtime.oidc.endpoint("/verify-email"),
        raw_token.expose_secret()
    );
    let locale = resolve_locale(locale_hint, headers);
    let rendered = render_email_verification(
        locale,
        &runtime.branding.name,
        &action_url,
        (ttl_secs / 60).max(1),
    );

    if let Err(err) = effective
        .sender
        .send(EmailMessage {
            to: normalized_email.to_owned(),
            subject: rendered.subject,
            text_body: rendered.text_body,
            html_body: Some(rendered.html_body),
        })
        .await
    {
        let _ = state.cache.delete(&cache_key).await;
        return Err(ApiProblem::from_core_error(&err));
    }

    Ok(true)
}

/// Atomically consumes an email verification token via `GETDEL`, sets `users.email` and
/// `users.email_verified_at`, links `("email", email)` if unclaimed, and records an audit log entry.
#[utoipa::path(
    post,
    path = "/api/v1/email/verify/confirm",
    tag = "Profile",
    request_body = EmailVerifyConfirmRequest,
    responses(
        (status = 200, description = "Email address verified", body = EmailVerifyConfirmResponse),
        (status = 400, description = "Malformed request", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Invalid, expired, or already-used verification token", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn email_verify_confirm(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    payload: Result<Json<EmailVerifyConfirmRequest>, JsonRejection>,
) -> Result<Json<EmailVerifyConfirmResponse>, ApiProblem> {
    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;
    let raw_token = req.token.trim();
    if raw_token.is_empty() || raw_token.len() > 256 {
        return Err(ApiProblem::bad_request(
            "invalid_verification_token",
            "token must not be empty",
        ));
    }

    let runtime = state.runtime_config.load();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let norm_ip = normalize_rate_limit_ip(client_ip);

    check_email_rate_limit(
        &state,
        &format!("rl:email:verify:confirm:ip:{norm_ip}"),
        runtime.email.rate_limit_max_requests.saturating_mul(2),
        runtime.email.rate_limit_window_secs,
    )
    .await?;

    let cache_key = format!("{EMAIL_VERIFY_CACHE_PREFIX}{}", sha256_hex(raw_token));
    let raw_stored = state
        .cache
        .get_del(&cache_key)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .ok_or_else(|| {
            ApiProblem::unauthorized(
                "email_verification_invalid",
                "invalid, expired, or already used email verification token",
            )
        })?;
    let stored: StoredEmailVerification = serde_json::from_str(&raw_stored)
        .map_err(|_| ApiProblem::internal("corrupted email verification cache entry"))?;
    if state.clock.now().unix_timestamp() > stored.expires_at_unix {
        return Err(ApiProblem::unauthorized(
            "email_verification_invalid",
            "invalid, expired, or already used email verification token",
        ));
    }

    let now = state.clock.now();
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
        return Err(ApiProblem::unauthorized(
            "email_verification_invalid",
            "user account no longer exists",
        ));
    };

    user.email = Some(stored.email.clone());
    user.email_verified_at = Some(now);
    user.updated_at = now;
    tx.update_user(&user)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    // Explicitly link ("email", normalized_email) if no other user owns it (never merge accounts).
    let existing_identity = tx
        .find_identity_by_provider(EMAIL_PROVIDER_ID, &stored.email)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    if existing_identity.is_none() {
        tx.create_identity(&UserIdentity {
            id: IdentityId::new_at(now),
            user_id: user.id,
            provider: EMAIL_PROVIDER_ID.to_owned(),
            provider_user_id: stored.email.clone(),
            metadata: json!({ "verified_via": "profile_email_verification" }),
            linked_at: now,
        })
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    }

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(user.id),
        event_type: "user.email_verified".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({ "email_verified": true }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(EmailVerifyConfirmResponse {
        verified: true,
        email: stored.email,
    }))
}

/// Starts an explicit authenticated email identity linking flow by sending a 6-digit OTP
/// to prove mailbox ownership (CSRF-protected; forbidden while impersonating).
#[utoipa::path(
    post,
    path = "/api/v1/profile/identities/email/start",
    tag = "Profile",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = StartEmailIdentityLinkRequest,
    responses(
        (status = 202, description = "Email identity linking OTP dispatched", body = StartEmailIdentityLinkResponse),
        (status = 400, description = "Invalid or disposable email address", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed or impersonated session blocked", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Email delivery is not enabled", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "Email identity is already linked to an account", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn profile_email_identity_link_start(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    auth: AuthenticatedSession,
    headers: HeaderMap,
    payload: Result<Json<StartEmailIdentityLinkRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<StartEmailIdentityLinkResponse>), ApiProblem> {
    verify_csrf(&state, &headers)?;
    crate::http::session::reject_if_impersonated(&auth.session)?;
    {
        let mut tx = state
            .storage
            .begin()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        crate::http::session::require_fresh_step_up(&state, tx.as_mut(), &auth.session).await?;
        tx.commit()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
    }

    let effective = resolve_effective_email(&state).await?;
    if !effective.capabilities.verification_enabled {
        return Err(ApiProblem::not_found(
            "email_disabled",
            "transactional email delivery is not enabled",
        ));
    }

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;
    let email = normalize_and_validate_email(&req.email)
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let runtime = state.runtime_config.load();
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

    let (client_ip, _) = extract_ip_and_ua(&state, peer_ip, &headers);
    let norm_ip = normalize_rate_limit_ip(client_ip);
    let email_hash = sha256_hex(&email);

    check_email_rate_limit(
        &state,
        &format!("rl:email:link:start:ip:{norm_ip}"),
        runtime.email.rate_limit_max_requests,
        runtime.email.rate_limit_window_secs,
    )
    .await?;
    check_email_rate_limit(
        &state,
        &format!("rl:email:link:start:user:{}", auth.user.id.as_uuid()),
        runtime.email.rate_limit_max_requests,
        runtime.email.rate_limit_window_secs,
    )
    .await?;
    check_email_rate_limit(
        &state,
        &format!("rl:email:link:start:email:{email_hash}"),
        runtime.email.rate_limit_max_requests,
        runtime.email.rate_limit_window_secs,
    )
    .await?;

    {
        let mut tx = state
            .storage
            .begin()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let existing = tx
            .find_identity_by_provider(EMAIL_PROVIDER_ID, &email)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        tx.commit()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        if existing.is_some() {
            return Err(ApiProblem::conflict(
                "email_identity_already_linked",
                "this email address is already linked to an account",
            ));
        }
    }

    let otp_code =
        generate_numeric_otp(EMAIL_OTP_DIGITS).map_err(|err| ApiProblem::from_core_error(&err))?;
    let challenge_id = generate_opaque_token(24)
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .expose_secret()
        .to_owned();
    let challenge_hash = sha256_hex(&challenge_id);
    let cache_key = format!("{EMAIL_LINK_CACHE_PREFIX}{challenge_hash}");

    let ttl_secs = runtime.email.otp_ttl_secs;
    let expires_at_unix = state
        .clock
        .now()
        .unix_timestamp()
        .saturating_add(i64::try_from(ttl_secs).unwrap_or(600));
    let stored = StoredEmailIdentityLink {
        user_id: auth.user.id,
        email: email.clone(),
        code_hash: email_link_code_hash(&challenge_id, otp_code.expose_secret()),
        expires_at_unix,
    };
    let serialized = serde_json::to_string(&stored)
        .map_err(|_| ApiProblem::internal("failed to serialize email link challenge"))?;
    state
        .cache
        .set_ex(&cache_key, &serialized, Duration::from_secs(ttl_secs))
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let locale = resolve_locale(
        req.locale.as_deref().or(auth.user.locale.as_deref()),
        &headers,
    );
    let rendered = render_email_otp(
        locale,
        &runtime.branding.name,
        otp_code.expose_secret(),
        (ttl_secs / 60).max(1),
    );

    if let Err(err) = effective
        .sender
        .send(EmailMessage {
            to: email,
            subject: rendered.subject,
            text_body: rendered.text_body,
            html_body: Some(rendered.html_body),
        })
        .await
    {
        let _ = state.cache.delete(&cache_key).await;
        return Err(ApiProblem::from_core_error(&err));
    }

    Ok((
        StatusCode::ACCEPTED,
        Json(StartEmailIdentityLinkResponse {
            challenge_id,
            expires_in_secs: ttl_secs,
        }),
    ))
}

/// Confirms an explicit authenticated email identity linking challenge with its 6-digit OTP code,
/// linking `("email", normalized_email)` to the authenticated user (CSRF-protected; forbidden while impersonating).
#[utoipa::path(
    post,
    path = "/api/v1/profile/identities/email/confirm",
    tag = "Profile",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = ConfirmEmailIdentityLinkRequest,
    responses(
        (status = 200, description = "Email identity linked and updated user profile returned", body = ProfileResponse),
        (status = 400, description = "Malformed request, challenge_id, or OTP code", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated or invalid/expired OTP challenge", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed or impersonated session blocked", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "Email identity is already linked to an account", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit or max OTP attempts exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn profile_email_identity_link_confirm(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    auth: AuthenticatedSession,
    headers: HeaderMap,
    payload: Result<Json<ConfirmEmailIdentityLinkRequest>, JsonRejection>,
) -> Result<Json<ProfileResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    crate::http::session::reject_if_impersonated(&auth.session)?;
    {
        let mut tx = state
            .storage
            .begin()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        crate::http::session::require_fresh_step_up(&state, tx.as_mut(), &auth.session).await?;
        tx.commit()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
    }

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;
    let challenge_id = req.challenge_id.trim();
    if challenge_id.is_empty() || challenge_id.len() > 256 {
        return Err(ApiProblem::bad_request(
            "invalid_challenge_id",
            "challenge_id must be a non-empty string",
        ));
    }
    let code = req.code.trim();
    if code.len() != EMAIL_OTP_DIGITS || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ApiProblem::bad_request(
            "invalid_otp_code",
            "code must be a 6-digit numeric string",
        ));
    }

    let runtime = state.runtime_config.load();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let norm_ip = normalize_rate_limit_ip(client_ip);

    check_email_rate_limit(
        &state,
        &format!("rl:email:link:confirm:ip:{norm_ip}"),
        runtime.email.rate_limit_max_requests.saturating_mul(3),
        runtime.email.rate_limit_window_secs,
    )
    .await?;
    check_email_rate_limit(
        &state,
        &format!("rl:email:link:confirm:user:{}", auth.user.id.as_uuid()),
        runtime.email.rate_limit_max_requests.saturating_mul(2),
        runtime.email.rate_limit_window_secs,
    )
    .await?;

    let challenge_hash = sha256_hex(challenge_id);
    let cache_key = format!("{EMAIL_LINK_CACHE_PREFIX}{challenge_hash}");
    let raw_stored = state
        .cache
        .get(&cache_key)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .ok_or_else(|| {
            ApiProblem::unauthorized(
                "email_link_invalid",
                "email link challenge is invalid, expired, or already used",
            )
        })?;
    let stored: StoredEmailIdentityLink = serde_json::from_str(&raw_stored)
        .map_err(|_| ApiProblem::internal("corrupted email link challenge cache entry"))?;

    let now = state.clock.now();
    if now.unix_timestamp() > stored.expires_at_unix {
        let _ = state.cache.delete(&cache_key).await;
        return Err(ApiProblem::unauthorized(
            "email_link_invalid",
            "email link challenge is invalid, expired, or already used",
        ));
    }

    // Strictly bind challenge ownership to the authenticated user (never delete another user's challenge).
    if stored.user_id != auth.user.id {
        return Err(ApiProblem::unauthorized(
            "email_link_invalid",
            "email link challenge is invalid, expired, or already used",
        ));
    }

    // Atomic per-challenge attempt counter (max `otp_max_attempts`, default 5).
    let attempts_key = format!("{EMAIL_LINK_ATTEMPTS_PREFIX}{challenge_hash}");
    let attempt_outcome = state
        .cache
        .check_rate_limit(
            &attempts_key,
            runtime.email.otp_max_attempts.max(1),
            Duration::from_secs(runtime.email.otp_ttl_secs.max(60)),
            now,
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if !attempt_outcome.allowed {
        let _ = state.cache.delete(&cache_key).await;
        return Err(ApiProblem::too_many_requests(
            attempt_outcome.reset_after_secs,
        ));
    }

    let provided_hash = email_link_code_hash(challenge_id, code);
    if !constant_time_eq(provided_hash.as_bytes(), stored.code_hash.as_bytes()) {
        if attempt_outcome.remaining == 0 {
            let _ = state.cache.delete(&cache_key).await;
        }
        return Err(ApiProblem::unauthorized(
            "email_link_invalid",
            "email link challenge is invalid, expired, or already used",
        ));
    }

    // Atomic single-use consumption via GETDEL.
    let consumed_raw = state
        .cache
        .get_del(&cache_key)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .ok_or_else(|| {
            ApiProblem::unauthorized(
                "email_link_invalid",
                "email link challenge is invalid, expired, or already used",
            )
        })?;
    let consumed: StoredEmailIdentityLink = serde_json::from_str(&consumed_raw)
        .map_err(|_| ApiProblem::internal("corrupted email link challenge cache entry"))?;
    if consumed.user_id != auth.user.id || consumed.email != stored.email {
        return Err(ApiProblem::unauthorized(
            "email_link_invalid",
            "email link challenge is invalid, expired, or already used",
        ));
    }
    let _ = state.cache.delete(&attempts_key).await;

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let Some(mut user) = tx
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

    if tx
        .find_identity_by_provider(EMAIL_PROVIDER_ID, &consumed.email)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .is_some()
    {
        let _ = tx.rollback().await;
        return Err(ApiProblem::conflict(
            "email_identity_already_linked",
            "this email address is already linked to an account",
        ));
    }

    let identity_id = IdentityId::new_at(now);
    let create_res = tx
        .create_identity(&UserIdentity {
            id: identity_id,
            user_id: user.id,
            provider: EMAIL_PROVIDER_ID.to_owned(),
            provider_user_id: consumed.email.clone(),
            metadata: json!({ "method": "email_otp_link" }),
            linked_at: now,
        })
        .await;
    if let Err(idwick_core::CoreError::Conflict(_)) = create_res {
        let _ = tx.rollback().await;
        return Err(ApiProblem::conflict(
            "email_identity_already_linked",
            "this email address is already linked to an account",
        ));
    }
    create_res.map_err(|err| ApiProblem::from_core_error(&err))?;

    if user.email.is_none() {
        user.email = Some(consumed.email.clone());
        user.email_verified_at = Some(now);
        user.updated_at = now;
        user = tx
            .update_user(&user)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
    } else if user.email.as_deref() == Some(consumed.email.as_str())
        && user.email_verified_at.is_none()
    {
        user.email_verified_at = Some(now);
        user.updated_at = now;
        user = tx
            .update_user(&user)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
    }

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(user.id),
        event_type: "identity.linked".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "identity_id": identity_id.as_uuid(),
            "provider": EMAIL_PROVIDER_ID,
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    let identities = tx
        .list_identities_for_user(user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let credentials = tx
        .list_credentials_for_user(user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let has_password = credentials
        .iter()
        .any(|c| c.kind == CREDENTIAL_KIND_PASSWORD);

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(
        ProfileResponse::from_domain(&user, &identities).with_has_password(has_password),
    ))
}
