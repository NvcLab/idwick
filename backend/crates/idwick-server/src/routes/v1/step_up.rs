//! Headless Step-Up Authentication API (`/api/v1/auth/step-up/*`):
//! - `GET  /api/v1/auth/step-up/methods`
//! - `POST /api/v1/auth/step-up/passkey/start`
//! - `POST /api/v1/auth/step-up/email-otp/start`
//! - `POST /api/v1/auth/step-up/verify`
//! - `POST /api/v1/auth/step-up/reauth/{provider}`
//!
//! Security invariants:
//! - Rejects impersonated sessions (`403 impersonation_forbidden`) on ALL endpoints.
//! - Enforces dual-layer CSRF + per-IP and per-user rate limits on all state-changing endpoints.
//! - Atomically rotates `session_hash` via `rotate_session_step_up` on every successful verification
//!   so pre-elevation session cookies are immediately invalidated (anti-session-fixation).
//! - Records `auth.step_up_succeeded` / `auth.step_up_failed` in `audit_logs`.

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::header::{CACHE_CONTROL, PRAGMA, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use idwick_core::domain::{
    ACR_AAL1, ACR_AAL2, AuditLogEntry, AuthAssuranceLevel, CREDENTIAL_KIND_PASSKEY,
    CREDENTIAL_KIND_PASSWORD, CREDENTIAL_KIND_TOTP,
};
use idwick_core::ids::AuditLogId;
use idwick_core::ports::{EmailMessage, ProviderKind};
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::{
    constant_time_eq, decrypt_totp_secret, generate_numeric_otp, generate_opaque_token, sha256_hex,
    verify_password, verify_totp_code_at,
};
use idwick_providers::render_mfa_email_otp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::http::problem::ApiProblem;
use crate::http::rate_limit::RateLimitBucket;
use crate::http::registration::resolve_effective_registration_policy_in_tx;
use crate::http::session::{
    AllowPendingDeletionSession, reject_if_impersonated, validate_return_to, verify_csrf,
};
use crate::http::{build_sso_json_response, extract_ip_and_ua, resolve_locale};
use crate::routes::oidc::OptionalPeerIp;
use crate::routes::v1::auth::{AuthTransactionMode, start_provider_auth_tx};
use crate::routes::v1::dto::TelegramLoginWidgetRequest;
use crate::routes::v1::email::resolve_effective_email;
use crate::routes::v1::mfa::{effective_last_totp_step, record_last_totp_step_in_cache};
use crate::state::AppState;

#[cfg(feature = "provider-webauthn")]
const STEP_UP_WEBAUTHN_CACHE_PREFIX: &str = "step_up:webauthn:";
const STEP_UP_EMAIL_OTP_CACHE_PREFIX: &str = "step_up:email_otp:";
const STEP_UP_USER_RL_PREFIX: &str = "step_up:rl:user:";
const STEP_UP_EMAIL_RL_PREFIX: &str = "step_up:rl:email:";

const STEP_UP_USER_RL_MAX: u64 = 10;
const STEP_UP_USER_RL_WINDOW_SECS: u64 = 300;
const STEP_UP_EMAIL_RL_MAX: u64 = 3;
const STEP_UP_EMAIL_RL_WINDOW_SECS: u64 = 300;
const STEP_UP_EMAIL_OTP_TTL_SECS: u64 = 300;
const STEP_UP_EMAIL_OTP_MAX_ATTEMPTS: u32 = 5;

/// Response body for `GET /api/v1/auth/step-up/methods`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StepUpMethodsResponse {
    pub current_acr: String,
    #[serde(with = "time::serde::rfc3339")]
    pub auth_time: OffsetDateTime,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub step_up_at: Option<OffsetDateTime>,
    pub sensitive_action_max_age_secs: u64,
    pub passkey_available: bool,
    pub totp_available: bool,
    pub password_available: bool,
    pub email_otp_available: bool,
    pub oauth_reauth_providers: Vec<String>,
    pub telegram_reauth_available: bool,
    pub can_enroll_passkey: bool,
    pub can_enroll_totp: bool,
    pub can_enroll_aal2: bool,
}

/// Response body for `POST /api/v1/auth/step-up/passkey/start`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StepUpPasskeyStartResponse {
    pub challenge_id: String,
    pub options: Value,
    pub expires_in_secs: u64,
}

/// Optional request body for `POST /api/v1/auth/step-up/email-otp/start`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct StepUpEmailOtpStartRequest {
    #[serde(default)]
    pub locale: Option<String>,
}

/// Response body for `POST /api/v1/auth/step-up/email-otp/start`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StepUpEmailOtpStartResponse {
    pub challenge_id: String,
    pub expires_in_secs: u64,
}

/// Request body for `POST /api/v1/auth/step-up/verify`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct StepUpVerifyRequest {
    /// Verification method: `"password"`, `"totp"`, `"passkey"`, `"email_otp"`, or `"telegram_widget"`.
    pub method: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub challenge_id: Option<String>,
    #[serde(default)]
    pub credential: Option<Value>,
    #[serde(default)]
    pub telegram_widget: Option<TelegramLoginWidgetRequest>,
    /// Optional requested ACR URN (e.g. `"urn:idwick:aal:2"`). When supplied, rejects methods that
    /// cannot satisfy the requested assurance level.
    #[serde(default)]
    pub required_acr: Option<String>,
}

impl fmt::Debug for StepUpVerifyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StepUpVerifyRequest")
            .field("method", &self.method)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("code", &self.code.as_ref().map(|_| "[REDACTED]"))
            .field("challenge_id", &self.challenge_id)
            .field(
                "credential",
                &self.credential.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "telegram_widget",
                &self.telegram_widget.as_ref().map(|_| "[REDACTED]"),
            )
            .field("required_acr", &self.required_acr)
            .finish()
    }
}

/// Response body for `POST /api/v1/auth/step-up/verify` (and JSON OAuth re-auth callback).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StepUpVerifyResponse {
    pub acr: String,
    #[serde(with = "time::serde::rfc3339")]
    pub auth_time: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub step_up_at: OffsetDateTime,
    pub amr: Vec<String>,
}

/// Optional request body for `POST /api/v1/auth/step-up/reauth/{provider}`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct StepUpReauthRequest {
    /// Relative path to redirect to after re-authentication completes (defaults to `"/profile"`).
    #[serde(default)]
    pub return_to: Option<String>,
}

/// Response body for `POST /api/v1/auth/step-up/reauth/{provider}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StepUpReauthStartResponse {
    pub authorization_url: String,
}

#[derive(Serialize, Deserialize)]
struct StoredStepUpEmailOtp {
    user_id: Uuid,
    session_id: Uuid,
    code_hash: String,
    attempts: u32,
    expires_at_unix: i64,
}

#[cfg(feature = "provider-webauthn")]
#[derive(Serialize, Deserialize)]
struct StoredStepUpWebAuthn {
    user_id: Uuid,
    session_id: Uuid,
    state: idwick_providers::WebAuthnPasskeyAuthentication,
}

async fn enforce_step_up_rate_limit(
    state: &AppState,
    client_ip: std::net::IpAddr,
    user_id: idwick_core::ids::UserId,
) -> Result<(), ApiProblem> {
    let runtime = state.runtime_config.load();
    let ip_outcome = state
        .rate_limiter
        .check(
            state.cache.as_ref(),
            state.clock.as_ref(),
            &runtime.rate_limit,
            RateLimitBucket::Auth,
            client_ip,
        )
        .await;
    if !ip_outcome.allowed {
        return Err(ApiProblem::too_many_requests(ip_outcome.reset_after_secs));
    }

    let user_rl_key = format!("{STEP_UP_USER_RL_PREFIX}{user_id}");
    let user_outcome = state
        .cache
        .check_rate_limit(
            &user_rl_key,
            STEP_UP_USER_RL_MAX,
            Duration::from_secs(STEP_UP_USER_RL_WINDOW_SECS),
            state.clock.now(),
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    if !user_outcome.allowed {
        return Err(ApiProblem::too_many_requests(user_outcome.reset_after_secs));
    }
    Ok(())
}

/// Lists available step-up re-authentication methods and current session assurance metadata.
#[utoipa::path(
    get,
    path = "/api/v1/auth/step-up/methods",
    tag = "Auth",
    security(("cookie_auth" = [])),
    responses(
        (status = 200, description = "Available step-up methods for the current user", body = StepUpMethodsResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Impersonated sessions cannot perform step-up", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn get_step_up_methods(
    State(state): State<AppState>,
    auth: AllowPendingDeletionSession,
) -> Result<Json<StepUpMethodsResponse>, ApiProblem> {
    reject_if_impersonated(&auth.session)?;

    let runtime = state.runtime_config.load();
    let (creds, identities, mfa_settings, policy) = {
        let mut tx = state
            .storage
            .begin()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let creds = tx
            .list_credentials_for_user(auth.user.id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let identities = tx
            .list_identities_for_user(auth.user.id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let mfa_settings = tx
            .get_mfa_settings(auth.user.id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let policy = resolve_effective_registration_policy_in_tx(&state, tx.as_mut()).await?;
        tx.commit()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        (creds, identities, mfa_settings, policy)
    };

    let passkey_available =
        runtime.webauthn.enabled && creds.iter().any(|c| c.kind == CREDENTIAL_KIND_PASSKEY);
    let totp_available = mfa_settings.as_ref().is_some_and(|s| s.totp_enabled)
        && creds.iter().any(|c| c.kind == CREDENTIAL_KIND_TOTP);
    let password_available =
        runtime.password.enabled && creds.iter().any(|c| c.kind == CREDENTIAL_KIND_PASSWORD);

    let effective_email = resolve_effective_email(&state).await?;
    let email_otp_available = auth.user.email.is_some()
        && auth.user.email_verified_at.is_some()
        && effective_email.capabilities.verification_enabled;

    let mut oauth_reauth_providers = Vec::new();
    let mut telegram_linked = false;
    for ident in &identities {
        if ident.provider == "telegram" {
            telegram_linked = true;
        }
        if let Some(provider) = state.providers.get(&ident.provider)
            && matches!(
                provider.kind(),
                ProviderKind::Oidc | ProviderKind::OAuth2 | ProviderKind::Dev
            )
            && !oauth_reauth_providers.iter().any(|p| p == &ident.provider)
        {
            oauth_reauth_providers.push(ident.provider.clone());
        }
    }
    let telegram_reauth_available = telegram_linked && runtime.telegram.enabled;
    let can_enroll_passkey = runtime.webauthn.enabled;
    let can_enroll_totp = true;

    Ok(Json(StepUpMethodsResponse {
        current_acr: auth.session.acr,
        auth_time: auth.session.auth_time,
        step_up_at: auth.session.step_up_at,
        sensitive_action_max_age_secs: policy.sensitive_action_max_age_secs,
        passkey_available,
        totp_available,
        password_available,
        email_otp_available,
        oauth_reauth_providers,
        telegram_reauth_available,
        can_enroll_passkey,
        can_enroll_totp,
        can_enroll_aal2: can_enroll_passkey || can_enroll_totp,
    }))
}

/// Starts a Passkey (WebAuthn) assertion challenge for step-up authentication.
#[utoipa::path(
    post,
    path = "/api/v1/auth/step-up/passkey/start",
    tag = "Auth",
    security(("cookie_auth" = [], "csrf_token" = [])),
    responses(
        (status = 200, description = "WebAuthn assertion challenge options", body = StepUpPasskeyStartResponse),
        (status = 400, description = "User has no registered passkeys", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed or impersonated session", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "WebAuthn is disabled", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn step_up_passkey_start(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    auth: AllowPendingDeletionSession,
    headers: HeaderMap,
) -> Result<Json<StepUpPasskeyStartResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    reject_if_impersonated(&auth.session)?;
    let (client_ip, _) = extract_ip_and_ua(&state, peer_ip, &headers);
    enforce_step_up_rate_limit(&state, client_ip, auth.user.id).await?;

    #[cfg(not(feature = "provider-webauthn"))]
    {
        Err(ApiProblem::not_found(
            "webauthn_disabled",
            "passkey authentication is not enabled on this server",
        ))
    }

    #[cfg(feature = "provider-webauthn")]
    {
        use crate::routes::v1::webauthn::resolve_webauthn_provider;
        use idwick_providers::deserialize_passkey;

        let (provider, challenge_ttl_secs) = resolve_webauthn_provider(&state)?;
        let passkeys = {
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

        let challenge_token =
            generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
        let challenge_id = challenge_token.expose_secret().to_owned();
        let stored = StoredStepUpWebAuthn {
            user_id: auth.user.id.as_uuid(),
            session_id: auth.session.id.as_uuid(),
            state: auth_state,
        };
        let serialized = serde_json::to_string(&stored)
            .map_err(|_| ApiProblem::internal("failed to serialize step-up WebAuthn state"))?;
        let cache_key = format!(
            "{STEP_UP_WEBAUTHN_CACHE_PREFIX}{}",
            sha256_hex(&challenge_id)
        );
        state
            .cache
            .set_ex(
                &cache_key,
                &serialized,
                Duration::from_secs(challenge_ttl_secs),
            )
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        Ok(Json(StepUpPasskeyStartResponse {
            challenge_id,
            options,
            expires_in_secs: challenge_ttl_secs,
        }))
    }
}

/// Sends a one-time verification code to the user's verified email address for AAL1 step-up.
#[utoipa::path(
    post,
    path = "/api/v1/auth/step-up/email-otp/start",
    tag = "Auth",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = Option<StepUpEmailOtpStartRequest>,
    responses(
        (status = 200, description = "Step-up email OTP sent", body = StepUpEmailOtpStartResponse),
        (status = 400, description = "Verified email or email delivery unavailable", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed or impersonated session", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn step_up_email_otp_start(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    auth: AllowPendingDeletionSession,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Result<Json<StepUpEmailOtpStartResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    reject_if_impersonated(&auth.session)?;
    let (client_ip, _) = extract_ip_and_ua(&state, peer_ip, &headers);
    enforce_step_up_rate_limit(&state, client_ip, auth.user.id).await?;

    let req: StepUpEmailOtpStartRequest = if raw_body.is_empty() {
        StepUpEmailOtpStartRequest::default()
    } else {
        serde_json::from_slice(&raw_body)
            .map_err(|_| ApiProblem::bad_request("invalid_json", "malformed JSON request body"))?
    };

    let now = state.clock.now();
    let email_rl_key = format!("{STEP_UP_EMAIL_RL_PREFIX}{}", auth.user.id);
    let email_rl = state
        .cache
        .check_rate_limit(
            &email_rl_key,
            STEP_UP_EMAIL_RL_MAX,
            Duration::from_secs(STEP_UP_EMAIL_RL_WINDOW_SECS),
            now,
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    if !email_rl.allowed {
        return Err(ApiProblem::too_many_requests(email_rl.reset_after_secs));
    }

    let effective_email = resolve_effective_email(&state).await?;
    if !effective_email.capabilities.verification_enabled {
        return Err(ApiProblem::bad_request(
            "email_delivery_unavailable",
            "email delivery is not configured on this server",
        ));
    }
    let Some(email) = auth
        .user
        .email
        .clone()
        .filter(|_| auth.user.email_verified_at.is_some())
    else {
        return Err(ApiProblem::bad_request(
            "verified_email_required",
            "a verified email address is required for email step-up",
        ));
    };

    let challenge_token =
        generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
    let challenge_id = challenge_token.expose_secret().to_owned();
    let otp_code = generate_numeric_otp(6).map_err(|err| ApiProblem::from_core_error(&err))?;
    let stored = StoredStepUpEmailOtp {
        user_id: auth.user.id.as_uuid(),
        session_id: auth.session.id.as_uuid(),
        code_hash: sha256_hex(otp_code.expose_secret()),
        attempts: 0,
        expires_at_unix: now
            .unix_timestamp()
            .saturating_add(i64::try_from(STEP_UP_EMAIL_OTP_TTL_SECS).unwrap_or(300)),
    };
    let serialized = serde_json::to_string(&stored)
        .map_err(|_| ApiProblem::internal("failed to serialize step-up email OTP"))?;
    let cache_key = format!(
        "{STEP_UP_EMAIL_OTP_CACHE_PREFIX}{}",
        sha256_hex(&challenge_id)
    );
    state
        .cache
        .set_ex(
            &cache_key,
            &serialized,
            Duration::from_secs(STEP_UP_EMAIL_OTP_TTL_SECS),
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let runtime = state.runtime_config.load();
    let locale = resolve_locale(req.locale.as_deref(), &headers);
    let rendered = render_mfa_email_otp(
        locale,
        &runtime.branding.name,
        otp_code.expose_secret(),
        (STEP_UP_EMAIL_OTP_TTL_SECS / 60).max(1),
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
            tracing::warn!(error = %err, "failed to send step-up email OTP");
            ApiProblem::internal("failed to send verification email")
        })?;

    Ok(Json(StepUpEmailOtpStartResponse {
        challenge_id,
        expires_in_secs: STEP_UP_EMAIL_OTP_TTL_SECS,
    }))
}

/// Verifies a local authentication factor, atomically rotates `session_hash`, sets fresh cookies,
/// updates `auth_time`/`step_up_at`/`acr`/`amr`, and records `auth.step_up_succeeded`.
#[utoipa::path(
    post,
    path = "/api/v1/auth/step-up/verify",
    tag = "Auth",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = StepUpVerifyRequest,
    responses(
        (status = 200, description = "Step-up succeeded and session cookie rotated", body = StepUpVerifyResponse),
        (status = 400, description = "Invalid request or unsupported method", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated or invalid credentials", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF failure, impersonated session, or unmet ACR requirement", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn step_up_verify(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    auth: AllowPendingDeletionSession,
    headers: HeaderMap,
    payload: Result<Json<StepUpVerifyRequest>, JsonRejection>,
) -> Result<Response, ApiProblem> {
    verify_csrf(&state, &headers)?;
    reject_if_impersonated(&auth.session)?;

    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    enforce_step_up_rate_limit(&state, client_ip, auth.user.id).await?;

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;

    let method = req.method.trim().to_ascii_lowercase();
    let required_aal = match req.required_acr.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(raw) => Some(
            AuthAssuranceLevel::from_str(raw).map_err(|err| ApiProblem::from_core_error(&err))?,
        ),
    };

    let achieved_aal = match method.as_str() {
        "totp" | "passkey" => AuthAssuranceLevel::Aal2,
        "password" | "email_otp" | "telegram_widget" => AuthAssuranceLevel::Aal1,
        _ => {
            return Err(ApiProblem::bad_request(
                "unsupported_step_up_method",
                "method must be one of 'password', 'totp', 'passkey', 'email_otp', or 'telegram_widget'",
            ));
        }
    };

    if let Some(req_aal) = required_aal
        && !achieved_aal.satisfies(req_aal)
    {
        return Err(ApiProblem::forbidden(
            "unmet_authentication_requirements",
            "selected step-up method does not satisfy the required authentication assurance level",
        ));
    }

    let now = state.clock.now();
    let mut new_amr = auth.session.amr.clone();
    let mut totp_step_to_persist: Option<i64> = None;

    match method.as_str() {
        "password" => {
            let runtime = state.runtime_config.load();
            if !runtime.password.enabled {
                return Err(ApiProblem::bad_request(
                    "password_auth_disabled",
                    "password authentication is disabled",
                ));
            }
            let Some(raw_pw) = req.password.filter(|p| !p.is_empty()) else {
                return Err(ApiProblem::bad_request(
                    "password_required",
                    "password is required for password step-up",
                ));
            };
            let pw_cred = {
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
            let Some(pw_cred) = pw_cred else {
                return Err(ApiProblem::bad_request(
                    "password_not_set",
                    "no password credential is set on this account",
                ));
            };
            let stored_phc = std::str::from_utf8(pw_cred.secret_data.expose_secret())
                .map_err(|_| ApiProblem::internal("stored password hash is corrupted"))?;
            let valid = verify_password(
                SecretString::from(raw_pw),
                SecretString::from(stored_phc.to_owned()),
            )
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
            if !valid {
                return Err(ApiProblem::unauthorized(
                    "invalid_credentials",
                    "password verification failed",
                ));
            }
            if !new_amr.iter().any(|m| m == "pwd") {
                new_amr.push("pwd".to_owned());
            }
        }
        "totp" => {
            let Some(code) = req.code.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                return Err(ApiProblem::bad_request(
                    "totp_code_required",
                    "code is required for TOTP step-up",
                ));
            };
            let (mfa_settings, totp_cred) = {
                let mut tx = state
                    .storage
                    .begin()
                    .await
                    .map_err(|err| ApiProblem::from_core_error(&err))?;
                let settings = tx
                    .get_mfa_settings(auth.user.id)
                    .await
                    .map_err(|err| ApiProblem::from_core_error(&err))?;
                let creds = tx
                    .list_credentials_for_user(auth.user.id)
                    .await
                    .map_err(|err| ApiProblem::from_core_error(&err))?;
                tx.commit()
                    .await
                    .map_err(|err| ApiProblem::from_core_error(&err))?;
                let cred = creds.into_iter().find(|c| c.kind == CREDENTIAL_KIND_TOTP);
                (settings, cred)
            };
            let Some(settings) = mfa_settings.filter(|s| s.totp_enabled) else {
                return Err(ApiProblem::bad_request(
                    "totp_not_enabled",
                    "authenticator app 2FA is not enabled on this account",
                ));
            };
            let Some(totp_cred) = totp_cred else {
                return Err(ApiProblem::bad_request(
                    "totp_not_enabled",
                    "authenticator app 2FA is not enabled on this account",
                ));
            };
            let secret = decrypt_totp_secret(
                state.key_manager.cipher(),
                totp_cred.secret_data.expose_secret(),
            )
            .map_err(|err| ApiProblem::from_core_error(&err))?;
            let unix_secs = u64::try_from(now.unix_timestamp()).unwrap_or(0);
            let last_step =
                effective_last_totp_step(&state, auth.user.id, settings.totp_last_step).await;
            let Some(step) = verify_totp_code_at(&secret, code, unix_secs, last_step)
                .map_err(|err| ApiProblem::from_core_error(&err))?
            else {
                return Err(ApiProblem::unauthorized(
                    "invalid_mfa_code",
                    "invalid or replayed TOTP code",
                ));
            };
            if !crate::routes::v1::mfa::claim_totp_step(&state, auth.user.id, step).await? {
                return Err(ApiProblem::unauthorized(
                    "invalid_mfa_code",
                    "invalid or replayed TOTP code",
                ));
            }
            totp_step_to_persist = Some(step);
            for factor in ["otp", "mfa"] {
                if !new_amr.iter().any(|m| m == factor) {
                    new_amr.push(factor.to_owned());
                }
            }
        }
        "email_otp" => {
            let Some(challenge_id) = req
                .challenge_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && s.len() <= 256)
            else {
                return Err(ApiProblem::bad_request(
                    "challenge_id_required",
                    "challenge_id is required for email_otp step-up",
                ));
            };
            let Some(code) = req.code.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                return Err(ApiProblem::bad_request(
                    "otp_code_required",
                    "code is required for email_otp step-up",
                ));
            };
            let challenge_hash = sha256_hex(challenge_id);
            let cache_key = format!("{STEP_UP_EMAIL_OTP_CACHE_PREFIX}{challenge_hash}");
            // Atomically enforce per-challenge attempt limit before verifying to prevent
            // concurrent brute-force races.
            let attempt_rl = state
                .cache
                .check_rate_limit(
                    &format!("rl:stepup:email_otp:{challenge_hash}"),
                    u64::from(STEP_UP_EMAIL_OTP_MAX_ATTEMPTS),
                    Duration::from_secs(600),
                    now,
                )
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;
            if !attempt_rl.allowed {
                let _ = state.cache.delete(&cache_key).await;
                return Err(ApiProblem::unauthorized(
                    "step_up_challenge_invalid",
                    "step-up email OTP challenge is invalid or expired",
                ));
            }
            let Some(raw) = state
                .cache
                .get(&cache_key)
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?
            else {
                return Err(ApiProblem::unauthorized(
                    "step_up_challenge_invalid",
                    "step-up email OTP challenge is invalid or expired",
                ));
            };
            let stored: StoredStepUpEmailOtp = serde_json::from_str(&raw)
                .map_err(|_| ApiProblem::internal("corrupted step-up email OTP state"))?;
            if stored.user_id != auth.user.id.as_uuid()
                || stored.session_id != auth.session.id.as_uuid()
                || now.unix_timestamp() > stored.expires_at_unix
            {
                let _ = state.cache.delete(&cache_key).await;
                return Err(ApiProblem::unauthorized(
                    "step_up_challenge_invalid",
                    "step-up email OTP challenge is invalid or expired",
                ));
            }
            let actual_hash = sha256_hex(code);
            if !constant_time_eq(actual_hash.as_bytes(), stored.code_hash.as_bytes()) {
                return Err(ApiProblem::unauthorized(
                    "invalid_otp_code",
                    "invalid email verification code",
                ));
            }
            // Atomic single-use consumption via GETDEL so two concurrent valid requests
            // cannot both succeed on the same email OTP.
            if state
                .cache
                .get_del(&cache_key)
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?
                .is_none()
            {
                return Err(ApiProblem::unauthorized(
                    "step_up_challenge_invalid",
                    "step-up email OTP challenge is invalid or expired",
                ));
            }
            if !new_amr.iter().any(|m| m == "otp") {
                new_amr.push("otp".to_owned());
            }
        }
        "passkey" => {
            #[cfg(not(feature = "provider-webauthn"))]
            {
                return Err(ApiProblem::not_found(
                    "webauthn_disabled",
                    "passkey authentication is not enabled on this server",
                ));
            }
            #[cfg(feature = "provider-webauthn")]
            {
                use crate::routes::v1::webauthn::resolve_webauthn_provider;
                use idwick_providers::{
                    WebAuthnPublicKeyCredential, deserialize_passkey, encode_credential_id,
                    serialize_passkey,
                };

                let Some(challenge_id) = req
                    .challenge_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && s.len() <= 256)
                else {
                    return Err(ApiProblem::bad_request(
                        "challenge_id_required",
                        "challenge_id is required for passkey step-up",
                    ));
                };
                let Some(cred_value) = req.credential else {
                    return Err(ApiProblem::bad_request(
                        "credential_required",
                        "credential is required for passkey step-up",
                    ));
                };
                let (provider, _) = resolve_webauthn_provider(&state)?;
                let auth_cred: WebAuthnPublicKeyCredential = serde_json::from_value(cred_value)
                    .map_err(|_| {
                        ApiProblem::bad_request(
                            "invalid_webauthn_credential",
                            "invalid WebAuthn assertion credential payload",
                        )
                    })?;

                let cache_key = format!(
                    "{STEP_UP_WEBAUTHN_CACHE_PREFIX}{}",
                    sha256_hex(challenge_id)
                );
                let Some(raw) = state
                    .cache
                    .get_del(&cache_key)
                    .await
                    .map_err(|err| ApiProblem::from_core_error(&err))?
                else {
                    return Err(ApiProblem::unauthorized(
                        "webauthn_challenge_invalid",
                        "invalid, expired, or already used passkey step-up challenge",
                    ));
                };
                let stored: StoredStepUpWebAuthn = serde_json::from_str(&raw)
                    .map_err(|_| ApiProblem::internal("corrupted step-up WebAuthn state"))?;
                if stored.user_id != auth.user.id.as_uuid()
                    || stored.session_id != auth.session.id.as_uuid()
                {
                    return Err(ApiProblem::forbidden(
                        "webauthn_challenge_mismatch",
                        "step-up challenge does not belong to the authenticated session",
                    ));
                }

                let matched_ext_id = encode_credential_id(auth_cred.raw_id.as_ref());
                let mut tx = state
                    .storage
                    .begin()
                    .await
                    .map_err(|err| ApiProblem::from_core_error(&err))?;
                let creds = tx
                    .list_credentials_for_user(auth.user.id)
                    .await
                    .map_err(|err| ApiProblem::from_core_error(&err))?;
                let Some(passkey_cred) = creds.iter().find(|c| {
                    c.kind == CREDENTIAL_KIND_PASSKEY
                        && c.external_id.as_deref() == Some(matched_ext_id.as_str())
                }) else {
                    let _ = tx.rollback().await;
                    return Err(ApiProblem::unauthorized(
                        "passkey_not_found",
                        "passkey credential does not match this account",
                    ));
                };
                let mut passkey = deserialize_passkey(passkey_cred.secret_data.expose_secret())
                    .map_err(|err| ApiProblem::from_core_error(&err))?;
                let auth_result = provider
                    .finish_passkey_authentication(&auth_cred, &stored.state, &mut passkey)
                    .map_err(|err| ApiProblem::from_core_error(&err))?;
                let updated_bytes =
                    serialize_passkey(&passkey).map_err(|err| ApiProblem::from_core_error(&err))?;
                tx.update_credential_secret_and_last_used(
                    passkey_cred.id,
                    &updated_bytes,
                    Some(auth_result.backup_eligible()),
                    Some(auth_result.backup_state()),
                    now,
                )
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;
                tx.commit()
                    .await
                    .map_err(|err| ApiProblem::from_core_error(&err))?;

                for factor in ["hwk", "user"] {
                    if !new_amr.iter().any(|m| m == factor) {
                        new_amr.push(factor.to_owned());
                    }
                }
            }
        }
        "telegram_widget" => {
            #[cfg(not(feature = "provider-telegram"))]
            {
                return Err(ApiProblem::not_found(
                    "provider_not_found",
                    "telegram authentication is not compiled in",
                ));
            }
            #[cfg(feature = "provider-telegram")]
            {
                use crate::routes::v1::telegram::{
                    decrypt_bot_token, resolve_enabled_telegram_bot,
                };
                use idwick_providers::{TelegramLoginWidgetPayload, verify_login_widget};

                let runtime = state.runtime_config.load();
                if !runtime.telegram.enabled {
                    return Err(ApiProblem::not_found(
                        "provider_not_found",
                        "telegram authentication is not enabled",
                    ));
                }
                let Some(widget_req) = req.telegram_widget else {
                    return Err(ApiProblem::bad_request(
                        "telegram_widget_required",
                        "telegram_widget payload is required",
                    ));
                };
                let bot =
                    resolve_enabled_telegram_bot(&state, widget_req.bot_id.as_deref()).await?;
                let bot_token = decrypt_bot_token(&state, &bot)?;
                let widget_hash = widget_req.hash.trim().to_ascii_lowercase();
                let payload = TelegramLoginWidgetPayload {
                    id: widget_req.id,
                    first_name: widget_req.first_name,
                    last_name: widget_req.last_name,
                    username: widget_req.username,
                    photo_url: widget_req.photo_url,
                    auth_date: widget_req.auth_date,
                    hash: SecretString::from(widget_req.hash),
                };
                let ext = verify_login_widget(
                    &payload,
                    &bot_token,
                    state.clock.as_ref(),
                    runtime.telegram.auth_date_max_age_secs,
                )
                .map_err(|err| ApiProblem::from_core_error(&err))?;

                let replay_key = format!(
                    "tg:widget:used:{}",
                    sha256_hex(&format!("{}:{widget_hash}", bot.bot_id.as_str()))
                );
                let replay_window =
                    Duration::from_secs(runtime.telegram.auth_date_max_age_secs.saturating_add(60));
                let replay = state
                    .cache
                    .check_rate_limit(&replay_key, 1, replay_window, now)
                    .await
                    .map_err(|err| ApiProblem::from_core_error(&err))?;
                if !replay.allowed {
                    return Err(ApiProblem::unauthorized(
                        "telegram_widget_replayed",
                        "telegram login widget payload has already been used",
                    ));
                }

                // Strictly verify the Telegram identity belongs to the currently authenticated user.
                let mut tx = state
                    .storage
                    .begin()
                    .await
                    .map_err(|err| ApiProblem::from_core_error(&err))?;
                let ident = tx
                    .find_identity_by_provider(&ext.provider, &ext.provider_user_id)
                    .await
                    .map_err(|err| ApiProblem::from_core_error(&err))?;
                tx.commit()
                    .await
                    .map_err(|err| ApiProblem::from_core_error(&err))?;
                if !ident.is_some_and(|i| i.user_id == auth.user.id) {
                    return Err(ApiProblem::forbidden(
                        "step_up_identity_mismatch",
                        "re-authenticated Telegram account does not match your signed-in account",
                    ));
                }
                if !new_amr.iter().any(|m| m == "fed") {
                    new_amr.push("fed".to_owned());
                }
            }
        }
        _ => unreachable!(),
    }

    let new_acr = match achieved_aal {
        AuthAssuranceLevel::Aal2 => ACR_AAL2,
        AuthAssuranceLevel::Aal1 => ACR_AAL1,
    };

    let raw_rotated_token =
        generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
    let rotated_hash = sha256_hex(raw_rotated_token.expose_secret());

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if let Some(step) = totp_step_to_persist
        && let Some(mut settings) = tx
            .get_mfa_settings(auth.user.id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?
    {
        settings.totp_last_step = Some(step);
        settings.updated_at = now;
        tx.upsert_mfa_settings(&settings)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
    }

    let rotated = tx
        .rotate_session_step_up(auth.session.id, &rotated_hash, now, now, new_acr, &new_amr)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let Some(rotated) = rotated else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::unauthorized(
            "session_invalid",
            "session is invalid or expired",
        ));
    };

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(auth.user.id),
        event_type: "auth.step_up_succeeded".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "method": method,
            "acr": rotated.acr,
            "session_id": rotated.id.as_uuid(),
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if let Some(step) = totp_step_to_persist {
        record_last_totp_step_in_cache(&state, auth.user.id, step).await;
    }

    build_sso_json_response(
        &state,
        &raw_rotated_token,
        StepUpVerifyResponse {
            acr: rotated.acr,
            auth_time: rotated.auth_time,
            step_up_at: rotated.step_up_at.unwrap_or(now),
            amr: rotated.amr,
        },
    )
}

/// Starts a fresh OAuth2/OIDC provider re-authentication flow (`prompt=login`) for an already
/// linked identity to satisfy AAL1 freshness step-up.
#[utoipa::path(
    post,
    path = "/api/v1/auth/step-up/reauth/{provider}",
    tag = "Auth",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(("provider" = String, Path, description = "Linked OAuth/OIDC provider identifier")),
    request_body = Option<StepUpReauthRequest>,
    responses(
        (status = 200, description = "Authorization URL for fresh upstream re-authentication", body = StepUpReauthStartResponse),
        (status = 400, description = "Provider is not linked to this account or invalid return_to", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed or impersonated session", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Provider is not enabled", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn step_up_reauth_start(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    Path(provider_id): Path<String>,
    auth: AllowPendingDeletionSession,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Result<Response, ApiProblem> {
    verify_csrf(&state, &headers)?;
    reject_if_impersonated(&auth.session)?;

    let (client_ip, _) = extract_ip_and_ua(&state, peer_ip, &headers);
    enforce_step_up_rate_limit(&state, client_ip, auth.user.id).await?;

    let req: StepUpReauthRequest = if raw_body.is_empty() {
        StepUpReauthRequest::default()
    } else {
        serde_json::from_slice(&raw_body)
            .map_err(|_| ApiProblem::bad_request("invalid_json", "malformed JSON request body"))?
    };

    let return_to = match req.return_to.as_deref() {
        Some(raw) if !raw.trim().is_empty() => validate_return_to(raw)?,
        _ => "/profile".to_owned(),
    };

    let Some(provider) = state.providers.get(&provider_id) else {
        return Err(ApiProblem::not_found(
            "provider_not_found",
            format!("identity provider '{provider_id}' is not enabled"),
        ));
    };
    if !matches!(
        provider.kind(),
        ProviderKind::Oidc | ProviderKind::OAuth2 | ProviderKind::Dev
    ) {
        return Err(ApiProblem::bad_request(
            "provider_reauth_unsupported",
            format!("provider '{provider_id}' does not support redirect-based re-authentication"),
        ));
    }

    let is_linked = {
        let mut tx = state
            .storage
            .begin()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let identities = tx
            .list_identities_for_user(auth.user.id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        tx.commit()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        identities.iter().any(|i| i.provider == provider_id)
    };
    if !is_linked {
        return Err(ApiProblem::bad_request(
            "provider_not_linked",
            format!("provider '{provider_id}' is not linked to your account"),
        ));
    }

    let (authorization_url, tx_cookie) = start_provider_auth_tx(
        &state,
        &provider_id,
        AuthTransactionMode::StepUp {
            user_id: auth.user.id,
            session_id: auth.session.id,
        },
        Some(return_to),
        None,
    )
    .await?;

    let mut response = (
        StatusCode::OK,
        Json(StepUpReauthStartResponse { authorization_url }),
    )
        .into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    response.headers_mut().append(SET_COOKIE, tx_cookie);
    Ok(response)
}
