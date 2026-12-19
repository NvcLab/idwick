//! Telegram authentication HTTP routes:
//! - `POST /api/v1/auth/telegram/widget` (optional legacy Login Widget fallback)
//! - `POST /api/v1/auth/telegram/otp/start` (single-use OTP dispatched via Telegram Bot API)
//! - `POST /api/v1/auth/telegram/otp/verify` (atomic `GETDEL` OTP verification + SSO cookie issuance)

use std::net::IpAddr;
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::header::{CACHE_CONTROL, PRAGMA, SET_COOKIE, USER_AGENT};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use idwick_core::TelegramBotId;
use idwick_core::domain::TelegramBot;
use idwick_core::ports::ExternalIdentity;
use idwick_core::secrets::{ExposeSecret, SecretString};
#[cfg(feature = "provider-telegram")]
use idwick_crypto::generate_numeric_otp;
use idwick_crypto::{constant_time_eq, generate_opaque_token, sha256_hex};
#[cfg(feature = "provider-telegram")]
use idwick_providers::{TelegramLoginWidgetPayload, verify_login_widget};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::http::client_ip::extract_client_ip;
use crate::http::problem::ApiProblem;
use crate::http::rate_limit::normalize_rate_limit_ip;
use crate::http::session::{build_csrf_cookie, build_session_cookie, validate_return_to};
use crate::routes::oidc::OptionalPeerIp;
use crate::routes::v1::auth::{ResolvedUserSession, resolve_or_create_user_session};
use crate::routes::v1::dto::{
    ProfileResponse, TelegramAuthResponse, TelegramLoginWidgetRequest, TelegramOtpStartRequest,
    TelegramOtpStartResponse, TelegramOtpVerifyRequest,
};
use crate::state::AppState;

const TELEGRAM_OTP_CACHE_PREFIX: &str = "tg:otp:";
#[cfg(feature = "provider-telegram")]
const TELEGRAM_OTP_DIGITS: usize = 6;

#[derive(Debug, Serialize, Deserialize)]
struct StoredTelegramOtp {
    bot_id: String,
    telegram_user_id: i64,
    code_hash: String,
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

/// Resolves an enabled `TelegramBot` by explicit `bot_id`, or falls back to
/// `default_widget_bot_id` / the first enabled registered bot when `requested_bot_id` is `None`.
pub(crate) async fn resolve_enabled_telegram_bot(
    state: &AppState,
    requested_bot_id: Option<&str>,
) -> Result<TelegramBot, ApiProblem> {
    let runtime = state.runtime_config.load();
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let bot = if let Some(raw_id) = requested_bot_id {
        let bot_id =
            TelegramBotId::new(raw_id.trim()).map_err(|err| ApiProblem::from_core_error(&err))?;
        tx.find_telegram_bot(&bot_id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?
    } else if let Some(default_id) = runtime.telegram.default_widget_bot_id.as_ref() {
        tx.find_telegram_bot(default_id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?
    } else {
        tx.list_telegram_bots()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?
            .into_iter()
            .find(|b| b.enabled)
    };

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    match bot {
        Some(b) if b.enabled => Ok(b),
        Some(_) => Err(ApiProblem::unauthorized(
            "telegram_bot_disabled",
            "requested Telegram bot is disabled",
        )),
        None => Err(ApiProblem::not_found(
            "telegram_bot_not_found",
            "requested Telegram bot is not registered",
        )),
    }
}

/// Decrypts a stored `TelegramBot` token into a zeroizing `SecretString`.
pub(crate) fn decrypt_bot_token(
    state: &AppState,
    bot: &TelegramBot,
) -> Result<SecretString, ApiProblem> {
    let raw = state
        .key_manager
        .cipher()
        .decrypt(bot.kek_version, &bot.bot_token_encrypted)
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let token_str = std::str::from_utf8(raw.expose_secret())
        .map_err(|_| ApiProblem::internal("decrypted telegram bot token is not valid UTF-8"))?;
    Ok(SecretString::from(token_str.to_owned()))
}

fn otp_code_hash(challenge_id: &str, code: &str) -> String {
    sha256_hex(&format!("{challenge_id}:{code}"))
}

async fn check_otp_rate_limit(
    state: &AppState,
    key: &str,
    limit: u64,
    window_secs: u64,
) -> Result<(), ApiProblem> {
    let outcome = state
        .cache
        .check_rate_limit(
            key,
            limit,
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

fn build_sso_json_response(
    state: &AppState,
    raw_session_token: &SecretString,
    body: TelegramAuthResponse,
) -> Result<Response, ApiProblem> {
    let runtime = state.runtime_config.load();
    let csrf_token = generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
    let max_age = runtime.session_ttl.whole_seconds().max(1);

    let session_cookie = build_session_cookie(
        &runtime.session_cookie_name,
        raw_session_token,
        max_age,
        &runtime.oidc.issuer,
    )?;
    let csrf_cookie = build_csrf_cookie(
        &runtime.csrf_cookie_name,
        &csrf_token,
        max_age,
        &runtime.oidc.issuer,
    )?;

    let mut response = (StatusCode::OK, Json(body)).into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    response.headers_mut().append(SET_COOKIE, session_cookie);
    response.headers_mut().append(SET_COOKIE, csrf_cookie);
    Ok(response)
}

/// Verifies a Telegram Login Widget payload, issues an SSO session cookie, and preserves OIDC `return_to`.
#[utoipa::path(
    post,
    path = "/api/v1/auth/telegram/widget",
    tag = "Auth",
    request_body = TelegramLoginWidgetRequest,
    responses(
        (status = 200, description = "Telegram Login Widget verified and SSO session issued", body = TelegramAuthResponse),
        (status = 400, description = "Malformed request or invalid return_to", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Invalid signature, expired auth_date, or disabled bot", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Telegram auth disabled or bot not registered", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn telegram_widget_login(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    payload: Result<Json<TelegramLoginWidgetRequest>, JsonRejection>,
) -> Result<Response, ApiProblem> {
    let runtime = state.runtime_config.load();
    if !runtime.telegram.enabled {
        return Err(ApiProblem::not_found(
            "provider_not_found",
            "telegram authentication is not enabled",
        ));
    }

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;

    let redirect_to = match req.return_to.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_return_to(raw)?),
        _ => None,
    };

    let bot = resolve_enabled_telegram_bot(&state, req.bot_id.as_deref()).await?;
    let bot_token = decrypt_bot_token(&state, &bot)?;

    #[cfg(not(feature = "provider-telegram"))]
    {
        let _ = (bot_token, peer_ip, headers, redirect_to);
        Err(ApiProblem::not_found(
            "provider_not_found",
            "telegram provider support is not compiled in",
        ))
    }

    #[cfg(feature = "provider-telegram")]
    {
        let widget_hash_for_replay = req.hash.trim().to_ascii_lowercase();
        let widget_payload = TelegramLoginWidgetPayload {
            id: req.id,
            first_name: req.first_name,
            last_name: req.last_name,
            username: req.username,
            photo_url: req.photo_url,
            auth_date: req.auth_date,
            hash: SecretString::from(req.hash),
        };
        let external_identity = verify_login_widget(
            &widget_payload,
            &bot_token,
            state.clock.as_ref(),
            runtime.telegram.auth_date_max_age_secs,
        )
        .map_err(|err| ApiProblem::from_core_error(&err))?;

        // Enforce single-use replay protection across the auth_date freshness window.
        let replay_key = format!(
            "tg:widget:used:{}",
            sha256_hex(&format!("{}:{widget_hash_for_replay}", bot.bot_id.as_str()))
        );
        let replay_window =
            Duration::from_secs(runtime.telegram.auth_date_max_age_secs.saturating_add(60));
        let replay_check = state
            .cache
            .check_rate_limit(&replay_key, 1, replay_window, state.clock.now())
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        if !replay_check.allowed {
            return Err(ApiProblem::unauthorized(
                "telegram_widget_replayed",
                "telegram login widget payload has already been used",
            ));
        }

        let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
        let resolved = resolve_or_create_user_session(
            &state,
            &external_identity,
            runtime.session_ttl,
            redirect_to.clone(),
            Some(client_ip.to_string()),
            user_agent,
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
                TelegramAuthResponse {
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
                Json(TelegramAuthResponse {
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
}

/// Generates a single-use short-TTL OTP, stores only its hash in `CacheStore`, and sends it via Telegram Bot API.
#[utoipa::path(
    post,
    path = "/api/v1/auth/telegram/otp/start",
    tag = "Auth",
    request_body = TelegramOtpStartRequest,
    responses(
        (status = 200, description = "OTP challenge created and dispatched via Telegram Bot API", body = TelegramOtpStartResponse),
        (status = 400, description = "Invalid telegram_user_id or Bot API delivery error", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Telegram OTP disabled or bot not registered", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "OTP rate limit exceeded (per IP or per Telegram account)", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn telegram_otp_start(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    payload: Result<Json<TelegramOtpStartRequest>, JsonRejection>,
) -> Result<Json<TelegramOtpStartResponse>, ApiProblem> {
    let runtime = state.runtime_config.load();
    if !runtime.telegram.enabled || !runtime.telegram.otp_enabled {
        return Err(ApiProblem::not_found(
            "telegram_otp_disabled",
            "telegram OTP authentication is not enabled",
        ));
    }

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;

    let (client_ip, _) = extract_ip_and_ua(&state, peer_ip, &headers);
    let norm_ip = normalize_rate_limit_ip(client_ip);

    // Per-IP rate limit first to shield storage from unauthenticated flood.
    check_otp_rate_limit(
        &state,
        &format!("rl:tg:otp:start:ip:{norm_ip}"),
        runtime.telegram.otp_max_requests,
        runtime.telegram.otp_window_secs,
    )
    .await?;

    let resolved_telegram_user_id: i64 = if let Some(uid) = req.telegram_user_id {
        if uid <= 0 {
            return Err(ApiProblem::bad_request(
                "invalid_telegram_user_id",
                "telegram_user_id must be a positive integer",
            ));
        }
        uid
    } else if let Some(raw_username) = req.telegram_username.as_deref() {
        let trimmed = raw_username.trim().trim_start_matches('@');
        if trimmed.is_empty()
            || trimmed.len() > 64
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(ApiProblem::bad_request(
                "invalid_telegram_username",
                "telegram_username must be a valid Telegram @username",
            ));
        }
        let target_lower = trimmed.to_ascii_lowercase();
        let mut tx = state
            .storage
            .begin()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let found_user = tx
            .find_user_by_username(trimmed)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let mut resolved_id: Option<i64> = None;
        if let Some(user) = found_user {
            let identities = tx
                .list_identities_for_user(user.id)
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;
            for ident in identities {
                if ident.provider == "telegram"
                    && let Ok(parsed) = ident.provider_user_id.parse::<i64>()
                    && parsed > 0
                {
                    resolved_id = Some(parsed);
                    break;
                }
            }
        }
        if resolved_id.is_none() {
            let page = tx
                .list_users(&idwick_core::ports::UserListFilter {
                    query: Some(target_lower.clone()),
                    role: None,
                    limit: 25,
                    offset: 0,
                })
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;
            'outer: for u in page.items {
                let identities = tx
                    .list_identities_for_user(u.id)
                    .await
                    .map_err(|err| ApiProblem::from_core_error(&err))?;
                for ident in identities {
                    if ident.provider == "telegram" {
                        let meta_matches = ident
                            .metadata
                            .get("username")
                            .and_then(|v| v.as_str())
                            .is_some_and(|un| un.eq_ignore_ascii_case(&target_lower));
                        if meta_matches
                            && let Ok(parsed) = ident.provider_user_id.parse::<i64>()
                            && parsed > 0
                        {
                            resolved_id = Some(parsed);
                            break 'outer;
                        }
                    }
                }
            }
        }
        tx.commit()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        resolved_id.ok_or_else(|| {
            ApiProblem::bad_request(
                "telegram_username_not_found",
                "could not resolve @username to a linked Telegram account; please enter your numeric Telegram User ID",
            )
        })?
    } else {
        return Err(ApiProblem::bad_request(
            "invalid_telegram_user_id",
            "telegram_user_id or telegram_username is required",
        ));
    };

    // Resolve and validate enabled bot before consuming per-account quota.
    let bot = resolve_enabled_telegram_bot(&state, req.bot_id.as_deref()).await?;

    check_otp_rate_limit(
        &state,
        &format!("rl:tg:otp:start:acct:{resolved_telegram_user_id}"),
        runtime.telegram.otp_max_requests,
        runtime.telegram.otp_window_secs,
    )
    .await?;

    let bot_token = decrypt_bot_token(&state, &bot)?;

    #[cfg(not(feature = "provider-telegram"))]
    {
        let _ = bot_token;
        Err(ApiProblem::not_found(
            "provider_not_found",
            "telegram provider support is not compiled in",
        ))
    }

    #[cfg(feature = "provider-telegram")]
    {
        let bot_api =
            runtime.telegram.bot_api_client.as_ref().ok_or_else(|| {
                ApiProblem::internal("telegram bot API client is not initialized")
            })?;

        let otp_code = generate_numeric_otp(TELEGRAM_OTP_DIGITS)
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let challenge_id = generate_opaque_token(24)
            .map_err(|err| ApiProblem::from_core_error(&err))?
            .expose_secret()
            .to_owned();

        let stored = StoredTelegramOtp {
            bot_id: bot.bot_id.as_str().to_owned(),
            telegram_user_id: resolved_telegram_user_id,
            code_hash: otp_code_hash(&challenge_id, otp_code.expose_secret()),
        };
        let serialized = serde_json::to_string(&stored)
            .map_err(|_| ApiProblem::internal("failed to serialize OTP challenge"))?;

        let cache_key = format!("{TELEGRAM_OTP_CACHE_PREFIX}{challenge_id}");
        let ttl = Duration::from_secs(runtime.telegram.otp_ttl_secs);
        state
            .cache
            .set_ex(&cache_key, &serialized, ttl)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        let ttl_mins = (runtime.telegram.otp_ttl_secs / 60).max(1);
        let message = SecretString::from(format!(
            "Your {} sign-in code is: {}\nExpires in {} min. Do not share this code.",
            runtime.branding.name,
            otp_code.expose_secret(),
            ttl_mins
        ));

        if let Err(err) = bot_api
            .send_otp_message(&bot_token, resolved_telegram_user_id, &message)
            .await
        {
            let _ = state.cache.delete(&cache_key).await;
            return Err(ApiProblem::from_core_error(&err));
        }

        Ok(Json(TelegramOtpStartResponse {
            challenge_id,
            expires_in_secs: runtime.telegram.otp_ttl_secs,
        }))
    }
}

/// Atomically consumes a Telegram OTP challenge via `GETDEL`, verifies the code hash in constant time, and issues an SSO session.
#[utoipa::path(
    post,
    path = "/api/v1/auth/telegram/otp/verify",
    tag = "Auth",
    request_body = TelegramOtpVerifyRequest,
    responses(
        (status = 200, description = "Telegram OTP verified and SSO session issued", body = TelegramAuthResponse),
        (status = 400, description = "Malformed request or invalid return_to", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Invalid, expired, or already-consumed OTP challenge", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Telegram OTP disabled", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "OTP verification rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn telegram_otp_verify(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    payload: Result<Json<TelegramOtpVerifyRequest>, JsonRejection>,
) -> Result<Response, ApiProblem> {
    let runtime = state.runtime_config.load();
    if !runtime.telegram.enabled || !runtime.telegram.otp_enabled {
        return Err(ApiProblem::not_found(
            "telegram_otp_disabled",
            "telegram OTP authentication is not enabled",
        ));
    }

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;

    let challenge_id = req.challenge_id.trim();
    let code = req.code.trim();
    if challenge_id.is_empty() || code.is_empty() {
        return Err(ApiProblem::bad_request(
            "invalid_otp_request",
            "challenge_id and code must not be empty",
        ));
    }

    let redirect_to = match req.return_to.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_return_to(raw)?),
        _ => None,
    };

    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let norm_ip = normalize_rate_limit_ip(client_ip);

    check_otp_rate_limit(
        &state,
        &format!("rl:tg:otp:verify:ip:{norm_ip}"),
        runtime.telegram.otp_max_requests,
        runtime.telegram.otp_window_secs,
    )
    .await?;

    // Single-use atomic consumption via GETDEL: replay and online brute-force are impossible.
    let cache_key = format!("{TELEGRAM_OTP_CACHE_PREFIX}{challenge_id}");
    let raw_stored = state
        .cache
        .get_del(&cache_key)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .ok_or_else(|| {
            ApiProblem::unauthorized(
                "telegram_otp_invalid",
                "invalid, expired, or already used Telegram OTP code",
            )
        })?;

    let stored: StoredTelegramOtp = serde_json::from_str(&raw_stored)
        .map_err(|_| ApiProblem::internal("corrupted telegram OTP cache entry"))?;

    check_otp_rate_limit(
        &state,
        &format!("rl:tg:otp:verify:acct:{}", stored.telegram_user_id),
        runtime.telegram.otp_max_requests,
        runtime.telegram.otp_window_secs,
    )
    .await?;

    let provided_hash = otp_code_hash(challenge_id, code);
    if !constant_time_eq(provided_hash.as_bytes(), stored.code_hash.as_bytes()) {
        return Err(ApiProblem::unauthorized(
            "telegram_otp_invalid",
            "invalid, expired, or already used Telegram OTP code",
        ));
    }

    // Ensure the issuing bot is still registered and enabled (disabling/deleting a compromised bot
    // immediately invalidates in-flight OTP challenges).
    let _ = resolve_enabled_telegram_bot(&state, Some(&stored.bot_id)).await?;

    let external_identity = ExternalIdentity {
        provider: "telegram".to_owned(),
        provider_user_id: stored.telegram_user_id.to_string(),
        email: None,
        email_verified: false,
        display_name: None,
        avatar_url: None,
        locale: None,
        metadata: json!({
            "source": "otp",
            "bot_id": stored.bot_id,
            "telegram_id": stored.telegram_user_id,
        }),
    };

    let resolved = resolve_or_create_user_session(
        &state,
        &external_identity,
        runtime.session_ttl,
        redirect_to.clone(),
        Some(client_ip.to_string()),
        user_agent,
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
            TelegramAuthResponse {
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
            Json(TelegramAuthResponse {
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
