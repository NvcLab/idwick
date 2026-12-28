use axum::Json;
use axum::extract::FromRequestParts;
use axum::http::header::{CACHE_CONTROL, COOKIE, HeaderName, ORIGIN, PRAGMA, SET_COOKIE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use idwick_core::domain::{Session, User, UserRole};
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::{constant_time_eq, generate_opaque_token, sha256_hex};
use serde::Serialize;
use time::Duration;
use url::Url;

/// Minimum interval between persisted `sessions.last_seen_at` updates (5 minutes).
pub const SESSION_LAST_SEEN_THROTTLE_SECS: i64 = 300;

use crate::http::problem::{ApiProblem, ensure_user_active, ensure_user_can_login};
use crate::state::AppState;

/// Cookie name used to bind an interactive OAuth login transaction to the initiating browser (Login-CSRF).
pub const AUTH_TX_COOKIE_NAME: &str = "idwick_auth_tx";

/// Short-lived HttpOnly cookie storing the acting admin's original session token while impersonating.
pub const IMPERSONATOR_SESSION_COOKIE_NAME: &str = "idwick_impersonator_session";

/// Rejects requests made from an active impersonation session on sensitive account/credential endpoints.
pub fn reject_if_impersonated(session: &Session) -> Result<(), ApiProblem> {
    if session.is_impersonated() {
        return Err(ApiProblem::forbidden(
            "impersonation_forbidden",
            "this action is not permitted during an impersonation session",
        ));
    }
    Ok(())
}

/// Enforces that `session.auth_time` is within the effective `sensitive_action_max_age_secs`
/// window using an already-open `UnitOfWork` transaction.
///
/// When `sensitive_action_max_age_secs == 0`, the built-in `/profile` guard is disabled.
/// Otherwise returns RFC 9457 `403 Forbidden` with `code = "step_up_required"` and structured
/// `{ required_acr, max_age_secs }` extension fields.
pub async fn require_fresh_step_up(
    state: &AppState,
    tx: &mut dyn idwick_core::ports::UnitOfWork,
    session: &Session,
) -> Result<(), ApiProblem> {
    let policy =
        crate::http::registration::resolve_effective_registration_policy_in_tx(state, tx).await?;
    check_step_up_freshness(
        state.clock.now(),
        session,
        policy.sensitive_action_max_age_secs,
    )
}

/// Convenience wrapper around [`require_fresh_step_up`] that opens a short read-only transaction.
pub async fn require_fresh_step_up_read_only(
    state: &AppState,
    session: &Session,
) -> Result<(), ApiProblem> {
    let policy = crate::http::registration::resolve_effective_registration_policy(state).await?;
    check_step_up_freshness(
        state.clock.now(),
        session,
        policy.sensitive_action_max_age_secs,
    )
}

fn check_step_up_freshness(
    now: time::OffsetDateTime,
    session: &Session,
    max_age_secs: u64,
) -> Result<(), ApiProblem> {
    if max_age_secs == 0 {
        return Ok(());
    }
    let elapsed = (now - session.auth_time).whole_seconds();
    if elapsed <= i64::try_from(max_age_secs).unwrap_or(i64::MAX) {
        return Ok(());
    }
    Err(ApiProblem::step_up_required(
        idwick_core::domain::ACR_AAL1,
        max_age_secs,
    ))
}

/// Header carrying the double-submit CSRF token on state-changing `/api/v1/*` requests.
pub const CSRF_HEADER_NAME: HeaderName = HeaderName::from_static("x-csrf-token");

const SEC_FETCH_SITE_HEADER: HeaderName = HeaderName::from_static("sec-fetch-site");

/// Extracts a cookie value by exact name from `Cookie` request headers.
#[must_use]
pub fn extract_cookie(headers: &HeaderMap, cookie_name: &str) -> Option<SecretString> {
    for raw in headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
    {
        for pair in raw.split(';') {
            let trimmed = pair.trim();
            if let Some((name, val)) = trimmed.split_once('=')
                && name.trim() == cookie_name
                && !val.trim().is_empty()
            {
                return Some(SecretString::from(val.trim().to_owned()));
            }
        }
    }
    None
}

fn secure_attr(issuer: &str) -> &'static str {
    if issuer.starts_with("https://") {
        "; Secure"
    } else {
        ""
    }
}

/// Builds the `Set-Cookie` header for an active SSO session (`HttpOnly; SameSite=Lax; Path=/` + `Secure` on HTTPS).
pub fn build_session_cookie(
    cookie_name: &str,
    raw_token: &SecretString,
    max_age_secs: i64,
    issuer: &str,
) -> Result<HeaderValue, ApiProblem> {
    let secure = secure_attr(issuer);
    let raw = format!(
        "{cookie_name}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age_secs}{secure}",
        raw_token.expose_secret()
    );
    HeaderValue::from_str(&raw)
        .map_err(|_| ApiProblem::internal("failed to format session cookie header"))
}

/// Builds a `Set-Cookie` header that clears the SSO session cookie immediately.
pub fn clear_session_cookie(cookie_name: &str, issuer: &str) -> Result<HeaderValue, ApiProblem> {
    let secure = secure_attr(issuer);
    let raw = format!("{cookie_name}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure}");
    HeaderValue::from_str(&raw)
        .map_err(|_| ApiProblem::internal("failed to format clear session cookie header"))
}

/// Builds the non-HttpOnly double-submit CSRF cookie (`SameSite=Lax; Path=/` + `Secure` on HTTPS).
pub fn build_csrf_cookie(
    cookie_name: &str,
    csrf_token: &SecretString,
    max_age_secs: i64,
    issuer: &str,
) -> Result<HeaderValue, ApiProblem> {
    let secure = secure_attr(issuer);
    let raw = format!(
        "{cookie_name}={}; Path=/; SameSite=Lax; Max-Age={max_age_secs}{secure}",
        csrf_token.expose_secret()
    );
    HeaderValue::from_str(&raw)
        .map_err(|_| ApiProblem::internal("failed to format CSRF cookie header"))
}

/// Builds a `Set-Cookie` header that clears the CSRF cookie immediately.
pub fn clear_csrf_cookie(cookie_name: &str, issuer: &str) -> Result<HeaderValue, ApiProblem> {
    let secure = secure_attr(issuer);
    let raw = format!("{cookie_name}=; Path=/; SameSite=Lax; Max-Age=0{secure}");
    HeaderValue::from_str(&raw)
        .map_err(|_| ApiProblem::internal("failed to format clear CSRF cookie header"))
}

/// Builds a JSON response with `Cache-Control: no-store`, `Pragma: no-cache`,
/// and fresh `Set-Cookie` headers for the SSO session and double-submit CSRF token.
pub fn build_session_json_response<T: Serialize>(
    state: &AppState,
    status: StatusCode,
    raw_session_token: &SecretString,
    body: T,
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

    let mut response = (status, Json(body)).into_response();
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

/// Convenience wrapper around [`build_session_json_response`] returning `200 OK`.
pub fn build_sso_json_response<T: Serialize>(
    state: &AppState,
    raw_session_token: &SecretString,
    body: T,
) -> Result<Response, ApiProblem> {
    build_session_json_response(state, StatusCode::OK, raw_session_token, body)
}

/// Builds the short-lived `HttpOnly` Login/Link-CSRF transaction binding cookie scoped to `/api/v1/auth`.
///
/// When `cross_site_form_post` is `true` on an `https://` issuer (e.g. Sign in with Apple
/// `response_mode=form_post`), uses `SameSite=None; Secure` so browsers include the binding cookie
/// on the cross-site top-level `POST` callback.
pub fn build_auth_tx_cookie_with_mode(
    binding_token: &SecretString,
    max_age_secs: i64,
    issuer: &str,
    cross_site_form_post: bool,
) -> Result<HeaderValue, ApiProblem> {
    let (same_site, secure) = if cross_site_form_post && issuer.starts_with("https://") {
        ("None", "; Secure")
    } else {
        ("Lax", secure_attr(issuer))
    };
    let raw = format!(
        "{AUTH_TX_COOKIE_NAME}={}; Path=/api/v1/auth; HttpOnly; SameSite={same_site}; Max-Age={max_age_secs}{secure}",
        binding_token.expose_secret()
    );
    HeaderValue::from_str(&raw)
        .map_err(|_| ApiProblem::internal("failed to format auth transaction cookie header"))
}

/// Builds the short-lived `HttpOnly` Login-CSRF transaction binding cookie (`SameSite=Lax`).
pub fn build_auth_tx_cookie(
    binding_token: &SecretString,
    max_age_secs: i64,
    issuer: &str,
) -> Result<HeaderValue, ApiProblem> {
    build_auth_tx_cookie_with_mode(binding_token, max_age_secs, issuer, false)
}

/// Clears the Login/Link-CSRF transaction binding cookie.
pub fn clear_auth_tx_cookie_with_mode(
    issuer: &str,
    cross_site_form_post: bool,
) -> Result<HeaderValue, ApiProblem> {
    let (same_site, secure) = if cross_site_form_post && issuer.starts_with("https://") {
        ("None", "; Secure")
    } else {
        ("Lax", secure_attr(issuer))
    };
    let raw = format!(
        "{AUTH_TX_COOKIE_NAME}=; Path=/api/v1/auth; HttpOnly; SameSite={same_site}; Max-Age=0{secure}"
    );
    HeaderValue::from_str(&raw)
        .map_err(|_| ApiProblem::internal("failed to format clear auth transaction cookie header"))
}

/// Clears the Login-CSRF transaction binding cookie (`SameSite=Lax`).
pub fn clear_auth_tx_cookie(issuer: &str) -> Result<HeaderValue, ApiProblem> {
    clear_auth_tx_cookie_with_mode(issuer, false)
}

/// Validates a relative `return_to` path to prevent open redirects.
pub fn validate_return_to(raw: &str) -> Result<String, ApiProblem> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed.starts_with('/')
        || trimmed.starts_with("//")
        || trimmed.contains('\\')
        || trimmed.bytes().any(|b| b.is_ascii_control())
        || HeaderValue::from_str(trimmed).is_err()
    {
        return Err(ApiProblem::bad_request(
            "invalid_return_to",
            "return_to must be a safe relative path starting with '/'",
        ));
    }
    Ok(trimmed.to_owned())
}

fn canonical_origin(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw).ok()?;
    let origin = parsed.origin().ascii_serialization();
    if origin == "null" { None } else { Some(origin) }
}

/// Enforces dual-layer CSRF protection for state-changing `/api/v1/*` routes:
/// 1. Validates `Origin` against the canonical `oidc.issuer` origin (or `Sec-Fetch-Site: same-origin`/`none` when `Origin` is absent).
/// 2. Validates the double-submit `idwick_csrf` cookie against `X-CSRF-Token` in constant time.
pub fn verify_csrf(state: &AppState, headers: &HeaderMap) -> Result<(), ApiProblem> {
    let runtime = state.runtime_config.load();
    let expected_origin = canonical_origin(&runtime.oidc.issuer)
        .ok_or_else(|| ApiProblem::internal("invalid configured issuer origin"))?;

    let mut origin_iter = headers.get_all(ORIGIN).iter();
    let mut sfs_iter = headers.get_all(&SEC_FETCH_SITE_HEADER).iter();

    if let Some(origin_val) = origin_iter.next() {
        if origin_iter.next().is_some() {
            return Err(ApiProblem::forbidden(
                "csrf_invalid",
                "duplicate Origin header",
            ));
        }
        let origin_str = origin_val
            .to_str()
            .map_err(|_| ApiProblem::forbidden("csrf_invalid", "malformed Origin header"))?;
        let actual_origin = canonical_origin(origin_str)
            .ok_or_else(|| ApiProblem::forbidden("csrf_invalid", "invalid Origin header"))?;
        if actual_origin != expected_origin {
            return Err(ApiProblem::forbidden(
                "csrf_invalid",
                "Origin header does not match server origin",
            ));
        }
    } else if let Some(sfs_val) = sfs_iter.next() {
        if sfs_iter.next().is_some() {
            return Err(ApiProblem::forbidden(
                "csrf_invalid",
                "duplicate Sec-Fetch-Site header",
            ));
        }
        let sfs = sfs_val.to_str().map_err(|_| {
            ApiProblem::forbidden("csrf_invalid", "malformed Sec-Fetch-Site header")
        })?;
        if !matches!(sfs, "same-origin" | "none") {
            return Err(ApiProblem::forbidden(
                "csrf_invalid",
                "cross-site request rejected by Sec-Fetch-Site policy",
            ));
        }
    } else {
        return Err(ApiProblem::forbidden(
            "csrf_invalid",
            "missing Origin or Sec-Fetch-Site header",
        ));
    }

    let cookie_csrf = extract_cookie(headers, &runtime.csrf_cookie_name)
        .ok_or_else(|| ApiProblem::forbidden("csrf_invalid", "missing CSRF cookie"))?;
    let header_csrf = headers
        .get(&CSRF_HEADER_NAME)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| ApiProblem::forbidden("csrf_invalid", "missing X-CSRF-Token header"))?;

    if !constant_time_eq(
        cookie_csrf.expose_secret().as_bytes(),
        header_csrf.as_bytes(),
    ) {
        return Err(ApiProblem::forbidden("csrf_invalid", "CSRF token mismatch"));
    }

    Ok(())
}

/// Axum extractor that authenticates an incoming `/api/v1/*` request via the SSO session cookie.
#[derive(Debug, Clone)]
pub struct AuthenticatedSession {
    pub session: Session,
    pub user: User,
}

/// Axum extractor that authenticates an incoming `/api/v1/*` request via the SSO session cookie,
/// permitting BOTH `Active` and `PendingDeletion` users.
///
/// SECURITY: Must ONLY be used on the explicitly allowlisted restricted endpoints for accounts
/// in `pending_deletion` state (`GET /api/v1/profile`, `POST /api/v1/profile/delete/cancel`,
/// `GET /api/v1/profile/export`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/session/events`,
/// and step-up verification routes).
#[derive(Debug, Clone)]
pub struct AllowPendingDeletionSession {
    pub session: Session,
    pub user: User,
}

async fn resolve_session_internal(
    state: &AppState,
    headers: &HeaderMap,
    allow_pending_deletion: bool,
) -> Result<(Session, User), ApiProblem> {
    let runtime = state.runtime_config.load();
    let raw_cookie = extract_cookie(headers, &runtime.session_cookie_name)
        .ok_or_else(|| ApiProblem::unauthorized("unauthorized", "authentication required"))?;

    let session_hash = sha256_hex(raw_cookie.expose_secret());
    let now = state.clock.now();

    let Some((mut session, mut user)) = state
        .storage
        .find_active_session_with_user(&session_hash, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        return Err(ApiProblem::unauthorized(
            "session_invalid",
            "session is invalid or expired",
        ));
    };

    if allow_pending_deletion {
        ensure_user_can_login(&user, now)?;
    } else {
        ensure_user_active(&user, now)?;
    }
    if user.is_suspension_expired(now) {
        if let Ok(mut tx) = state.storage.begin().await
            && let Ok(updated) = tx.unsuspend_user(user.id, now).await
            && tx.commit().await.is_ok()
        {
            user = updated;
        } else {
            user = user.normalized_at(now);
        }
    }

    if now - session.last_seen_at >= Duration::seconds(SESSION_LAST_SEEN_THROTTLE_SECS)
        && let Ok(mut tx) = state.storage.begin().await
        && tx.touch_session_last_seen(session.id, now).await.is_ok()
        && tx.commit().await.is_ok()
    {
        session.last_seen_at = now;
    }

    Ok((session, user))
}

/// Resolves and validates an active SSO session from `headers` (rejecting `PendingDeletion`).
pub async fn resolve_authenticated_session(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AuthenticatedSession, ApiProblem> {
    let (session, user) = resolve_session_internal(state, headers, false).await?;
    Ok(AuthenticatedSession { session, user })
}

/// Resolves and validates an active SSO session from `headers`, permitting `PendingDeletion`
/// on explicitly allowlisted endpoints.
pub async fn resolve_session_allowing_pending_deletion(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AllowPendingDeletionSession, ApiProblem> {
    let (session, user) = resolve_session_internal(state, headers, true).await?;
    Ok(AllowPendingDeletionSession { session, user })
}

impl FromRequestParts<AppState> for AuthenticatedSession {
    type Rejection = ApiProblem;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        resolve_authenticated_session(state, &parts.headers).await
    }
}

impl FromRequestParts<AppState> for AllowPendingDeletionSession {
    type Rejection = ApiProblem;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let (session, user) = resolve_session_internal(state, &parts.headers, true).await?;
        Ok(Self { session, user })
    }
}

/// Axum extractor enforcing `UserRole::Admin` on all `/api/v1/admin/*` endpoints.
///
/// Fails closed with `401 Unauthorized` when unauthenticated and `403 Forbidden`
/// when authenticated as a non-admin user.
#[derive(Debug, Clone)]
pub struct AdminSession {
    pub session: Session,
    pub user: User,
}

impl FromRequestParts<AppState> for AdminSession {
    type Rejection = ApiProblem;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let auth = AuthenticatedSession::from_request_parts(parts, state).await?;
        if auth.session.is_impersonated() {
            return Err(ApiProblem::forbidden(
                "impersonation_forbidden",
                "admin endpoints are not accessible during an impersonation session",
            ));
        }
        if auth.user.role != UserRole::Admin {
            return Err(ApiProblem::forbidden(
                "admin_required",
                "administrator privileges are required for this endpoint",
            ));
        }
        Ok(Self {
            session: auth.session,
            user: auth.user,
        })
    }
}
