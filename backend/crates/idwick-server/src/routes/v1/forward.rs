use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::http::header::{CACHE_CONTROL, HeaderName, LOCATION, PRAGMA, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use idwick_core::secrets::ExposeSecret;
use idwick_crypto::sha256_hex;
use idwick_oidc::validate_redirect_uri_syntax;
use serde::Deserialize;
use time::format_description::well_known::Rfc3339;
use url::Url;
use utoipa::IntoParams;

use crate::http::client_ip::is_trusted_proxy;
use crate::http::problem::{ApiProblem, ensure_user_active};
use crate::http::session::{clear_csrf_cookie, clear_session_cookie, extract_cookie};
use crate::routes::oidc::OptionalPeerIp;
use crate::state::AppState;

/// Verified identity headers returned by `GET /api/v1/auth/forward`.
pub const HEADER_USER_ID: HeaderName = HeaderName::from_static("x-idwick-user-id");
pub const HEADER_USERNAME: HeaderName = HeaderName::from_static("x-idwick-username");
pub const HEADER_EMAIL: HeaderName = HeaderName::from_static("x-idwick-email");
pub const HEADER_ROLE: HeaderName = HeaderName::from_static("x-idwick-role");

const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
const X_FORWARDED_URI: HeaderName = HeaderName::from_static("x-forwarded-uri");

/// Query parameters for `GET /api/v1/auth/forward`.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ForwardAuthQuery {
    /// Unauthenticated behavior: `"status"` (default, returns `401`) or `"redirect"` (returns `302` to login URL).
    pub mode: Option<String>,
    /// Optional explicit target URL to return to after login (validated against `forward_auth_allowed_origins`).
    pub rd: Option<String>,
}

fn sanitize_header_value(raw: &str) -> Option<HeaderValue> {
    if raw.is_empty() || raw.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    HeaderValue::from_str(raw).ok()
}

fn is_trusted_peer(peer_ip: Option<std::net::IpAddr>, trusted_proxies: &[ipnet::IpNet]) -> bool {
    peer_ip.is_some_and(|ip| is_trusted_proxy(ip, trusted_proxies))
}

/// Reads a single-valued header, failing closed (`None`) if duplicated or non-UTF8.
fn single_header<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
    let mut iter = headers.get_all(name).iter();
    let first = iter.next()?.to_str().ok()?.trim();
    if iter.next().is_some() || first.is_empty() {
        return None;
    }
    Some(first)
}

fn reconstruct_forwarded_url(headers: &HeaderMap) -> Option<String> {
    let proto =
        single_header(headers, &X_FORWARDED_PROTO).filter(|p| matches!(*p, "http" | "https"))?;
    let host = single_header(headers, &X_FORWARDED_HOST).filter(|h| {
        !h.contains('/')
            && !h.contains('\\')
            && !h.contains('@')
            && !h.contains('?')
            && !h.contains('#')
            && !h.chars().any(|c| c.is_whitespace() || c.is_control())
    })?;
    let uri = match headers.get_all(&X_FORWARDED_URI).iter().count() {
        0 => "/",
        1 => single_header(headers, &X_FORWARDED_URI)?,
        _ => return None,
    };
    if !uri.starts_with('/') || uri.starts_with("//") {
        return None;
    }
    Some(format!("{proto}://{host}{uri}"))
}

fn validate_forward_redirect_target(
    raw_target: &str,
    issuer: &str,
    allowed_origins: &[String],
) -> Result<String, ApiProblem> {
    let parsed = validate_redirect_uri_syntax(raw_target).map_err(|_| {
        ApiProblem::bad_request(
            "invalid_redirect_target",
            "ForwardAuth redirect target is malformed or disallowed",
        )
    })?;
    let origin = parsed.origin().ascii_serialization();
    if origin == "null" {
        return Err(ApiProblem::bad_request(
            "invalid_redirect_target",
            "ForwardAuth redirect target has an invalid origin",
        ));
    }

    let issuer_origin = Url::parse(issuer)
        .ok()
        .map(|u| u.origin().ascii_serialization());
    let is_allowed = allowed_origins.iter().any(|allowed| allowed == &origin)
        || issuer_origin.as_deref() == Some(origin.as_str());

    if !is_allowed {
        return Err(ApiProblem::bad_request(
            "redirect_origin_not_allowed",
            "ForwardAuth redirect target origin is not in forward_auth_allowed_origins",
        ));
    }

    Ok(parsed.into())
}

fn build_login_redirect_url(
    issuer: &str,
    configured_login_url: Option<&str>,
    validated_target: &str,
) -> Result<String, ApiProblem> {
    let base = match configured_login_url {
        Some(url) if url.starts_with('/') => format!("{}{url}", issuer.trim_end_matches('/')),
        Some(url) => url.to_owned(),
        None => format!("{}/login", issuer.trim_end_matches('/')),
    };
    let mut parsed = Url::parse(&base)
        .map_err(|_| ApiProblem::internal("invalid configured login_url for ForwardAuth"))?;
    parsed
        .query_pairs_mut()
        .append_pair("return_to", validated_target);
    Ok(parsed.into())
}

/// Reverse-proxy ForwardAuth endpoint for Caddy, Nginx, and Traefik.
///
/// - Authenticated: returns `200 OK` with verified `X-Idwick-User-Id`, `X-Idwick-Username`,
///   `X-Idwick-Email`, and `X-Idwick-Role` headers.
/// - Unauthenticated: returns `401 Unauthorized` by default, or `302 Found` to login when
///   `mode=redirect` and the target URL matches `proxy.forward_auth_allowed_origins`.
#[utoipa::path(
    get,
    path = "/api/v1/auth/forward",
    tag = "Auth",
    security(("cookie_auth" = [])),
    params(ForwardAuthQuery),
    responses(
        (status = 200, description = "Session valid; verified X-Idwick-* headers emitted"),
        (status = 302, description = "Unauthenticated redirect to login URL (mode=redirect)"),
        (status = 400, description = "Invalid or unallowlisted redirect target", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn forward_auth(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    query: Result<Query<ForwardAuthQuery>, QueryRejection>,
) -> Result<Response, ApiProblem> {
    let Query(params) = query.map_err(|_| {
        ApiProblem::bad_request("invalid_query", "invalid ForwardAuth query parameters")
    })?;
    let runtime = state.runtime_config.load();

    if let Some(raw_cookie) = extract_cookie(&headers, &runtime.session_cookie_name) {
        let session_hash = sha256_hex(raw_cookie.expose_secret());
        let now = state.clock.now();

        let authenticated_user = state
            .storage
            .find_active_session_with_user(&session_hash, now)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?
            .map(|(_session, user)| user);

        if let Some(mut user) = authenticated_user {
            if let Err(problem) = ensure_user_active(&user, now) {
                let is_pending_deletion = user.is_pending_deletion();
                let clear_sess =
                    clear_session_cookie(&runtime.session_cookie_name, &runtime.oidc.issuer)?;
                let clear_csrf =
                    clear_csrf_cookie(&runtime.csrf_cookie_name, &runtime.oidc.issuer)?;
                let mode = params.mode.as_deref().unwrap_or("status");
                if mode == "redirect" {
                    let candidate_target = if let Some(rd) = params.rd.as_deref().map(str::trim)
                        && !rd.is_empty()
                    {
                        rd.to_owned()
                    } else if is_trusted_peer(peer_ip, &runtime.trusted_proxies) {
                        reconstruct_forwarded_url(&headers).ok_or_else(|| {
                            ApiProblem::bad_request(
                                "missing_redirect_target",
                                "unable to determine ForwardAuth redirect target from X-Forwarded-* headers",
                            )
                        })?
                    } else {
                        return Err(ApiProblem::bad_request(
                            "untrusted_forward_proxy",
                            "X-Forwarded-* redirect target requires a trusted reverse proxy or explicit allowlisted rd parameter",
                        ));
                    };
                    let validated_target = validate_forward_redirect_target(
                        &candidate_target,
                        &runtime.oidc.issuer,
                        &runtime.forward_auth_allowed_origins,
                    )?;
                    let base_location = build_login_redirect_url(
                        &runtime.oidc.issuer,
                        runtime.login_url.as_deref(),
                        &validated_target,
                    )?;
                    let mut parsed = Url::parse(&base_location).map_err(|_| {
                        ApiProblem::internal("invalid ForwardAuth redirect location")
                    })?;
                    {
                        let mut qp = parsed.query_pairs_mut();
                        qp.append_pair("error", &problem.code);
                        if let Some(ref until) = problem.suspended_until
                            && let Ok(formatted) = until.format(&Rfc3339)
                        {
                            qp.append_pair("until", &formatted);
                        }
                        if let Some(ref reason) = problem.suspended_reason {
                            qp.append_pair("reason", reason);
                        }
                    }
                    let loc_header = HeaderValue::from_str(parsed.as_str()).map_err(|_| {
                        ApiProblem::internal("invalid ForwardAuth redirect location")
                    })?;
                    let mut response = StatusCode::FOUND.into_response();
                    response.headers_mut().insert(LOCATION, loc_header);
                    if !is_pending_deletion {
                        response.headers_mut().append(SET_COOKIE, clear_sess);
                        response.headers_mut().append(SET_COOKIE, clear_csrf);
                    }
                    response
                        .headers_mut()
                        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                    response
                        .headers_mut()
                        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
                    return Ok(response);
                }

                let mut response = problem.into_response();
                if !is_pending_deletion {
                    response.headers_mut().append(SET_COOKIE, clear_sess);
                    response.headers_mut().append(SET_COOKIE, clear_csrf);
                }
                return Ok(response);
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

            let mut response = StatusCode::OK.into_response();
            let resp_headers = response.headers_mut();
            // Always explicitly emit/overwrite all four identity headers from verified DB state
            // (empty value when absent) so reverse proxies overwrite any client-spoofed headers.
            resp_headers.insert(
                HEADER_USER_ID,
                sanitize_header_value(&user.id.as_uuid().to_string())
                    .unwrap_or_else(|| HeaderValue::from_static("")),
            );
            resp_headers.insert(
                HEADER_ROLE,
                sanitize_header_value(user.role.as_str())
                    .unwrap_or_else(|| HeaderValue::from_static("")),
            );
            resp_headers.insert(
                HEADER_USERNAME,
                user.username
                    .as_deref()
                    .and_then(sanitize_header_value)
                    .unwrap_or_else(|| HeaderValue::from_static("")),
            );
            resp_headers.insert(
                HEADER_EMAIL,
                user.email
                    .as_deref()
                    .and_then(sanitize_header_value)
                    .unwrap_or_else(|| HeaderValue::from_static("")),
            );
            resp_headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp_headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
            return Ok(response);
        }
    }

    // Unauthenticated handling.
    let mode = params.mode.as_deref().unwrap_or("status");
    match mode {
        "status" => Err(ApiProblem::unauthorized(
            "unauthorized",
            "authentication required",
        )),
        "redirect" => {
            let candidate_target = if let Some(rd) = params.rd.as_deref().map(str::trim)
                && !rd.is_empty()
            {
                rd.to_owned()
            } else if is_trusted_peer(peer_ip, &runtime.trusted_proxies) {
                reconstruct_forwarded_url(&headers).ok_or_else(|| {
                    ApiProblem::bad_request(
                        "missing_redirect_target",
                        "unable to determine ForwardAuth redirect target from X-Forwarded-* headers",
                    )
                })?
            } else {
                return Err(ApiProblem::bad_request(
                    "untrusted_forward_proxy",
                    "X-Forwarded-* redirect target requires a trusted reverse proxy or explicit allowlisted rd parameter",
                ));
            };

            let validated_target = validate_forward_redirect_target(
                &candidate_target,
                &runtime.oidc.issuer,
                &runtime.forward_auth_allowed_origins,
            )?;

            let location = build_login_redirect_url(
                &runtime.oidc.issuer,
                runtime.login_url.as_deref(),
                &validated_target,
            )?;
            let loc_header = HeaderValue::from_str(&location)
                .map_err(|_| ApiProblem::internal("invalid ForwardAuth redirect location"))?;

            let mut response = StatusCode::FOUND.into_response();
            response.headers_mut().insert(LOCATION, loc_header);
            response
                .headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
                .headers_mut()
                .insert(PRAGMA, HeaderValue::from_static("no-cache"));
            Ok(response)
        }
        _ => Err(ApiProblem::bad_request(
            "invalid_mode",
            "mode must be 'status' or 'redirect'",
        )),
    }
}
