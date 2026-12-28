//! Shared HTTP request metadata helpers (client IP, User-Agent, and locale resolution).

use std::net::IpAddr;

use axum::http::HeaderMap;
use axum::http::header::{ACCEPT_LANGUAGE, USER_AGENT};
use idwick_providers::EmailLocale;

use crate::http::client_ip::extract_client_ip;
use crate::state::AppState;

/// Extracts the canonical client IP (honoring `TRUSTED_PROXIES` and `CLIENT_IP_HEADER`)
/// together with the optional `User-Agent` header value.
#[must_use]
pub fn extract_ip_and_ua(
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

/// Resolves the preferred [`EmailLocale`] from an explicit hint (if non-blank) or the
/// first entry of the `Accept-Language` request header.
#[must_use]
pub fn resolve_locale(explicit: Option<&str>, headers: &HeaderMap) -> EmailLocale {
    if let Some(hint) = explicit.filter(|s| !s.trim().is_empty()) {
        return EmailLocale::from_hint(Some(hint));
    }
    let header_lang = headers
        .get(ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.split(',').next())
        .map(str::trim);
    EmailLocale::from_hint(header_lang)
}
