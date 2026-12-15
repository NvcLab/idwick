//! Optional Sentry / GlitchTip error reporting with strict secret & PII scrubbing.
//!
//! Disabled by default: when `SENTRY_DSN` is unset or empty, zero outbound network traffic
//! is ever initiated. When enabled (with the `obs-sentry` Cargo feature), every outgoing
//! event passes through `scrub_event` to strip cookies, `Authorization` headers, query
//! strings (`code`, `state`, `id_token_hint`, etc.), 256-bit KEKs, JWTs, and PII.

#[cfg(feature = "obs-sentry")]
use std::sync::Arc;

#[cfg(feature = "obs-sentry")]
use idwick_core::ExposeSecret;

use crate::config::ObservabilityConfig;

/// Replacement token inserted whenever a secret or PII value is scrubbed.
pub const REDACTED: &str = "[REDACTED]";

/// Guard that flushes pending Sentry events on drop.
pub struct SentryGuard {
    #[cfg(feature = "obs-sentry")]
    _inner: sentry::ClientInitGuard,
}

/// Initializes Sentry / GlitchTip error reporting when `config.sentry_dsn` is configured.
///
/// Returns `None` without opening any network connections when `sentry_dsn` is unset or blank.
#[must_use]
pub fn init_sentry(config: &ObservabilityConfig) -> Option<SentryGuard> {
    #[cfg(feature = "obs-sentry")]
    {
        let dsn = config
            .sentry_dsn
            .as_ref()
            .map(|secret| secret.expose_secret().trim())
            .filter(|dsn| !dsn.is_empty())?;

        let environment = config
            .sentry_environment
            .as_deref()
            .map(str::trim)
            .filter(|env| !env.is_empty())
            .map(|env| std::borrow::Cow::Owned(env.to_owned()));

        let mut options = sentry::ClientOptions::default();
        options.release = sentry::release_name!();
        options.environment = environment;
        options.traces_sampling_strategy = if config.sentry_traces_sample_rate > 0.0 {
            sentry::TracesSamplingStrategy::FixedRate(config.sentry_traces_sample_rate)
        } else {
            sentry::TracesSamplingStrategy::Disabled
        };
        options.send_default_pii = false;
        options.before_send = Some(Arc::new(scrub_event));

        let guard = sentry::init((dsn, options));
        if !guard.is_enabled() {
            return None;
        }
        Some(SentryGuard { _inner: guard })
    }

    #[cfg(not(feature = "obs-sentry"))]
    {
        let _ = config;
        None
    }
}

/// Headers that must always be stripped or redacted from Sentry HTTP request metadata.
#[cfg(feature = "obs-sentry")]
const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-csrf-token",
    "x-forwarded-for",
    "x-real-ip",
    "cf-connecting-ip",
    "true-client-ip",
    "forwarded",
    "x-idwick-user-id",
    "x-idwick-username",
    "x-idwick-email",
];

/// Key name substrings that mark a tag/extra/context/breadcrumb field as secret or PII.
#[cfg(feature = "obs-sentry")]
const SENSITIVE_KEY_PARTS: &[&str] = &[
    "secret",
    "token",
    "password",
    "passwd",
    "cookie",
    "authorization",
    "kek",
    "encryption_key",
    "private_key",
    "code_verifier",
    "api_key",
    "session",
    "email",
    "ip_address",
    "client_ip",
    "remote_addr",
    "user_id",
    "username",
    "phone",
    "id_token_hint",
];

/// Query parameter keys whose values must be redacted if found in free-text strings.
const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "code=",
    "state=",
    "id_token_hint=",
    "client_secret=",
    "refresh_token=",
    "access_token=",
    "token=",
    "code_verifier=",
    "session=",
    "password=",
    "email=",
];

#[cfg(feature = "obs-sentry")]
fn is_sensitive_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    SENSITIVE_HEADERS.contains(&lower.as_str())
}

#[cfg(feature = "obs-sentry")]
fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEY_PARTS.iter().any(|part| lower.contains(part))
}

/// Scrubs secrets and PII from arbitrary free-text strings (error messages, stack values, logs):
/// - `Bearer <token>` / `Basic <credentials>`
/// - JWT compact serializations (`eyJ... . ... . ...`)
/// - 64-character hex strings (256-bit KEKs / SHA-256 token hashes)
/// - Sensitive query parameters (`code=`, `state=`, `id_token_hint=`, etc.)
/// - Email addresses
#[must_use]
pub fn scrub_text(input: &str) -> String {
    let mut out = scrub_auth_schemes(input);
    out = scrub_query_params(&out);
    out = scrub_jwts(&out);
    out = scrub_hex_keys(&out);
    out = scrub_emails(&out);
    out
}

fn scrub_auth_schemes(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let rest = &input[i..];
        let matched_prefix = [
            "Bearer ", "bearer ", "BEARER ", "Basic ", "basic ", "BASIC ",
        ]
        .iter()
        .find(|prefix| rest.starts_with(**prefix))
        .copied();

        if let Some(prefix) = matched_prefix {
            let at_boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            if at_boundary {
                result.push_str(prefix);
                result.push_str(REDACTED);
                i += prefix.len();
                while i < bytes.len() && !is_token_delimiter(bytes[i]) {
                    i += 1;
                }
                continue;
            }
        }

        if let Some(ch) = rest.chars().next() {
            result.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    result
}

fn scrub_query_params(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let rest = &input[i..];
        let lower_match = SENSITIVE_QUERY_KEYS.iter().find(|key| {
            rest.len() >= key.len() && rest.is_char_boundary(key.len()) && {
                rest[..key.len()].eq_ignore_ascii_case(key)
            }
        });

        if let Some(key) = lower_match {
            let at_boundary = i == 0
                || matches!(
                    bytes[i - 1],
                    b'?' | b'&' | b';' | b' ' | b'\t' | b'"' | b'\'' | b'(' | b'['
                );
            if at_boundary {
                result.push_str(&rest[..key.len()]);
                result.push_str(REDACTED);
                i += key.len();
                while i < bytes.len() && !is_query_value_delimiter(bytes[i]) {
                    i += 1;
                }
                continue;
            }
        }

        if let Some(ch) = rest.chars().next() {
            result.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    result
}

fn scrub_jwts(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let rest = &input[i..];
        if rest.starts_with("eyJ") && (i == 0 || !is_jwt_char(bytes[i - 1])) {
            let mut end = i;
            let mut dots = 0usize;
            while end < bytes.len() && (is_jwt_char(bytes[end]) || bytes[end] == b'.') {
                if bytes[end] == b'.' {
                    dots += 1;
                }
                end += 1;
            }
            if dots == 2 && end - i >= 24 {
                result.push_str(REDACTED);
                i = end;
                continue;
            }
        }

        if let Some(ch) = rest.chars().next() {
            result.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    result
}

fn scrub_hex_keys(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i].is_ascii_hexdigit() && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
            let mut end = i;
            while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
                end += 1;
            }
            let len = end - i;
            let trailing_boundary = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
            if len >= 64 && trailing_boundary {
                result.push_str(REDACTED);
                i = end;
                continue;
            }
            result.push_str(&input[i..end]);
            i = end;
            continue;
        }

        if let Some(ch) = input[i..].chars().next() {
            result.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    result
}

fn scrub_emails(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if is_email_local_char(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_email_local_char(bytes[i]) {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'@' && i > start {
                let at_pos = i;
                i += 1;
                let domain_start = i;
                let mut has_dot = false;
                while i < bytes.len() && is_email_domain_char(bytes[i]) {
                    if bytes[i] == b'.' {
                        has_dot = true;
                    }
                    i += 1;
                }
                if has_dot
                    && i > domain_start + 2
                    && bytes[domain_start] != b'.'
                    && bytes[i - 1] != b'.'
                {
                    result.push_str(REDACTED);
                    continue;
                }
                result.push_str(&input[start..at_pos]);
                i = at_pos;
                continue;
            }
            result.push_str(&input[start..i]);
            continue;
        }

        if let Some(ch) = input[i..].chars().next() {
            result.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    result
}

const fn is_token_delimiter(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t' | b'\r' | b'\n' | b',' | b';' | b'"' | b'\'' | b')' | b']' | b'}'
    )
}

const fn is_query_value_delimiter(b: u8) -> bool {
    matches!(
        b,
        b'&' | b'#' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b')' | b']' | b'}' | b';'
    )
}

const fn is_jwt_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

const fn is_email_local_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

const fn is_email_domain_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

/// Strict `before_send` scrubber stripping cookies, `Authorization` headers, query strings,
/// KEKs, tokens, and PII before any event leaves the process.
#[cfg(feature = "obs-sentry")]
#[must_use]
pub fn scrub_event(
    mut event: sentry::protocol::Event<'static>,
) -> Option<sentry::protocol::Event<'static>> {
    // 1. Always strip user PII (id, email, ip_address, username).
    event.user = None;

    // 2. Scrub HTTP request metadata (cookies, auth headers, query string, URL query, body, env).
    if let Some(ref mut req) = event.request {
        req.cookies = None;
        req.data = None;
        req.env.clear();
        req.query_string = None;
        if let Some(ref mut url) = req.url {
            url.set_query(None);
            url.set_fragment(None);
            let _ = url.set_username("");
            let _ = url.set_password(None);
        }
        for (name, value) in &mut req.headers {
            if is_sensitive_header(name) {
                *value = REDACTED.to_owned();
            } else {
                *value = scrub_text(value);
            }
        }
    }

    // 3. Scrub message, logentry, and exception values.
    if let Some(ref mut msg) = event.message {
        *msg = scrub_text(msg);
    }
    if let Some(ref mut logentry) = event.logentry {
        logentry.message = scrub_text(&logentry.message);
        for param in &mut logentry.params {
            scrub_json_value(param);
        }
    }
    for exc in &mut event.exception.values {
        if let Some(ref mut val) = exc.value {
            *val = scrub_text(val);
        }
    }

    // 4. Scrub tags, extra, contexts, and breadcrumbs.
    for (key, value) in &mut event.tags {
        if is_sensitive_key(key) {
            *value = REDACTED.to_owned();
        } else {
            *value = scrub_text(value);
        }
    }
    for (key, value) in &mut event.extra {
        if is_sensitive_key(key) {
            *value = sentry::protocol::Value::String(REDACTED.to_owned());
        } else {
            scrub_json_value(value);
        }
    }
    for context in event.contexts.values_mut() {
        if let sentry::protocol::Context::Other(map) = context {
            for (key, value) in map.iter_mut() {
                if is_sensitive_key(key) {
                    *value = sentry::protocol::Value::String(REDACTED.to_owned());
                } else {
                    scrub_json_value(value);
                }
            }
        }
    }
    for bc in &mut event.breadcrumbs.values {
        if let Some(ref mut msg) = bc.message {
            *msg = scrub_text(msg);
        }
        for (key, value) in &mut bc.data {
            if is_sensitive_key(key) {
                *value = sentry::protocol::Value::String(REDACTED.to_owned());
            } else {
                scrub_json_value(value);
            }
        }
    }

    Some(event)
}

#[cfg(feature = "obs-sentry")]
fn scrub_json_value(value: &mut sentry::protocol::Value) {
    match value {
        sentry::protocol::Value::String(s) => {
            *s = scrub_text(s);
        }
        sentry::protocol::Value::Array(items) => {
            for item in items {
                scrub_json_value(item);
            }
        }
        sentry::protocol::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_key(k) {
                    *v = sentry::protocol::Value::String(REDACTED.to_owned());
                } else {
                    scrub_json_value(v);
                }
            }
        }
        sentry::protocol::Value::Null
        | sentry::protocol::Value::Bool(_)
        | sentry::protocol::Value::Number(_) => {}
    }
}
