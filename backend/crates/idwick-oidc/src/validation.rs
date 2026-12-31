use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use idwick_core::domain::{is_loopback_url_host, validate_resource_uri};
use url::{Host, Url};

use crate::error::OidcError;

const MAX_REVERSE_DNS_SCHEME_LEN: usize = 64;

fn check_common_redirect_uri_hygiene(raw: &str, err_scheme_msg: &str) -> Result<(), OidcError> {
    if raw.is_empty()
        || raw.trim() != raw
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(OidcError::InvalidRequest(
            "redirect_uri must not be empty or contain whitespace/control characters".into(),
        ));
    }
    if raw.starts_with("//") || raw.starts_with('/') || raw.contains('\\') {
        return Err(OidcError::InvalidRequest(err_scheme_msg.into()));
    }
    if raw.contains('#') {
        return Err(OidcError::InvalidRequest(
            "redirect_uri must not contain a fragment".into(),
        ));
    }

    let lower = raw.to_ascii_lowercase();
    if lower.contains("/../")
        || lower.ends_with("/..")
        || lower.contains("/./")
        || lower.ends_with("/.")
        || lower.contains(":..")
        || lower.contains(":./")
        || lower.ends_with(":.")
        || lower.contains("%2e%2e")
        || lower.contains("%2f..")
        || lower.contains("..%2f")
    {
        return Err(OidcError::InvalidRequest(
            "redirect_uri must not contain path traversal segments".into(),
        ));
    }

    Ok(())
}

/// Validates RFC 8252 §7.1 reverse-DNS private-use URI scheme syntax.
///
/// Requirements:
/// - Total length between 3 and 64 ASCII bytes.
/// - Contains at least one dot `.` (strictly rejects all single-word schemes such as
///   `javascript`, `data`, `file`, `blob`, `about`, `vbscript`, `mailto`, `tel`, `ftp`, `intent`).
/// - Starts with a lowercase ASCII letter (`a..=z`, RFC 3986 §3.1).
/// - Every dot-separated label is non-empty, starts and ends with lowercase ASCII alphanumeric
///   (`a..=z`, `0..=9`), and contains only lowercase ASCII alphanumeric characters or `-`.
fn is_valid_reverse_dns_scheme(scheme: &str) -> bool {
    if scheme.len() < 3 || scheme.len() > MAX_REVERSE_DNS_SCHEME_LEN || !scheme.contains('.') {
        return false;
    }
    let Some(first_byte) = scheme.as_bytes().first() else {
        return false;
    };
    if !first_byte.is_ascii_lowercase() {
        return false;
    }

    for label in scheme.split('.') {
        if label.is_empty() {
            return false;
        }
        let bytes = label.as_bytes();
        let (Some(first), Some(last)) = (bytes.first(), bytes.last()) else {
            return false;
        };
        if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
            return false;
        }
        if !(last.is_ascii_lowercase() || last.is_ascii_digit()) {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return false;
        }
    }

    true
}

/// Validates that a URI is safe to register or use as an `http`/`https` redirect or callback URI.
///
/// Strictly requires `http` or `https` (used for `ForwardAuth`, `post_logout_redirect_uris`,
/// and `backchannel_logout_uri`).
///
/// Rejects:
/// - empty / whitespace-padded URIs
/// - scheme-less protocol-relative URLs (`//evil.com`) and relative paths (`/cb`)
/// - non-`http`/`https` schemes (`javascript:`, `data:`, `file:`, custom schemes, etc.)
/// - URI fragments (`#...`, forbidden by RFC 6749 §3.1.2)
/// - userinfo credentials (`user:pass@host`)
/// - path traversal segments (`..`, `.`, `%2e`, backslash `\`)
pub fn validate_redirect_uri_syntax(raw: &str) -> Result<Url, OidcError> {
    check_common_redirect_uri_hygiene(raw, "redirect_uri must be an absolute http(s) URL")?;

    let parsed = Url::parse(raw)
        .map_err(|_| OidcError::InvalidRequest("redirect_uri is not a valid URL".into()))?;

    if !matches!(parsed.scheme(), "https" | "http") {
        return Err(OidcError::InvalidRequest(
            "redirect_uri scheme must be http or https".into(),
        ));
    }
    if parsed.host_str().is_none() {
        return Err(OidcError::InvalidRequest(
            "redirect_uri must specify a host".into(),
        ));
    }
    if parsed.fragment().is_some() {
        return Err(OidcError::InvalidRequest(
            "redirect_uri must not contain a fragment".into(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(OidcError::InvalidRequest(
            "redirect_uri must not contain userinfo credentials".into(),
        ));
    }

    Ok(parsed)
}

/// Validates that a URI is safe to register or use as an OAuth2/OIDC client `redirect_uri`.
///
/// Allows:
/// - Standard `https://` and `http://` URLs (same strict checks as [`validate_redirect_uri_syntax`]).
/// - RFC 8252 §7.1 reverse-DNS private-use URI schemes for native/mobile applications
///   (e.g. `app.immich:///oauth-callback`, `com.example.app:/oauth2redirect`,
///   `org.nextcloud.client://callback`).
///
/// Strictly rejects all single-word non-HTTP(S) schemes (`javascript:`, `data:`, `file:`,
/// `blob:`, `about:`, `vbscript:`, `mailto:`, `tel:`, `ftp:`, `intent:`, `immich:`, etc.),
/// fragments, userinfo, control characters, whitespace, backslashes, and path traversal.
pub fn validate_oauth_redirect_uri_syntax(raw: &str) -> Result<Url, OidcError> {
    check_common_redirect_uri_hygiene(
        raw,
        "redirect_uri must be an absolute http(s) or RFC 8252 reverse-DNS URI",
    )?;

    let Some((raw_scheme, after_scheme)) = raw.split_once(':') else {
        return Err(OidcError::InvalidRequest(
            "redirect_uri must specify a valid URI scheme".into(),
        ));
    };

    if matches!(raw_scheme.to_ascii_lowercase().as_str(), "https" | "http") {
        return validate_redirect_uri_syntax(raw);
    }

    if !is_valid_reverse_dns_scheme(raw_scheme) {
        return Err(OidcError::InvalidRequest(
            "redirect_uri scheme must be http, https, or a lowercase RFC 8252 reverse-DNS scheme (e.g. app.example)"
                .into(),
        ));
    }

    // Reject raw userinfo in authority (including empty `@host` forms) before URL parsing.
    if let Some(after_slashes) = after_scheme.strip_prefix("//") {
        let authority = after_slashes.split(['/', '?']).next().unwrap_or_default();
        if authority.contains('@') {
            return Err(OidcError::InvalidRequest(
                "redirect_uri must not contain userinfo credentials".into(),
            ));
        }
    }

    let parsed = Url::parse(raw)
        .map_err(|_| OidcError::InvalidRequest("redirect_uri is not a valid URL".into()))?;

    if parsed.scheme() != raw_scheme {
        return Err(OidcError::InvalidRequest(
            "redirect_uri scheme must be lowercase ASCII".into(),
        ));
    }
    if parsed.fragment().is_some() {
        return Err(OidcError::InvalidRequest(
            "redirect_uri must not contain a fragment".into(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(OidcError::InvalidRequest(
            "redirect_uri must not contain userinfo credentials".into(),
        ));
    }
    if parsed
        .path()
        .split('/')
        .any(|segment| segment == ".." || segment == ".")
    {
        return Err(OidcError::InvalidRequest(
            "redirect_uri must not contain path traversal segments".into(),
        ));
    }

    let has_host = parsed.host_str().is_some_and(|h| !h.is_empty());
    let has_non_trivial_path = !parsed.path().is_empty() && parsed.path() != "/";
    if !has_host && !has_non_trivial_path {
        return Err(OidcError::InvalidRequest(
            "reverse-DNS redirect_uri must specify a host or non-empty path".into(),
        ));
    }

    Ok(parsed)
}

/// Validates `requested` against a client's registered `http(s)` redirect URI list using
/// **strict exact match** (used for `post_logout_redirect_uri` and other HTTP-only redirects).
pub fn match_exact_redirect_uri(
    requested: &str,
    registered: &[String],
    param_name: &str,
) -> Result<Url, OidcError> {
    let parsed = validate_redirect_uri_syntax(requested).map_err(|_| {
        OidcError::InvalidRequest(format!("{param_name} is malformed or disallowed"))
    })?;

    if !registered.iter().any(|allowed| allowed == requested) {
        return Err(OidcError::InvalidRequest(format!(
            "{param_name} does not match any registered URI for this client; hint: idwick requires an exact string match (scheme, host, port, path, and trailing slash) with no wildcards — register the exact callback URI in the OAuth client settings"
        )));
    }

    Ok(parsed)
}

/// Validates `requested` against a client's registered OAuth `redirect_uris` list using
/// **strict exact match**, permitting `http(s)` and RFC 8252 §7.1 reverse-DNS private-use schemes.
pub fn match_exact_oauth_redirect_uri(
    requested: &str,
    registered: &[String],
    param_name: &str,
) -> Result<Url, OidcError> {
    let parsed = validate_oauth_redirect_uri_syntax(requested).map_err(|_| {
        OidcError::InvalidRequest(format!("{param_name} is malformed or disallowed"))
    })?;

    if !registered.iter().any(|allowed| allowed == requested) {
        return Err(OidcError::InvalidRequest(format!(
            "{param_name} does not match any registered URI for this client; hint: idwick requires an exact string match (scheme, host, port, path, and trailing slash) with no wildcards — register the exact callback URI in the OAuth client settings"
        )));
    }

    Ok(parsed)
}

/// Appends query parameters to an already-validated redirect URL.
#[must_use]
pub fn append_query_params(base: &Url, params: &[(&str, &str)]) -> String {
    let mut url = base.clone();
    {
        let mut pairs = url.query_pairs_mut();
        for (k, v) in params {
            pairs.append_pair(k, v);
        }
    }
    url.into()
}

/// Parses a space-delimited OAuth2 `scope` string, deduplicates while preserving order,
/// verifies all scopes are allowed for the client, and optionally requires `"openid"`.
pub fn parse_and_validate_scopes(
    raw_scope: &str,
    allowed_scopes: &[String],
    require_openid: bool,
) -> Result<Vec<String>, OidcError> {
    let mut scopes = Vec::new();
    for part in raw_scope.split_whitespace() {
        if !scopes.iter().any(|existing: &String| existing == part) {
            scopes.push(part.to_owned());
        }
    }

    if scopes.is_empty() {
        return Err(OidcError::InvalidScope(
            "scope parameter must not be empty; hint: pass a space-delimited list of scopes allowed for this client (for example 'openid profile email')"
                .into(),
        ));
    }
    if require_openid && !scopes.iter().any(|s| s == "openid") {
        return Err(OidcError::InvalidScope(
            "OIDC authorization requests must include the 'openid' scope; hint: include 'openid' in the space-delimited scope parameter"
                .into(),
        ));
    }
    for scope in &scopes {
        if !allowed_scopes.iter().any(|allowed| allowed == scope) {
            return Err(OidcError::InvalidScope(format!(
                "requested scope '{scope}' is not allowed for this client; hint: request only scopes granted to this OAuth client or enable the scope in the client configuration"
            )));
        }
    }

    Ok(scopes)
}

fn is_forbidden_dcr_ipv4(ip: Ipv4Addr) -> bool {
    if ip.is_loopback() {
        return false;
    }
    let [a, b, _, _] = ip.octets();
    ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        // CGNAT 100.64.0.0/10 (RFC 6598) & Tailscale/carrier-grade internal space
        || (a == 100 && (64..=127).contains(&b))
        // Benchmarking 198.18.0.0/15
        || (a == 198 && (b == 18 || b == 19))
        // Reserved / future use 240.0.0.0/4 & 0.0.0.0/8
        || a == 0
        || a >= 240
}

fn is_forbidden_dcr_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() {
        return false;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_dcr_ipv4(v4);
    }
    let seg0 = ip.segments()[0];
    ip.is_unspecified()
        || ip.is_multicast()
        // Unique local fc00::/7
        || (seg0 & 0xfe00) == 0xfc00
        // Link-local fe80::/10
        || (seg0 & 0xffc0) == 0xfe80
        // Site-local fec0::/10 (deprecated)
        || (seg0 & 0xffc0) == 0xfec0
}

fn is_forbidden_dcr_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => is_forbidden_dcr_ipv4(ip),
        Some(Host::Ipv6(ip)) => is_forbidden_dcr_ipv6(ip),
        Some(Host::Domain(domain)) => {
            let lower = domain.to_ascii_lowercase();
            let trimmed = lower.trim_end_matches('.');
            if trimmed == "localhost" {
                return false;
            }
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                return match ip {
                    IpAddr::V4(v4) => is_forbidden_dcr_ipv4(v4),
                    IpAddr::V6(v6) => is_forbidden_dcr_ipv6(v6),
                };
            }
            trimmed.ends_with(".internal")
                || trimmed.ends_with(".local")
                || trimmed.ends_with(".localhost")
                || trimmed.ends_with(".localdomain")
                || trimmed.ends_with(".home.arpa")
                || trimmed == "metadata.google.internal"
                || trimmed == "metadata"
                || trimmed == "instance-data"
        }
        None => true,
    }
}

/// Validates a `redirect_uri` submitted to `POST /oauth/register` (RFC 7591 guarded DCR).
///
/// Strict allowlist:
/// - `https://` with a non-private, non-metadata host (loopback `https://localhost` allowed).
/// - `http://` ONLY for loopback hosts (`localhost`, `127.0.0.1`, `[::1]`).
/// - Safe RFC 8252 §7.1 lowercase reverse-DNS custom URI schemes (e.g. `com.example.app:/cb`).
///
/// Explicitly rejects wildcards (`*`), non-loopback `http://`, SSRF/private/link-local/metadata
/// IPs and `.internal`/`.local` domains, fragments, userinfo, path traversal, and dangerous schemes.
pub fn validate_dcr_redirect_uri(raw: &str) -> Result<Url, OidcError> {
    if raw.contains('*') {
        return Err(OidcError::InvalidRequest(
            "wildcard redirect_uri values are not allowed".into(),
        ));
    }

    let parsed = validate_oauth_redirect_uri_syntax(raw)?;
    match parsed.scheme() {
        "https" if is_forbidden_dcr_host(&parsed) => {
            return Err(OidcError::InvalidRequest(
                "redirect_uri host targets a private, link-local, or internal address".into(),
            ));
        }
        "http" if !is_loopback_url_host(&parsed) => {
            return Err(OidcError::InvalidRequest(
                "http redirect_uri is only allowed for loopback hosts (localhost, 127.0.0.1, [::1])"
                    .into(),
            ));
        }
        _ => {}
    }

    Ok(parsed)
}

/// Validates an optional RFC 8707 `resource` indicator and checks it against `allowed_resources`.
///
/// When `allowed_resources` is non-empty, any requested `resource` must exactly match an entry.
/// Validation or allowlist failures return `OidcError::InvalidTarget` (`error="invalid_target"`).
pub fn validate_and_authorize_resource(
    raw: Option<&str>,
    allowed_resources: &[String],
) -> Result<Option<String>, OidcError> {
    let Some(raw_val) = raw else {
        return Ok(None);
    };
    let validated = validate_resource_uri(raw_val).map_err(|err| {
        OidcError::InvalidTarget(format!(
            "{err}; hint: provide a canonical absolute RFC 8707 resource URI with scheme and host and without a fragment (e.g. 'https://api.example.com/mcp')"
        ))
    })?;
    if !allowed_resources.is_empty() && !allowed_resources.iter().any(|a| a == &validated) {
        return Err(OidcError::InvalidTarget(
            "requested resource is not allowed for this client; hint: pass an exact RFC 8707 resource URI registered in this client's allowed_resources"
                .into(),
        ));
    }
    Ok(Some(validated))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn exact_redirect_uri_blocks_open_redirect_vectors() {
        let registered = vec!["https://app.example.com/callback".to_owned()];

        assert!(
            match_exact_redirect_uri(
                "https://app.example.com/callback",
                &registered,
                "redirect_uri"
            )
            .is_ok()
        );

        let attacks = [
            "https://evil.example.com/callback",
            "https://app.example.com.evil.com/callback",
            "https://app.example.com/callback/../evil",
            "https://app.example.com/callback/%2e%2e/evil",
            "https://app.example.com/callback?extra=1",
            "https://app.example.com/callback#frag",
            "javascript:alert(1)",
            "//evil.com/callback",
            "/callback",
            "https://user@app.example.com/callback",
        ];
        for attack in attacks {
            assert!(
                match_exact_redirect_uri(attack, &registered, "redirect_uri").is_err(),
                "attack vector must be rejected: {attack}"
            );
        }
    }

    #[test]
    fn http_only_validator_rejects_reverse_dns_schemes() {
        assert!(validate_redirect_uri_syntax("app.immich:///oauth-callback").is_err());
        assert!(validate_redirect_uri_syntax("com.example.app:/oauth2redirect").is_err());
        assert!(validate_redirect_uri_syntax("org.nextcloud.client://callback").is_err());
    }

    #[test]
    fn oauth_redirect_uri_allows_rfc8252_reverse_dns_and_rejects_dangerous_schemes() {
        let valid = [
            "https://app.example.com/callback",
            "http://localhost:3000/callback",
            "app.immich:///oauth-callback",
            "com.example.app:/oauth2redirect",
            "com.example.mobile:/oauth2/callback",
            "org.nextcloud.client://callback",
            "com.my-app.v2://auth/done",
        ];
        for uri in valid {
            assert!(
                validate_oauth_redirect_uri_syntax(uri).is_ok(),
                "valid RFC 8252 or http(s) URI should be accepted: {uri}"
            );
        }

        let long_scheme = format!("{}.app:///cb", "a".repeat(62));
        let invalid = [
            "",
            "   ",
            "javascript:alert(1)",
            "JAVASCRIPT:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "file:///etc/passwd",
            "blob:https://example.com/123",
            "about:blank",
            "vbscript:msgbox(1)",
            "mailto:user@example.com",
            "tel:+1234567890",
            "ftp://example.com/file",
            "intent://scan/#Intent;end",
            "immich://callback",
            "myapp:///callback",
            "a..b:///cb",
            ".app.immich:///cb",
            "app.immich.:///cb",
            "app.-immich:///cb",
            "app.immich-:///cb",
            "1app.immich:///cb",
            "APP.IMMICH:///oauth-callback",
            "app.immich:///cb#frag",
            "app.immich:///../etc",
            "app.immich:///cb/../evil",
            "app.immich:///cb/%2e%2e/evil",
            "app.immich:../etc",
            "app.immich://user:pass@host/cb",
            "app.immich://user@host/cb",
            "app.immich://@host/cb",
            "app.immich:///",
            "app.immich:",
            "app.immich:///oauth\\callback",
            "app.immich:///oauth callback",
            "app.immich:///oauth\ncallback",
            long_scheme.as_str(),
        ];
        for uri in invalid {
            assert!(
                validate_oauth_redirect_uri_syntax(uri).is_err(),
                "dangerous or malformed URI must be rejected: {uri}"
            );
        }
    }

    #[test]
    fn match_exact_oauth_redirect_uri_enforces_exact_match_and_appends_query_params() {
        let registered = vec![
            "app.immich:///oauth-callback".to_owned(),
            "com.example.app:/oauth2redirect".to_owned(),
            "org.nextcloud.client://callback".to_owned(),
        ];

        let immich = match_exact_oauth_redirect_uri(
            "app.immich:///oauth-callback",
            &registered,
            "redirect_uri",
        )
        .unwrap();
        let with_params = append_query_params(&immich, &[("code", "abc123"), ("state", "xyz")]);
        assert_eq!(
            with_params,
            "app.immich:///oauth-callback?code=abc123&state=xyz"
        );

        let mobile = match_exact_oauth_redirect_uri(
            "com.example.app:/oauth2redirect",
            &registered,
            "redirect_uri",
        )
        .unwrap();
        assert_eq!(
            append_query_params(&mobile, &[("code", "c1"), ("state", "s1")]),
            "com.example.app:/oauth2redirect?code=c1&state=s1"
        );

        let host_style = match_exact_oauth_redirect_uri(
            "org.nextcloud.client://callback",
            &registered,
            "redirect_uri",
        )
        .unwrap();
        assert_eq!(
            append_query_params(&host_style, &[("code", "c2")]),
            "org.nextcloud.client://callback?code=c2"
        );

        // Prefix/extra-query/unregistered variants must still fail exact matching.
        assert!(
            match_exact_oauth_redirect_uri(
                "app.immich:///oauth-callback/extra",
                &registered,
                "redirect_uri",
            )
            .is_err()
        );
        assert!(
            match_exact_oauth_redirect_uri(
                "app.immich:///oauth-callback?extra=1",
                &registered,
                "redirect_uri",
            )
            .is_err()
        );
    }

    #[test]
    fn dcr_redirect_uri_allows_safe_uris_and_blocks_ssrf_wildcards_and_dangerous_schemes() {
        for ok in [
            "https://claude.ai/api/mcp/auth_callback",
            "https://localhost:8443/callback",
            "http://localhost:3000/cb",
            "http://127.0.0.1:8765/callback",
            "http://[::1]:8765/callback",
            "com.example.mcp:/oauth2redirect",
            "cursor.sh://anysphere.cursor-mcp/oauth",
        ] {
            assert!(
                validate_dcr_redirect_uri(ok).is_ok(),
                "expected DCR redirect_uri '{ok}' to be accepted"
            );
        }

        for bad in [
            "https://*.example.com/callback",
            "https://example.com/*",
            "http://example.com/callback",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/cb",
            "https://172.16.0.1/cb",
            "https://192.168.1.1/cb",
            "https://100.64.0.1/cb",
            "https://[fe80::1]/cb",
            "https://[fc00::1]/cb",
            "https://metadata.google.internal/cb",
            "https://service.internal/cb",
            "https://printer.local/cb",
            "javascript:alert(1)",
            "data:text/html,<h1>hi</h1>",
            "file:///etc/passwd",
            "https://example.com/cb#frag",
            "https://user:pass@example.com/cb",
        ] {
            assert!(
                validate_dcr_redirect_uri(bad).is_err(),
                "expected DCR redirect_uri '{bad}' to be rejected"
            );
        }
    }
}
