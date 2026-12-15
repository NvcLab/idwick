use url::Url;

use crate::error::OidcError;

/// Validates that a URI is safe to register or use as an OAuth2/OIDC redirect URI.
///
/// Rejects:
/// - empty / whitespace-padded URIs
/// - scheme-less protocol-relative URLs (`//evil.com`) and relative paths (`/cb`)
/// - non-`http`/`https` schemes (`javascript:`, `data:`, `file:`, etc.)
/// - URI fragments (`#...`, forbidden by RFC 6749 §3.1.2)
/// - path traversal segments (`..`, `.`, `%2e`, backslash `\`)
pub fn validate_redirect_uri_syntax(raw: &str) -> Result<Url, OidcError> {
    if raw.is_empty() || raw.trim() != raw || raw.bytes().any(|b| b.is_ascii_control()) {
        return Err(OidcError::InvalidRequest(
            "redirect_uri must not be empty or contain whitespace/control characters".into(),
        ));
    }
    if raw.starts_with("//") || raw.starts_with('/') || raw.contains('\\') {
        return Err(OidcError::InvalidRequest(
            "redirect_uri must be an absolute http(s) URL".into(),
        ));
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
        || lower.contains("%2e%2e")
        || lower.contains("%2f..")
        || lower.contains("..%2f")
    {
        return Err(OidcError::InvalidRequest(
            "redirect_uri must not contain path traversal segments".into(),
        ));
    }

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

/// Validates `requested` against a client's registered redirect URI list using **strict exact match**
/// (zero wildcards, zero prefix matching, zero extra query params, zero path traversal).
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
            "{param_name} does not match any registered URI for this client"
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
            "scope parameter must not be empty".into(),
        ));
    }
    if require_openid && !scopes.iter().any(|s| s == "openid") {
        return Err(OidcError::InvalidScope(
            "OIDC authorization requests must include the 'openid' scope".into(),
        ));
    }
    for scope in &scopes {
        if !allowed_scopes.iter().any(|allowed| allowed == scope) {
            return Err(OidcError::InvalidScope(format!(
                "requested scope '{scope}' is not allowed for this client"
            )));
        }
    }

    Ok(scopes)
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
}
