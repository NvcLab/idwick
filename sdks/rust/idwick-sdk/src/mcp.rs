//! RFC 9728 MCP Resource Server metadata, `WWW-Authenticate`, PAT introspection, and scope helpers.

use std::collections::HashSet;

use crate::error::IdwickError;
use crate::jwks::validate_http_url;
use crate::models::{
    IdwickClaims, IntrospectResponse, PersonalAccessTokenInfo, ProtectedResourceMetadata,
};

/// Prefix for all idwick Personal Access Tokens (`idw_pat_<secret>`).
pub const PAT_TOKEN_PREFIX: &str = "idw_pat_";

/// Parameters for building an RFC 9728 Protected Resource Metadata document.
#[derive(Debug, Clone)]
pub struct ProtectedResourceMetadataParams<'a> {
    /// Canonical RFC 8707 resource identifier URI (e.g. `https://mcp.example.com`).
    pub resource: &'a str,
    /// One or more OAuth 2.0 authorization server issuer URLs.
    pub authorization_servers: &'a [&'a str],
    /// Optional scopes supported by this protected resource.
    pub scopes_supported: Option<&'a [&'a str]>,
    /// Bearer transmission methods (defaults to `["header"]`).
    pub bearer_methods_supported: Option<&'a [&'a str]>,
    /// Optional JWKS URI for this resource server.
    pub jwks_uri: Option<&'a str>,
    /// Optional human-readable resource name.
    pub resource_name: Option<&'a str>,
    /// Optional documentation URL.
    pub resource_documentation: Option<&'a str>,
    /// Allow plain `http://` for non-loopback hosts (default: `false`).
    pub allow_insecure_http: bool,
}

/// Parameters for building an RFC 6750 / RFC 9728 `WWW-Authenticate` header value.
#[derive(Debug, Clone, Default)]
pub struct WwwAuthenticateParams<'a> {
    /// RFC 9728 Protected Resource Metadata URL (`resource_metadata="..."`).
    pub resource_metadata_url: Option<&'a str>,
    /// Space-delimited scopes required by the endpoint (`scope="..."`).
    pub scopes: Option<&'a [&'a str]>,
    /// Optional RFC 6750 `realm`.
    pub realm: Option<&'a str>,
    /// Optional RFC 6750 `error` code (e.g. `"invalid_token"`, `"insufficient_scope"`).
    pub error: Option<&'a str>,
    /// Optional RFC 6750 `error_description`.
    pub error_description: Option<&'a str>,
}

fn sanitize_header_param(value: &str, label: &str) -> Result<String, IdwickError> {
    if value.contains('\r') || value.contains('\n') {
        return Err(IdwickError::Config(format!(
            "{label} must not contain CR or LF characters"
        )));
    }
    Ok(value.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Builds an RFC 9728 OAuth 2.0 Protected Resource Metadata document suitable for serving at
/// `GET /.well-known/oauth-protected-resource`.
pub fn build_protected_resource_metadata(
    params: &ProtectedResourceMetadataParams<'_>,
) -> Result<ProtectedResourceMetadata, IdwickError> {
    let resource_url = validate_http_url(params.resource, params.allow_insecure_http, "resource")?;
    let resource = resource_url.as_str().trim_end_matches('/').to_owned();

    if params.authorization_servers.is_empty() {
        return Err(IdwickError::Config(
            "authorization_servers must contain at least one issuer URL".to_owned(),
        ));
    }

    let mut authorization_servers = Vec::with_capacity(params.authorization_servers.len());
    for server in params.authorization_servers {
        let parsed = validate_http_url(server, params.allow_insecure_http, "authorization_server")?;
        authorization_servers.push(parsed.as_str().trim_end_matches('/').to_owned());
    }

    let bearer_methods_supported = match params.bearer_methods_supported {
        Some(methods) if !methods.is_empty() => methods.iter().map(|s| (*s).to_owned()).collect(),
        _ => vec!["header".to_owned()],
    };

    let scopes_supported = params
        .scopes_supported
        .filter(|list| !list.is_empty())
        .map(|list| list.iter().map(|s| (*s).to_owned()).collect());

    let jwks_uri = match params.jwks_uri {
        Some(uri) => {
            let parsed = validate_http_url(uri, params.allow_insecure_http, "jwks_uri")?;
            Some(parsed.to_string())
        }
        None => None,
    };

    let resource_documentation = match params.resource_documentation {
        Some(uri) => {
            let parsed =
                validate_http_url(uri, params.allow_insecure_http, "resource_documentation")?;
            Some(parsed.to_string())
        }
        None => None,
    };

    let resource_name = params
        .resource_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    Ok(ProtectedResourceMetadata {
        resource,
        authorization_servers,
        bearer_methods_supported,
        scopes_supported,
        jwks_uri,
        resource_name,
        resource_documentation,
    })
}

/// Builds an RFC 6750 / RFC 9728 `WWW-Authenticate` header value for `401`/`403` responses.
pub fn build_www_authenticate_header(
    params: &WwwAuthenticateParams<'_>,
) -> Result<String, IdwickError> {
    let mut parts = Vec::new();
    if let Some(realm) = params.realm.map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(format!(
            "realm=\"{}\"",
            sanitize_header_param(realm, "realm")?
        ));
    }
    if let Some(meta) = params
        .resource_metadata_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        parts.push(format!(
            "resource_metadata=\"{}\"",
            sanitize_header_param(meta, "resource_metadata_url")?
        ));
    }
    if let Some(err) = params.error.map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(format!(
            "error=\"{}\"",
            sanitize_header_param(err, "error")?
        ));
    }
    if let Some(desc) = params
        .error_description
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        parts.push(format!(
            "error_description=\"{}\"",
            sanitize_header_param(desc, "error_description")?
        ));
    }
    if let Some(scopes) = params.scopes {
        let joined = scopes
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        if !joined.is_empty() {
            parts.push(format!(
                "scope=\"{}\"",
                sanitize_header_param(&joined, "scope")?
            ));
        }
    }
    if parts.is_empty() {
        Ok("Bearer".to_owned())
    } else {
        Ok(format!("Bearer {}", parts.join(", ")))
    }
}

/// Parses a space-delimited OAuth2 `scope` string into a deduplicated list.
#[must_use]
pub fn parse_scope_string(scope: Option<&str>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in scope.unwrap_or("").split_whitespace() {
        if !item.is_empty() && seen.insert(item) {
            out.push(item.to_owned());
        }
    }
    out
}

/// Returns `true` when an RFC 7662 introspection response represents an active idwick PAT.
#[must_use]
pub fn is_personal_access_token_introspection(response: &IntrospectResponse) -> bool {
    response.active
        && response.token_type.as_deref() == Some("personal_access_token")
        && response
            .sub
            .as_deref()
            .is_some_and(|sub| !sub.trim().is_empty())
}

/// Parses an active `personal_access_token` introspection response into a typed
/// [`PersonalAccessTokenInfo`], or returns `None` if inactive or not a PAT.
#[must_use]
pub fn parse_personal_access_token_introspection(
    response: &IntrospectResponse,
) -> Option<PersonalAccessTokenInfo> {
    if !is_personal_access_token_introspection(response) {
        return None;
    }
    let sub = response.sub.clone()?;
    Some(PersonalAccessTokenInfo {
        active: true,
        token_type: "personal_access_token".to_owned(),
        sub,
        username: response.username.clone(),
        email: response.email.clone(),
        scope: response.scope.clone(),
        scopes: parse_scope_string(response.scope.as_deref()),
        exp: response.exp,
        iat: response.iat,
        nbf: response.nbf,
        jti: response.jti.clone(),
        iss: response.iss.clone(),
    })
}

/// Asserts that `granted` contains every scope in `required`, returning
/// [`IdwickError::InsufficientScope`] when any required scope is absent.
pub fn require_scopes<S: AsRef<str>>(granted: &[S], required: &[&str]) -> Result<(), IdwickError> {
    let required_clean: Vec<String> = required
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if required_clean.is_empty() {
        return Ok(());
    }
    let granted_clean: Vec<String> = granted
        .iter()
        .map(|s| s.as_ref().trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let granted_set: HashSet<&str> = granted_clean.iter().map(String::as_str).collect();
    let missing: Vec<String> = required_clean
        .iter()
        .filter(|req| !granted_set.contains(req.as_str()))
        .cloned()
        .collect();
    if !missing.is_empty() {
        return Err(IdwickError::InsufficientScope {
            required: required_clean,
            granted: granted_clean,
            missing,
        });
    }
    Ok(())
}

/// Asserts that verified JWT [`IdwickClaims`] contains every scope in `required`.
pub fn require_claims_scopes(claims: &IdwickClaims, required: &[&str]) -> Result<(), IdwickError> {
    let granted = parse_scope_string(claims.scope.as_deref());
    require_scopes(&granted, required)
}

/// Asserts that a parsed [`PersonalAccessTokenInfo`] contains every scope in `required`.
pub fn require_pat_scopes(
    pat: &PersonalAccessTokenInfo,
    required: &[&str],
) -> Result<(), IdwickError> {
    require_scopes(&pat.scopes, required)
}
