use std::collections::HashSet;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use url::{Host, Url};

use crate::CoreError;
use crate::ids::{DcrInitialAccessTokenId, UserId};
use crate::secrets::SecretString;

/// Prefix for all RFC 7591 DCR Initial Access Tokens issued by idwick.
pub const DCR_IAT_TOKEN_PREFIX: &str = "idw_dcr_";
/// Display-safe prefix length stored alongside the SHA-256 hash (`idw_dcr_` + 8 chars).
pub const DCR_IAT_DISPLAY_PREFIX_LEN: usize = 16;
/// Maximum allowed character length of a DCR Initial Access Token name.
pub const MAX_DCR_TOKEN_NAME_LEN: usize = 100;
/// Maximum allowed `max_uses` for a single DCR Initial Access Token.
pub const MAX_DCR_TOKEN_MAX_USES: i32 = 1000;

/// Maximum byte length of a single RFC 8707 resource URI.
pub const MAX_RESOURCE_URI_LEN: usize = 2048;
/// Maximum number of allowed RFC 8707 resource URIs per OAuth client.
pub const MAX_ALLOWED_RESOURCES: usize = 64;

/// Default setting for RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource`).
pub const DEFAULT_MCP_PROTECTED_RESOURCE_METADATA_ENABLED: bool = true;
/// Default global cap on active dynamically registered OAuth clients.
pub const DEFAULT_DCR_MAX_ACTIVE_CLIENTS: u32 = 100;
/// Minimum allowed `mcp.dcr_max_active_clients`.
pub const MIN_DCR_MAX_ACTIVE_CLIENTS: u32 = 1;
/// Maximum allowed `mcp.dcr_max_active_clients`.
pub const MAX_DCR_MAX_ACTIVE_CLIENTS: u32 = 10_000;
/// Default idle TTL (in days) for dynamically registered OAuth clients.
pub const DEFAULT_DCR_IDLE_TTL_DAYS: u32 = 30;
/// Minimum allowed `mcp.dcr_idle_ttl_days`.
pub const MIN_DCR_IDLE_TTL_DAYS: u32 = 1;
/// Maximum allowed `mcp.dcr_idle_ttl_days`.
pub const MAX_DCR_IDLE_TTL_DAYS: u32 = 365;
/// Default per-IP hourly rate limit for `POST /oauth/register`.
pub const DEFAULT_DCR_RATE_LIMIT_PER_HOUR: u32 = 10;
/// Minimum allowed `mcp.dcr_rate_limit_per_hour`.
pub const MIN_DCR_RATE_LIMIT_PER_HOUR: u32 = 1;
/// Maximum allowed `mcp.dcr_rate_limit_per_hour`.
pub const MAX_DCR_RATE_LIMIT_PER_HOUR: u32 = 1000;

/// Guarded Dynamic Client Registration policy mode (`mcp.dcr_mode`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DcrMode {
    /// Dynamic client registration is disabled (default). Discovery omits `registration_endpoint`.
    #[default]
    Disabled,
    /// Requires an admin-issued RFC 7591 Bearer Initial Access Token (`Authorization: Bearer idw_dcr_...`).
    InitialAccessToken,
    /// Allows unauthenticated registration of strictly public PKCE `S256`-only clients under
    /// strict redirect URI, rate-limit, global cap, and idle TTL guardrails.
    Open,
}

impl DcrMode {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::InitialAccessToken => "initial_access_token",
            Self::Open => "open",
        }
    }

    /// Returns `true` when `POST /oauth/register` is enabled and advertised in Discovery.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        !matches!(self, Self::Disabled)
    }
}

impl fmt::Display for DcrMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DcrMode {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "disabled" => Ok(Self::Disabled),
            "initial_access_token" => Ok(Self::InitialAccessToken),
            "open" => Ok(Self::Open),
            other => Err(CoreError::InvalidInput(format!(
                "invalid mcp.dcr_mode '{other}'; expected 'disabled', 'initial_access_token', or 'open'"
            ))),
        }
    }
}

/// Derived lifecycle status of a `DcrInitialAccessToken` at a given point in time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DcrTokenStatus {
    Active,
    Used,
    Expired,
    Revoked,
}

impl DcrTokenStatus {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Used => "used",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
        }
    }
}

impl fmt::Display for DcrTokenStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Persisted RFC 7591 Initial Access Token (`dcr_initial_access_tokens`).
///
/// The raw bearer token (`idw_dcr_<...>`) is NEVER stored; only its SHA-256 hex digest
/// (`token_hash`) and a display-safe prefix (`token_prefix`) are persisted.
#[derive(Clone)]
pub struct DcrInitialAccessToken {
    pub id: DcrInitialAccessTokenId,
    pub name: String,
    pub token_prefix: String,
    pub token_hash: SecretString,
    pub created_by: Option<UserId>,
    pub max_uses: Option<i32>,
    pub uses_count: i32,
    pub expires_at: Option<OffsetDateTime>,
    pub revoked_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub last_used_at: Option<OffsetDateTime>,
}

impl DcrInitialAccessToken {
    /// Computes the lifecycle status of this token at `now`.
    #[must_use]
    pub fn status_at(&self, now: OffsetDateTime) -> DcrTokenStatus {
        if self.revoked_at.is_some() {
            return DcrTokenStatus::Revoked;
        }
        if self.expires_at.is_some_and(|exp| exp <= now) {
            return DcrTokenStatus::Expired;
        }
        if self.max_uses.is_some_and(|max| self.uses_count >= max) {
            return DcrTokenStatus::Used;
        }
        DcrTokenStatus::Active
    }

    /// Returns `true` iff the token can be used for a new DCR registration at `now`.
    #[must_use]
    pub fn is_active_at(&self, now: OffsetDateTime) -> bool {
        self.status_at(now) == DcrTokenStatus::Active
    }
}

impl fmt::Debug for DcrInitialAccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DcrInitialAccessToken")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("token_prefix", &self.token_prefix)
            .field("token_hash", &"[REDACTED]")
            .field("created_by", &self.created_by)
            .field("max_uses", &self.max_uses)
            .field("uses_count", &self.uses_count)
            .field("expires_at", &self.expires_at)
            .field("revoked_at", &self.revoked_at)
            .field("created_at", &self.created_at)
            .field("last_used_at", &self.last_used_at)
            .finish()
    }
}

/// Returns `true` when the parsed URL host is a loopback address (`localhost`, `127.0.0.1`, `[::1]`).
#[must_use]
pub fn is_loopback_url_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Validates an RFC 8707 canonical absolute `resource` indicator URI.
///
/// Requirements (RFC 8707 §2 + MCP OAuth 2.1 security hygiene):
/// - Non-empty, `<= 2048` bytes, no leading/trailing whitespace, no ASCII whitespace/control chars.
/// - Valid absolute URI with host.
/// - Scheme must be `https`, or `http` ONLY for loopback hosts (`localhost`, `127.0.0.1`, `[::1]`).
/// - Must NOT contain a URI fragment (`#...`).
/// - Must NOT contain userinfo credentials (`user:pass@`).
/// - Must NOT contain backslashes or dot path traversal segments (`.`, `..`).
pub fn validate_resource_uri(raw: &str) -> Result<String, CoreError> {
    if raw.is_empty()
        || raw.len() > MAX_RESOURCE_URI_LEN
        || raw.trim() != raw
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(CoreError::InvalidInput(
            "resource URI must be 1..=2048 bytes without whitespace or control characters".into(),
        ));
    }
    if raw.contains('#') {
        return Err(CoreError::InvalidInput(
            "resource URI must not contain a fragment".into(),
        ));
    }
    if raw.contains('\\') {
        return Err(CoreError::InvalidInput(
            "resource URI must not contain backslashes".into(),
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
        return Err(CoreError::InvalidInput(
            "resource URI must not contain path traversal segments".into(),
        ));
    }

    let parsed = Url::parse(raw).map_err(|_| {
        CoreError::InvalidInput("resource must be a valid canonical absolute URI".into())
    })?;

    if parsed.host().is_none() {
        return Err(CoreError::InvalidInput(
            "resource URI must specify a host".into(),
        ));
    }
    if parsed.fragment().is_some() {
        return Err(CoreError::InvalidInput(
            "resource URI must not contain a fragment".into(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CoreError::InvalidInput(
            "resource URI must not contain userinfo credentials".into(),
        ));
    }

    match parsed.scheme() {
        "https" => {}
        "http" if is_loopback_url_host(&parsed) => {}
        "http" => {
            return Err(CoreError::InvalidInput(
                "resource URI must use https (http is only allowed for loopback hosts localhost, 127.0.0.1, or [::1])".into(),
            ));
        }
        _ => {
            return Err(CoreError::InvalidInput(
                "resource URI scheme must be https (or http for loopback hosts)".into(),
            ));
        }
    }

    if parsed
        .path()
        .split('/')
        .any(|segment| segment == ".." || segment == ".")
    {
        return Err(CoreError::InvalidInput(
            "resource URI must not contain path traversal segments".into(),
        ));
    }

    Ok(raw.to_owned())
}

/// Validates and deduplicates `oauth_clients.allowed_resources` (`<= 64` canonical URIs).
pub fn validate_allowed_resources(resources: &[String]) -> Result<Vec<String>, CoreError> {
    if resources.len() > MAX_ALLOWED_RESOURCES {
        return Err(CoreError::InvalidInput(format!(
            "allowed_resources may contain at most {MAX_ALLOWED_RESOURCES} URIs"
        )));
    }
    let mut seen = HashSet::with_capacity(resources.len());
    let mut out = Vec::with_capacity(resources.len());
    for raw in resources {
        let valid = validate_resource_uri(raw)?;
        if seen.insert(valid.clone()) {
            out.push(valid);
        }
    }
    Ok(out)
}

/// Validates and trims a DCR Initial Access Token display name (`1..=100` chars, no control chars).
pub fn validate_dcr_token_name(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    let char_count = trimmed.chars().count();
    if char_count == 0 || char_count > MAX_DCR_TOKEN_NAME_LEN {
        return Err(CoreError::InvalidInput(format!(
            "DCR token name must be between 1 and {MAX_DCR_TOKEN_NAME_LEN} characters"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(CoreError::InvalidInput(
            "DCR token name must not contain control characters".into(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validates `mcp.dcr_max_active_clients` (`1..=10000`).
pub fn validate_dcr_max_active_clients(limit: u32) -> Result<u32, CoreError> {
    if !(MIN_DCR_MAX_ACTIVE_CLIENTS..=MAX_DCR_MAX_ACTIVE_CLIENTS).contains(&limit) {
        return Err(CoreError::InvalidInput(format!(
            "mcp_dcr_max_active_clients must be between {MIN_DCR_MAX_ACTIVE_CLIENTS} and {MAX_DCR_MAX_ACTIVE_CLIENTS}"
        )));
    }
    Ok(limit)
}

/// Validates `mcp.dcr_idle_ttl_days` (`1..=365`).
pub fn validate_dcr_idle_ttl_days(days: u32) -> Result<u32, CoreError> {
    if !(MIN_DCR_IDLE_TTL_DAYS..=MAX_DCR_IDLE_TTL_DAYS).contains(&days) {
        return Err(CoreError::InvalidInput(format!(
            "mcp_dcr_idle_ttl_days must be between {MIN_DCR_IDLE_TTL_DAYS} and {MAX_DCR_IDLE_TTL_DAYS}"
        )));
    }
    Ok(days)
}

/// Validates `mcp.dcr_rate_limit_per_hour` (`1..=1000`).
pub fn validate_dcr_rate_limit_per_hour(limit: u32) -> Result<u32, CoreError> {
    if !(MIN_DCR_RATE_LIMIT_PER_HOUR..=MAX_DCR_RATE_LIMIT_PER_HOUR).contains(&limit) {
        return Err(CoreError::InvalidInput(format!(
            "mcp_dcr_rate_limit_per_hour must be between {MIN_DCR_RATE_LIMIT_PER_HOUR} and {MAX_DCR_RATE_LIMIT_PER_HOUR}"
        )));
    }
    Ok(limit)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn dcr_mode_round_trips_and_defaults_disabled() {
        assert_eq!(DcrMode::default(), DcrMode::Disabled);
        assert!(!DcrMode::Disabled.is_enabled());
        assert!(DcrMode::InitialAccessToken.is_enabled());
        assert!(DcrMode::Open.is_enabled());
        for mode in [
            DcrMode::Disabled,
            DcrMode::InitialAccessToken,
            DcrMode::Open,
        ] {
            assert_eq!(DcrMode::from_str(mode.as_str()).unwrap(), mode);
        }
        assert!(DcrMode::from_str("unknown").is_err());
    }

    #[test]
    fn validate_resource_uri_accepts_https_and_loopback_http() {
        assert_eq!(
            validate_resource_uri("https://mcp.example.com").unwrap(),
            "https://mcp.example.com"
        );
        assert_eq!(
            validate_resource_uri("https://mcp.example.com/v1/sse").unwrap(),
            "https://mcp.example.com/v1/sse"
        );
        assert_eq!(
            validate_resource_uri("http://localhost:3000/mcp").unwrap(),
            "http://localhost:3000/mcp"
        );
        assert_eq!(
            validate_resource_uri("http://127.0.0.1:8080/mcp").unwrap(),
            "http://127.0.0.1:8080/mcp"
        );
        assert_eq!(
            validate_resource_uri("http://[::1]:8080/mcp").unwrap(),
            "http://[::1]:8080/mcp"
        );
    }

    #[test]
    fn validate_resource_uri_rejects_fragments_userinfo_non_loopback_http_and_traversal() {
        for bad in [
            "",
            "https://mcp.example.com#frag",
            "https://user:pass@mcp.example.com",
            "https://user@mcp.example.com",
            "http://mcp.example.com/api",
            "http://10.0.0.1:8080/mcp",
            "ftp://mcp.example.com",
            "javascript:alert(1)",
            "https://mcp.example.com/../secret",
            "https://mcp.example.com/a/./b",
            " https://mcp.example.com",
        ] {
            assert!(
                validate_resource_uri(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }
}
