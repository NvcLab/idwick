use time::Duration;
use url::Url;

use crate::error::OidcError;

/// Default OIDC token and code lifetimes.
pub const DEFAULT_ACCESS_TOKEN_TTL_SECS: i64 = 900; // 15 minutes
pub const DEFAULT_ID_TOKEN_TTL_SECS: i64 = 900; // 15 minutes
pub const DEFAULT_REFRESH_TOKEN_TTL_SECS: i64 = 30 * 24 * 60 * 60; // 30 days
pub const DEFAULT_AUTH_CODE_TTL_SECS: i64 = 60; // 60 seconds

/// Safe upper bounds on OIDC lifetimes to prevent `OffsetDateTime` overflow panics.
pub const MAX_ACCESS_OR_ID_TOKEN_TTL_SECS: i64 = 365 * 24 * 60 * 60; // 1 year
pub const MAX_REFRESH_TOKEN_TTL_SECS: i64 = 10 * 365 * 24 * 60 * 60; // 10 years
pub const MAX_AUTH_CODE_TTL_SECS: i64 = 3_600; // 1 hour

/// Runtime OIDC provider configuration (hot-reloadable via `ArcSwap<RuntimeConfig>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcConfig {
    /// Canonical OIDC issuer URL (no trailing slash, e.g. `https://auth.example.com`).
    pub issuer: String,
    pub access_token_ttl: Duration,
    pub id_token_ttl: Duration,
    pub refresh_token_ttl: Duration,
    pub auth_code_ttl: Duration,
}

impl OidcConfig {
    /// Constructs and validates an `OidcConfig`.
    pub fn new(
        issuer: impl Into<String>,
        access_token_ttl: Duration,
        id_token_ttl: Duration,
        refresh_token_ttl: Duration,
        auth_code_ttl: Duration,
    ) -> Result<Self, OidcError> {
        let normalized_issuer = normalize_issuer(&issuer.into())?;
        if access_token_ttl <= Duration::ZERO
            || id_token_ttl <= Duration::ZERO
            || refresh_token_ttl <= Duration::ZERO
            || auth_code_ttl <= Duration::ZERO
        {
            return Err(OidcError::InvalidRequest(
                "OIDC token and authorization code TTLs must be positive".into(),
            ));
        }
        if access_token_ttl > Duration::seconds(MAX_ACCESS_OR_ID_TOKEN_TTL_SECS)
            || id_token_ttl > Duration::seconds(MAX_ACCESS_OR_ID_TOKEN_TTL_SECS)
            || refresh_token_ttl > Duration::seconds(MAX_REFRESH_TOKEN_TTL_SECS)
            || auth_code_ttl > Duration::seconds(MAX_AUTH_CODE_TTL_SECS)
        {
            return Err(OidcError::InvalidRequest(
                "OIDC token or authorization code TTL exceeds maximum allowed lifetime".into(),
            ));
        }

        Ok(Self {
            issuer: normalized_issuer,
            access_token_ttl,
            id_token_ttl,
            refresh_token_ttl,
            auth_code_ttl,
        })
    }

    /// Creates an `OidcConfig` with standard default lifetimes (15m access/id, 30d refresh, 60s code).
    pub fn with_defaults(issuer: impl Into<String>) -> Result<Self, OidcError> {
        Self::new(
            issuer,
            Duration::seconds(DEFAULT_ACCESS_TOKEN_TTL_SECS),
            Duration::seconds(DEFAULT_ID_TOKEN_TTL_SECS),
            Duration::seconds(DEFAULT_REFRESH_TOKEN_TTL_SECS),
            Duration::seconds(DEFAULT_AUTH_CODE_TTL_SECS),
        )
    }

    /// Builds an absolute endpoint URL under the configured issuer.
    #[must_use]
    pub fn endpoint(&self, path: &str) -> String {
        format!("{}{path}", self.issuer)
    }
}

/// Validates and normalizes an OIDC issuer identifier per OIDC Discovery 1.0 §3.
pub fn normalize_issuer(raw: &str) -> Result<String, OidcError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(OidcError::InvalidRequest(
            "OIDC issuer must not be empty or contain whitespace/control characters".into(),
        ));
    }
    let parsed = Url::parse(trimmed).map_err(|_| {
        OidcError::InvalidRequest("OIDC issuer must be a valid absolute URL".into())
    })?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return Err(OidcError::InvalidRequest(
            "OIDC issuer scheme must be http or https".into(),
        ));
    }
    if parsed.host_str().is_none() {
        return Err(OidcError::InvalidRequest(
            "OIDC issuer must include a host".into(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(OidcError::InvalidRequest(
            "OIDC issuer must not contain query or fragment components".into(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(OidcError::InvalidRequest(
            "OIDC issuer must not contain userinfo credentials".into(),
        ));
    }
    Ok(trimmed.to_owned())
}
