use time::Duration;
use url::Url;

use crate::error::OidcError;

/// Default OIDC token and code lifetimes.
pub const DEFAULT_ACCESS_TOKEN_TTL_SECS: i64 = 900; // 15 minutes
pub const DEFAULT_ID_TOKEN_TTL_SECS: i64 = 900; // 15 minutes
pub const DEFAULT_REFRESH_TOKEN_TTL_SECS: i64 = 30 * 24 * 60 * 60; // 30 days
pub const DEFAULT_AUTH_CODE_TTL_SECS: i64 = 60; // 60 seconds
pub const DEFAULT_DEVICE_CODE_TTL_SECS: i64 = 600; // 10 minutes
pub const DEFAULT_DEVICE_POLL_INTERVAL_SECS: i64 = 5; // 5 seconds
pub const DEFAULT_PAR_TTL_SECS: i64 = 60; // 60 seconds (RFC 9126)

/// Safe upper bounds on OIDC lifetimes to prevent `OffsetDateTime` overflow panics.
pub const MAX_ACCESS_OR_ID_TOKEN_TTL_SECS: i64 = 365 * 24 * 60 * 60; // 1 year
pub const MAX_REFRESH_TOKEN_TTL_SECS: i64 = 10 * 365 * 24 * 60 * 60; // 10 years
pub const MAX_AUTH_CODE_TTL_SECS: i64 = 3_600; // 1 hour
pub const MAX_DEVICE_CODE_TTL_SECS: i64 = 3_600; // 1 hour
pub const MAX_DEVICE_POLL_INTERVAL_SECS: i64 = 60; // 60 seconds
pub const MIN_PAR_TTL_SECS: i64 = 30; // 30 seconds
pub const MAX_PAR_TTL_SECS: i64 = 300; // 5 minutes

/// Runtime OIDC provider configuration (hot-reloadable via `ArcSwap<RuntimeConfig>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcConfig {
    /// Canonical OIDC issuer URL (no trailing slash, e.g. `https://auth.example.com`).
    pub issuer: String,
    pub access_token_ttl: Duration,
    pub id_token_ttl: Duration,
    pub refresh_token_ttl: Duration,
    pub auth_code_ttl: Duration,
    pub device_code_ttl: Duration,
    pub device_poll_interval: Duration,
    pub device_verification_url: String,
    pub par_ttl: Duration,
    pub require_pushed_authorization_requests: bool,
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

        let device_verification_url = format!("{normalized_issuer}/device");
        Ok(Self {
            issuer: normalized_issuer,
            access_token_ttl,
            id_token_ttl,
            refresh_token_ttl,
            auth_code_ttl,
            device_code_ttl: Duration::seconds(DEFAULT_DEVICE_CODE_TTL_SECS),
            device_poll_interval: Duration::seconds(DEFAULT_DEVICE_POLL_INTERVAL_SECS),
            device_verification_url,
            par_ttl: Duration::seconds(DEFAULT_PAR_TTL_SECS),
            require_pushed_authorization_requests: false,
        })
    }

    /// Configures RFC 9126 Pushed Authorization Requests (PAR) TTL and global enforcement.
    pub fn with_par_config(
        mut self,
        par_ttl: Duration,
        require_pushed_authorization_requests: bool,
    ) -> Result<Self, OidcError> {
        if par_ttl < Duration::seconds(MIN_PAR_TTL_SECS)
            || par_ttl > Duration::seconds(MAX_PAR_TTL_SECS)
        {
            return Err(OidcError::InvalidRequest(format!(
                "OIDC par_ttl must be between {MIN_PAR_TTL_SECS} and {MAX_PAR_TTL_SECS} seconds"
            )));
        }
        self.par_ttl = par_ttl;
        self.require_pushed_authorization_requests = require_pushed_authorization_requests;
        Ok(self)
    }

    /// Configures RFC 8628 Device Authorization Grant lifetimes and verification URL with bounds validation.
    pub fn with_device_config(
        mut self,
        device_code_ttl: Duration,
        device_poll_interval: Duration,
        device_verification_url: Option<String>,
    ) -> Result<Self, OidcError> {
        if device_code_ttl <= Duration::ZERO
            || device_code_ttl > Duration::seconds(MAX_DEVICE_CODE_TTL_SECS)
        {
            return Err(OidcError::InvalidRequest(
                "OIDC device_code_ttl must be positive and within maximum allowed lifetime".into(),
            ));
        }
        if device_poll_interval < Duration::seconds(1)
            || device_poll_interval > Duration::seconds(MAX_DEVICE_POLL_INTERVAL_SECS)
        {
            return Err(OidcError::InvalidRequest(
                "OIDC device_poll_interval must be between 1 and 60 seconds".into(),
            ));
        }
        if device_poll_interval > device_code_ttl {
            return Err(OidcError::InvalidRequest(
                "OIDC device_poll_interval must not exceed device_code_ttl".into(),
            ));
        }
        let verification_url = match device_verification_url {
            Some(raw) => normalize_device_verification_url(&raw)?,
            None => format!("{}/device", self.issuer),
        };
        self.device_code_ttl = device_code_ttl;
        self.device_poll_interval = device_poll_interval;
        self.device_verification_url = verification_url;
        Ok(self)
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

/// Validates and normalizes an RFC 8628 `verification_uri`.
fn normalize_device_verification_url(raw: &str) -> Result<String, OidcError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(OidcError::InvalidRequest(
            "OIDC device_verification_url must not be empty or contain whitespace/control characters"
                .into(),
        ));
    }
    let parsed = Url::parse(trimmed).map_err(|_| {
        OidcError::InvalidRequest(
            "OIDC device_verification_url must be a valid absolute URL".into(),
        )
    })?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return Err(OidcError::InvalidRequest(
            "OIDC device_verification_url scheme must be http or https".into(),
        ));
    }
    if parsed.host_str().is_none() {
        return Err(OidcError::InvalidRequest(
            "OIDC device_verification_url must include a host".into(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(OidcError::InvalidRequest(
            "OIDC device_verification_url must not contain query or fragment components".into(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(OidcError::InvalidRequest(
            "OIDC device_verification_url must not contain userinfo credentials".into(),
        ));
    }
    Ok(trimmed.to_owned())
}
