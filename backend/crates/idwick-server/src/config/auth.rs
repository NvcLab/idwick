#[cfg(any(feature = "provider-webauthn", feature = "provider-password"))]
use std::sync::Arc;

#[cfg(feature = "provider-webauthn")]
use anyhow::Context;
use idwick_core::SecretString;
#[cfg(feature = "provider-password")]
use idwick_crypto::generate_dummy_password_hash;
use idwick_crypto::{
    Argon2Params, DEFAULT_ARGON2_ITERATIONS, DEFAULT_ARGON2_MEMORY_KIB, DEFAULT_ARGON2_PARALLELISM,
};
#[cfg(feature = "provider-password")]
use idwick_providers::{
    HIBP_DEFAULT_API_BASE_URL, HIBP_DEFAULT_TIMEOUT_SECS, HibpClient, HibpConfig,
};
#[cfg(feature = "provider-webauthn")]
use idwick_providers::{WebAuthnConfig, WebAuthnProvider};
use serde::{Deserialize, Serialize};

use super::DEFAULT_WEBAUTHN_CHALLENGE_TTL_SECS;
use super::providers::default_true;

/// Declarative WebAuthn / Passkey Relying Party configuration (`webauthn.*` / `WEBAUTHN_*`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebAuthnServerConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub rp_id: String,
    #[serde(default)]
    pub rp_origin: String,
    #[serde(default = "default_webauthn_rp_name")]
    pub rp_name: String,
    #[serde(default = "default_webauthn_challenge_ttl_secs")]
    pub challenge_ttl_secs: u64,
}

fn default_webauthn_rp_name() -> String {
    "idwick".to_owned()
}

const fn default_webauthn_challenge_ttl_secs() -> u64 {
    DEFAULT_WEBAUTHN_CHALLENGE_TTL_SECS
}

impl Default for WebAuthnServerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            rp_id: String::new(),
            rp_origin: String::new(),
            rp_name: default_webauthn_rp_name(),
            challenge_ttl_secs: default_webauthn_challenge_ttl_secs(),
        }
    }
}

/// Hot-reloadable runtime settings and initialized Relying Party adapter for WebAuthn / Passkeys.
#[derive(Debug, Clone)]
pub struct WebAuthnRuntimeConfig {
    pub enabled: bool,
    pub rp_id: String,
    pub rp_origin: String,
    pub rp_name: String,
    pub challenge_ttl_secs: u64,
    #[cfg(feature = "provider-webauthn")]
    pub provider: Option<Arc<WebAuthnProvider>>,
}

impl Default for WebAuthnRuntimeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            rp_id: String::new(),
            rp_origin: String::new(),
            rp_name: default_webauthn_rp_name(),
            challenge_ttl_secs: default_webauthn_challenge_ttl_secs(),
            #[cfg(feature = "provider-webauthn")]
            provider: None,
        }
    }
}

/// Validates WebAuthn Relying Party configuration and initializes `WebAuthnProvider` when enabled.
///
/// Enforces `https://` for `rp_origin` unless `allow_loopback_http` is `true` and the origin host
/// is `localhost` (for `idwick serve --dev` / local loopback testing).
pub fn validate_webauthn_config(
    cfg: &WebAuthnServerConfig,
    allow_loopback_http: bool,
) -> anyhow::Result<WebAuthnRuntimeConfig> {
    if !cfg.enabled {
        return Ok(WebAuthnRuntimeConfig::default());
    }

    #[cfg(not(feature = "provider-webauthn"))]
    {
        let _ = allow_loopback_http;
        anyhow::bail!(
            "webauthn.enabled is true, but idwick was compiled without the 'provider-webauthn' feature"
        );
    }

    #[cfg(feature = "provider-webauthn")]
    {
        if cfg.challenge_ttl_secs < 10 || cfg.challenge_ttl_secs > 900 {
            anyhow::bail!("webauthn.challenge_ttl_secs must be between 10 and 900 seconds");
        }

        let rp_id = cfg.rp_id.trim();
        if rp_id.is_empty()
            || rp_id.contains("://")
            || rp_id.contains('/')
            || rp_id.contains(':')
            || rp_id.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            anyhow::bail!(
                "webauthn.rp_id (or WEBAUTHN_RP_ID) must be a valid bare domain (e.g. 'auth.example.com' or 'localhost')"
            );
        }

        let rp_name = cfg.rp_name.trim();
        if rp_name.is_empty()
            || rp_name.chars().count() > 64
            || rp_name.chars().any(char::is_control)
        {
            anyhow::bail!(
                "webauthn.rp_name (or WEBAUTHN_RP_NAME) must be 1..=64 printable characters without control characters"
            );
        }

        let raw_origin = cfg.rp_origin.trim();
        if raw_origin.is_empty() {
            anyhow::bail!(
                "webauthn.rp_origin (or WEBAUTHN_RP_ORIGIN) must be configured when webauthn.enabled is true"
            );
        }
        let parsed_origin = url::Url::parse(raw_origin)
            .with_context(|| format!("invalid webauthn.rp_origin '{raw_origin}'"))?;
        if parsed_origin.host_str().is_none()
            || !parsed_origin.username().is_empty()
            || parsed_origin.password().is_some()
            || parsed_origin.query().is_some()
            || parsed_origin.fragment().is_some()
            || (parsed_origin.path() != "/" && !parsed_origin.path().is_empty())
        {
            anyhow::bail!(
                "webauthn.rp_origin must be a bare origin (scheme + host + optional port) without path, query, fragment, or credentials"
            );
        }
        let is_allowed_loopback = allow_loopback_http
            && parsed_origin.scheme() == "http"
            && parsed_origin.host_str() == Some("localhost");
        if parsed_origin.scheme() != "https" && !is_allowed_loopback {
            anyhow::bail!(
                "webauthn.rp_origin must use https:// (http://localhost is only permitted in --dev / loopback testing)"
            );
        }

        let canonical_origin = parsed_origin.origin().ascii_serialization();
        let origin_url = url::Url::parse(&canonical_origin)
            .with_context(|| format!("failed to normalize webauthn.rp_origin '{raw_origin}'"))?;

        let provider = WebAuthnProvider::new(WebAuthnConfig {
            rp_id: rp_id.to_owned(),
            rp_origin: origin_url,
            rp_name: rp_name.to_owned(),
        })
        .map_err(|err| anyhow::anyhow!("invalid webauthn relying party configuration: {err}"))?;

        Ok(WebAuthnRuntimeConfig {
            enabled: true,
            rp_id: rp_id.to_owned(),
            rp_origin: canonical_origin,
            rp_name: rp_name.to_owned(),
            challenge_ttl_secs: cfg.challenge_ttl_secs,
            provider: Some(Arc::new(provider)),
        })
    }
}

// =============================================================================
// Password Authentication & Anti-Abuse Configuration
// =============================================================================

/// Default password reset link TTL (30 minutes).
pub const DEFAULT_PASSWORD_RESET_TTL_SECS: u64 = 1800;
/// Default failed login threshold before exponential backoff kicks in.
pub const DEFAULT_PASSWORD_LOGIN_MAX_FAILURES: u64 = 5;
/// Default base backoff delay in seconds (doubles per failure past threshold).
pub const DEFAULT_PASSWORD_LOGIN_BACKOFF_BASE_SECS: u64 = 2;
/// Default maximum backoff delay in seconds (5 minutes).
pub const DEFAULT_PASSWORD_LOGIN_BACKOFF_MAX_SECS: u64 = 300;
/// Default sliding window for password failure counters (15 minutes).
pub const DEFAULT_PASSWORD_LOGIN_BACKOFF_WINDOW_SECS: u64 = 900;

fn default_hibp_api_base_url() -> String {
    #[cfg(feature = "provider-password")]
    {
        HIBP_DEFAULT_API_BASE_URL.to_owned()
    }
    #[cfg(not(feature = "provider-password"))]
    {
        "https://api.pwnedpasswords.com/range".to_owned()
    }
}

const fn default_hibp_timeout_secs() -> u64 {
    #[cfg(feature = "provider-password")]
    {
        HIBP_DEFAULT_TIMEOUT_SECS
    }
    #[cfg(not(feature = "provider-password"))]
    {
        3
    }
}

const fn default_argon2_memory_kib() -> u32 {
    DEFAULT_ARGON2_MEMORY_KIB
}
const fn default_argon2_iterations() -> u32 {
    DEFAULT_ARGON2_ITERATIONS
}
const fn default_argon2_parallelism() -> u32 {
    DEFAULT_ARGON2_PARALLELISM
}
const fn default_password_reset_ttl_secs() -> u64 {
    DEFAULT_PASSWORD_RESET_TTL_SECS
}
const fn default_password_login_max_failures() -> u64 {
    DEFAULT_PASSWORD_LOGIN_MAX_FAILURES
}
const fn default_password_login_backoff_base_secs() -> u64 {
    DEFAULT_PASSWORD_LOGIN_BACKOFF_BASE_SECS
}
const fn default_password_login_backoff_max_secs() -> u64 {
    DEFAULT_PASSWORD_LOGIN_BACKOFF_MAX_SECS
}
const fn default_password_login_backoff_window_secs() -> u64 {
    DEFAULT_PASSWORD_LOGIN_BACKOFF_WINDOW_SECS
}

/// HIBP k-Anonymity breached-password check settings (`password.hibp.*`).
#[derive(Debug, Clone, Deserialize)]
pub struct PasswordHibpServerConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_hibp_api_base_url")]
    pub api_base_url: String,
    #[serde(default = "default_hibp_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default = "default_true")]
    pub fail_open: bool,
}

impl Default for PasswordHibpServerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            api_base_url: default_hibp_api_base_url(),
            timeout_secs: default_hibp_timeout_secs(),
            fail_open: true,
        }
    }
}

/// Optional Email + Password authentication settings (`password.*` / `PASSWORD_*`).
#[derive(Debug, Clone, Deserialize)]
pub struct PasswordServerConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub registration_enabled: bool,
    #[serde(default)]
    pub require_email_verification: bool,
    #[serde(default = "default_argon2_memory_kib")]
    pub argon2_memory_kib: u32,
    #[serde(default = "default_argon2_iterations")]
    pub argon2_iterations: u32,
    #[serde(default = "default_argon2_parallelism")]
    pub argon2_parallelism: u32,
    #[serde(default = "default_password_reset_ttl_secs")]
    pub reset_token_ttl_secs: u64,
    #[serde(default = "default_password_login_max_failures")]
    pub login_max_failures: u64,
    #[serde(default = "default_password_login_backoff_base_secs")]
    pub login_backoff_base_secs: u64,
    #[serde(default = "default_password_login_backoff_max_secs")]
    pub login_backoff_max_secs: u64,
    #[serde(default = "default_password_login_backoff_window_secs")]
    pub login_backoff_window_secs: u64,
    #[serde(default)]
    pub hibp: PasswordHibpServerConfig,
}

impl Default for PasswordServerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            registration_enabled: true,
            require_email_verification: false,
            argon2_memory_kib: default_argon2_memory_kib(),
            argon2_iterations: default_argon2_iterations(),
            argon2_parallelism: default_argon2_parallelism(),
            reset_token_ttl_secs: default_password_reset_ttl_secs(),
            login_max_failures: default_password_login_max_failures(),
            login_backoff_base_secs: default_password_login_backoff_base_secs(),
            login_backoff_max_secs: default_password_login_backoff_max_secs(),
            login_backoff_window_secs: default_password_login_backoff_window_secs(),
            hibp: PasswordHibpServerConfig::default(),
        }
    }
}

/// Hot-reloadable runtime settings for Email + Password authentication.
#[derive(Clone)]
pub struct PasswordRuntimeConfig {
    pub enabled: bool,
    pub registration_enabled: bool,
    pub require_email_verification: bool,
    pub argon2_params: Argon2Params,
    pub dummy_password_hash: Option<SecretString>,
    pub reset_token_ttl_secs: u64,
    pub login_max_failures: u64,
    pub login_backoff_base_secs: u64,
    pub login_backoff_max_secs: u64,
    pub login_backoff_window_secs: u64,
    #[cfg(feature = "provider-password")]
    pub hibp: Option<HibpClient>,
}

impl std::fmt::Debug for PasswordRuntimeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordRuntimeConfig")
            .field("enabled", &self.enabled)
            .field("registration_enabled", &self.registration_enabled)
            .field(
                "require_email_verification",
                &self.require_email_verification,
            )
            .field("argon2_params", &self.argon2_params)
            .field(
                "dummy_password_hash",
                &self.dummy_password_hash.as_ref().map(|_| "[REDACTED]"),
            )
            .field("reset_token_ttl_secs", &self.reset_token_ttl_secs)
            .field("login_max_failures", &self.login_max_failures)
            .field("login_backoff_base_secs", &self.login_backoff_base_secs)
            .field("login_backoff_max_secs", &self.login_backoff_max_secs)
            .field("login_backoff_window_secs", &self.login_backoff_window_secs)
            .finish()
    }
}

impl Default for PasswordRuntimeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            registration_enabled: true,
            require_email_verification: false,
            argon2_params: Argon2Params::default(),
            dummy_password_hash: None,
            reset_token_ttl_secs: default_password_reset_ttl_secs(),
            login_max_failures: default_password_login_max_failures(),
            login_backoff_base_secs: default_password_login_backoff_base_secs(),
            login_backoff_max_secs: default_password_login_backoff_max_secs(),
            login_backoff_window_secs: default_password_login_backoff_window_secs(),
            #[cfg(feature = "provider-password")]
            hibp: None,
        }
    }
}

/// Validates password authentication settings and prepares runtime hashing/HIBP adapters.
pub fn validate_password_config(
    cfg: &PasswordServerConfig,
    dev_mode: bool,
) -> anyhow::Result<PasswordRuntimeConfig> {
    if !cfg.enabled {
        return Ok(PasswordRuntimeConfig::default());
    }

    #[cfg(not(feature = "provider-password"))]
    {
        let _ = dev_mode;
        anyhow::bail!(
            "password.enabled=true requires compiling idwick-server with feature 'provider-password'"
        );
    }

    #[cfg(feature = "provider-password")]
    {
        if !dev_mode && cfg.argon2_memory_kib < DEFAULT_ARGON2_MEMORY_KIB {
            anyhow::bail!(
                "password.argon2_memory_kib ({}) must be at least {} KiB in production",
                cfg.argon2_memory_kib,
                DEFAULT_ARGON2_MEMORY_KIB
            );
        }
        if cfg.argon2_memory_kib < 1024 || cfg.argon2_memory_kib > 262_144 {
            anyhow::bail!("password.argon2_memory_kib must be between 1024 and 262144 KiB");
        }
        if cfg.argon2_iterations == 0 || cfg.argon2_iterations > 16 {
            anyhow::bail!("password.argon2_iterations must be between 1 and 16");
        }
        if cfg.argon2_parallelism == 0 || cfg.argon2_parallelism > 8 {
            anyhow::bail!("password.argon2_parallelism must be between 1 and 8");
        }
        if cfg.reset_token_ttl_secs < 60 || cfg.reset_token_ttl_secs > 86_400 {
            anyhow::bail!("password.reset_token_ttl_secs must be between 60 and 86400 seconds");
        }
        if cfg.login_max_failures == 0 || cfg.login_max_failures > 50 {
            anyhow::bail!("password.login_max_failures must be between 1 and 50");
        }

        let argon2_params = Argon2Params {
            memory_kib: cfg.argon2_memory_kib,
            iterations: cfg.argon2_iterations,
            parallelism: cfg.argon2_parallelism,
        };

        let dummy_password_hash = generate_dummy_password_hash(argon2_params)
            .map_err(|err| anyhow::anyhow!("failed to generate dummy Argon2id hash: {err}"))?;

        let hibp_client = HibpClient::new(HibpConfig {
            enabled: cfg.hibp.enabled,
            api_base_url: cfg.hibp.api_base_url.trim().to_owned(),
            timeout_secs: cfg.hibp.timeout_secs.clamp(1, 30),
            fail_open: cfg.hibp.fail_open,
        })
        .map_err(|err| anyhow::anyhow!("invalid password.hibp configuration: {err}"))?;

        Ok(PasswordRuntimeConfig {
            enabled: true,
            registration_enabled: cfg.registration_enabled,
            require_email_verification: cfg.require_email_verification,
            argon2_params,
            dummy_password_hash: Some(dummy_password_hash),
            reset_token_ttl_secs: cfg.reset_token_ttl_secs,
            login_max_failures: cfg.login_max_failures,
            login_backoff_base_secs: cfg.login_backoff_base_secs.clamp(1, 60),
            login_backoff_max_secs: cfg.login_backoff_max_secs.clamp(10, 3600),
            login_backoff_window_secs: cfg.login_backoff_window_secs.clamp(60, 86_400),
            hibp: Some(hibp_client),
        })
    }
}
