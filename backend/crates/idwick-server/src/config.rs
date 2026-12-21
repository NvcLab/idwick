use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use figment::Figment;
use figment::providers::{Env, Serialized};
use idwick_core::clock::Clock;
#[cfg(feature = "email-smtp")]
use idwick_core::domain::normalize_and_validate_email;
use idwick_core::domain::{
    OAuthClient, SmtpTlsMode, TelegramBot, validate_telegram_bot_token,
    validate_telegram_bot_username,
};
#[cfg(feature = "provider-oidc")]
use idwick_core::ports::IdentityProvider;
use idwick_core::ports::{AntiAbuseGuard, EmailSender, KeyCipher, NoopAntiAbuseGuard};
use idwick_core::{ClientId, ExposeSecret, SecretString, TelegramBotId};
#[cfg(feature = "provider-password")]
use idwick_crypto::generate_dummy_password_hash;
use idwick_crypto::{
    AesGcmCipher, Argon2Params, DEFAULT_ARGON2_ITERATIONS, DEFAULT_ARGON2_MEMORY_KIB,
    DEFAULT_ARGON2_PARALLELISM, KeyRotationPolicy, SigningAlgorithm,
};
use idwick_oidc::{
    DEFAULT_ACCESS_TOKEN_TTL_SECS, DEFAULT_AUTH_CODE_TTL_SECS, DEFAULT_DEVICE_CODE_TTL_SECS,
    DEFAULT_DEVICE_POLL_INTERVAL_SECS, DEFAULT_ID_TOKEN_TTL_SECS, DEFAULT_REFRESH_TOKEN_TTL_SECS,
    OidcConfig, validate_redirect_uri_syntax,
};
#[cfg(feature = "provider-apple")]
use idwick_providers::{
    APPLE_DEFAULT_CLIENT_SECRET_TTL_SECS, APPLE_DEFAULT_DISCOVERY_URL,
    APPLE_DEFAULT_TOKEN_AUDIENCE, AppleOidcConfig, AppleOidcProvider,
};
#[cfg(feature = "provider-oidc")]
use idwick_providers::{CustomOidcConfig, CustomOidcProvider};
#[cfg(feature = "provider-telegram")]
use idwick_providers::{
    DEFAULT_TELEGRAM_AUTH_DATE_MAX_AGE_SECS, TELEGRAM_DEFAULT_API_BASE_URL,
    TELEGRAM_DEFAULT_DISCOVERY_URL, TelegramBotApiClient, TelegramOidcConfig, TelegramOidcProvider,
    validate_telegram_endpoint_url,
};
#[cfg(feature = "provider-discord")]
use idwick_providers::{
    DISCORD_DEFAULT_API_BASE_URL, DISCORD_DEFAULT_AUTHORIZE_URL, DISCORD_DEFAULT_CDN_BASE_URL,
    DISCORD_DEFAULT_TOKEN_URL, DiscordOAuthConfig, DiscordOAuthProvider,
};
use idwick_providers::{DevLogEmailSender, NoopEmailSender, ProviderRegistry};
#[cfg(feature = "provider-github")]
use idwick_providers::{
    GITHUB_DEFAULT_API_BASE_URL, GITHUB_DEFAULT_AUTHORIZE_URL, GITHUB_DEFAULT_TOKEN_URL,
    GitHubOAuthConfig, GitHubOAuthProvider,
};
#[cfg(feature = "provider-google")]
use idwick_providers::{GOOGLE_DEFAULT_DISCOVERY_URL, GoogleOidcConfig, GoogleOidcProvider};
#[cfg(feature = "provider-password")]
use idwick_providers::{
    HIBP_DEFAULT_API_BASE_URL, HIBP_DEFAULT_TIMEOUT_SECS, HibpClient, HibpConfig,
};
#[cfg(feature = "email-smtp")]
use idwick_providers::{SmtpEmailConfig, SmtpEmailSender};
#[cfg(feature = "provider-webauthn")]
use idwick_providers::{WebAuthnConfig, WebAuthnProvider};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// Default SSO session lifetime (7 days).
pub const DEFAULT_SESSION_TTL_SECS: u64 = 604_800;

/// Default WebAuthn challenge lifetime (5 minutes).
pub const DEFAULT_WEBAUTHN_CHALLENGE_TTL_SECS: u64 = 300;

/// Top-level application configuration loaded from defaults, optional YAML, and environment variables.
#[derive(Debug, Clone, Deserialize)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    pub valkey: ValkeyConfig,
    pub crypto: CryptoConfig,
    pub oidc: OidcServerConfig,
    pub proxy: ProxyConfig,
    pub rate_limit: RateLimitConfig,
    pub retention: RetentionConfig,
    pub observability: ObservabilityConfig,
    #[serde(default)]
    pub providers: ProvidersConfig,
    #[serde(default)]
    pub webauthn: WebAuthnServerConfig,
    #[serde(default)]
    pub email: EmailServerConfig,
    #[serde(default)]
    pub password: PasswordServerConfig,
    #[serde(default)]
    pub anti_abuse: AntiAbuseServerConfig,
    #[serde(default)]
    pub internal: InternalConfig,
    #[serde(default)]
    pub branding: BrandingConfig,
    #[serde(default)]
    pub impersonation: ImpersonationServerConfig,
    #[serde(default)]
    pub outbound: OutboundConfig,
    #[serde(default)]
    pub audit_export: AuditExportConfig,
    #[serde(default)]
    pub oauth_clients: Vec<DeclarativeOAuthClientConfig>,
    #[serde(skip)]
    pub dev_mode: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub serve_ui: bool,
    pub enable_docs: bool,
    #[serde(default)]
    pub ui_dir: Option<String>,
}

/// Configurable UI language entry exposed via `GET /api/v1/ui/config`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LanguageOption {
    pub code: String,
    pub label: String,
}

/// Configurable UI branding exposed publicly via `GET /api/v1/ui/config`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BrandingConfig {
    #[serde(default = "default_brand_name")]
    pub name: String,
    #[serde(default)]
    pub logo_url: Option<String>,
    #[serde(default = "default_brand_primary_color")]
    pub primary_color: String,
    #[serde(default = "default_brand_theme")]
    pub default_theme: String,
    #[serde(default = "default_brand_languages")]
    pub languages: Vec<LanguageOption>,
}

fn default_brand_name() -> String {
    "idwick".to_owned()
}

fn default_brand_primary_color() -> String {
    "#2563eb".to_owned()
}

fn default_brand_theme() -> String {
    "system".to_owned()
}

fn default_brand_languages() -> Vec<LanguageOption> {
    vec![
        LanguageOption {
            code: "en".to_owned(),
            label: "English".to_owned(),
        },
        LanguageOption {
            code: "ru".to_owned(),
            label: "Русский".to_owned(),
        },
    ]
}

impl Default for BrandingConfig {
    fn default() -> Self {
        Self {
            name: default_brand_name(),
            logo_url: None,
            primary_color: default_brand_primary_color(),
            default_theme: default_brand_theme(),
            languages: default_brand_languages(),
        }
    }
}

/// Resolves the default static UI assets directory (`/usr/share/idwick/ui` in containers,
/// falling back to `./frontend/dist` in local workspaces).
#[must_use]
pub fn default_ui_dir() -> PathBuf {
    let container_default = PathBuf::from("/usr/share/idwick/ui");
    if container_default.is_dir() {
        container_default
    } else {
        PathBuf::from("frontend/dist")
    }
}

/// Validates branding settings (strict `https://` logo URL, `#RRGGBB` accent color, valid theme).
pub fn validate_branding(branding: &BrandingConfig) -> anyhow::Result<BrandingConfig> {
    let name = branding.name.trim();
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
        anyhow::bail!(
            "branding.name (or BRAND_NAME) must be 1..=64 printable characters without control characters"
        );
    }

    let logo_url = match branding.logo_url.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                if trimmed.len() > 2048 || trimmed.chars().any(char::is_control) {
                    anyhow::bail!("branding.logo_url exceeds 2048 bytes or contains control chars");
                }
                let parsed = url::Url::parse(trimmed)
                    .with_context(|| format!("invalid branding.logo_url '{trimmed}'"))?;
                if parsed.scheme() != "https"
                    || parsed.host_str().is_none()
                    || !parsed.username().is_empty()
                    || parsed.password().is_some()
                {
                    anyhow::bail!(
                        "branding.logo_url (or BRAND_LOGO_URL) must be an https:// URL without embedded credentials"
                    );
                }
                Some(trimmed.to_owned())
            }
        }
        None => None,
    };

    let color = branding.primary_color.trim();
    let valid_hex = color.len() == 7
        && color.starts_with('#')
        && color.as_bytes()[1..].iter().all(u8::is_ascii_hexdigit);
    if !valid_hex {
        anyhow::bail!(
            "branding.primary_color (or BRAND_PRIMARY_COLOR) must be a 6-digit hex color like #2563eb"
        );
    }

    let theme = branding.default_theme.trim().to_ascii_lowercase();
    if !matches!(theme.as_str(), "system" | "light" | "dark") {
        anyhow::bail!(
            "branding.default_theme (or BRAND_DEFAULT_THEME) must be one of: system, light, dark"
        );
    }

    if branding.languages.is_empty() || branding.languages.len() > 64 {
        anyhow::bail!(
            "branding.languages (or BRAND_LANGUAGES) must contain between 1 and 64 entries"
        );
    }

    let mut seen_codes = std::collections::HashSet::with_capacity(branding.languages.len());
    let mut validated_languages = Vec::with_capacity(branding.languages.len());
    for entry in &branding.languages {
        let code = entry.code.trim();
        let valid_code = !code.is_empty()
            && code.len() <= 32
            && code.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
            && code
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !valid_code {
            anyhow::bail!(
                "branding.languages code '{code}' must be 1..=32 ASCII characters starting with a letter (letters, digits, '-', '_')"
            );
        }
        if !seen_codes.insert(code.to_ascii_lowercase()) {
            anyhow::bail!("branding.languages contains duplicate language code '{code}'");
        }

        let label = entry.label.trim();
        if label.is_empty() || label.chars().count() > 64 || label.chars().any(char::is_control) {
            anyhow::bail!(
                "branding.languages label for '{code}' must be 1..=64 printable characters without control characters"
            );
        }

        validated_languages.push(LanguageOption {
            code: code.to_owned(),
            label: label.to_owned(),
        });
    }

    Ok(BrandingConfig {
        name: name.to_owned(),
        logo_url,
        primary_color: color.to_ascii_lowercase(),
        default_theme: theme,
        languages: validated_languages,
    })
}

#[derive(Debug, Clone, Deserialize)]
pub struct DatabaseConfig {
    pub url: SecretString,
    pub max_connections: u32,
    pub connect_timeout_secs: u64,
    pub run_migrations: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ValkeyConfig {
    pub url: SecretString,
    pub command_timeout_secs: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CryptoConfig {
    pub master_encryption_key: SecretString,
    pub kek_version: i16,
    #[serde(default, deserialize_with = "deserialize_versioned_keks")]
    pub previous_encryption_keys: BTreeMap<i16, SecretString>,
    pub max_token_ttl_secs: u64,
    pub key_rotation_buffer_secs: u64,
    pub jwks_cache_ttl_secs: u64,
}

/// Deserializes versioned KEK maps whose keys arrive as strings from Figment YAML/Env providers
/// (e.g. `IDWICK_CRYPTO__PREVIOUS_ENCRYPTION_KEYS__1=...` or YAML `{ 1: "..." }`).
fn deserialize_versioned_keks<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<i16, SecretString>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = BTreeMap::<String, SecretString>::deserialize(deserializer)?;
    let mut parsed = BTreeMap::new();
    for (k, v) in raw {
        let version = k.trim().parse::<i16>().map_err(|_| {
            serde::de::Error::custom(format!(
                "invalid previous_encryption_keys version '{k}': expected positive integer"
            ))
        })?;
        if version <= 0 {
            return Err(serde::de::Error::custom(format!(
                "invalid previous_encryption_keys version '{version}': must be > 0"
            )));
        }
        if parsed.insert(version, v).is_some() {
            return Err(serde::de::Error::custom(format!(
                "duplicate previous_encryption_keys version '{version}'"
            )));
        }
    }
    Ok(parsed)
}

const fn default_device_code_ttl_secs() -> u64 {
    DEFAULT_DEVICE_CODE_TTL_SECS as u64
}

const fn default_device_poll_interval_secs() -> u64 {
    DEFAULT_DEVICE_POLL_INTERVAL_SECS as u64
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcServerConfig {
    pub issuer: String,
    pub access_token_ttl_secs: u64,
    pub id_token_ttl_secs: u64,
    pub refresh_token_ttl_secs: u64,
    pub auth_code_ttl_secs: u64,
    #[serde(default = "default_device_code_ttl_secs")]
    pub device_code_ttl_secs: u64,
    #[serde(default = "default_device_poll_interval_secs")]
    pub device_poll_interval_secs: u64,
    #[serde(default)]
    pub device_verification_url: Option<String>,
    pub session_ttl_secs: u64,
    pub session_cookie_name: String,
    pub csrf_cookie_name: String,
    #[serde(default)]
    pub login_url: Option<String>,
}

/// Declarative identity providers configuration.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProvidersConfig {
    #[serde(default)]
    pub google: GoogleProviderServerConfig,
    #[serde(default)]
    pub github: GitHubProviderServerConfig,
    #[serde(default)]
    pub discord: DiscordProviderServerConfig,
    #[serde(default)]
    pub apple: AppleProviderServerConfig,
    #[serde(default)]
    pub telegram: TelegramProviderServerConfig,
    #[serde(default)]
    pub custom_oidc: Vec<CustomOidcProviderServerConfig>,
}

/// Declarative Telegram bot entry synced idempotently under `pg_advisory_lock` at startup.
#[derive(Clone, Deserialize)]
pub struct DeclarativeTelegramBotConfig {
    pub bot_id: String,
    pub bot_username: String,
    pub bot_token: SecretString,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

const fn default_true() -> bool {
    true
}

impl std::fmt::Debug for DeclarativeTelegramBotConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeclarativeTelegramBotConfig")
            .field("bot_id", &self.bot_id)
            .field("bot_username", &self.bot_username)
            .field("bot_token", &"[REDACTED]")
            .field("enabled", &self.enabled)
            .finish()
    }
}

/// Declarative Telegram OpenID Connect (`oauth.telegram.org`) configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct TelegramOidcServerConfig {
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: SecretString,
    #[serde(default = "default_telegram_discovery_url")]
    pub discovery_url: String,
    #[serde(default = "default_telegram_oidc_scopes")]
    pub scopes: Vec<String>,
}

fn default_telegram_discovery_url() -> String {
    #[cfg(feature = "provider-telegram")]
    {
        TELEGRAM_DEFAULT_DISCOVERY_URL.to_owned()
    }
    #[cfg(not(feature = "provider-telegram"))]
    {
        "https://oauth.telegram.org/.well-known/openid-configuration".to_owned()
    }
}

fn default_telegram_oidc_scopes() -> Vec<String> {
    vec!["openid".to_owned(), "profile".to_owned()]
}

impl Default for TelegramOidcServerConfig {
    fn default() -> Self {
        Self {
            client_id: String::new(),
            client_secret: SecretString::from(String::new()),
            discovery_url: default_telegram_discovery_url(),
            scopes: default_telegram_oidc_scopes(),
        }
    }
}

/// Declarative Telegram authentication configuration (OIDC, multi-bot Mini App, Login Widget, OTP).
#[derive(Debug, Clone, Deserialize)]
pub struct TelegramProviderServerConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_telegram_auth_date_max_age_secs")]
    pub auth_date_max_age_secs: u64,
    #[serde(default)]
    pub default_widget_bot_id: Option<String>,
    #[serde(default)]
    pub otp_enabled: bool,
    #[serde(default = "default_telegram_otp_ttl_secs")]
    pub otp_ttl_secs: u64,
    #[serde(default = "default_telegram_otp_max_requests")]
    pub otp_max_requests: u64,
    #[serde(default = "default_telegram_otp_window_secs")]
    pub otp_window_secs: u64,
    #[serde(default = "default_telegram_api_base_url")]
    pub api_base_url: String,
    #[serde(default)]
    pub oidc: TelegramOidcServerConfig,
    #[serde(default)]
    pub bots: Vec<DeclarativeTelegramBotConfig>,
}

const fn default_telegram_auth_date_max_age_secs() -> u64 {
    #[cfg(feature = "provider-telegram")]
    {
        DEFAULT_TELEGRAM_AUTH_DATE_MAX_AGE_SECS
    }
    #[cfg(not(feature = "provider-telegram"))]
    {
        300
    }
}

const fn default_telegram_otp_ttl_secs() -> u64 {
    300
}

const fn default_telegram_otp_max_requests() -> u64 {
    5
}

const fn default_telegram_otp_window_secs() -> u64 {
    300
}

fn default_telegram_api_base_url() -> String {
    #[cfg(feature = "provider-telegram")]
    {
        TELEGRAM_DEFAULT_API_BASE_URL.to_owned()
    }
    #[cfg(not(feature = "provider-telegram"))]
    {
        "https://api.telegram.org".to_owned()
    }
}

impl Default for TelegramProviderServerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            auth_date_max_age_secs: default_telegram_auth_date_max_age_secs(),
            default_widget_bot_id: None,
            otp_enabled: false,
            otp_ttl_secs: default_telegram_otp_ttl_secs(),
            otp_max_requests: default_telegram_otp_max_requests(),
            otp_window_secs: default_telegram_otp_window_secs(),
            api_base_url: default_telegram_api_base_url(),
            oidc: TelegramOidcServerConfig::default(),
            bots: Vec::new(),
        }
    }
}

/// Hot-reloadable runtime settings for Telegram authentication.
#[derive(Debug, Clone)]
pub struct TelegramRuntimeConfig {
    pub enabled: bool,
    pub oidc_enabled: bool,
    pub auth_date_max_age_secs: u64,
    pub default_widget_bot_id: Option<TelegramBotId>,
    pub otp_enabled: bool,
    pub otp_ttl_secs: u64,
    pub otp_max_requests: u64,
    pub otp_window_secs: u64,
    pub api_base_url: String,
    #[cfg(feature = "provider-telegram")]
    pub bot_api_client: Option<TelegramBotApiClient>,
}

impl Default for TelegramRuntimeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            oidc_enabled: false,
            auth_date_max_age_secs: default_telegram_auth_date_max_age_secs(),
            default_widget_bot_id: None,
            otp_enabled: false,
            otp_ttl_secs: default_telegram_otp_ttl_secs(),
            otp_max_requests: default_telegram_otp_max_requests(),
            otp_window_secs: default_telegram_otp_window_secs(),
            api_base_url: default_telegram_api_base_url(),
            #[cfg(feature = "provider-telegram")]
            bot_api_client: None,
        }
    }
}

/// Declarative Google OAuth2/OIDC provider configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct GoogleProviderServerConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: SecretString,
    #[serde(default = "default_google_discovery_url")]
    pub discovery_url: String,
    #[serde(default = "default_google_scopes")]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub hosted_domain: Option<String>,
}

/// Declarative GitHub OAuth2 provider configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct GitHubProviderServerConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: SecretString,
    #[serde(default = "default_github_authorize_url")]
    pub authorize_url: String,
    #[serde(default = "default_github_token_url")]
    pub token_url: String,
    #[serde(default = "default_github_api_base_url")]
    pub api_base_url: String,
    #[serde(default = "default_github_scopes")]
    pub scopes: Vec<String>,
}

fn default_github_authorize_url() -> String {
    #[cfg(feature = "provider-github")]
    {
        GITHUB_DEFAULT_AUTHORIZE_URL.to_owned()
    }
    #[cfg(not(feature = "provider-github"))]
    {
        "https://github.com/login/oauth/authorize".to_owned()
    }
}

fn default_github_token_url() -> String {
    #[cfg(feature = "provider-github")]
    {
        GITHUB_DEFAULT_TOKEN_URL.to_owned()
    }
    #[cfg(not(feature = "provider-github"))]
    {
        "https://github.com/login/oauth/access_token".to_owned()
    }
}

fn default_github_api_base_url() -> String {
    #[cfg(feature = "provider-github")]
    {
        GITHUB_DEFAULT_API_BASE_URL.to_owned()
    }
    #[cfg(not(feature = "provider-github"))]
    {
        "https://api.github.com".to_owned()
    }
}

fn default_github_scopes() -> Vec<String> {
    vec!["read:user".to_owned(), "user:email".to_owned()]
}

impl Default for GitHubProviderServerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            client_id: String::new(),
            client_secret: SecretString::from(String::new()),
            authorize_url: default_github_authorize_url(),
            token_url: default_github_token_url(),
            api_base_url: default_github_api_base_url(),
            scopes: default_github_scopes(),
        }
    }
}

/// Declarative Discord OAuth2 provider configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct DiscordProviderServerConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: SecretString,
    #[serde(default = "default_discord_authorize_url")]
    pub authorize_url: String,
    #[serde(default = "default_discord_token_url")]
    pub token_url: String,
    #[serde(default = "default_discord_api_base_url")]
    pub api_base_url: String,
    #[serde(default = "default_discord_cdn_base_url")]
    pub cdn_base_url: String,
    #[serde(default = "default_discord_scopes")]
    pub scopes: Vec<String>,
}

fn default_discord_authorize_url() -> String {
    #[cfg(feature = "provider-discord")]
    {
        DISCORD_DEFAULT_AUTHORIZE_URL.to_owned()
    }
    #[cfg(not(feature = "provider-discord"))]
    {
        "https://discord.com/oauth2/authorize".to_owned()
    }
}

fn default_discord_token_url() -> String {
    #[cfg(feature = "provider-discord")]
    {
        DISCORD_DEFAULT_TOKEN_URL.to_owned()
    }
    #[cfg(not(feature = "provider-discord"))]
    {
        "https://discord.com/api/oauth2/token".to_owned()
    }
}

fn default_discord_api_base_url() -> String {
    #[cfg(feature = "provider-discord")]
    {
        DISCORD_DEFAULT_API_BASE_URL.to_owned()
    }
    #[cfg(not(feature = "provider-discord"))]
    {
        "https://discord.com/api/v10".to_owned()
    }
}

fn default_discord_cdn_base_url() -> String {
    #[cfg(feature = "provider-discord")]
    {
        DISCORD_DEFAULT_CDN_BASE_URL.to_owned()
    }
    #[cfg(not(feature = "provider-discord"))]
    {
        "https://cdn.discordapp.com".to_owned()
    }
}

fn default_discord_scopes() -> Vec<String> {
    vec!["identify".to_owned(), "email".to_owned()]
}

impl Default for DiscordProviderServerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            client_id: String::new(),
            client_secret: SecretString::from(String::new()),
            authorize_url: default_discord_authorize_url(),
            token_url: default_discord_token_url(),
            api_base_url: default_discord_api_base_url(),
            cdn_base_url: default_discord_cdn_base_url(),
            scopes: default_discord_scopes(),
        }
    }
}

/// Declarative Sign in with Apple OIDC provider configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct AppleProviderServerConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub team_id: String,
    #[serde(default)]
    pub key_id: String,
    #[serde(default)]
    pub private_key_pem: SecretString,
    #[serde(default = "default_apple_discovery_url")]
    pub discovery_url: String,
    #[serde(default = "default_apple_token_audience")]
    pub token_audience: String,
    #[serde(default = "default_apple_scopes")]
    pub scopes: Vec<String>,
    #[serde(default = "default_apple_client_secret_ttl_secs")]
    pub client_secret_ttl_secs: u64,
}

fn default_apple_discovery_url() -> String {
    #[cfg(feature = "provider-apple")]
    {
        APPLE_DEFAULT_DISCOVERY_URL.to_owned()
    }
    #[cfg(not(feature = "provider-apple"))]
    {
        "https://appleid.apple.com/.well-known/openid-configuration".to_owned()
    }
}

fn default_apple_token_audience() -> String {
    #[cfg(feature = "provider-apple")]
    {
        APPLE_DEFAULT_TOKEN_AUDIENCE.to_owned()
    }
    #[cfg(not(feature = "provider-apple"))]
    {
        "https://appleid.apple.com".to_owned()
    }
}

fn default_apple_scopes() -> Vec<String> {
    vec!["openid".to_owned(), "name".to_owned(), "email".to_owned()]
}

fn default_apple_client_secret_ttl_secs() -> u64 {
    #[cfg(feature = "provider-apple")]
    {
        APPLE_DEFAULT_CLIENT_SECRET_TTL_SECS
    }
    #[cfg(not(feature = "provider-apple"))]
    {
        300
    }
}

impl Default for AppleProviderServerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            client_id: String::new(),
            team_id: String::new(),
            key_id: String::new(),
            private_key_pem: SecretString::from(String::new()),
            discovery_url: default_apple_discovery_url(),
            token_audience: default_apple_token_audience(),
            scopes: default_apple_scopes(),
            client_secret_ttl_secs: default_apple_client_secret_ttl_secs(),
        }
    }
}

/// Declarative entry in `providers.custom_oidc` for an arbitrary external OIDC IdP.
#[derive(Debug, Clone, Deserialize)]
pub struct CustomOidcProviderServerConfig {
    pub id: String,
    pub display_name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub client_id: String,
    pub client_secret: SecretString,
    /// Either `issuer_url` (auto-appends `/.well-known/openid-configuration`) or explicit `discovery_url`.
    #[serde(default)]
    pub issuer_url: Option<String>,
    #[serde(default)]
    pub discovery_url: Option<String>,
    #[serde(default = "default_google_scopes")]
    pub scopes: Vec<String>,
    #[serde(default = "default_true")]
    pub pkce_enabled: bool,
    #[serde(default = "default_true")]
    pub fetch_userinfo: bool,
}

fn default_google_discovery_url() -> String {
    #[cfg(feature = "provider-google")]
    {
        GOOGLE_DEFAULT_DISCOVERY_URL.to_owned()
    }
    #[cfg(not(feature = "provider-google"))]
    {
        "https://accounts.google.com/.well-known/openid-configuration".to_owned()
    }
}

fn default_google_scopes() -> Vec<String> {
    vec![
        "openid".to_owned(),
        "email".to_owned(),
        "profile".to_owned(),
    ]
}

impl Default for GoogleProviderServerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            client_id: String::new(),
            client_secret: SecretString::from(String::new()),
            discovery_url: default_google_discovery_url(),
            scopes: default_google_scopes(),
            hosted_domain: None,
        }
    }
}

/// Internal service-to-service API configuration (e.g., `POST /internal/users/batch`).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct InternalConfig {
    #[serde(default)]
    pub api_key: Option<SecretString>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyConfig {
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    pub client_ip_header: String,
    #[serde(default)]
    pub forward_auth_allowed_origins: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitConfig {
    pub token_max_requests: u64,
    pub token_window_secs: u64,
    pub auth_max_requests: u64,
    pub auth_window_secs: u64,
}

/// Hot-reloadable runtime settings held in `ArcSwap<RuntimeConfig>` inside `AppState`.
#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub oidc: OidcConfig,
    pub serve_ui: bool,
    pub enable_docs: bool,
    pub ui_dir: PathBuf,
    pub branding: BrandingConfig,
    pub session_ttl: time::Duration,
    pub session_cookie_name: String,
    pub csrf_cookie_name: String,
    pub login_url: Option<String>,
    pub trusted_proxies: Vec<IpNet>,
    pub client_ip_header: String,
    pub forward_auth_allowed_origins: Vec<String>,
    pub internal_api_key: Option<SecretString>,
    pub rate_limit: RateLimitConfig,
    pub telegram: TelegramRuntimeConfig,
    pub webauthn: WebAuthnRuntimeConfig,
    pub email: EmailRuntimeConfig,
    pub password: PasswordRuntimeConfig,
    pub anti_abuse: AntiAbuseRuntimeConfig,
    pub impersonation: ImpersonationRuntimeConfig,
    pub outbound: OutboundConfig,
    pub audit_export: AuditExportConfig,
}

fn default_outbound_connect_timeout_secs() -> u64 {
    3
}
fn default_outbound_request_timeout_secs() -> u64 {
    10
}
fn default_outbox_poll_interval_ms() -> u64 {
    1000
}
fn default_outbox_batch_size() -> u32 {
    25
}
fn default_outbox_max_attempts() -> u32 {
    8
}
fn default_outbox_base_backoff_secs() -> u64 {
    5
}
fn default_outbox_max_backoff_secs() -> u64 {
    3600
}

/// Outbound HTTP & transactional outbox dispatcher configuration (SSRF guard, timeouts, backoff).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundConfig {
    /// Allow outbound webhook / back-channel logout / audit export requests to private, loopback,
    /// or link-local IP addresses (and `http://` scheme). Disabled by default (`false`).
    #[serde(default)]
    pub allow_private_ips: bool,
    #[serde(default = "default_outbound_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
    #[serde(default = "default_outbound_request_timeout_secs")]
    pub request_timeout_secs: u64,
    #[serde(default = "default_outbox_poll_interval_ms")]
    pub outbox_poll_interval_ms: u64,
    #[serde(default = "default_outbox_batch_size")]
    pub outbox_batch_size: u32,
    #[serde(default = "default_outbox_max_attempts")]
    pub outbox_max_attempts: u32,
    #[serde(default = "default_outbox_base_backoff_secs")]
    pub outbox_base_backoff_secs: u64,
    #[serde(default = "default_outbox_max_backoff_secs")]
    pub outbox_max_backoff_secs: u64,
}

impl Default for OutboundConfig {
    fn default() -> Self {
        Self {
            allow_private_ips: false,
            connect_timeout_secs: default_outbound_connect_timeout_secs(),
            request_timeout_secs: default_outbound_request_timeout_secs(),
            outbox_poll_interval_ms: default_outbox_poll_interval_ms(),
            outbox_batch_size: default_outbox_batch_size(),
            outbox_max_attempts: default_outbox_max_attempts(),
            outbox_base_backoff_secs: default_outbox_base_backoff_secs(),
            outbox_max_backoff_secs: default_outbox_max_backoff_secs(),
        }
    }
}

/// Target sink type for optional `audit_logs` export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditExportSink {
    #[default]
    Webhook,
    Syslog,
}

/// Transport protocol for RFC 5424 Syslog audit log export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyslogTransport {
    #[default]
    Udp,
    Tcp,
    Tls,
}

fn default_syslog_port() -> u16 {
    514
}
fn default_syslog_app_name() -> String {
    "idwick".to_owned()
}
fn default_syslog_facility() -> u8 {
    // 10 = security/authorization messages (authpriv)
    10
}
fn default_syslog_severity() -> u8 {
    // 6 = Informational
    6
}

/// Signed webhook sink configuration for optional `audit_logs` export.
#[derive(Clone, Default, Deserialize)]
pub struct AuditExportWebhookConfig {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub signing_secret: SecretString,
}

impl std::fmt::Debug for AuditExportWebhookConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditExportWebhookConfig")
            .field("url", &self.url)
            .field("signing_secret", &"[REDACTED]")
            .finish()
    }
}

/// RFC 5424 Syslog sink configuration for optional `audit_logs` export.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditExportSyslogConfig {
    #[serde(default)]
    pub transport: SyslogTransport,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_syslog_port")]
    pub port: u16,
    #[serde(default = "default_syslog_app_name")]
    pub app_name: String,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default = "default_syslog_facility")]
    pub facility: u8,
    #[serde(default = "default_syslog_severity")]
    pub severity: u8,
    #[serde(default)]
    pub tls_server_name: Option<String>,
}

impl Default for AuditExportSyslogConfig {
    fn default() -> Self {
        Self {
            transport: SyslogTransport::Udp,
            host: String::new(),
            port: default_syslog_port(),
            app_name: default_syslog_app_name(),
            hostname: None,
            facility: default_syslog_facility(),
            severity: default_syslog_severity(),
            tls_server_name: None,
        }
    }
}

/// Optional config-driven export of `audit_logs` via signed Webhook or RFC 5424 Syslog.
/// Disabled by default (zero outbound traffic unless explicitly configured).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuditExportConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub sink: AuditExportSink,
    #[serde(default)]
    pub webhook: AuditExportWebhookConfig,
    #[serde(default)]
    pub syslog: AuditExportSyslogConfig,
}

/// Configurable audited admin impersonation mode (`impersonation.mode` / `IMPERSONATION_MODE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImpersonationMode {
    #[default]
    Disabled,
    AdminRequest,
    UserCode,
    AdminOnly,
}

impl ImpersonationMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::AdminRequest => "admin_request",
            Self::UserCode => "user_code",
            Self::AdminOnly => "admin_only",
        }
    }
}

fn default_impersonation_duration_mins() -> u32 {
    15
}
fn default_impersonation_max_duration_mins() -> u32 {
    60
}
fn default_impersonation_request_ttl_secs() -> u64 {
    300
}
fn default_impersonation_support_code_ttl_secs() -> u64 {
    600
}
fn default_impersonation_max_code_attempts() -> u32 {
    5
}

/// Declarative YAML/env configuration for audited admin impersonation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImpersonationServerConfig {
    #[serde(default)]
    pub mode: ImpersonationMode,
    #[serde(default = "default_impersonation_duration_mins")]
    pub default_duration_mins: u32,
    #[serde(default = "default_impersonation_max_duration_mins")]
    pub max_duration_mins: u32,
    #[serde(default = "default_impersonation_request_ttl_secs")]
    pub request_ttl_secs: u64,
    #[serde(default = "default_impersonation_support_code_ttl_secs")]
    pub support_code_ttl_secs: u64,
    #[serde(default = "default_impersonation_max_code_attempts")]
    pub max_code_attempts: u32,
    #[serde(default)]
    pub allow_admin_target: bool,
}

impl Default for ImpersonationServerConfig {
    fn default() -> Self {
        Self {
            mode: ImpersonationMode::Disabled,
            default_duration_mins: default_impersonation_duration_mins(),
            max_duration_mins: default_impersonation_max_duration_mins(),
            request_ttl_secs: default_impersonation_request_ttl_secs(),
            support_code_ttl_secs: default_impersonation_support_code_ttl_secs(),
            max_code_attempts: default_impersonation_max_code_attempts(),
            allow_admin_target: false,
        }
    }
}

/// Validated hot-reloadable impersonation runtime settings.
#[derive(Debug, Clone)]
pub struct ImpersonationRuntimeConfig {
    pub mode: ImpersonationMode,
    pub default_duration_mins: u32,
    pub max_duration_mins: u32,
    pub request_ttl_secs: u64,
    pub support_code_ttl_secs: u64,
    pub max_code_attempts: u32,
    pub allow_admin_target: bool,
}

impl Default for ImpersonationRuntimeConfig {
    fn default() -> Self {
        Self {
            mode: ImpersonationMode::Disabled,
            default_duration_mins: default_impersonation_duration_mins(),
            max_duration_mins: default_impersonation_max_duration_mins(),
            request_ttl_secs: default_impersonation_request_ttl_secs(),
            support_code_ttl_secs: default_impersonation_support_code_ttl_secs(),
            max_code_attempts: default_impersonation_max_code_attempts(),
            allow_admin_target: false,
        }
    }
}

fn validate_impersonation_config(
    cfg: &ImpersonationServerConfig,
) -> anyhow::Result<ImpersonationRuntimeConfig> {
    if cfg.default_duration_mins < 15 || cfg.default_duration_mins > 60 {
        anyhow::bail!("impersonation.default_duration_mins must be between 15 and 60");
    }
    if cfg.max_duration_mins < 15 || cfg.max_duration_mins > 60 {
        anyhow::bail!("impersonation.max_duration_mins must be between 15 and 60");
    }
    if cfg.default_duration_mins > cfg.max_duration_mins {
        anyhow::bail!(
            "impersonation.default_duration_mins must not exceed impersonation.max_duration_mins"
        );
    }
    if cfg.request_ttl_secs < 60 || cfg.request_ttl_secs > 1800 {
        anyhow::bail!("impersonation.request_ttl_secs must be between 60 and 1800");
    }
    if cfg.support_code_ttl_secs < 60 || cfg.support_code_ttl_secs > 1800 {
        anyhow::bail!("impersonation.support_code_ttl_secs must be between 60 and 1800");
    }
    if cfg.max_code_attempts == 0 || cfg.max_code_attempts > 10 {
        anyhow::bail!("impersonation.max_code_attempts must be between 1 and 10");
    }
    Ok(ImpersonationRuntimeConfig {
        mode: cfg.mode,
        default_duration_mins: cfg.default_duration_mins,
        max_duration_mins: cfg.max_duration_mins,
        request_ttl_secs: cfg.request_ttl_secs,
        support_code_ttl_secs: cfg.support_code_ttl_secs,
        max_code_attempts: cfg.max_code_attempts,
        allow_admin_target: cfg.allow_admin_target,
    })
}

/// Email delivery backend selector (`email.provider` / `EMAIL_PROVIDER`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailProviderKind {
    #[default]
    None,
    Smtp,
    DevLog,
}

impl EmailProviderKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Smtp => "smtp",
            Self::DevLog => "dev_log",
        }
    }
}

/// Default Magic Link TTL (10 minutes).
pub const DEFAULT_EMAIL_MAGIC_LINK_TTL_SECS: u64 = 600;
/// Default Email OTP TTL (10 minutes).
pub const DEFAULT_EMAIL_OTP_TTL_SECS: u64 = 600;
/// Default max Email OTP verification attempts per challenge.
pub const DEFAULT_EMAIL_OTP_MAX_ATTEMPTS: u64 = 5;
/// Default email verification link TTL (1 hour).
pub const DEFAULT_EMAIL_VERIFICATION_TTL_SECS: u64 = 3600;
/// Default email auth rate limit max requests per window.
pub const DEFAULT_EMAIL_RATE_LIMIT_MAX_REQUESTS: u64 = 5;
/// Default email auth rate limit window (5 minutes).
pub const DEFAULT_EMAIL_RATE_LIMIT_WINDOW_SECS: u64 = 300;
/// Default SMTP submission port (STARTTLS).
pub const DEFAULT_SMTP_PORT: u16 = 587;
/// Default SMTP timeout in seconds.
pub const DEFAULT_SMTP_TIMEOUT_SECS: u64 = 10;

const fn default_email_magic_link_ttl_secs() -> u64 {
    DEFAULT_EMAIL_MAGIC_LINK_TTL_SECS
}
const fn default_email_otp_ttl_secs() -> u64 {
    DEFAULT_EMAIL_OTP_TTL_SECS
}
const fn default_email_otp_max_attempts() -> u64 {
    DEFAULT_EMAIL_OTP_MAX_ATTEMPTS
}
const fn default_email_verification_ttl_secs() -> u64 {
    DEFAULT_EMAIL_VERIFICATION_TTL_SECS
}
const fn default_email_rate_limit_max_requests() -> u64 {
    DEFAULT_EMAIL_RATE_LIMIT_MAX_REQUESTS
}
const fn default_email_rate_limit_window_secs() -> u64 {
    DEFAULT_EMAIL_RATE_LIMIT_WINDOW_SECS
}
const fn default_smtp_port() -> u16 {
    DEFAULT_SMTP_PORT
}
const fn default_smtp_timeout_secs() -> u64 {
    DEFAULT_SMTP_TIMEOUT_SECS
}

/// Declarative SMTP relay settings (`email.smtp.*` / `SMTP_*`).
#[derive(Debug, Clone, Deserialize)]
pub struct EmailSmtpServerConfig {
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_smtp_port")]
    pub port: u16,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<SecretString>,
    #[serde(default)]
    pub tls_mode: SmtpTlsMode,
    #[serde(default = "default_smtp_timeout_secs")]
    pub timeout_secs: u64,
}

impl Default for EmailSmtpServerConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: default_smtp_port(),
            username: None,
            password: None,
            tls_mode: SmtpTlsMode::Starttls,
            timeout_secs: default_smtp_timeout_secs(),
        }
    }
}

/// Declarative transactional email configuration (`email.*` / `EMAIL_*`).
#[derive(Debug, Clone, Deserialize)]
pub struct EmailServerConfig {
    #[serde(default)]
    pub provider: EmailProviderKind,
    #[serde(default)]
    pub from_address: String,
    #[serde(default)]
    pub from_name: Option<String>,
    #[serde(default = "default_true")]
    pub magic_link_enabled: bool,
    #[serde(default = "default_email_magic_link_ttl_secs")]
    pub magic_link_ttl_secs: u64,
    #[serde(default = "default_true")]
    pub otp_enabled: bool,
    #[serde(default = "default_email_otp_ttl_secs")]
    pub otp_ttl_secs: u64,
    #[serde(default = "default_email_otp_max_attempts")]
    pub otp_max_attempts: u64,
    #[serde(default = "default_email_verification_ttl_secs")]
    pub verification_ttl_secs: u64,
    #[serde(default = "default_email_rate_limit_max_requests")]
    pub rate_limit_max_requests: u64,
    #[serde(default = "default_email_rate_limit_window_secs")]
    pub rate_limit_window_secs: u64,
    #[serde(default)]
    pub smtp: EmailSmtpServerConfig,
}

impl Default for EmailServerConfig {
    fn default() -> Self {
        Self {
            provider: EmailProviderKind::None,
            from_address: String::new(),
            from_name: None,
            magic_link_enabled: true,
            magic_link_ttl_secs: default_email_magic_link_ttl_secs(),
            otp_enabled: true,
            otp_ttl_secs: default_email_otp_ttl_secs(),
            otp_max_attempts: default_email_otp_max_attempts(),
            verification_ttl_secs: default_email_verification_ttl_secs(),
            rate_limit_max_requests: default_email_rate_limit_max_requests(),
            rate_limit_window_secs: default_email_rate_limit_window_secs(),
            smtp: EmailSmtpServerConfig::default(),
        }
    }
}

/// Non-secret summary of env/YAML SMTP configuration for Admin UI display.
#[derive(Debug, Clone)]
pub struct EmailSmtpEnvSummary {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub has_password: bool,
    pub tls_mode: SmtpTlsMode,
    pub from_address: String,
    pub from_name: Option<String>,
    pub timeout_secs: u64,
}

/// Hot-reloadable runtime settings and fallback `EmailSender` adapter.
#[derive(Clone)]
pub struct EmailRuntimeConfig {
    pub provider: EmailProviderKind,
    pub magic_link_enabled: bool,
    pub magic_link_ttl_secs: u64,
    pub otp_enabled: bool,
    pub otp_ttl_secs: u64,
    pub otp_max_attempts: u64,
    pub verification_ttl_secs: u64,
    pub rate_limit_max_requests: u64,
    pub rate_limit_window_secs: u64,
    pub smtp_summary: Option<EmailSmtpEnvSummary>,
    pub sender: Arc<dyn EmailSender>,
}

impl std::fmt::Debug for EmailRuntimeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailRuntimeConfig")
            .field("provider", &self.provider)
            .field("magic_link_enabled", &self.magic_link_enabled)
            .field("magic_link_ttl_secs", &self.magic_link_ttl_secs)
            .field("otp_enabled", &self.otp_enabled)
            .field("otp_ttl_secs", &self.otp_ttl_secs)
            .field("otp_max_attempts", &self.otp_max_attempts)
            .field("verification_ttl_secs", &self.verification_ttl_secs)
            .field("rate_limit_max_requests", &self.rate_limit_max_requests)
            .field("rate_limit_window_secs", &self.rate_limit_window_secs)
            .field("smtp_summary", &self.smtp_summary)
            .finish()
    }
}

impl Default for EmailRuntimeConfig {
    fn default() -> Self {
        Self {
            provider: EmailProviderKind::None,
            magic_link_enabled: false,
            magic_link_ttl_secs: default_email_magic_link_ttl_secs(),
            otp_enabled: false,
            otp_ttl_secs: default_email_otp_ttl_secs(),
            otp_max_attempts: default_email_otp_max_attempts(),
            verification_ttl_secs: default_email_verification_ttl_secs(),
            rate_limit_max_requests: default_email_rate_limit_max_requests(),
            rate_limit_window_secs: default_email_rate_limit_window_secs(),
            smtp_summary: None,
            sender: Arc::new(NoopEmailSender),
        }
    }
}

/// Validates email configuration and builds the fallback `EmailSender` adapter.
///
/// `email.provider: dev_log` is strictly rejected unless `dev_mode` (`idwick serve --dev`) is true.
pub fn validate_email_config(
    cfg: &EmailServerConfig,
    dev_mode: bool,
) -> anyhow::Result<EmailRuntimeConfig> {
    if cfg.magic_link_ttl_secs < 60 || cfg.magic_link_ttl_secs > 3600 {
        anyhow::bail!("email.magic_link_ttl_secs must be between 60 and 3600 seconds");
    }
    if cfg.otp_ttl_secs < 60 || cfg.otp_ttl_secs > 3600 {
        anyhow::bail!("email.otp_ttl_secs must be between 60 and 3600 seconds");
    }
    if cfg.otp_max_attempts == 0 || cfg.otp_max_attempts > 10 {
        anyhow::bail!("email.otp_max_attempts must be between 1 and 10");
    }
    if cfg.verification_ttl_secs < 60 || cfg.verification_ttl_secs > 86_400 {
        anyhow::bail!("email.verification_ttl_secs must be between 60 and 86400 seconds");
    }
    if cfg.rate_limit_max_requests == 0 || cfg.rate_limit_window_secs == 0 {
        anyhow::bail!("email rate_limit_max_requests and rate_limit_window_secs must be > 0");
    }

    match cfg.provider {
        EmailProviderKind::None => Ok(EmailRuntimeConfig {
            provider: EmailProviderKind::None,
            magic_link_enabled: false,
            magic_link_ttl_secs: cfg.magic_link_ttl_secs,
            otp_enabled: false,
            otp_ttl_secs: cfg.otp_ttl_secs,
            otp_max_attempts: cfg.otp_max_attempts,
            verification_ttl_secs: cfg.verification_ttl_secs,
            rate_limit_max_requests: cfg.rate_limit_max_requests,
            rate_limit_window_secs: cfg.rate_limit_window_secs,
            smtp_summary: None,
            sender: Arc::new(NoopEmailSender),
        }),
        EmailProviderKind::DevLog => {
            if !dev_mode {
                anyhow::bail!(
                    "email.provider 'dev_log' is only permitted when running `idwick serve --dev`"
                );
            }
            Ok(EmailRuntimeConfig {
                provider: EmailProviderKind::DevLog,
                magic_link_enabled: cfg.magic_link_enabled,
                magic_link_ttl_secs: cfg.magic_link_ttl_secs,
                otp_enabled: cfg.otp_enabled,
                otp_ttl_secs: cfg.otp_ttl_secs,
                otp_max_attempts: cfg.otp_max_attempts,
                verification_ttl_secs: cfg.verification_ttl_secs,
                rate_limit_max_requests: cfg.rate_limit_max_requests,
                rate_limit_window_secs: cfg.rate_limit_window_secs,
                smtp_summary: None,
                sender: Arc::new(DevLogEmailSender),
            })
        }
        EmailProviderKind::Smtp => {
            #[cfg(not(feature = "email-smtp"))]
            {
                anyhow::bail!(
                    "email.provider is 'smtp', but idwick was compiled without the 'email-smtp' feature"
                );
            }
            #[cfg(feature = "email-smtp")]
            {
                let host = cfg.smtp.host.trim();
                if host.is_empty() {
                    anyhow::bail!(
                        "email.smtp.host (or SMTP_HOST) must be configured when email.provider is 'smtp'"
                    );
                }
                let from_address =
                    normalize_and_validate_email(&cfg.from_address).map_err(|err| {
                        anyhow::anyhow!(
                            "email.from_address (or EMAIL_FROM_ADDRESS) is invalid: {err}"
                        )
                    })?;
                if cfg.smtp.timeout_secs == 0 || cfg.smtp.timeout_secs > 120 {
                    anyhow::bail!("email.smtp.timeout_secs must be between 1 and 120 seconds");
                }
                let username = cfg
                    .smtp
                    .username
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let has_password = cfg
                    .smtp
                    .password
                    .as_ref()
                    .is_some_and(|p| !p.expose_secret().is_empty());
                let from_name = cfg
                    .from_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);

                let smtp_cfg = SmtpEmailConfig {
                    host: host.to_owned(),
                    port: cfg.smtp.port,
                    username: username.clone(),
                    password: cfg.smtp.password.clone(),
                    tls_mode: cfg.smtp.tls_mode,
                    from_address: from_address.clone(),
                    from_name: from_name.clone(),
                    timeout_secs: cfg.smtp.timeout_secs,
                };
                let sender = SmtpEmailSender::new(&smtp_cfg).map_err(|err| {
                    anyhow::anyhow!("failed to initialize SMTP email sender: {err}")
                })?;

                Ok(EmailRuntimeConfig {
                    provider: EmailProviderKind::Smtp,
                    magic_link_enabled: cfg.magic_link_enabled,
                    magic_link_ttl_secs: cfg.magic_link_ttl_secs,
                    otp_enabled: cfg.otp_enabled,
                    otp_ttl_secs: cfg.otp_ttl_secs,
                    otp_max_attempts: cfg.otp_max_attempts,
                    verification_ttl_secs: cfg.verification_ttl_secs,
                    rate_limit_max_requests: cfg.rate_limit_max_requests,
                    rate_limit_window_secs: cfg.rate_limit_window_secs,
                    smtp_summary: Some(EmailSmtpEnvSummary {
                        host: host.to_owned(),
                        port: cfg.smtp.port,
                        username,
                        has_password,
                        tls_mode: cfg.smtp.tls_mode,
                        from_address,
                        from_name,
                        timeout_secs: cfg.smtp.timeout_secs,
                    }),
                    sender: Arc::new(sender),
                })
            }
        }
    }
}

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

impl RuntimeConfig {
    /// Creates a `RuntimeConfig` with standard defaults for the given OIDC issuer (handy for tests).
    pub fn for_issuer(issuer: impl Into<String>) -> anyhow::Result<Self> {
        let oidc = OidcConfig::with_defaults(issuer).map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(Self {
            oidc,
            serve_ui: false,
            enable_docs: true,
            ui_dir: default_ui_dir(),
            branding: BrandingConfig::default(),
            session_ttl: time::Duration::seconds(
                i64::try_from(DEFAULT_SESSION_TTL_SECS).unwrap_or(604_800),
            ),
            session_cookie_name: "idwick_session".to_owned(),
            csrf_cookie_name: "idwick_csrf".to_owned(),
            login_url: None,
            trusted_proxies: Vec::new(),
            client_ip_header: "X-Forwarded-For".to_owned(),
            forward_auth_allowed_origins: Vec::new(),
            internal_api_key: None,
            rate_limit: RateLimitConfig {
                token_max_requests: 30,
                token_window_secs: 60,
                auth_max_requests: 60,
                auth_window_secs: 60,
            },
            telegram: TelegramRuntimeConfig::default(),
            webauthn: WebAuthnRuntimeConfig::default(),
            email: EmailRuntimeConfig::default(),
            password: PasswordRuntimeConfig::default(),
            anti_abuse: AntiAbuseRuntimeConfig::default(),
            impersonation: ImpersonationRuntimeConfig::default(),
            outbound: OutboundConfig::default(),
            audit_export: AuditExportConfig::default(),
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

/// Pluggable anti-abuse verification provider (`anti_abuse.provider` / `ANTI_ABUSE_PROVIDER`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AntiAbuseProviderKind {
    #[default]
    None,
    Turnstile,
    Hcaptcha,
    Pow,
}

impl AntiAbuseProviderKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Turnstile => "turnstile",
            Self::Hcaptcha => "hcaptcha",
            Self::Pow => "pow",
        }
    }
}

const fn default_anti_abuse_timeout_secs() -> u64 {
    crate::http::anti_abuse::ANTI_ABUSE_DEFAULT_TIMEOUT_SECS
}
const fn default_pow_difficulty_bits() -> u8 {
    crate::http::anti_abuse::POW_DEFAULT_DIFFICULTY_BITS
}
const fn default_pow_challenge_ttl_secs() -> u64 {
    crate::http::anti_abuse::POW_DEFAULT_CHALLENGE_TTL_SECS
}

/// Declarative anti-abuse & disposable-email filtering configuration (`anti_abuse.*`).
#[derive(Clone, Deserialize)]
pub struct AntiAbuseServerConfig {
    #[serde(default)]
    pub provider: AntiAbuseProviderKind,
    #[serde(default)]
    pub site_key: Option<String>,
    #[serde(default)]
    pub secret_key: Option<SecretString>,
    #[serde(default)]
    pub verify_url: Option<String>,
    #[serde(default = "default_anti_abuse_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default = "default_pow_difficulty_bits")]
    pub pow_difficulty_bits: u8,
    #[serde(default = "default_pow_challenge_ttl_secs")]
    pub pow_challenge_ttl_secs: u64,
    #[serde(default)]
    pub disposable_email_blocking: bool,
    #[serde(default = "default_true")]
    pub disposable_email_use_builtin: bool,
    #[serde(default)]
    pub disposable_email_domains: Vec<String>,
}

impl std::fmt::Debug for AntiAbuseServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AntiAbuseServerConfig")
            .field("provider", &self.provider)
            .field("site_key", &self.site_key)
            .field(
                "secret_key",
                &self.secret_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("verify_url", &self.verify_url)
            .field("timeout_secs", &self.timeout_secs)
            .field("pow_difficulty_bits", &self.pow_difficulty_bits)
            .field("pow_challenge_ttl_secs", &self.pow_challenge_ttl_secs)
            .field("disposable_email_blocking", &self.disposable_email_blocking)
            .field(
                "disposable_email_use_builtin",
                &self.disposable_email_use_builtin,
            )
            .field("disposable_email_domains", &self.disposable_email_domains)
            .finish()
    }
}

impl Default for AntiAbuseServerConfig {
    fn default() -> Self {
        Self {
            provider: AntiAbuseProviderKind::None,
            site_key: None,
            secret_key: None,
            verify_url: None,
            timeout_secs: default_anti_abuse_timeout_secs(),
            pow_difficulty_bits: default_pow_difficulty_bits(),
            pow_challenge_ttl_secs: default_pow_challenge_ttl_secs(),
            disposable_email_blocking: false,
            disposable_email_use_builtin: true,
            disposable_email_domains: Vec::new(),
        }
    }
}

/// Hot-reloadable runtime settings and adapter for anti-abuse protection.
#[derive(Clone)]
pub struct AntiAbuseRuntimeConfig {
    pub provider: AntiAbuseProviderKind,
    pub site_key: Option<String>,
    pub pow_difficulty_bits: u8,
    pub pow_challenge_ttl_secs: u64,
    pub disposable_email_blocking: bool,
    pub disposable_email_use_builtin: bool,
    pub disposable_email_domains: Vec<String>,
    pub guard: Arc<dyn AntiAbuseGuard>,
}

impl std::fmt::Debug for AntiAbuseRuntimeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AntiAbuseRuntimeConfig")
            .field("provider", &self.provider)
            .field("site_key", &self.site_key)
            .field("pow_difficulty_bits", &self.pow_difficulty_bits)
            .field("pow_challenge_ttl_secs", &self.pow_challenge_ttl_secs)
            .field("disposable_email_blocking", &self.disposable_email_blocking)
            .field(
                "disposable_email_use_builtin",
                &self.disposable_email_use_builtin,
            )
            .field("disposable_email_domains", &self.disposable_email_domains)
            .finish()
    }
}

impl Default for AntiAbuseRuntimeConfig {
    fn default() -> Self {
        Self {
            provider: AntiAbuseProviderKind::None,
            site_key: None,
            pow_difficulty_bits: default_pow_difficulty_bits(),
            pow_challenge_ttl_secs: default_pow_challenge_ttl_secs(),
            disposable_email_blocking: false,
            disposable_email_use_builtin: true,
            disposable_email_domains: Vec::new(),
            guard: Arc::new(NoopAntiAbuseGuard),
        }
    }
}

/// Validates anti-abuse settings and constructs the corresponding `AntiAbuseGuard`.
pub fn validate_anti_abuse_config(
    cfg: &AntiAbuseServerConfig,
    dev_mode: bool,
) -> anyhow::Result<AntiAbuseRuntimeConfig> {
    let site_key = cfg
        .site_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let verify_url = cfg
        .verify_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let normalized_domains: Vec<String> = cfg
        .disposable_email_domains
        .iter()
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();

    let guard: Arc<dyn AntiAbuseGuard> = match cfg.provider {
        AntiAbuseProviderKind::None | AntiAbuseProviderKind::Pow => Arc::new(NoopAntiAbuseGuard),
        AntiAbuseProviderKind::Turnstile => {
            if site_key.is_none() {
                anyhow::bail!("anti_abuse.site_key is required when anti_abuse.provider=turnstile");
            }
            let secret = cfg
                .secret_key
                .as_ref()
                .filter(|s| !s.expose_secret().trim().is_empty())
                .cloned()
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "anti_abuse.secret_key is required when anti_abuse.provider=turnstile"
                    )
                })?;
            Arc::new(
                crate::http::anti_abuse::TurnstileGuard::new(secret, verify_url, cfg.timeout_secs)
                    .map_err(|err| anyhow::anyhow!("invalid Turnstile config: {err}"))?,
            )
        }
        AntiAbuseProviderKind::Hcaptcha => {
            if site_key.is_none() {
                anyhow::bail!("anti_abuse.site_key is required when anti_abuse.provider=hcaptcha");
            }
            let secret = cfg
                .secret_key
                .as_ref()
                .filter(|s| !s.expose_secret().trim().is_empty())
                .cloned()
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "anti_abuse.secret_key is required when anti_abuse.provider=hcaptcha"
                    )
                })?;
            Arc::new(
                crate::http::anti_abuse::HCaptchaGuard::new(
                    secret,
                    site_key.clone(),
                    verify_url,
                    cfg.timeout_secs,
                )
                .map_err(|err| anyhow::anyhow!("invalid hCaptcha config: {err}"))?,
            )
        }
    };

    if cfg.provider == AntiAbuseProviderKind::Pow {
        let min_bits = if dev_mode { 1 } else { 12 };
        if cfg.pow_difficulty_bits < min_bits || cfg.pow_difficulty_bits > 24 {
            anyhow::bail!("anti_abuse.pow_difficulty_bits must be between {min_bits} and 24");
        }
    }

    Ok(AntiAbuseRuntimeConfig {
        provider: cfg.provider,
        site_key,
        pow_difficulty_bits: cfg.pow_difficulty_bits,
        pow_challenge_ttl_secs: cfg.pow_challenge_ttl_secs.clamp(30, 900),
        disposable_email_blocking: cfg.disposable_email_blocking,
        disposable_email_use_builtin: cfg.disposable_email_use_builtin,
        disposable_email_domains: normalized_domains,
        guard,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionConfig {
    pub audit_retention_days: u32,
    pub cleanup_interval_secs: u64,
}

/// Internal Prometheus `/metrics` listener configuration (disabled by default, loopback-only when enabled).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_metrics_host")]
    pub host: String,
    #[serde(default = "default_metrics_port")]
    pub port: u16,
}

fn default_metrics_host() -> String {
    "127.0.0.1".to_owned()
}

const fn default_metrics_port() -> u16 {
    9090
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            host: default_metrics_host(),
            port: default_metrics_port(),
        }
    }
}

fn default_otel_service_name() -> String {
    "idwick".to_owned()
}

const fn default_otel_traces_sampler_arg() -> f64 {
    1.0
}

#[derive(Debug, Clone, Deserialize)]
pub struct ObservabilityConfig {
    pub log_level: String,
    pub log_format: String,
    #[serde(default)]
    pub metrics: MetricsConfig,
    #[serde(default)]
    pub sentry_dsn: Option<SecretString>,
    #[serde(default)]
    pub sentry_environment: Option<String>,
    #[serde(default)]
    pub sentry_traces_sample_rate: f32,
    #[serde(default)]
    pub otlp_endpoint: Option<String>,
    #[serde(default = "default_otel_service_name")]
    pub otel_service_name: String,
    #[serde(default = "default_otel_traces_sampler_arg")]
    pub otel_traces_sampler_arg: f64,
}

/// Declarative OAuth2/OIDC client entry synced idempotently to PostgreSQL at startup.
///
/// Confidential clients provide a pre-hashed `client_secret_hash` wrapped in `SecretString`
/// so secrets are never logged in plaintext.
#[derive(Debug, Clone, Deserialize)]
pub struct DeclarativeOAuthClientConfig {
    pub client_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub client_secret_hash: Option<SecretString>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    #[serde(default)]
    pub allowed_scopes: Vec<String>,
    #[serde(default)]
    pub allowed_grants: Option<Vec<String>>,
    #[serde(default)]
    pub signing_algorithm: Option<String>,
    #[serde(default)]
    pub is_public: bool,
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
    #[serde(default)]
    pub backchannel_logout_session_required: bool,
    #[serde(default)]
    pub custom_claims_config: Option<idwick_core::domain::CustomClaimsConfig>,
}

impl DeclarativeOAuthClientConfig {
    /// Validates and converts this declarative client config into a domain `OAuthClient`.
    pub fn to_domain(&self, now: OffsetDateTime) -> anyhow::Result<OAuthClient> {
        let id = ClientId::new(&self.client_id).with_context(|| {
            format!("invalid oauth_clients entry client_id '{}'", self.client_id)
        })?;

        for uri in &self.redirect_uris {
            validate_redirect_uri_syntax(uri).with_context(|| {
                format!(
                    "invalid redirect_uri '{}' for oauth client '{}'",
                    uri,
                    id.as_str()
                )
            })?;
        }
        for uri in &self.post_logout_redirect_uris {
            validate_redirect_uri_syntax(uri).with_context(|| {
                format!(
                    "invalid post_logout_redirect_uri '{}' for oauth client '{}'",
                    uri,
                    id.as_str()
                )
            })?;
        }

        let secret_hash = self
            .client_secret_hash
            .as_ref()
            .map(|s| s.expose_secret().trim().to_owned())
            .filter(|s| !s.is_empty())
            .map(SecretString::from);

        if self.is_public && secret_hash.is_some() {
            anyhow::bail!(
                "public oauth client '{}' must not specify client_secret_hash",
                id.as_str()
            );
        }
        if !self.is_public && secret_hash.is_none() {
            anyhow::bail!(
                "confidential oauth client '{}' must specify client_secret_hash",
                id.as_str()
            );
        }
        if let Some(ref hash) = secret_hash {
            let raw = hash.expose_secret().trim();
            let hex_part = raw.strip_prefix("sha256:").unwrap_or(raw);
            if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                anyhow::bail!(
                    "confidential oauth client '{}' client_secret_hash must be sha256:<64-hex> or 64-char hex",
                    id.as_str()
                );
            }
        }
        if let Some(ref bcl_uri) = self.backchannel_logout_uri {
            validate_redirect_uri_syntax(bcl_uri).with_context(|| {
                format!(
                    "invalid backchannel_logout_uri '{}' for oauth client '{}'",
                    bcl_uri,
                    id.as_str()
                )
            })?;
        }

        let allowed_grants = match self.allowed_grants.as_deref() {
            Some(grants) => {
                if grants.is_empty() {
                    anyhow::bail!(
                        "oauth client '{}' allowed_grants must not be empty",
                        id.as_str()
                    );
                }
                let mut deduped = Vec::with_capacity(grants.len());
                for grant in grants {
                    let trimmed = grant.trim();
                    if !idwick_core::domain::SUPPORTED_OAUTH_GRANTS.contains(&trimmed) {
                        anyhow::bail!(
                            "unsupported grant '{}' for oauth client '{}'",
                            grant,
                            id.as_str()
                        );
                    }
                    if !deduped.iter().any(|existing: &String| existing == trimmed) {
                        deduped.push(trimmed.to_owned());
                    }
                }
                deduped
            }
            None => idwick_core::domain::DEFAULT_OAUTH_GRANTS
                .iter()
                .map(|g| (*g).to_owned())
                .collect(),
        };

        if self.is_public
            && allowed_grants
                .iter()
                .any(|g| g == idwick_core::domain::GRANT_CLIENT_CREDENTIALS)
        {
            anyhow::bail!(
                "public oauth client '{}' cannot enable client_credentials grant",
                id.as_str()
            );
        }

        let signing_algorithm = match self.signing_algorithm.as_deref() {
            Some(raw) => raw
                .parse::<idwick_core::domain::SigningAlgorithm>()
                .with_context(|| {
                    format!(
                        "invalid signing_algorithm '{}' for oauth client '{}'",
                        raw,
                        id.as_str()
                    )
                })?,
            None => idwick_core::domain::SigningAlgorithm::EdDsa,
        };

        if let Some(ref cfg) = self.custom_claims_config {
            idwick_core::domain::validate_custom_claims_config(cfg).with_context(|| {
                format!(
                    "invalid custom_claims_config for oauth client '{}'",
                    id.as_str()
                )
            })?;
        }

        Ok(OAuthClient {
            client_id: id,
            name: self.name.clone(),
            client_secret_hash: secret_hash,
            redirect_uris: self.redirect_uris.clone(),
            post_logout_redirect_uris: self.post_logout_redirect_uris.clone(),
            allowed_scopes: self.allowed_scopes.clone(),
            allowed_grants,
            signing_algorithm,
            is_public: self.is_public,
            backchannel_logout_uri: self.backchannel_logout_uri.clone(),
            backchannel_logout_session_required: self.backchannel_logout_session_required,
            custom_claims_config: self.custom_claims_config.clone(),
            created_at: now,
            updated_at: now,
        })
    }
}

#[derive(Serialize)]
struct DefaultConfig {
    server: ServerConfig,
    database: DefaultDatabaseConfig,
    valkey: DefaultValkeyConfig,
    crypto: DefaultCryptoConfig,
    oidc: OidcServerConfig,
    proxy: ProxyConfig,
    rate_limit: RateLimitConfig,
    retention: RetentionConfig,
    observability: DefaultObservabilityConfig,
    branding: BrandingConfig,
    oauth_clients: Vec<()>,
}

#[derive(Serialize)]
struct DefaultObservabilityConfig {
    log_level: String,
    log_format: String,
    metrics: MetricsConfig,
    sentry_dsn: Option<String>,
    sentry_environment: Option<String>,
    sentry_traces_sample_rate: f32,
    otlp_endpoint: Option<String>,
    otel_service_name: String,
    otel_traces_sampler_arg: f64,
}

#[derive(Serialize)]
struct DefaultDatabaseConfig {
    url: String,
    max_connections: u32,
    connect_timeout_secs: u64,
    run_migrations: bool,
}

#[derive(Serialize)]
struct DefaultValkeyConfig {
    url: String,
    command_timeout_secs: u64,
}

#[derive(Serialize)]
struct DefaultCryptoConfig {
    master_encryption_key: String,
    kek_version: i16,
    previous_encryption_keys: BTreeMap<i16, String>,
    max_token_ttl_secs: u64,
    key_rotation_buffer_secs: u64,
    jwks_cache_ttl_secs: u64,
}

impl Default for DefaultConfig {
    fn default() -> Self {
        Self {
            server: ServerConfig {
                host: "0.0.0.0".to_owned(),
                port: 8080,
                serve_ui: false,
                enable_docs: true,
                ui_dir: None,
            },
            database: DefaultDatabaseConfig {
                url: String::new(),
                max_connections: 20,
                connect_timeout_secs: 5,
                run_migrations: true,
            },
            valkey: DefaultValkeyConfig {
                url: String::new(),
                command_timeout_secs: 3,
            },
            crypto: DefaultCryptoConfig {
                master_encryption_key: String::new(),
                kek_version: 1,
                previous_encryption_keys: BTreeMap::new(),
                max_token_ttl_secs: 3600,
                key_rotation_buffer_secs: 3600,
                jwks_cache_ttl_secs: 60,
            },
            oidc: OidcServerConfig {
                issuer: "http://localhost:8080".to_owned(),
                access_token_ttl_secs: u64::try_from(DEFAULT_ACCESS_TOKEN_TTL_SECS).unwrap_or(900),
                id_token_ttl_secs: u64::try_from(DEFAULT_ID_TOKEN_TTL_SECS).unwrap_or(900),
                refresh_token_ttl_secs: u64::try_from(DEFAULT_REFRESH_TOKEN_TTL_SECS)
                    .unwrap_or(2_592_000),
                auth_code_ttl_secs: u64::try_from(DEFAULT_AUTH_CODE_TTL_SECS).unwrap_or(60),
                device_code_ttl_secs: default_device_code_ttl_secs(),
                device_poll_interval_secs: default_device_poll_interval_secs(),
                device_verification_url: None,
                session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
                session_cookie_name: "idwick_session".to_owned(),
                csrf_cookie_name: "idwick_csrf".to_owned(),
                login_url: None,
            },
            proxy: ProxyConfig {
                trusted_proxies: Vec::new(),
                client_ip_header: "X-Forwarded-For".to_owned(),
                forward_auth_allowed_origins: Vec::new(),
            },
            rate_limit: RateLimitConfig {
                token_max_requests: 30,
                token_window_secs: 60,
                auth_max_requests: 60,
                auth_window_secs: 60,
            },
            retention: RetentionConfig {
                audit_retention_days: 90,
                cleanup_interval_secs: 3600,
            },
            observability: DefaultObservabilityConfig {
                log_level: "info".to_owned(),
                log_format: "json".to_owned(),
                metrics: MetricsConfig::default(),
                sentry_dsn: None,
                sentry_environment: None,
                sentry_traces_sample_rate: 0.0,
                otlp_endpoint: None,
                otel_service_name: default_otel_service_name(),
                otel_traces_sampler_arg: default_otel_traces_sampler_arg(),
            },
            branding: BrandingConfig::default(),
            oauth_clients: Vec::new(),
        }
    }
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|val| val.trim().to_owned())
        .filter(|val| !val.is_empty())
}

fn parse_bool_env(name: &str, raw: &str) -> anyhow::Result<bool> {
    match raw.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => anyhow::bail!("invalid boolean value for {name}: expected true/false/1/0"),
    }
}

fn load_yaml_value(path: &Path) -> anyhow::Result<serde_json::Value> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read config file at {}", path.display()))?;
    serde_saphyr::from_str::<serde_json::Value>(&raw)
        .with_context(|| format!("failed to parse YAML config file at {}", path.display()))
}

impl AppConfig {
    /// Loads full server configuration with precedence: defaults < YAML < `IDWICK_*` env < standard env vars.
    pub fn load(config_path: Option<&Path>) -> anyhow::Result<Self> {
        Self::load_with_options(config_path, true, true, true, false)
    }

    /// Loads configuration for key management CLI subcommands (Valkey is not required).
    pub fn load_for_keys_cli(config_path: Option<&Path>) -> anyhow::Result<Self> {
        Self::load_with_options(config_path, true, false, true, false)
    }

    /// Loads configuration for admin CLI subcommands (only PostgreSQL is required).
    pub fn load_for_admin_cli(config_path: Option<&Path>) -> anyhow::Result<Self> {
        Self::load_with_options(config_path, true, false, false, false)
    }

    /// Loads configuration for `idwick serve --dev` with local-loopback defaults and optional
    /// ephemeral storage/cache/KEK when infrastructure env vars are omitted.
    pub fn load_for_dev(config_path: Option<&Path>) -> anyhow::Result<Self> {
        Self::load_with_options(config_path, false, false, false, true)
    }

    fn load_with_options(
        config_path: Option<&Path>,
        require_database: bool,
        require_valkey: bool,
        require_crypto: bool,
        dev_defaults: bool,
    ) -> anyhow::Result<Self> {
        let mut defaults = DefaultConfig::default();
        if dev_defaults {
            defaults.server.host = "127.0.0.1".to_owned();
            defaults.oidc.issuer = "http://127.0.0.1:8080".to_owned();
            defaults.observability.log_format = "pretty".to_owned();
        }
        let mut figment = Figment::from(Serialized::defaults(defaults));

        let yaml_path: Option<PathBuf> = config_path
            .map(Path::to_path_buf)
            .or_else(|| non_empty_env("IDWICK_CONFIG").map(PathBuf::from));

        if let Some(path) = yaml_path {
            let yaml_value = load_yaml_value(&path)?;
            figment = figment.merge(Serialized::defaults(yaml_value));
        }

        figment = figment.merge(Env::prefixed("IDWICK_").split("__"));

        // Standard flat environment variable overrides for containers and PaaS deployments.
        if let Some(database_url) = non_empty_env("DATABASE_URL") {
            figment = figment.merge(("database.url", database_url));
        }
        if let Some(valkey_url) = non_empty_env("VALKEY_URL") {
            figment = figment.merge(("valkey.url", valkey_url));
        }
        if let Some(master_key) = non_empty_env("MASTER_ENCRYPTION_KEY") {
            figment = figment.merge(("crypto.master_encryption_key", master_key));
        }
        if let Some(serve_ui) = non_empty_env("SERVE_UI") {
            let parsed = parse_bool_env("SERVE_UI", &serve_ui)?;
            figment = figment.merge(("server.serve_ui", parsed));
        }
        if let Some(enable_docs) = non_empty_env("ENABLE_DOCS") {
            let parsed = parse_bool_env("ENABLE_DOCS", &enable_docs)?;
            figment = figment.merge(("server.enable_docs", parsed));
        }
        if let Some(ui_dir) = non_empty_env("UI_DIR") {
            figment = figment.merge(("server.ui_dir", ui_dir));
        }
        if let Some(impersonation_mode) = non_empty_env("IMPERSONATION_MODE") {
            figment = figment.merge(("impersonation.mode", impersonation_mode));
        }
        if let Some(allow_admin) = non_empty_env("IMPERSONATION_ALLOW_ADMIN_TARGET") {
            let parsed = parse_bool_env("IMPERSONATION_ALLOW_ADMIN_TARGET", &allow_admin)?;
            figment = figment.merge(("impersonation.allow_admin_target", parsed));
        }
        if let Some(brand_name) = non_empty_env("BRAND_NAME") {
            figment = figment.merge(("branding.name", brand_name));
        }
        if let Some(brand_logo_url) = non_empty_env("BRAND_LOGO_URL") {
            figment = figment.merge(("branding.logo_url", brand_logo_url));
        }
        if let Some(brand_primary_color) = non_empty_env("BRAND_PRIMARY_COLOR") {
            figment = figment.merge(("branding.primary_color", brand_primary_color));
        }
        if let Some(brand_default_theme) = non_empty_env("BRAND_DEFAULT_THEME") {
            figment = figment.merge(("branding.default_theme", brand_default_theme));
        }
        if let Some(brand_languages) = non_empty_env("BRAND_LANGUAGES") {
            let parsed: Vec<LanguageOption> = brand_languages
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(|item| match item.split_once(':') {
                    Some((code, label)) => LanguageOption {
                        code: code.trim().to_owned(),
                        label: label.trim().to_owned(),
                    },
                    None => LanguageOption {
                        code: item.to_owned(),
                        label: item.to_owned(),
                    },
                })
                .collect();
            figment = figment.merge(("branding.languages", parsed));
        }
        if let Some(port) = non_empty_env("PORT") {
            let parsed = port
                .parse::<u16>()
                .with_context(|| format!("invalid PORT value: '{port}'"))?;
            figment = figment.merge(("server.port", parsed));
        }
        if let Some(log_level) = non_empty_env("LOG_LEVEL") {
            figment = figment.merge(("observability.log_level", log_level));
        }
        if let Some(metrics_enabled) = non_empty_env("METRICS_ENABLED") {
            let parsed = parse_bool_env("METRICS_ENABLED", &metrics_enabled)?;
            figment = figment.merge(("observability.metrics.enabled", parsed));
        }
        if let Some(metrics_host) = non_empty_env("METRICS_HOST") {
            figment = figment.merge(("observability.metrics.host", metrics_host));
        }
        if let Some(metrics_port) = non_empty_env("METRICS_PORT") {
            let parsed = metrics_port
                .parse::<u16>()
                .with_context(|| format!("invalid METRICS_PORT value: '{metrics_port}'"))?;
            figment = figment.merge(("observability.metrics.port", parsed));
        }
        if let Some(sentry_dsn) = non_empty_env("SENTRY_DSN") {
            figment = figment.merge(("observability.sentry_dsn", sentry_dsn));
        }
        if let Some(sentry_environment) = non_empty_env("SENTRY_ENVIRONMENT") {
            figment = figment.merge(("observability.sentry_environment", sentry_environment));
        }
        if let Some(sentry_sample_rate) = non_empty_env("SENTRY_TRACES_SAMPLE_RATE") {
            let parsed = sentry_sample_rate.parse::<f32>().with_context(|| {
                format!("invalid SENTRY_TRACES_SAMPLE_RATE value: '{sentry_sample_rate}'")
            })?;
            figment = figment.merge(("observability.sentry_traces_sample_rate", parsed));
        }
        if let Some(otlp_endpoint) = non_empty_env("OTEL_EXPORTER_OTLP_ENDPOINT") {
            figment = figment.merge(("observability.otlp_endpoint", otlp_endpoint));
        }
        if let Some(otel_service_name) = non_empty_env("OTEL_SERVICE_NAME") {
            figment = figment.merge(("observability.otel_service_name", otel_service_name));
        }
        if let Some(otel_sampler_arg) = non_empty_env("OTEL_TRACES_SAMPLER_ARG") {
            let parsed = otel_sampler_arg.parse::<f64>().with_context(|| {
                format!("invalid OTEL_TRACES_SAMPLER_ARG value: '{otel_sampler_arg}'")
            })?;
            figment = figment.merge(("observability.otel_traces_sampler_arg", parsed));
        }
        if let Some(audit_retention_days) = non_empty_env("AUDIT_RETENTION_DAYS") {
            let parsed = audit_retention_days.parse::<u32>().with_context(|| {
                format!("invalid AUDIT_RETENTION_DAYS value: '{audit_retention_days}'")
            })?;
            figment = figment.merge(("retention.audit_retention_days", parsed));
        }
        if let Some(allow_priv) = non_empty_env("OUTBOUND_ALLOW_PRIVATE_IPS") {
            let parsed = parse_bool_env("OUTBOUND_ALLOW_PRIVATE_IPS", &allow_priv)?;
            figment = figment.merge(("outbound.allow_private_ips", parsed));
        }
        if let Some(audit_export_enabled) = non_empty_env("AUDIT_EXPORT_ENABLED") {
            let parsed = parse_bool_env("AUDIT_EXPORT_ENABLED", &audit_export_enabled)?;
            figment = figment.merge(("audit_export.enabled", parsed));
        }
        if let Some(sink) = non_empty_env("AUDIT_EXPORT_SINK") {
            figment = figment.merge(("audit_export.sink", sink));
        }
        if let Some(url) = non_empty_env("AUDIT_EXPORT_WEBHOOK_URL") {
            figment = figment.merge(("audit_export.webhook.url", url));
        }
        if let Some(secret) = non_empty_env("AUDIT_EXPORT_WEBHOOK_SECRET") {
            figment = figment.merge(("audit_export.webhook.signing_secret", secret));
        }
        if let Some(transport) = non_empty_env("AUDIT_EXPORT_SYSLOG_TRANSPORT") {
            figment = figment.merge(("audit_export.syslog.transport", transport));
        }
        if let Some(host) = non_empty_env("AUDIT_EXPORT_SYSLOG_HOST") {
            figment = figment.merge(("audit_export.syslog.host", host));
        }
        if let Some(port) = non_empty_env("AUDIT_EXPORT_SYSLOG_PORT") {
            let parsed = port
                .parse::<u16>()
                .with_context(|| format!("invalid AUDIT_EXPORT_SYSLOG_PORT value: '{port}'"))?;
            figment = figment.merge(("audit_export.syslog.port", parsed));
        }
        if let Some(app_name) = non_empty_env("AUDIT_EXPORT_SYSLOG_APP_NAME") {
            figment = figment.merge(("audit_export.syslog.app_name", app_name));
        }
        if let Some(issuer) = non_empty_env("OIDC_ISSUER") {
            figment = figment.merge(("oidc.issuer", issuer));
        }
        if let Some(trusted_proxies) = non_empty_env("TRUSTED_PROXIES") {
            let cidrs: Vec<String> = trusted_proxies
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            figment = figment.merge(("proxy.trusted_proxies", cidrs));
        }
        if let Some(client_ip_header) = non_empty_env("CLIENT_IP_HEADER") {
            figment = figment.merge(("proxy.client_ip_header", client_ip_header));
        }
        if let Some(allowed_origins) = non_empty_env("FORWARD_AUTH_ALLOWED_ORIGINS") {
            let origins: Vec<String> = allowed_origins
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            figment = figment.merge(("proxy.forward_auth_allowed_origins", origins));
        }
        if let Some(internal_api_key) = non_empty_env("INTERNAL_API_KEY") {
            figment = figment.merge(("internal.api_key", internal_api_key));
        }
        if let Some(google_enabled) = non_empty_env("GOOGLE_ENABLED") {
            let parsed = parse_bool_env("GOOGLE_ENABLED", &google_enabled)?;
            figment = figment.merge(("providers.google.enabled", parsed));
        }
        if let Some(google_client_id) = non_empty_env("GOOGLE_CLIENT_ID") {
            figment = figment.merge(("providers.google.client_id", google_client_id));
        }
        if let Some(google_client_secret) = non_empty_env("GOOGLE_CLIENT_SECRET") {
            figment = figment.merge(("providers.google.client_secret", google_client_secret));
        }
        if let Some(google_discovery_url) = non_empty_env("GOOGLE_DISCOVERY_URL") {
            figment = figment.merge(("providers.google.discovery_url", google_discovery_url));
        }
        if let Some(google_hosted_domain) = non_empty_env("GOOGLE_HOSTED_DOMAIN") {
            figment = figment.merge(("providers.google.hosted_domain", google_hosted_domain));
        }
        if let Some(github_enabled) = non_empty_env("GITHUB_ENABLED") {
            let parsed = parse_bool_env("GITHUB_ENABLED", &github_enabled)?;
            figment = figment.merge(("providers.github.enabled", parsed));
        }
        if let Some(github_client_id) = non_empty_env("GITHUB_CLIENT_ID") {
            figment = figment.merge(("providers.github.client_id", github_client_id));
        }
        if let Some(github_client_secret) = non_empty_env("GITHUB_CLIENT_SECRET") {
            figment = figment.merge(("providers.github.client_secret", github_client_secret));
        }
        if let Some(github_authorize_url) = non_empty_env("GITHUB_AUTHORIZE_URL") {
            figment = figment.merge(("providers.github.authorize_url", github_authorize_url));
        }
        if let Some(github_token_url) = non_empty_env("GITHUB_TOKEN_URL") {
            figment = figment.merge(("providers.github.token_url", github_token_url));
        }
        if let Some(github_api_base_url) = non_empty_env("GITHUB_API_BASE_URL") {
            figment = figment.merge(("providers.github.api_base_url", github_api_base_url));
        }
        if let Some(discord_enabled) = non_empty_env("DISCORD_ENABLED") {
            let parsed = parse_bool_env("DISCORD_ENABLED", &discord_enabled)?;
            figment = figment.merge(("providers.discord.enabled", parsed));
        }
        if let Some(discord_client_id) = non_empty_env("DISCORD_CLIENT_ID") {
            figment = figment.merge(("providers.discord.client_id", discord_client_id));
        }
        if let Some(discord_client_secret) = non_empty_env("DISCORD_CLIENT_SECRET") {
            figment = figment.merge(("providers.discord.client_secret", discord_client_secret));
        }
        if let Some(discord_authorize_url) = non_empty_env("DISCORD_AUTHORIZE_URL") {
            figment = figment.merge(("providers.discord.authorize_url", discord_authorize_url));
        }
        if let Some(discord_token_url) = non_empty_env("DISCORD_TOKEN_URL") {
            figment = figment.merge(("providers.discord.token_url", discord_token_url));
        }
        if let Some(discord_api_base_url) = non_empty_env("DISCORD_API_BASE_URL") {
            figment = figment.merge(("providers.discord.api_base_url", discord_api_base_url));
        }
        if let Some(apple_enabled) = non_empty_env("APPLE_ENABLED") {
            let parsed = parse_bool_env("APPLE_ENABLED", &apple_enabled)?;
            figment = figment.merge(("providers.apple.enabled", parsed));
        }
        if let Some(apple_client_id) = non_empty_env("APPLE_CLIENT_ID") {
            figment = figment.merge(("providers.apple.client_id", apple_client_id));
        }
        if let Some(apple_team_id) = non_empty_env("APPLE_TEAM_ID") {
            figment = figment.merge(("providers.apple.team_id", apple_team_id));
        }
        if let Some(apple_key_id) = non_empty_env("APPLE_KEY_ID") {
            figment = figment.merge(("providers.apple.key_id", apple_key_id));
        }
        if let Some(apple_private_key_pem) = non_empty_env("APPLE_PRIVATE_KEY_PEM") {
            figment = figment.merge(("providers.apple.private_key_pem", apple_private_key_pem));
        }
        if let Some(apple_discovery_url) = non_empty_env("APPLE_DISCOVERY_URL") {
            figment = figment.merge(("providers.apple.discovery_url", apple_discovery_url));
        }
        if let Some(apple_token_audience) = non_empty_env("APPLE_TOKEN_AUDIENCE") {
            figment = figment.merge(("providers.apple.token_audience", apple_token_audience));
        }
        if let Some(apple_ttl) = non_empty_env("APPLE_CLIENT_SECRET_TTL_SECS") {
            let parsed = apple_ttl.parse::<u64>().with_context(|| {
                format!("invalid APPLE_CLIENT_SECRET_TTL_SECS value: '{apple_ttl}'")
            })?;
            figment = figment.merge(("providers.apple.client_secret_ttl_secs", parsed));
        }
        if let Some(tg_enabled) = non_empty_env("TELEGRAM_ENABLED") {
            let parsed = parse_bool_env("TELEGRAM_ENABLED", &tg_enabled)?;
            figment = figment.merge(("providers.telegram.enabled", parsed));
        }
        if let Some(tg_max_age) = non_empty_env("TELEGRAM_AUTH_DATE_MAX_AGE_SECS") {
            let parsed = tg_max_age.parse::<u64>().with_context(|| {
                format!("invalid TELEGRAM_AUTH_DATE_MAX_AGE_SECS value: '{tg_max_age}'")
            })?;
            figment = figment.merge(("providers.telegram.auth_date_max_age_secs", parsed));
        }
        if let Some(tg_widget_bot) = non_empty_env("TELEGRAM_DEFAULT_WIDGET_BOT_ID") {
            figment = figment.merge(("providers.telegram.default_widget_bot_id", tg_widget_bot));
        }
        if let Some(tg_otp_enabled) = non_empty_env("TELEGRAM_OTP_ENABLED") {
            let parsed = parse_bool_env("TELEGRAM_OTP_ENABLED", &tg_otp_enabled)?;
            figment = figment.merge(("providers.telegram.otp_enabled", parsed));
        }
        if let Some(tg_otp_ttl) = non_empty_env("TELEGRAM_OTP_TTL_SECS") {
            let parsed = tg_otp_ttl
                .parse::<u64>()
                .with_context(|| format!("invalid TELEGRAM_OTP_TTL_SECS value: '{tg_otp_ttl}'"))?;
            figment = figment.merge(("providers.telegram.otp_ttl_secs", parsed));
        }
        if let Some(tg_api_base) = non_empty_env("TELEGRAM_API_BASE_URL") {
            figment = figment.merge(("providers.telegram.api_base_url", tg_api_base));
        }
        if let Some(tg_oidc_id) = non_empty_env("TELEGRAM_OIDC_CLIENT_ID") {
            figment = figment.merge(("providers.telegram.oidc.client_id", tg_oidc_id));
        }
        if let Some(tg_oidc_secret) = non_empty_env("TELEGRAM_OIDC_CLIENT_SECRET") {
            figment = figment.merge(("providers.telegram.oidc.client_secret", tg_oidc_secret));
        }
        if let Some(tg_oidc_discovery) = non_empty_env("TELEGRAM_OIDC_DISCOVERY_URL") {
            figment = figment.merge(("providers.telegram.oidc.discovery_url", tg_oidc_discovery));
        }
        if let Some(wa_enabled) = non_empty_env("WEBAUTHN_ENABLED") {
            let parsed = parse_bool_env("WEBAUTHN_ENABLED", &wa_enabled)?;
            figment = figment.merge(("webauthn.enabled", parsed));
        }
        if let Some(wa_rp_id) = non_empty_env("WEBAUTHN_RP_ID") {
            figment = figment.merge(("webauthn.rp_id", wa_rp_id));
        }
        if let Some(wa_rp_origin) = non_empty_env("WEBAUTHN_RP_ORIGIN") {
            figment = figment.merge(("webauthn.rp_origin", wa_rp_origin));
        }
        if let Some(wa_rp_name) = non_empty_env("WEBAUTHN_RP_NAME") {
            figment = figment.merge(("webauthn.rp_name", wa_rp_name));
        }
        if let Some(wa_ttl) = non_empty_env("WEBAUTHN_CHALLENGE_TTL_SECS") {
            let parsed = wa_ttl.parse::<u64>().with_context(|| {
                format!("invalid WEBAUTHN_CHALLENGE_TTL_SECS value: '{wa_ttl}'")
            })?;
            figment = figment.merge(("webauthn.challenge_ttl_secs", parsed));
        }
        if let Some(email_provider) = non_empty_env("EMAIL_PROVIDER") {
            figment = figment.merge(("email.provider", email_provider.to_ascii_lowercase()));
        }
        if let Some(email_from) = non_empty_env("EMAIL_FROM_ADDRESS") {
            figment = figment.merge(("email.from_address", email_from));
        }
        if let Some(email_from_name) = non_empty_env("EMAIL_FROM_NAME") {
            figment = figment.merge(("email.from_name", email_from_name));
        }
        if let Some(v) = non_empty_env("EMAIL_MAGIC_LINK_ENABLED") {
            let parsed = parse_bool_env("EMAIL_MAGIC_LINK_ENABLED", &v)?;
            figment = figment.merge(("email.magic_link_enabled", parsed));
        }
        if let Some(v) = non_empty_env("EMAIL_MAGIC_LINK_TTL_SECS") {
            let parsed = v
                .parse::<u64>()
                .with_context(|| format!("invalid EMAIL_MAGIC_LINK_TTL_SECS value: '{v}'"))?;
            figment = figment.merge(("email.magic_link_ttl_secs", parsed));
        }
        if let Some(v) = non_empty_env("EMAIL_OTP_ENABLED") {
            let parsed = parse_bool_env("EMAIL_OTP_ENABLED", &v)?;
            figment = figment.merge(("email.otp_enabled", parsed));
        }
        if let Some(v) = non_empty_env("EMAIL_OTP_TTL_SECS") {
            let parsed = v
                .parse::<u64>()
                .with_context(|| format!("invalid EMAIL_OTP_TTL_SECS value: '{v}'"))?;
            figment = figment.merge(("email.otp_ttl_secs", parsed));
        }
        if let Some(v) = non_empty_env("EMAIL_OTP_MAX_ATTEMPTS") {
            let parsed = v
                .parse::<u64>()
                .with_context(|| format!("invalid EMAIL_OTP_MAX_ATTEMPTS value: '{v}'"))?;
            figment = figment.merge(("email.otp_max_attempts", parsed));
        }
        if let Some(v) = non_empty_env("EMAIL_VERIFICATION_TTL_SECS") {
            let parsed = v
                .parse::<u64>()
                .with_context(|| format!("invalid EMAIL_VERIFICATION_TTL_SECS value: '{v}'"))?;
            figment = figment.merge(("email.verification_ttl_secs", parsed));
        }
        if let Some(v) = non_empty_env("EMAIL_RATE_LIMIT_MAX_REQUESTS") {
            let parsed = v
                .parse::<u64>()
                .with_context(|| format!("invalid EMAIL_RATE_LIMIT_MAX_REQUESTS value: '{v}'"))?;
            figment = figment.merge(("email.rate_limit_max_requests", parsed));
        }
        if let Some(v) = non_empty_env("EMAIL_RATE_LIMIT_WINDOW_SECS") {
            let parsed = v
                .parse::<u64>()
                .with_context(|| format!("invalid EMAIL_RATE_LIMIT_WINDOW_SECS value: '{v}'"))?;
            figment = figment.merge(("email.rate_limit_window_secs", parsed));
        }
        if let Some(smtp_host) = non_empty_env("SMTP_HOST") {
            figment = figment.merge(("email.smtp.host", smtp_host));
        }
        if let Some(smtp_port) = non_empty_env("SMTP_PORT") {
            let parsed = smtp_port
                .parse::<u16>()
                .with_context(|| format!("invalid SMTP_PORT value: '{smtp_port}'"))?;
            figment = figment.merge(("email.smtp.port", parsed));
        }
        if let Some(smtp_user) = non_empty_env("SMTP_USERNAME") {
            figment = figment.merge(("email.smtp.username", smtp_user));
        }
        if let Some(smtp_pass) = non_empty_env("SMTP_PASSWORD") {
            figment = figment.merge(("email.smtp.password", smtp_pass));
        }
        if let Some(smtp_tls) = non_empty_env("SMTP_TLS_MODE") {
            figment = figment.merge(("email.smtp.tls_mode", smtp_tls.to_ascii_lowercase()));
        }
        if let Some(smtp_timeout) = non_empty_env("SMTP_TIMEOUT_SECS") {
            let parsed = smtp_timeout
                .parse::<u64>()
                .with_context(|| format!("invalid SMTP_TIMEOUT_SECS value: '{smtp_timeout}'"))?;
            figment = figment.merge(("email.smtp.timeout_secs", parsed));
        }
        if let Some(v) = non_empty_env("PASSWORD_ENABLED") {
            let parsed = parse_bool_env("PASSWORD_ENABLED", &v)?;
            figment = figment.merge(("password.enabled", parsed));
        }
        if let Some(v) = non_empty_env("PASSWORD_REGISTRATION_ENABLED") {
            let parsed = parse_bool_env("PASSWORD_REGISTRATION_ENABLED", &v)?;
            figment = figment.merge(("password.registration_enabled", parsed));
        }
        if let Some(v) = non_empty_env("PASSWORD_REQUIRE_EMAIL_VERIFICATION") {
            let parsed = parse_bool_env("PASSWORD_REQUIRE_EMAIL_VERIFICATION", &v)?;
            figment = figment.merge(("password.require_email_verification", parsed));
        }
        if let Some(v) = non_empty_env("PASSWORD_HIBP_ENABLED") {
            let parsed = parse_bool_env("PASSWORD_HIBP_ENABLED", &v)?;
            figment = figment.merge(("password.hibp.enabled", parsed));
        }
        if let Some(v) = non_empty_env("PASSWORD_HIBP_FAIL_OPEN") {
            let parsed = parse_bool_env("PASSWORD_HIBP_FAIL_OPEN", &v)?;
            figment = figment.merge(("password.hibp.fail_open", parsed));
        }
        if let Some(v) = non_empty_env("ANTI_ABUSE_PROVIDER") {
            figment = figment.merge(("anti_abuse.provider", v.to_ascii_lowercase()));
        }
        if let Some(v) = non_empty_env("ANTI_ABUSE_SITE_KEY") {
            figment = figment.merge(("anti_abuse.site_key", v));
        }
        if let Some(v) = non_empty_env("ANTI_ABUSE_SECRET_KEY") {
            figment = figment.merge(("anti_abuse.secret_key", v));
        }
        if let Some(v) = non_empty_env("ANTI_ABUSE_POW_DIFFICULTY_BITS") {
            let parsed = v
                .parse::<u8>()
                .with_context(|| format!("invalid ANTI_ABUSE_POW_DIFFICULTY_BITS value: '{v}'"))?;
            figment = figment.merge(("anti_abuse.pow_difficulty_bits", parsed));
        }
        if let Some(v) = non_empty_env("ANTI_ABUSE_DISPOSABLE_EMAIL_BLOCKING") {
            let parsed = parse_bool_env("ANTI_ABUSE_DISPOSABLE_EMAIL_BLOCKING", &v)?;
            figment = figment.merge(("anti_abuse.disposable_email_blocking", parsed));
        }
        if let Some(v) = non_empty_env("ANTI_ABUSE_DISPOSABLE_EMAIL_DOMAINS") {
            let list: Vec<String> = v
                .split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            figment = figment.merge(("anti_abuse.disposable_email_domains", list));
        }

        let mut config: Self = figment
            .extract()
            .context("failed to load idwick configuration")?;
        config.dev_mode = dev_defaults;

        // Single-bot env shortcut: TELEGRAM_BOT_ID + TELEGRAM_BOT_USERNAME + TELEGRAM_BOT_TOKEN.
        let env_bot_id = non_empty_env("TELEGRAM_BOT_ID");
        let env_bot_username = non_empty_env("TELEGRAM_BOT_USERNAME");
        let env_bot_token = non_empty_env("TELEGRAM_BOT_TOKEN");
        if env_bot_id.is_some() || env_bot_username.is_some() || env_bot_token.is_some() {
            let (Some(bot_id), Some(bot_username), Some(bot_token)) =
                (env_bot_id, env_bot_username, env_bot_token)
            else {
                anyhow::bail!(
                    "TELEGRAM_BOT_ID, TELEGRAM_BOT_USERNAME, and TELEGRAM_BOT_TOKEN must all be set together"
                );
            };
            config
                .providers
                .telegram
                .bots
                .retain(|b| b.bot_id != bot_id);
            config
                .providers
                .telegram
                .bots
                .push(DeclarativeTelegramBotConfig {
                    bot_id,
                    bot_username,
                    bot_token: SecretString::from(bot_token),
                    enabled: true,
                });
        }

        config.validate_with_options(require_database, require_valkey, require_crypto)?;
        Ok(config)
    }

    /// Validates configuration invariants (fail-fast on missing/invalid `MASTER_ENCRYPTION_KEY`, etc.).
    pub fn validate(&self) -> anyhow::Result<()> {
        self.validate_with_options(true, true, true)
    }

    fn validate_with_options(
        &self,
        require_database: bool,
        require_valkey: bool,
        require_crypto: bool,
    ) -> anyhow::Result<()> {
        if require_database && self.database.url.expose_secret().trim().is_empty() {
            anyhow::bail!("database.url (or DATABASE_URL) must be configured");
        }
        if self.database.max_connections == 0 {
            anyhow::bail!("database.max_connections must be greater than zero");
        }
        if self.database.connect_timeout_secs == 0 {
            anyhow::bail!("database.connect_timeout_secs must be greater than zero");
        }
        if require_valkey && self.valkey.url.expose_secret().trim().is_empty() {
            anyhow::bail!("valkey.url (or VALKEY_URL) must be configured");
        }
        if self.valkey.command_timeout_secs == 0 {
            anyhow::bail!("valkey.command_timeout_secs must be greater than zero");
        }
        // Fail fast if MASTER_ENCRYPTION_KEY or rotation policy is missing/invalid.
        if require_crypto
            || !self
                .crypto
                .master_encryption_key
                .expose_secret()
                .trim()
                .is_empty()
        {
            self.build_key_cipher()
                .context("invalid crypto configuration (check MASTER_ENCRYPTION_KEY)")?;
        }
        self.key_rotation_policy()
            .context("invalid key rotation policy configuration")?;
        self.runtime_config()
            .context("invalid OIDC / proxy / rate-limit runtime configuration")?;
        if self.retention.audit_retention_days == 0 || self.retention.audit_retention_days > 365_000
        {
            anyhow::bail!("retention.audit_retention_days must be between 1 and 365000");
        }
        if self.retention.cleanup_interval_secs == 0 {
            anyhow::bail!("retention.cleanup_interval_secs must be greater than zero");
        }
        if self.observability.metrics.enabled {
            if self.observability.metrics.host.trim().is_empty() {
                anyhow::bail!("observability.metrics.host (or METRICS_HOST) must not be empty");
            }
            if self.observability.metrics.port == 0 {
                anyhow::bail!("observability.metrics.port (or METRICS_PORT) must be > 0");
            }
        }
        if !(0.0..=1.0).contains(&self.observability.sentry_traces_sample_rate)
            || self.observability.sentry_traces_sample_rate.is_nan()
        {
            anyhow::bail!(
                "observability.sentry_traces_sample_rate (or SENTRY_TRACES_SAMPLE_RATE) must be between 0.0 and 1.0"
            );
        }
        if !(0.0..=1.0).contains(&self.observability.otel_traces_sampler_arg)
            || self.observability.otel_traces_sampler_arg.is_nan()
        {
            anyhow::bail!(
                "observability.otel_traces_sampler_arg (or OTEL_TRACES_SAMPLER_ARG) must be between 0.0 and 1.0"
            );
        }
        if let Some(endpoint) = self
            .observability
            .otlp_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|ep| !ep.is_empty())
        {
            let parsed = url::Url::parse(endpoint).with_context(|| {
                format!(
                    "observability.otlp_endpoint (or OTEL_EXPORTER_OTLP_ENDPOINT) is not a valid URL: '{endpoint}'"
                )
            })?;
            if !matches!(parsed.scheme(), "http" | "https") {
                anyhow::bail!(
                    "observability.otlp_endpoint (or OTEL_EXPORTER_OTLP_ENDPOINT) must use http:// or https://"
                );
            }
        }
        if self.providers.google.enabled {
            #[cfg(not(feature = "provider-google"))]
            {
                anyhow::bail!(
                    "providers.google.enabled is true, but idwick was compiled without the 'provider-google' feature"
                );
            }
            #[cfg(feature = "provider-google")]
            {
                if self.providers.google.client_id.trim().is_empty() {
                    anyhow::bail!(
                        "providers.google.client_id (or GOOGLE_CLIENT_ID) must be configured when Google provider is enabled"
                    );
                }
                if self
                    .providers
                    .google
                    .client_secret
                    .expose_secret()
                    .trim()
                    .is_empty()
                {
                    anyhow::bail!(
                        "providers.google.client_secret (or GOOGLE_CLIENT_SECRET) must be configured when Google provider is enabled"
                    );
                }
                let parsed_discovery = url::Url::parse(&self.providers.google.discovery_url)
                    .context("invalid providers.google.discovery_url")?;
                let is_loopback_http = parsed_discovery.scheme() == "http"
                    && matches!(
                        parsed_discovery.host_str(),
                        Some("localhost" | "127.0.0.1" | "[::1]" | "::1")
                    );
                if parsed_discovery.scheme() != "https" && !is_loopback_http {
                    anyhow::bail!(
                        "providers.google.discovery_url must use https:// (http:// is only permitted for loopback)"
                    );
                }
            }
        }
        let mut seen_clients = HashSet::with_capacity(self.oauth_clients.len());
        for client in &self.oauth_clients {
            let domain_client = client.to_domain(OffsetDateTime::UNIX_EPOCH)?;
            if !seen_clients.insert(domain_client.client_id.as_str().to_owned()) {
                anyhow::bail!(
                    "duplicate client_id '{}' in oauth_clients configuration",
                    domain_client.client_id
                );
            }
        }
        Ok(())
    }

    /// Builds the versioned `AesGcmCipher` from `MASTER_ENCRYPTION_KEY` and any configured previous KEKs.
    pub fn build_key_cipher(&self) -> anyhow::Result<AesGcmCipher> {
        if self
            .crypto
            .previous_encryption_keys
            .contains_key(&self.crypto.kek_version)
        {
            anyhow::bail!(
                "crypto.previous_encryption_keys must not contain active kek_version {}",
                self.crypto.kek_version
            );
        }
        let mut keys = self.crypto.previous_encryption_keys.clone();
        keys.insert(
            self.crypto.kek_version,
            self.crypto.master_encryption_key.clone(),
        );
        AesGcmCipher::from_versioned_keys(self.crypto.kek_version, &keys)
            .map_err(|err| anyhow::anyhow!("{err}"))
    }

    /// Builds the `KeyRotationPolicy` from configured token TTL, buffer, and JWKS cache TTL.
    pub fn key_rotation_policy(&self) -> anyhow::Result<KeyRotationPolicy> {
        KeyRotationPolicy::from_secs(
            SigningAlgorithm::EdDsa,
            self.crypto.max_token_ttl_secs,
            self.crypto.key_rotation_buffer_secs,
            self.crypto.jwks_cache_ttl_secs,
        )
        .map_err(|err| anyhow::anyhow!("{err}"))
    }

    /// Builds the hot-reloadable `RuntimeConfig` (validating OIDC issuer, TTLs, CIDRs, and rate limits).
    pub fn runtime_config(&self) -> anyhow::Result<RuntimeConfig> {
        let access_ttl = i64::try_from(self.oidc.access_token_ttl_secs)
            .context("oidc.access_token_ttl_secs out of range")?;
        let id_ttl = i64::try_from(self.oidc.id_token_ttl_secs)
            .context("oidc.id_token_ttl_secs out of range")?;
        let refresh_ttl = i64::try_from(self.oidc.refresh_token_ttl_secs)
            .context("oidc.refresh_token_ttl_secs out of range")?;
        let code_ttl = i64::try_from(self.oidc.auth_code_ttl_secs)
            .context("oidc.auth_code_ttl_secs out of range")?;
        let device_code_ttl = i64::try_from(self.oidc.device_code_ttl_secs)
            .context("oidc.device_code_ttl_secs out of range")?;
        let device_poll_interval = i64::try_from(self.oidc.device_poll_interval_secs)
            .context("oidc.device_poll_interval_secs out of range")?;

        let oidc = OidcConfig::new(
            &self.oidc.issuer,
            time::Duration::seconds(access_ttl),
            time::Duration::seconds(id_ttl),
            time::Duration::seconds(refresh_ttl),
            time::Duration::seconds(code_ttl),
        )
        .and_then(|cfg| {
            cfg.with_device_config(
                time::Duration::seconds(device_code_ttl),
                time::Duration::seconds(device_poll_interval),
                self.oidc.device_verification_url.clone(),
            )
        })
        .map_err(|err| anyhow::anyhow!("{err}"))?;

        let cookie_name = self.oidc.session_cookie_name.trim();
        if cookie_name.is_empty()
            || !cookie_name.bytes().all(|b| {
                b.is_ascii_graphic()
                    && !matches!(
                        b,
                        b'(' | b')'
                            | b'<'
                            | b'>'
                            | b'@'
                            | b','
                            | b';'
                            | b':'
                            | b'\\'
                            | b'"'
                            | b'/'
                            | b'['
                            | b']'
                            | b'?'
                            | b'='
                            | b'{'
                            | b'}'
                    )
            })
        {
            anyhow::bail!("oidc.session_cookie_name must be a valid RFC 6265 cookie token name");
        }

        let validated_login_url = match self.oidc.login_url.as_deref() {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control()) {
                    anyhow::bail!("oidc.login_url must not be empty or contain control characters");
                }
                if trimmed.starts_with('/') {
                    if trimmed.starts_with("//")
                        || trimmed.contains('\\')
                        || trimmed.contains('#')
                        || trimmed.bytes().any(|b| b.is_ascii_whitespace())
                        || axum::http::HeaderValue::from_str(trimmed).is_err()
                    {
                        anyhow::bail!(
                            "relative oidc.login_url must be a valid HTTP header value without '//', '\\', '#', or whitespace"
                        );
                    }
                } else {
                    validate_redirect_uri_syntax(trimmed)
                        .map_err(|err| anyhow::anyhow!("invalid oidc.login_url: {err}"))?;
                }
                Some(trimmed.to_owned())
            }
            None => None,
        };

        if self.oidc.access_token_ttl_secs > self.crypto.max_token_ttl_secs
            || self.oidc.id_token_ttl_secs > self.crypto.max_token_ttl_secs
        {
            anyhow::bail!(
                "oidc access_token_ttl_secs and id_token_ttl_secs must not exceed crypto.max_token_ttl_secs ({})",
                self.crypto.max_token_ttl_secs
            );
        }

        let client_ip_header = self.proxy.client_ip_header.trim();
        if client_ip_header.is_empty()
            || axum::http::header::HeaderName::from_bytes(client_ip_header.as_bytes()).is_err()
        {
            anyhow::bail!("proxy.client_ip_header must be a valid HTTP header name");
        }

        let mut trusted_proxies = Vec::with_capacity(self.proxy.trusted_proxies.len());
        for raw_cidr in &self.proxy.trusted_proxies {
            let trimmed = raw_cidr.trim();
            let parsed = trimmed.parse::<IpNet>().with_context(|| {
                format!("invalid CIDR '{trimmed}' in proxy.trusted_proxies / TRUSTED_PROXIES")
            })?;
            trusted_proxies.push(parsed);
        }

        if self.rate_limit.token_max_requests == 0 || self.rate_limit.token_window_secs == 0 {
            anyhow::bail!("rate_limit token_max_requests and token_window_secs must be > 0");
        }
        if self.rate_limit.auth_max_requests == 0 || self.rate_limit.auth_window_secs == 0 {
            anyhow::bail!("rate_limit auth_max_requests and auth_window_secs must be > 0");
        }

        const MAX_SESSION_TTL_SECS: u64 = 365 * 24 * 60 * 60;
        if self.oidc.session_ttl_secs == 0 || self.oidc.session_ttl_secs > MAX_SESSION_TTL_SECS {
            anyhow::bail!(
                "oidc.session_ttl_secs must be between 1 and {MAX_SESSION_TTL_SECS} seconds"
            );
        }
        let session_ttl = i64::try_from(self.oidc.session_ttl_secs)
            .context("oidc.session_ttl_secs out of range")?;

        let csrf_cookie_name = self.oidc.csrf_cookie_name.trim();
        if csrf_cookie_name.is_empty()
            || !csrf_cookie_name.bytes().all(|b| {
                b.is_ascii_graphic()
                    && !matches!(
                        b,
                        b'(' | b')'
                            | b'<'
                            | b'>'
                            | b'@'
                            | b','
                            | b';'
                            | b':'
                            | b'\\'
                            | b'"'
                            | b'/'
                            | b'['
                            | b']'
                            | b'?'
                            | b'='
                            | b'{'
                            | b'}'
                    )
            })
        {
            anyhow::bail!("oidc.csrf_cookie_name must be a valid RFC 6265 cookie token name");
        }

        if cookie_name == csrf_cookie_name
            || cookie_name == crate::http::session::AUTH_TX_COOKIE_NAME
            || csrf_cookie_name == crate::http::session::AUTH_TX_COOKIE_NAME
        {
            anyhow::bail!(
                "oidc.session_cookie_name, oidc.csrf_cookie_name, and internal '{}' cookie must have distinct names",
                crate::http::session::AUTH_TX_COOKIE_NAME
            );
        }

        let mut forward_auth_allowed_origins =
            Vec::with_capacity(self.proxy.forward_auth_allowed_origins.len());
        for raw_origin in &self.proxy.forward_auth_allowed_origins {
            let trimmed = raw_origin.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parsed = url::Url::parse(trimmed).with_context(|| {
                format!(
                    "invalid origin '{trimmed}' in proxy.forward_auth_allowed_origins / FORWARD_AUTH_ALLOWED_ORIGINS"
                )
            })?;
            if !matches!(parsed.scheme(), "https" | "http")
                || parsed.host_str().is_none()
                || !parsed.username().is_empty()
                || parsed.password().is_some()
                || parsed.query().is_some()
                || parsed.fragment().is_some()
                || (parsed.path() != "/" && !parsed.path().is_empty())
            {
                anyhow::bail!(
                    "forward_auth_allowed_origins entry '{trimmed}' must be a bare http(s)://host[:port] origin"
                );
            }
            let canonical = parsed.origin().ascii_serialization();
            if canonical == "null" {
                anyhow::bail!("forward_auth_allowed_origins entry '{trimmed}' has opaque origin");
            }
            if !forward_auth_allowed_origins.contains(&canonical) {
                forward_auth_allowed_origins.push(canonical);
            }
        }

        let internal_api_key = self
            .internal
            .api_key
            .as_ref()
            .map(|s| s.expose_secret().trim().to_owned())
            .filter(|s| !s.is_empty())
            .map(SecretString::from);
        if let Some(ref key) = internal_api_key
            && key.expose_secret().len() < 16
        {
            anyhow::bail!(
                "internal.api_key (or INTERNAL_API_KEY) must be at least 16 characters when configured"
            );
        }

        let branding = validate_branding(&self.branding)?;
        let ui_dir = self
            .server
            .ui_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(default_ui_dir);

        let tg = &self.providers.telegram;
        let tg_oidc_has_id = !tg.oidc.client_id.trim().is_empty();
        let tg_oidc_has_secret = !tg.oidc.client_secret.expose_secret().trim().is_empty();
        if tg_oidc_has_id != tg_oidc_has_secret {
            anyhow::bail!(
                "providers.telegram.oidc.client_id and client_secret must both be set when configuring Telegram OIDC"
            );
        }
        let tg_oidc_enabled = tg.enabled && tg_oidc_has_id && tg_oidc_has_secret;
        if tg.enabled {
            #[cfg(not(feature = "provider-telegram"))]
            {
                anyhow::bail!(
                    "providers.telegram.enabled is true, but idwick was compiled without the 'provider-telegram' feature"
                );
            }
            #[cfg(feature = "provider-telegram")]
            {
                if tg.auth_date_max_age_secs == 0 || tg.auth_date_max_age_secs > 86_400 {
                    anyhow::bail!(
                        "providers.telegram.auth_date_max_age_secs must be between 1 and 86400"
                    );
                }
                if tg.otp_ttl_secs < 30 || tg.otp_ttl_secs > 1800 {
                    anyhow::bail!("providers.telegram.otp_ttl_secs must be between 30 and 1800");
                }
                if tg.otp_max_requests == 0 || tg.otp_window_secs == 0 {
                    anyhow::bail!(
                        "providers.telegram.otp_max_requests and otp_window_secs must be > 0"
                    );
                }
                validate_telegram_endpoint_url(&tg.api_base_url, "api_base_url")
                    .map_err(|err| anyhow::anyhow!("{err}"))?;
                if tg_oidc_enabled {
                    validate_telegram_endpoint_url(&tg.oidc.discovery_url, "oidc.discovery_url")
                        .map_err(|err| anyhow::anyhow!("{err}"))?;
                }
            }
        }
        let default_widget_bot_id = match tg.default_widget_bot_id.as_deref() {
            Some(raw) if !raw.trim().is_empty() => Some(
                TelegramBotId::new(raw.trim())
                    .map_err(|err| anyhow::anyhow!("invalid default_widget_bot_id: {err}"))?,
            ),
            _ => None,
        };
        #[cfg(feature = "provider-telegram")]
        let bot_api_client = if tg.enabled {
            Some(
                TelegramBotApiClient::new(&tg.api_base_url)
                    .map_err(|err| anyhow::anyhow!("invalid telegram api_base_url: {err}"))?,
            )
        } else {
            None
        };

        let telegram_runtime = TelegramRuntimeConfig {
            enabled: tg.enabled,
            oidc_enabled: tg_oidc_enabled,
            auth_date_max_age_secs: tg.auth_date_max_age_secs,
            default_widget_bot_id,
            otp_enabled: tg.enabled && tg.otp_enabled,
            otp_ttl_secs: tg.otp_ttl_secs,
            otp_max_requests: tg.otp_max_requests,
            otp_window_secs: tg.otp_window_secs,
            api_base_url: tg.api_base_url.trim_end_matches('/').to_owned(),
            #[cfg(feature = "provider-telegram")]
            bot_api_client,
        };

        let webauthn_runtime = validate_webauthn_config(&self.webauthn, self.dev_mode)?;
        let email_runtime = validate_email_config(&self.email, self.dev_mode)?;
        let password_runtime = validate_password_config(&self.password, self.dev_mode)?;
        let anti_abuse_runtime = validate_anti_abuse_config(&self.anti_abuse, self.dev_mode)?;
        let impersonation_runtime = validate_impersonation_config(&self.impersonation)?;

        Ok(RuntimeConfig {
            oidc,
            serve_ui: self.server.serve_ui,
            enable_docs: self.server.enable_docs,
            ui_dir,
            branding,
            session_ttl: time::Duration::seconds(session_ttl),
            session_cookie_name: cookie_name.to_owned(),
            csrf_cookie_name: csrf_cookie_name.to_owned(),
            login_url: validated_login_url,
            trusted_proxies,
            client_ip_header: client_ip_header.to_owned(),
            forward_auth_allowed_origins,
            internal_api_key,
            rate_limit: self.rate_limit.clone(),
            telegram: telegram_runtime,
            webauthn: webauthn_runtime,
            email: email_runtime,
            password: password_runtime,
            anti_abuse: anti_abuse_runtime,
            impersonation: impersonation_runtime,
            outbound: self.outbound.clone(),
            audit_export: self.audit_export.clone(),
        })
    }

    /// Builds the runtime `ProviderRegistry` from enabled declarative provider settings.
    pub fn build_provider_registry(
        &self,
        clock: Arc<dyn Clock>,
    ) -> anyhow::Result<ProviderRegistry> {
        #[cfg_attr(
            not(any(
                feature = "provider-google",
                feature = "provider-github",
                feature = "provider-discord",
                feature = "provider-apple",
                feature = "provider-oidc",
                feature = "provider-telegram"
            )),
            allow(unused_mut)
        )]
        let mut registry = ProviderRegistry::new();

        if self.providers.google.enabled {
            #[cfg(feature = "provider-google")]
            {
                let mut google_cfg = GoogleOidcConfig::new(
                    self.providers.google.client_id.trim(),
                    self.providers.google.client_secret.clone(),
                );
                google_cfg.discovery_url = self.providers.google.discovery_url.trim().to_owned();
                if !self.providers.google.scopes.is_empty() {
                    google_cfg.scopes = self.providers.google.scopes.clone();
                }
                google_cfg.hosted_domain = self.providers.google.hosted_domain.clone();

                let provider =
                    GoogleOidcProvider::new(google_cfg, Arc::clone(&clock)).map_err(|err| {
                        anyhow::anyhow!("failed to initialize google provider: {err}")
                    })?;
                registry.register(Arc::new(provider));
            }
            #[cfg(not(feature = "provider-google"))]
            {
                anyhow::bail!(
                    "providers.google.enabled is true, but idwick was compiled without the 'provider-google' feature"
                );
            }
        }

        if self.providers.github.enabled {
            #[cfg(feature = "provider-github")]
            {
                let mut github_cfg = GitHubOAuthConfig::new(
                    self.providers.github.client_id.trim(),
                    self.providers.github.client_secret.clone(),
                );
                github_cfg.authorize_url = self.providers.github.authorize_url.trim().to_owned();
                github_cfg.token_url = self.providers.github.token_url.trim().to_owned();
                github_cfg.api_base_url = self.providers.github.api_base_url.trim().to_owned();
                if !self.providers.github.scopes.is_empty() {
                    github_cfg.scopes = self.providers.github.scopes.clone();
                }
                let provider = GitHubOAuthProvider::new(github_cfg).map_err(|err| {
                    anyhow::anyhow!("failed to initialize github provider: {err}")
                })?;
                registry.register(Arc::new(provider));
            }
            #[cfg(not(feature = "provider-github"))]
            {
                anyhow::bail!(
                    "providers.github.enabled is true, but idwick was compiled without the 'provider-github' feature"
                );
            }
        }

        if self.providers.discord.enabled {
            #[cfg(feature = "provider-discord")]
            {
                let mut discord_cfg = DiscordOAuthConfig::new(
                    self.providers.discord.client_id.trim(),
                    self.providers.discord.client_secret.clone(),
                );
                discord_cfg.authorize_url = self.providers.discord.authorize_url.trim().to_owned();
                discord_cfg.token_url = self.providers.discord.token_url.trim().to_owned();
                discord_cfg.api_base_url = self.providers.discord.api_base_url.trim().to_owned();
                discord_cfg.cdn_base_url = self.providers.discord.cdn_base_url.trim().to_owned();
                if !self.providers.discord.scopes.is_empty() {
                    discord_cfg.scopes = self.providers.discord.scopes.clone();
                }
                let provider = DiscordOAuthProvider::new(discord_cfg).map_err(|err| {
                    anyhow::anyhow!("failed to initialize discord provider: {err}")
                })?;
                registry.register(Arc::new(provider));
            }
            #[cfg(not(feature = "provider-discord"))]
            {
                anyhow::bail!(
                    "providers.discord.enabled is true, but idwick was compiled without the 'provider-discord' feature"
                );
            }
        }

        if self.providers.apple.enabled {
            #[cfg(feature = "provider-apple")]
            {
                let mut apple_cfg = AppleOidcConfig::new(
                    self.providers.apple.client_id.trim(),
                    self.providers.apple.team_id.trim(),
                    self.providers.apple.key_id.trim(),
                    self.providers.apple.private_key_pem.clone(),
                );
                apple_cfg.discovery_url = self.providers.apple.discovery_url.trim().to_owned();
                apple_cfg.token_audience = self.providers.apple.token_audience.trim().to_owned();
                apple_cfg.client_secret_ttl_secs = self.providers.apple.client_secret_ttl_secs;
                if !self.providers.apple.scopes.is_empty() {
                    apple_cfg.scopes = self.providers.apple.scopes.clone();
                }
                let provider = AppleOidcProvider::new(apple_cfg, Arc::clone(&clock))
                    .map_err(|err| anyhow::anyhow!("failed to initialize apple provider: {err}"))?;
                registry.register(Arc::new(provider));
            }
            #[cfg(not(feature = "provider-apple"))]
            {
                anyhow::bail!(
                    "providers.apple.enabled is true, but idwick was compiled without the 'provider-apple' feature"
                );
            }
        }

        if self.providers.telegram.enabled
            && !self.providers.telegram.oidc.client_id.trim().is_empty()
            && !self
                .providers
                .telegram
                .oidc
                .client_secret
                .expose_secret()
                .trim()
                .is_empty()
        {
            #[cfg(feature = "provider-telegram")]
            {
                let mut tg_oidc_cfg = TelegramOidcConfig::new(
                    self.providers.telegram.oidc.client_id.trim(),
                    self.providers.telegram.oidc.client_secret.clone(),
                );
                tg_oidc_cfg.discovery_url =
                    self.providers.telegram.oidc.discovery_url.trim().to_owned();
                if !self.providers.telegram.oidc.scopes.is_empty() {
                    tg_oidc_cfg.scopes = self.providers.telegram.oidc.scopes.clone();
                }

                let provider =
                    TelegramOidcProvider::new(tg_oidc_cfg, Arc::clone(&clock)).map_err(|err| {
                        anyhow::anyhow!("failed to initialize telegram OIDC provider: {err}")
                    })?;
                registry.register(Arc::new(provider));
            }
            #[cfg(not(feature = "provider-telegram"))]
            {
                anyhow::bail!(
                    "providers.telegram.enabled is true, but idwick was compiled without the 'provider-telegram' feature"
                );
            }
        }

        #[cfg(feature = "provider-oidc")]
        let mut seen_custom_ids: HashSet<String> = HashSet::new();
        for entry in &self.providers.custom_oidc {
            if !entry.enabled {
                continue;
            }
            #[cfg(feature = "provider-oidc")]
            {
                let discovery_url = match (
                    entry
                        .discovery_url
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    entry
                        .issuer_url
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                ) {
                    (Some(disc), _) => disc.to_owned(),
                    (None, Some(iss)) => {
                        format!(
                            "{}/.well-known/openid-configuration",
                            iss.trim_end_matches('/')
                        )
                    }
                    (None, None) => {
                        anyhow::bail!(
                            "providers.custom_oidc entry '{}' must specify either discovery_url or issuer_url",
                            entry.id
                        );
                    }
                };

                let mut custom_cfg = CustomOidcConfig::new(
                    entry.id.trim(),
                    entry.display_name.trim(),
                    entry.client_id.trim(),
                    entry.client_secret.clone(),
                    discovery_url,
                );
                if !entry.scopes.is_empty() {
                    custom_cfg.scopes = entry.scopes.clone();
                }
                custom_cfg.pkce_enabled = entry.pkce_enabled;
                custom_cfg.fetch_userinfo = entry.fetch_userinfo;

                let provider =
                    CustomOidcProvider::new(custom_cfg, Arc::clone(&clock)).map_err(|err| {
                        anyhow::anyhow!(
                            "failed to initialize custom OIDC provider '{}': {err}",
                            entry.id
                        )
                    })?;
                if !seen_custom_ids.insert(provider.id().to_owned()) {
                    anyhow::bail!(
                        "duplicate custom OIDC provider id '{}' in providers.custom_oidc",
                        provider.id()
                    );
                }
                registry.register(Arc::new(provider));
            }
            #[cfg(not(feature = "provider-oidc"))]
            {
                anyhow::bail!(
                    "providers.custom_oidc entry '{}' is enabled, but idwick was compiled without the 'provider-oidc' feature",
                    entry.id
                );
            }
        }

        let _ = clock;
        Ok(registry)
    }

    /// Encrypts and converts declaratively configured Telegram bots into domain entities stamped at `now`.
    pub fn declarative_telegram_bots(
        &self,
        cipher: &dyn KeyCipher,
        now: OffsetDateTime,
    ) -> anyhow::Result<Vec<TelegramBot>> {
        let mut bots = Vec::with_capacity(self.providers.telegram.bots.len());
        let mut seen = HashSet::with_capacity(self.providers.telegram.bots.len());
        for entry in &self.providers.telegram.bots {
            let bot_id = TelegramBotId::new(entry.bot_id.trim()).with_context(|| {
                format!("invalid providers.telegram.bots bot_id '{}'", entry.bot_id)
            })?;
            if !seen.insert(bot_id.clone()) {
                anyhow::bail!(
                    "duplicate bot_id '{}' in providers.telegram.bots",
                    bot_id.as_str()
                );
            }
            let bot_username =
                validate_telegram_bot_username(&entry.bot_username).with_context(|| {
                    format!(
                        "invalid bot_username '{}' for telegram bot '{}'",
                        entry.bot_username,
                        bot_id.as_str()
                    )
                })?;
            let token = validate_telegram_bot_token(entry.bot_token.expose_secret()).with_context(
                || format!("invalid bot_token for telegram bot '{}'", bot_id.as_str()),
            )?;
            let (kek_version, bot_token_encrypted) = cipher
                .encrypt(token.as_bytes())
                .map_err(|err| anyhow::anyhow!("failed to encrypt telegram bot token: {err}"))?;
            bots.push(TelegramBot {
                bot_id,
                bot_username,
                kek_version,
                bot_token_encrypted,
                enabled: entry.enabled,
                created_at: now,
                updated_at: now,
            });
        }
        Ok(bots)
    }

    /// Converts all declaratively configured OAuth clients into domain entities stamped at `now`.
    pub fn declarative_oauth_clients(
        &self,
        now: OffsetDateTime,
    ) -> anyhow::Result<Vec<OAuthClient>> {
        self.oauth_clients
            .iter()
            .map(|cfg| cfg.to_domain(now))
            .collect()
    }

    #[must_use]
    pub fn bind_address(&self) -> String {
        format_host_port(&self.server.host, self.server.port)
    }

    #[must_use]
    pub fn metrics_bind_address(&self) -> String {
        format_host_port(
            &self.observability.metrics.host,
            self.observability.metrics.port,
        )
    }

    #[must_use]
    pub fn db_connect_timeout(&self) -> Duration {
        Duration::from_secs(self.database.connect_timeout_secs.max(1))
    }

    #[must_use]
    pub fn valkey_command_timeout(&self) -> Duration {
        Duration::from_secs(self.valkey.command_timeout_secs.max(1))
    }

    #[must_use]
    pub fn retention_cleanup_interval(&self) -> Duration {
        Duration::from_secs(self.retention.cleanup_interval_secs.max(1))
    }
}

fn format_host_port(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parse_bool_env_handles_valid_and_invalid_values() {
        assert!(parse_bool_env("SERVE_UI", "true").unwrap());
        assert!(parse_bool_env("SERVE_UI", "TRUE").unwrap());
        assert!(parse_bool_env("SERVE_UI", "1").unwrap());
        assert!(!parse_bool_env("SERVE_UI", "false").unwrap());
        assert!(!parse_bool_env("SERVE_UI", "0").unwrap());
        assert!(parse_bool_env("SERVE_UI", "maybe").is_err());
    }

    #[test]
    fn missing_config_file_fails_fast() {
        let missing = Path::new("/nonexistent/idwick-missing-config.yml");
        assert!(load_yaml_value(missing).is_err());
    }

    #[test]
    fn yaml_parser_reads_example_config() {
        let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../config.example.yml");
        let parsed = load_yaml_value(&example).unwrap();
        assert_eq!(parsed["server"]["port"], 8080);
        assert_eq!(parsed["observability"]["log_format"], "json");
        assert_eq!(parsed["retention"]["audit_retention_days"], 90);
    }

    #[test]
    fn declarative_oauth_client_validation_enforces_secret_invariants() {
        let valid_public = DeclarativeOAuthClientConfig {
            client_id: "spa-client".into(),
            name: "SPA".into(),
            client_secret_hash: None,
            redirect_uris: vec!["https://app.example.com/callback".into()],
            post_logout_redirect_uris: vec!["https://app.example.com/logged-out".into()],
            allowed_scopes: vec!["openid".into(), "profile".into()],
            allowed_grants: None,
            signing_algorithm: None,
            is_public: true,
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            custom_claims_config: None,
        };
        let domain = valid_public.to_domain(OffsetDateTime::UNIX_EPOCH).unwrap();
        assert_eq!(
            domain.allowed_grants,
            vec!["authorization_code", "refresh_token"]
        );
        assert_eq!(
            domain.signing_algorithm,
            idwick_core::domain::SigningAlgorithm::EdDsa
        );

        let invalid_public_with_secret = DeclarativeOAuthClientConfig {
            client_secret_hash: Some(SecretString::from("argon2id-hash")),
            ..valid_public.clone()
        };
        assert!(
            invalid_public_with_secret
                .to_domain(OffsetDateTime::UNIX_EPOCH)
                .is_err()
        );

        let invalid_confidential_no_secret = DeclarativeOAuthClientConfig {
            is_public: false,
            client_secret_hash: None,
            ..valid_public
        };
        assert!(
            invalid_confidential_no_secret
                .to_domain(OffsetDateTime::UNIX_EPOCH)
                .is_err()
        );
    }

    #[test]
    fn declarative_oauth_client_validates_grants_and_signing_algorithm() {
        let valid_m2m = DeclarativeOAuthClientConfig {
            client_id: "m2m-worker".into(),
            name: "M2M Worker".into(),
            client_secret_hash: Some(SecretString::from(format!("sha256:{}", "a".repeat(64)))),
            redirect_uris: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            allowed_scopes: vec!["api:read".into()],
            allowed_grants: Some(vec![
                "client_credentials".into(),
                "client_credentials".into(),
            ]),
            signing_algorithm: Some("RS256".into()),
            is_public: false,
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            custom_claims_config: None,
        };
        let domain = valid_m2m.to_domain(OffsetDateTime::UNIX_EPOCH).unwrap();
        assert_eq!(domain.allowed_grants, vec!["client_credentials"]);
        assert_eq!(
            domain.signing_algorithm,
            idwick_core::domain::SigningAlgorithm::Rs256
        );
        assert!(domain.redirect_uris.is_empty());

        // Public client cannot enable client_credentials
        let public_m2m = DeclarativeOAuthClientConfig {
            is_public: true,
            client_secret_hash: None,
            ..valid_m2m.clone()
        };
        assert!(public_m2m.to_domain(OffsetDateTime::UNIX_EPOCH).is_err());

        // Unknown grant rejected
        let bad_grant = DeclarativeOAuthClientConfig {
            allowed_grants: Some(vec!["implicit".into()]),
            ..valid_m2m.clone()
        };
        assert!(bad_grant.to_domain(OffsetDateTime::UNIX_EPOCH).is_err());

        // Empty grants rejected
        let empty_grants = DeclarativeOAuthClientConfig {
            allowed_grants: Some(Vec::new()),
            ..valid_m2m.clone()
        };
        assert!(empty_grants.to_domain(OffsetDateTime::UNIX_EPOCH).is_err());

        // Invalid signing algorithm rejected
        let bad_alg = DeclarativeOAuthClientConfig {
            signing_algorithm: Some("HS256".into()),
            ..valid_m2m
        };
        assert!(bad_alg.to_domain(OffsetDateTime::UNIX_EPOCH).is_err());
    }

    #[test]
    fn format_host_port_brackets_ipv6_and_trims_whitespace() {
        assert_eq!(format_host_port(" 127.0.0.1 ", 8080), "127.0.0.1:8080");
        assert_eq!(format_host_port("::1", 8080), "[::1]:8080");
        assert_eq!(format_host_port("[::1]", 9090), "[::1]:9090");
    }

    #[test]
    fn oidc_config_rejects_overflowing_ttls_and_control_char_issuer() {
        assert!(
            OidcConfig::new(
                "https://auth.example.com",
                time::Duration::seconds(i64::MAX / 2),
                time::Duration::seconds(900),
                time::Duration::seconds(3600),
                time::Duration::seconds(60),
            )
            .is_err()
        );
        assert!(OidcConfig::with_defaults("https://auth.example.com\t/path").is_err());
        assert!(idwick_core::ids::ClientId::new(" leading-space").is_err());
        assert!(idwick_core::ids::ClientId::new("bad\nid").is_err());
    }
}
