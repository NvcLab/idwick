use idwick_core::{SecretString, TelegramBotId};
#[cfg(feature = "provider-google")]
use idwick_providers::GOOGLE_DEFAULT_DISCOVERY_URL;
#[cfg(feature = "provider-apple")]
use idwick_providers::{
    APPLE_DEFAULT_CLIENT_SECRET_TTL_SECS, APPLE_DEFAULT_DISCOVERY_URL, APPLE_DEFAULT_TOKEN_AUDIENCE,
};
#[cfg(feature = "provider-telegram")]
use idwick_providers::{
    DEFAULT_TELEGRAM_AUTH_DATE_MAX_AGE_SECS, TELEGRAM_DEFAULT_API_BASE_URL,
    TELEGRAM_DEFAULT_DISCOVERY_URL, TelegramBotApiClient,
};
#[cfg(feature = "provider-discord")]
use idwick_providers::{
    DISCORD_DEFAULT_API_BASE_URL, DISCORD_DEFAULT_AUTHORIZE_URL, DISCORD_DEFAULT_CDN_BASE_URL,
    DISCORD_DEFAULT_TOKEN_URL,
};
#[cfg(feature = "provider-github")]
use idwick_providers::{
    GITHUB_DEFAULT_API_BASE_URL, GITHUB_DEFAULT_AUTHORIZE_URL, GITHUB_DEFAULT_TOKEN_URL,
};
use serde::Deserialize;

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

pub(super) const fn default_true() -> bool {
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
