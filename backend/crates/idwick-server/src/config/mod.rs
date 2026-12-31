mod auth;
mod email;
mod env;
mod providers;
mod registration;
mod registry;
mod security;
mod server;
#[cfg(test)]
mod tests;
mod validate;

use std::path::PathBuf;

use idwick_core::SecretString;
use idwick_oidc::OidcConfig;
use ipnet::IpNet;
use serde::Deserialize;

pub use auth::{
    DEFAULT_PASSWORD_LOGIN_BACKOFF_BASE_SECS, DEFAULT_PASSWORD_LOGIN_BACKOFF_MAX_SECS,
    DEFAULT_PASSWORD_LOGIN_BACKOFF_WINDOW_SECS, DEFAULT_PASSWORD_LOGIN_MAX_FAILURES,
    DEFAULT_PASSWORD_RESET_TTL_SECS, PasswordHibpServerConfig, PasswordRuntimeConfig,
    PasswordServerConfig, WebAuthnRuntimeConfig, WebAuthnServerConfig, validate_password_config,
    validate_webauthn_config,
};
pub use email::{
    DEFAULT_EMAIL_MAGIC_LINK_TTL_SECS, DEFAULT_EMAIL_OTP_MAX_ATTEMPTS, DEFAULT_EMAIL_OTP_TTL_SECS,
    DEFAULT_EMAIL_RATE_LIMIT_MAX_REQUESTS, DEFAULT_EMAIL_RATE_LIMIT_WINDOW_SECS,
    DEFAULT_EMAIL_VERIFICATION_TTL_SECS, DEFAULT_SMTP_PORT, DEFAULT_SMTP_TIMEOUT_SECS,
    EmailProviderKind, EmailRuntimeConfig, EmailServerConfig, EmailSmtpEnvSummary,
    EmailSmtpServerConfig, validate_email_config,
};
pub use providers::{
    AppleProviderServerConfig, CustomOidcProviderServerConfig, DeclarativeTelegramBotConfig,
    DiscordProviderServerConfig, GitHubProviderServerConfig, GoogleProviderServerConfig,
    ProvidersConfig, TelegramOidcServerConfig, TelegramProviderServerConfig, TelegramRuntimeConfig,
};
pub use registration::{
    RegistrationRuntimeConfig, RegistrationServerConfig, validate_registration_config,
};
pub use security::{
    AntiAbuseProviderKind, AntiAbuseRuntimeConfig, AntiAbuseServerConfig, AuditExportConfig,
    AuditExportSink, AuditExportSyslogConfig, AuditExportWebhookConfig, ImpersonationMode,
    ImpersonationRuntimeConfig, ImpersonationServerConfig, McpGatewayRuntimeConfig,
    McpGatewayServerConfig, McpRuntimeConfig, McpServerConfig, OutboundConfig, PatRuntimeConfig,
    PatServerConfig, PrivacyRuntimeConfig, PrivacyServerConfig, SecurityAlertsRuntimeConfig,
    SecurityAlertsServerConfig, SecurityRuntimeConfig, SecurityServerConfig, SyslogTransport,
    validate_anti_abuse_config, validate_mcp_config, validate_mcp_gateway_config,
    validate_pat_config, validate_privacy_config, validate_security_alerts_config,
    validate_security_config,
};
pub use server::{
    BrandingConfig, CacheBackend, CacheConfig, CryptoConfig, DatabaseBackend, DatabaseConfig,
    DeclarativeOAuthClientConfig, GeoIpConfig, InternalConfig, LanguageOption, MetricsConfig,
    ObservabilityConfig, OidcServerConfig, ProxyConfig, RateLimitConfig, ResolvedCacheBackend,
    RetentionConfig, ServerConfig, ValkeyConfig, default_ui_dir, validate_branding,
};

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
    #[serde(default)]
    pub cache: CacheConfig,
    pub crypto: CryptoConfig,
    pub oidc: OidcServerConfig,
    pub proxy: ProxyConfig,
    pub rate_limit: RateLimitConfig,
    pub retention: RetentionConfig,
    pub observability: ObservabilityConfig,
    #[serde(default)]
    pub geoip: GeoIpConfig,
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
    pub registration: RegistrationServerConfig,
    #[serde(default)]
    pub security: SecurityServerConfig,
    #[serde(default)]
    pub security_alerts: SecurityAlertsServerConfig,
    #[serde(default)]
    pub privacy: PrivacyServerConfig,
    #[serde(default)]
    pub pat: PatServerConfig,
    #[serde(default)]
    pub mcp: McpServerConfig,
    #[serde(default)]
    pub mcp_gateway: McpGatewayServerConfig,
    #[serde(default)]
    pub outbound: OutboundConfig,
    #[serde(default)]
    pub audit_export: AuditExportConfig,
    #[serde(default)]
    pub oauth_clients: Vec<DeclarativeOAuthClientConfig>,
    #[serde(skip)]
    pub dev_mode: bool,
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
    pub registration: RegistrationRuntimeConfig,
    pub security: SecurityRuntimeConfig,
    pub security_alerts: SecurityAlertsRuntimeConfig,
    pub privacy: PrivacyRuntimeConfig,
    pub pat: PatRuntimeConfig,
    pub mcp: McpRuntimeConfig,
    pub mcp_gateway: McpGatewayRuntimeConfig,
    pub outbound: OutboundConfig,
    pub audit_export: AuditExportConfig,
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
            registration: RegistrationRuntimeConfig::default(),
            security: SecurityRuntimeConfig::default(),
            security_alerts: SecurityAlertsRuntimeConfig::default(),
            privacy: PrivacyRuntimeConfig::default(),
            pat: PatRuntimeConfig::default(),
            mcp: McpRuntimeConfig::default(),
            mcp_gateway: McpGatewayRuntimeConfig::default(),
            outbound: OutboundConfig::default(),
            audit_export: AuditExportConfig::default(),
        })
    }
}
