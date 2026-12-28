use std::sync::Arc;

#[cfg(feature = "email-smtp")]
use idwick_core::ExposeSecret;
use idwick_core::SecretString;
use idwick_core::domain::SmtpTlsMode;
#[cfg(feature = "email-smtp")]
use idwick_core::domain::normalize_and_validate_email;
use idwick_core::ports::EmailSender;
use idwick_providers::{DevLogEmailSender, NoopEmailSender};
#[cfg(feature = "email-smtp")]
use idwick_providers::{SmtpEmailConfig, SmtpEmailSender};
use serde::{Deserialize, Serialize};

use super::providers::default_true;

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
