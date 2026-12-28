use idwick_core::domain::{RegistrationMode, normalize_allowed_email_domains};
use serde::{Deserialize, Serialize};

use super::providers::default_true;

/// Declarative registration governance defaults (`registration.*` / `REGISTRATION_*`).
///
/// May be overridden at runtime via PostgreSQL `governance_settings` (`/admin/settings`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistrationServerConfig {
    #[serde(default)]
    pub mode: RegistrationMode,
    #[serde(default)]
    pub allowed_email_domains: Vec<String>,
    #[serde(default = "default_true")]
    pub allow_existing_users_outside_domains: bool,
}

impl Default for RegistrationServerConfig {
    fn default() -> Self {
        Self {
            mode: RegistrationMode::Open,
            allowed_email_domains: Vec::new(),
            allow_existing_users_outside_domains: true,
        }
    }
}

/// Validated hot-reloadable registration governance defaults stored in `RuntimeConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationRuntimeConfig {
    pub mode: RegistrationMode,
    pub allowed_email_domains: Vec<String>,
    pub allow_existing_users_outside_domains: bool,
}

impl Default for RegistrationRuntimeConfig {
    fn default() -> Self {
        Self {
            mode: RegistrationMode::Open,
            allowed_email_domains: Vec::new(),
            allow_existing_users_outside_domains: true,
        }
    }
}

/// Validates and normalizes declarative `registration.*` configuration.
pub fn validate_registration_config(
    cfg: &RegistrationServerConfig,
) -> anyhow::Result<RegistrationRuntimeConfig> {
    let allowed_email_domains = normalize_allowed_email_domains(&cfg.allowed_email_domains)
        .map_err(|err| anyhow::anyhow!("invalid registration.allowed_email_domains: {err}"))?;
    Ok(RegistrationRuntimeConfig {
        mode: cfg.mode,
        allowed_email_domains,
        allow_existing_users_outside_domains: cfg.allow_existing_users_outside_domains,
    })
}
