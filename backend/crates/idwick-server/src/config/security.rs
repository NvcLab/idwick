use std::sync::Arc;

use idwick_core::ports::{AntiAbuseGuard, NoopAntiAbuseGuard};
use idwick_core::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};

use super::providers::default_true;

fn default_sensitive_action_max_age_secs() -> u64 {
    idwick_core::domain::DEFAULT_SENSITIVE_ACTION_MAX_AGE_SECS
}

/// Declarative YAML/env security defaults (`security.*` / `SECURITY_*`).
///
/// `sensitive_action_max_age_secs` may be overridden at runtime via PostgreSQL
/// `governance_settings` (`/admin/settings`). Setting `0` disables the built-in `/profile` guard.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityServerConfig {
    #[serde(default = "default_sensitive_action_max_age_secs")]
    pub sensitive_action_max_age_secs: u64,
}

impl Default for SecurityServerConfig {
    fn default() -> Self {
        Self {
            sensitive_action_max_age_secs: default_sensitive_action_max_age_secs(),
        }
    }
}

/// Validated hot-reloadable security defaults stored in `RuntimeConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityRuntimeConfig {
    pub sensitive_action_max_age_secs: u64,
}

impl Default for SecurityRuntimeConfig {
    fn default() -> Self {
        Self {
            sensitive_action_max_age_secs: default_sensitive_action_max_age_secs(),
        }
    }
}

/// Validates declarative `security.*` configuration.
pub fn validate_security_config(
    cfg: &SecurityServerConfig,
) -> anyhow::Result<SecurityRuntimeConfig> {
    let sensitive_action_max_age_secs =
        idwick_core::domain::validate_sensitive_action_max_age_secs(
            cfg.sensitive_action_max_age_secs,
        )
        .map_err(|err| anyhow::anyhow!("invalid security.sensitive_action_max_age_secs: {err}"))?;
    Ok(SecurityRuntimeConfig {
        sensitive_action_max_age_secs,
    })
}

fn default_security_alerts_revoke_link_ttl_secs() -> u64 {
    idwick_core::domain::DEFAULT_SECURITY_ALERTS_REVOKE_LINK_TTL_SECS
}

fn default_security_alerts_cooldown_secs() -> u64 {
    idwick_core::domain::DEFAULT_SECURITY_ALERTS_COOLDOWN_SECS
}

/// Declarative YAML/env defaults for new-device/new-IP login security alerts
/// (`security_alerts.*` / `SECURITY_ALERTS_*`).
///
/// May be overridden at runtime via PostgreSQL `governance_settings` (`/admin/settings`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAlertsServerConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_security_alerts_revoke_link_ttl_secs")]
    pub revoke_link_ttl_secs: u64,
    #[serde(default = "default_security_alerts_cooldown_secs")]
    pub cooldown_secs: u64,
}

impl Default for SecurityAlertsServerConfig {
    fn default() -> Self {
        Self {
            enabled: idwick_core::domain::DEFAULT_SECURITY_ALERTS_ENABLED,
            revoke_link_ttl_secs: default_security_alerts_revoke_link_ttl_secs(),
            cooldown_secs: default_security_alerts_cooldown_secs(),
        }
    }
}

/// Validated hot-reloadable security alert defaults stored in `RuntimeConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityAlertsRuntimeConfig {
    pub enabled: bool,
    pub revoke_link_ttl_secs: u64,
    pub cooldown_secs: u64,
}

impl Default for SecurityAlertsRuntimeConfig {
    fn default() -> Self {
        Self {
            enabled: idwick_core::domain::DEFAULT_SECURITY_ALERTS_ENABLED,
            revoke_link_ttl_secs: default_security_alerts_revoke_link_ttl_secs(),
            cooldown_secs: default_security_alerts_cooldown_secs(),
        }
    }
}

/// Validates declarative `security_alerts.*` configuration.
pub fn validate_security_alerts_config(
    cfg: &SecurityAlertsServerConfig,
) -> anyhow::Result<SecurityAlertsRuntimeConfig> {
    let revoke_link_ttl_secs = idwick_core::domain::validate_security_alerts_revoke_link_ttl_secs(
        cfg.revoke_link_ttl_secs,
    )
    .map_err(|err| anyhow::anyhow!("invalid security_alerts.revoke_link_ttl_secs: {err}"))?;
    let cooldown_secs =
        idwick_core::domain::validate_security_alerts_cooldown_secs(cfg.cooldown_secs)
            .map_err(|err| anyhow::anyhow!("invalid security_alerts.cooldown_secs: {err}"))?;
    Ok(SecurityAlertsRuntimeConfig {
        enabled: cfg.enabled,
        revoke_link_ttl_secs,
        cooldown_secs,
    })
}

fn default_privacy_deletion_grace_period_days() -> u32 {
    idwick_core::domain::DEFAULT_PRIVACY_DELETION_GRACE_PERIOD_DAYS
}

/// Declarative YAML/env defaults for GDPR personal data export and self-service account deletion
/// (`privacy.*` / `PRIVACY_*`).
///
/// May be overridden at runtime via PostgreSQL `governance_settings` (`/admin/settings`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyServerConfig {
    #[serde(default = "default_true")]
    pub data_export_enabled: bool,
    #[serde(default)]
    pub account_deletion_mode: idwick_core::domain::AccountDeletionMode,
    #[serde(default = "default_privacy_deletion_grace_period_days")]
    pub deletion_grace_period_days: u32,
}

impl Default for PrivacyServerConfig {
    fn default() -> Self {
        Self {
            data_export_enabled: idwick_core::domain::DEFAULT_PRIVACY_DATA_EXPORT_ENABLED,
            account_deletion_mode: idwick_core::domain::AccountDeletionMode::Disabled,
            deletion_grace_period_days: default_privacy_deletion_grace_period_days(),
        }
    }
}

/// Validated hot-reloadable privacy defaults stored in `RuntimeConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyRuntimeConfig {
    pub data_export_enabled: bool,
    pub account_deletion_mode: idwick_core::domain::AccountDeletionMode,
    pub deletion_grace_period_days: u32,
}

impl Default for PrivacyRuntimeConfig {
    fn default() -> Self {
        Self {
            data_export_enabled: idwick_core::domain::DEFAULT_PRIVACY_DATA_EXPORT_ENABLED,
            account_deletion_mode: idwick_core::domain::AccountDeletionMode::Disabled,
            deletion_grace_period_days: default_privacy_deletion_grace_period_days(),
        }
    }
}

/// Validates declarative `privacy.*` configuration.
pub fn validate_privacy_config(cfg: &PrivacyServerConfig) -> anyhow::Result<PrivacyRuntimeConfig> {
    let deletion_grace_period_days =
        idwick_core::domain::validate_privacy_deletion_grace_period_days(
            cfg.deletion_grace_period_days,
        )
        .map_err(|err| anyhow::anyhow!("invalid privacy.deletion_grace_period_days: {err}"))?;
    Ok(PrivacyRuntimeConfig {
        data_export_enabled: cfg.data_export_enabled,
        account_deletion_mode: cfg.account_deletion_mode,
        deletion_grace_period_days,
    })
}

fn default_pat_max_active_per_user() -> u32 {
    idwick_core::domain::DEFAULT_PAT_MAX_ACTIVE_PER_USER
}

fn default_pat_max_ttl_days() -> u32 {
    idwick_core::domain::DEFAULT_PAT_MAX_TTL_DAYS
}

/// Declarative YAML/env defaults for user Personal Access Tokens (`pat.*` / `PAT_*`).
///
/// May be overridden at runtime via PostgreSQL `governance_settings` (`/admin/settings`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatServerConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_pat_max_active_per_user")]
    pub max_active_per_user: u32,
    #[serde(default = "default_pat_max_ttl_days")]
    pub max_ttl_days: u32,
    #[serde(default)]
    pub allow_non_expiring: bool,
    #[serde(default)]
    pub custom_scopes: Vec<String>,
}

impl Default for PatServerConfig {
    fn default() -> Self {
        Self {
            enabled: idwick_core::domain::DEFAULT_PAT_ENABLED,
            max_active_per_user: default_pat_max_active_per_user(),
            max_ttl_days: default_pat_max_ttl_days(),
            allow_non_expiring: idwick_core::domain::DEFAULT_PAT_ALLOW_NON_EXPIRING,
            custom_scopes: Vec::new(),
        }
    }
}

/// Validated hot-reloadable PAT policy defaults stored in `RuntimeConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatRuntimeConfig {
    pub enabled: bool,
    pub max_active_per_user: u32,
    pub max_ttl_days: u32,
    pub allow_non_expiring: bool,
    pub custom_scopes: Vec<String>,
}

impl Default for PatRuntimeConfig {
    fn default() -> Self {
        Self {
            enabled: idwick_core::domain::DEFAULT_PAT_ENABLED,
            max_active_per_user: default_pat_max_active_per_user(),
            max_ttl_days: default_pat_max_ttl_days(),
            allow_non_expiring: idwick_core::domain::DEFAULT_PAT_ALLOW_NON_EXPIRING,
            custom_scopes: Vec::new(),
        }
    }
}

/// Validates declarative `pat.*` configuration.
pub fn validate_pat_config(cfg: &PatServerConfig) -> anyhow::Result<PatRuntimeConfig> {
    let max_active_per_user =
        idwick_core::domain::validate_pat_max_active_per_user(cfg.max_active_per_user)
            .map_err(|err| anyhow::anyhow!("invalid pat.max_active_per_user: {err}"))?;
    let max_ttl_days = idwick_core::domain::validate_pat_max_ttl_days(cfg.max_ttl_days)
        .map_err(|err| anyhow::anyhow!("invalid pat.max_ttl_days: {err}"))?;
    let custom_scopes =
        idwick_core::domain::normalize_and_validate_pat_custom_scopes(&cfg.custom_scopes)
            .map_err(|err| anyhow::anyhow!("invalid pat.custom_scopes: {err}"))?;
    Ok(PatRuntimeConfig {
        enabled: cfg.enabled,
        max_active_per_user,
        max_ttl_days,
        allow_non_expiring: cfg.allow_non_expiring,
        custom_scopes,
    })
}

fn default_mcp_dcr_max_active_clients() -> u32 {
    idwick_core::domain::DEFAULT_DCR_MAX_ACTIVE_CLIENTS
}

fn default_mcp_dcr_idle_ttl_days() -> u32 {
    idwick_core::domain::DEFAULT_DCR_IDLE_TTL_DAYS
}

fn default_mcp_dcr_rate_limit_per_hour() -> u32 {
    idwick_core::domain::DEFAULT_DCR_RATE_LIMIT_PER_HOUR
}

/// Declarative YAML/env defaults for MCP OAuth 2.1 & Guarded DCR (`mcp.*` / `MCP_*`).
///
/// May be overridden at runtime via `governance_settings` (`/admin/settings`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpServerConfig {
    #[serde(default)]
    pub dcr_mode: idwick_core::domain::DcrMode,
    #[serde(default = "default_mcp_dcr_max_active_clients")]
    pub dcr_max_active_clients: u32,
    #[serde(default = "default_mcp_dcr_idle_ttl_days")]
    pub dcr_idle_ttl_days: u32,
    #[serde(default = "default_mcp_dcr_rate_limit_per_hour")]
    pub dcr_rate_limit_per_hour: u32,
    #[serde(default = "default_true")]
    pub protected_resource_metadata_enabled: bool,
}

impl Default for McpServerConfig {
    fn default() -> Self {
        Self {
            dcr_mode: idwick_core::domain::DcrMode::Disabled,
            dcr_max_active_clients: default_mcp_dcr_max_active_clients(),
            dcr_idle_ttl_days: default_mcp_dcr_idle_ttl_days(),
            dcr_rate_limit_per_hour: default_mcp_dcr_rate_limit_per_hour(),
            protected_resource_metadata_enabled:
                idwick_core::domain::DEFAULT_MCP_PROTECTED_RESOURCE_METADATA_ENABLED,
        }
    }
}

/// Validated hot-reloadable MCP / DCR defaults stored in `RuntimeConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpRuntimeConfig {
    pub dcr_mode: idwick_core::domain::DcrMode,
    pub dcr_max_active_clients: u32,
    pub dcr_idle_ttl_days: u32,
    pub dcr_rate_limit_per_hour: u32,
    pub protected_resource_metadata_enabled: bool,
}

impl Default for McpRuntimeConfig {
    fn default() -> Self {
        Self {
            dcr_mode: idwick_core::domain::DcrMode::Disabled,
            dcr_max_active_clients: default_mcp_dcr_max_active_clients(),
            dcr_idle_ttl_days: default_mcp_dcr_idle_ttl_days(),
            dcr_rate_limit_per_hour: default_mcp_dcr_rate_limit_per_hour(),
            protected_resource_metadata_enabled:
                idwick_core::domain::DEFAULT_MCP_PROTECTED_RESOURCE_METADATA_ENABLED,
        }
    }
}

/// Validates declarative `mcp.*` configuration.
pub fn validate_mcp_config(cfg: &McpServerConfig) -> anyhow::Result<McpRuntimeConfig> {
    let dcr_max_active_clients =
        idwick_core::domain::validate_dcr_max_active_clients(cfg.dcr_max_active_clients)
            .map_err(|err| anyhow::anyhow!("invalid mcp.dcr_max_active_clients: {err}"))?;
    let dcr_idle_ttl_days = idwick_core::domain::validate_dcr_idle_ttl_days(cfg.dcr_idle_ttl_days)
        .map_err(|err| anyhow::anyhow!("invalid mcp.dcr_idle_ttl_days: {err}"))?;
    let dcr_rate_limit_per_hour =
        idwick_core::domain::validate_dcr_rate_limit_per_hour(cfg.dcr_rate_limit_per_hour)
            .map_err(|err| anyhow::anyhow!("invalid mcp.dcr_rate_limit_per_hour: {err}"))?;
    Ok(McpRuntimeConfig {
        dcr_mode: cfg.dcr_mode,
        dcr_max_active_clients,
        dcr_idle_ttl_days,
        dcr_rate_limit_per_hour,
        protected_resource_metadata_enabled: cfg.protected_resource_metadata_enabled,
    })
}

fn default_mcp_gateway_timeout_secs() -> u32 {
    u32::try_from(idwick_core::domain::DEFAULT_MCP_SERVER_TIMEOUT_SECS).unwrap_or(30)
}

fn default_mcp_gateway_max_response_bytes() -> usize {
    idwick_core::domain::DEFAULT_MCP_GATEWAY_MAX_RESPONSE_BYTES
}

/// Declarative YAML/env configuration for the optional Unified MCP Gateway (`mcp_gateway.*`).
///
/// Disabled by default (`enabled: false`) so headless IdP deployments incur zero overhead.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpGatewayServerConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub allow_private_upstreams: bool,
    #[serde(default = "default_mcp_gateway_timeout_secs")]
    pub default_timeout_secs: u32,
    #[serde(default = "default_mcp_gateway_max_response_bytes")]
    pub max_response_bytes: usize,
    #[serde(default = "default_mcp_gateway_tool_rate_limit_per_minute")]
    pub tool_rate_limit_per_minute: u32,
    #[serde(default = "default_mcp_gateway_user_rate_limit_per_minute")]
    pub user_rate_limit_per_minute: u32,
}

impl Default for McpGatewayServerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allow_private_upstreams: false,
            default_timeout_secs: default_mcp_gateway_timeout_secs(),
            max_response_bytes: default_mcp_gateway_max_response_bytes(),
            tool_rate_limit_per_minute: default_mcp_gateway_tool_rate_limit_per_minute(),
            user_rate_limit_per_minute: default_mcp_gateway_user_rate_limit_per_minute(),
        }
    }
}

/// Validated runtime configuration for the optional Unified MCP Gateway stored in `RuntimeConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpGatewayRuntimeConfig {
    pub enabled: bool,
    pub allow_private_upstreams: bool,
    pub default_timeout_secs: u32,
    pub max_response_bytes: usize,
    pub tool_rate_limit_per_minute: u32,
    pub user_rate_limit_per_minute: u32,
}

impl Default for McpGatewayRuntimeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allow_private_upstreams: false,
            default_timeout_secs: default_mcp_gateway_timeout_secs(),
            max_response_bytes: default_mcp_gateway_max_response_bytes(),
            tool_rate_limit_per_minute: default_mcp_gateway_tool_rate_limit_per_minute(),
            user_rate_limit_per_minute: default_mcp_gateway_user_rate_limit_per_minute(),
        }
    }
}

/// Validates declarative `mcp_gateway.*` configuration.
pub fn validate_mcp_gateway_config(
    cfg: &McpGatewayServerConfig,
) -> anyhow::Result<McpGatewayRuntimeConfig> {
    let timeout_i32 = i32::try_from(cfg.default_timeout_secs).map_err(|_| {
        anyhow::anyhow!("invalid mcp_gateway.default_timeout_secs: value out of range")
    })?;
    idwick_core::domain::validate_mcp_server_timeout_secs(timeout_i32)
        .map_err(|err| anyhow::anyhow!("invalid mcp_gateway.default_timeout_secs: {err}"))?;

    let min_bytes = idwick_core::domain::MIN_MCP_GATEWAY_MAX_RESPONSE_BYTES;
    let max_bytes = idwick_core::domain::MAX_MCP_GATEWAY_MAX_RESPONSE_BYTES;
    if !(min_bytes..=max_bytes).contains(&cfg.max_response_bytes) {
        anyhow::bail!(
            "invalid mcp_gateway.max_response_bytes: must be between {min_bytes} and {max_bytes}"
        );
    }

    let max_rl = idwick_core::domain::MAX_MCP_GATEWAY_RATE_LIMIT_PER_MINUTE;
    if cfg.tool_rate_limit_per_minute == 0 || cfg.tool_rate_limit_per_minute > max_rl {
        anyhow::bail!(
            "invalid mcp_gateway.tool_rate_limit_per_minute: must be between 1 and {max_rl}"
        );
    }
    if cfg.user_rate_limit_per_minute == 0 || cfg.user_rate_limit_per_minute > max_rl {
        anyhow::bail!(
            "invalid mcp_gateway.user_rate_limit_per_minute: must be between 1 and {max_rl}"
        );
    }

    Ok(McpGatewayRuntimeConfig {
        enabled: cfg.enabled,
        allow_private_upstreams: cfg.allow_private_upstreams,
        default_timeout_secs: cfg.default_timeout_secs,
        max_response_bytes: cfg.max_response_bytes,
        tool_rate_limit_per_minute: cfg.tool_rate_limit_per_minute,
        user_rate_limit_per_minute: cfg.user_rate_limit_per_minute,
    })
}

fn default_mcp_gateway_tool_rate_limit_per_minute() -> u32 {
    idwick_core::domain::DEFAULT_MCP_GATEWAY_TOOL_RATE_LIMIT_PER_MINUTE
}

fn default_mcp_gateway_user_rate_limit_per_minute() -> u32 {
    idwick_core::domain::DEFAULT_MCP_GATEWAY_USER_RATE_LIMIT_PER_MINUTE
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

pub(super) fn validate_impersonation_config(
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
