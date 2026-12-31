//! Declarative non-secret configuration export (`idwick config export`) and atomic
//! validated import (`idwick config import`).
//!
//! Security invariants:
//! - Export NEVER includes secrets, password hashes, signing keys, users, sessions, invites,
//!   or `audit_logs`.
//! - Import validates EVERY resource before opening the write transaction (RFC 8252 §7.1
//!   redirect URIs, strict `http(s)` logout URIs, SSRF guard on outbound URLs & SMTP host,
//!   governance bounds, duplicate detection, and `schema_version == 1`).
//! - Existing `oauth_clients`, `webhook_endpoints`, and `email_smtp_config` preserve their
//!   stored secrets/hashes untouched.
//! - New confidential `oauth_clients` and new `webhook_endpoints` FAIL CLOSED unless either
//!   `*_env` is provided or `--generate-missing-secrets` is passed explicitly.
//! - `--secrets-out` writes generated secrets atomically with `0o600` permissions on Unix.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::Context;
use idwick_core::ExposeSecret;
use idwick_core::clock::Clock;
use idwick_core::domain::{
    AccountDeletionMode, AuditLogEntry, CustomClaimsConfig, DEFAULT_DCR_IDLE_TTL_DAYS,
    DEFAULT_DCR_MAX_ACTIVE_CLIENTS, DEFAULT_DCR_RATE_LIMIT_PER_HOUR,
    DEFAULT_MCP_PROTECTED_RESOURCE_METADATA_ENABLED, DEFAULT_OAUTH_GRANTS,
    DEFAULT_PAT_MAX_ACTIVE_PER_USER, DEFAULT_PAT_MAX_TTL_DAYS, DcrMode, GRANT_AUTHORIZATION_CODE,
    GRANT_CLIENT_CREDENTIALS, OAuthClient, RegistrationMode, SUPPORTED_OAUTH_GRANTS,
    SigningAlgorithm, SmtpTlsMode, StoredEmailSmtpConfig, StoredGovernanceSettings,
    WebhookEndpoint, normalize_allowed_email_domains, normalize_and_validate_email,
    normalize_and_validate_pat_custom_scopes, validate_allowed_resources,
    validate_custom_claims_config, validate_dcr_idle_ttl_days, validate_dcr_max_active_clients,
    validate_dcr_rate_limit_per_hour, validate_default_acr_values, validate_default_max_age_secs,
    validate_pat_max_active_per_user, validate_pat_max_ttl_days,
    validate_privacy_deletion_grace_period_days, validate_security_alerts_cooldown_secs,
    validate_security_alerts_revoke_link_ttl_secs, validate_sensitive_action_max_age_secs,
    validate_webhook_events,
};
use idwick_core::ids::{AuditLogId, ClientId, WebhookEndpointId};
use idwick_core::ports::{KeyCipher, Storage};
use idwick_core::secrets::SecretString;
use idwick_crypto::{generate_opaque_token, hash_client_secret};
use idwick_oidc::{validate_oauth_redirect_uri_syntax, validate_redirect_uri_syntax};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::config::DEFAULT_SMTP_TIMEOUT_SECS;
use crate::outbox::{validate_outbound_host, validate_outbound_url};

/// Current supported schema version for `idwick config export` / `import`.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

const MAX_CLIENT_NAME_LEN: usize = 128;
const MAX_REDIRECT_URIS: usize = 50;
const MAX_ALLOWED_SCOPES: usize = 50;
const MAX_ENV_SECRET_LEN: usize = 1024;

/// Supported serialization formats for `idwick config export` / `import`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigExportFormat {
    Yaml,
    Json,
}

impl ConfigExportFormat {
    /// Infers serialization format from a file extension (defaults to `Yaml`).
    #[must_use]
    pub fn from_path_hint(path: &Path) -> Self {
        match path
            .extension()
            .and_then(std::ffi::OsStr::to_str)
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("json") => Self::Json,
            _ => Self::Yaml,
        }
    }
}

/// Top-level versioned declarative configuration document (strictly non-secret on export).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclarativeInstanceConfig {
    pub schema_version: u32,
    #[serde(default)]
    pub oauth_clients: Vec<ExportedOAuthClient>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub governance_settings: Option<ExportedGovernanceSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_smtp: Option<ExportedEmailSmtpConfig>,
    #[serde(default)]
    pub webhook_endpoints: Vec<ExportedWebhookEndpoint>,
}

/// Non-secret OAuth2/OIDC client definition for declarative export/import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedOAuthClient {
    pub client_id: String,
    pub name: String,
    #[serde(default)]
    pub is_public: bool,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    #[serde(default)]
    pub allowed_scopes: Vec<String>,
    #[serde(default = "default_oauth_grants")]
    pub allowed_grants: Vec<String>,
    #[serde(default)]
    pub signing_algorithm: SigningAlgorithm,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backchannel_logout_uri: Option<String>,
    #[serde(default)]
    pub backchannel_logout_session_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_claims_config: Option<CustomClaimsConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_max_age_secs: Option<u64>,
    #[serde(default)]
    pub default_acr_values: Vec<String>,
    #[serde(default)]
    pub require_pushed_authorization_requests: bool,
    #[serde(default)]
    pub allow_pat_introspection: bool,
    #[serde(default)]
    pub allowed_resources: Vec<String>,
    /// Import-only environment variable name containing a client secret for newly created
    /// confidential clients (NEVER exported).
    #[serde(default, skip_serializing)]
    pub client_secret_env: Option<String>,
}

/// Runtime governance settings override for declarative export/import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedGovernanceSettings {
    pub registration_mode: RegistrationMode,
    #[serde(default)]
    pub allowed_email_domains: Vec<String>,
    #[serde(default = "default_true")]
    pub allow_existing_users_outside_domains: bool,
    pub sensitive_action_max_age_secs: u64,
    pub security_alerts_enabled: bool,
    pub security_alerts_revoke_link_ttl_secs: u64,
    pub security_alerts_cooldown_secs: u64,
    pub privacy_data_export_enabled: bool,
    pub privacy_account_deletion_mode: AccountDeletionMode,
    pub privacy_deletion_grace_period_days: u32,
    #[serde(default = "default_true")]
    pub pat_enabled: bool,
    #[serde(default = "default_pat_max_active_per_user")]
    pub pat_max_active_per_user: u32,
    #[serde(default = "default_pat_max_ttl_days")]
    pub pat_max_ttl_days: u32,
    #[serde(default)]
    pub pat_allow_non_expiring: bool,
    #[serde(default)]
    pub pat_custom_scopes: Vec<String>,
    #[serde(default)]
    pub mcp_dcr_mode: DcrMode,
    #[serde(default = "default_mcp_dcr_max_active_clients")]
    pub mcp_dcr_max_active_clients: u32,
    #[serde(default = "default_mcp_dcr_idle_ttl_days")]
    pub mcp_dcr_idle_ttl_days: u32,
    #[serde(default = "default_mcp_dcr_rate_limit_per_hour")]
    pub mcp_dcr_rate_limit_per_hour: u32,
    #[serde(default = "default_mcp_protected_resource_metadata_enabled")]
    pub mcp_protected_resource_metadata_enabled: bool,
}

const fn default_pat_max_active_per_user() -> u32 {
    DEFAULT_PAT_MAX_ACTIVE_PER_USER
}

const fn default_pat_max_ttl_days() -> u32 {
    DEFAULT_PAT_MAX_TTL_DAYS
}

const fn default_mcp_dcr_max_active_clients() -> u32 {
    DEFAULT_DCR_MAX_ACTIVE_CLIENTS
}

const fn default_mcp_dcr_idle_ttl_days() -> u32 {
    DEFAULT_DCR_IDLE_TTL_DAYS
}

const fn default_mcp_dcr_rate_limit_per_hour() -> u32 {
    DEFAULT_DCR_RATE_LIMIT_PER_HOUR
}

const fn default_mcp_protected_resource_metadata_enabled() -> bool {
    DEFAULT_MCP_PROTECTED_RESOURCE_METADATA_ENABLED
}

/// Non-secret SMTP metadata for declarative export/import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedEmailSmtpConfig {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub tls_mode: SmtpTlsMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub from_address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_name: Option<String>,
    #[serde(default = "default_smtp_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default = "default_true")]
    pub magic_link_enabled: bool,
    #[serde(default = "default_true")]
    pub otp_enabled: bool,
    /// Import-only environment variable name containing an SMTP password (NEVER exported).
    #[serde(default, skip_serializing)]
    pub password_env: Option<String>,
}

/// Non-secret webhook endpoint metadata for declarative export/import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedWebhookEndpoint {
    /// Stable webhook endpoint UUID for deterministic round-trip matching (especially when
    /// multiple endpoints share a destination URL). Optional in hand-written configs: when
    /// omitted, matching falls back to a unique existing endpoint with the same URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<WebhookEndpointId>,
    pub url: String,
    pub events: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Import-only environment variable name containing the HMAC signing secret for newly
    /// created webhook endpoints (NEVER exported).
    #[serde(default, skip_serializing)]
    pub signing_secret_env: Option<String>,
}

fn default_oauth_grants() -> Vec<String> {
    DEFAULT_OAUTH_GRANTS
        .iter()
        .map(|g| (*g).to_owned())
        .collect()
}

const fn default_true() -> bool {
    true
}

const fn default_smtp_timeout_secs() -> u64 {
    DEFAULT_SMTP_TIMEOUT_SECS
}

/// Action taken (or planned in `--dry-run`) for a single declarative resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceDiffAction {
    Create,
    Update,
    Unchanged,
    Prune,
}

impl ResourceDiffAction {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update",
            Self::Unchanged => "unchanged",
            Self::Prune => "prune",
        }
    }
}

/// Diff entry for a single named resource (`oauth_clients` or `webhook_endpoints`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceDiffItem {
    pub id: String,
    pub action: ResourceDiffAction,
    pub secret_generated: bool,
}

/// Options controlling `idwick config import`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConfigImportOptions {
    pub dry_run: bool,
    pub prune: bool,
    pub generate_missing_secrets: bool,
    pub allow_private_ips: bool,
}

/// One-time generated secrets returned by `idwick config import --generate-missing-secrets`.
/// Custom `Debug` redacts all secret values so they can never accidentally leak to logs.
#[derive(Clone, Default)]
pub struct GeneratedSecretsOutput {
    pub oauth_clients: BTreeMap<String, SecretString>,
    pub webhook_endpoints: BTreeMap<String, SecretString>,
}

impl GeneratedSecretsOutput {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.oauth_clients.is_empty() && self.webhook_endpoints.is_empty()
    }

    #[must_use]
    pub fn count(&self) -> usize {
        self.oauth_clients.len() + self.webhook_endpoints.len()
    }

    /// Serializes generated secrets as pretty JSON for stdout or `--secrets-out`.
    pub fn to_pretty_json(&self) -> anyhow::Result<String> {
        let clients: BTreeMap<&str, &str> = self
            .oauth_clients
            .iter()
            .map(|(k, v)| (k.as_str(), v.expose_secret()))
            .collect();
        let webhooks: BTreeMap<&str, &str> = self
            .webhook_endpoints
            .iter()
            .map(|(k, v)| (k.as_str(), v.expose_secret()))
            .collect();
        serde_json::to_string_pretty(&json!({
            "oauth_clients": clients,
            "webhook_endpoints": webhooks,
        }))
        .context("failed to serialize generated secrets output")
    }
}

impl std::fmt::Debug for GeneratedSecretsOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let client_ids: Vec<&str> = self.oauth_clients.keys().map(String::as_str).collect();
        let webhook_urls: Vec<&str> = self.webhook_endpoints.keys().map(String::as_str).collect();
        f.debug_struct("GeneratedSecretsOutput")
            .field("oauth_client_ids", &client_ids)
            .field("webhook_urls", &webhook_urls)
            .finish()
    }
}

/// Structured diff report returned by `idwick config import`.
#[derive(Debug, Clone)]
pub struct ConfigImportReport {
    pub dry_run: bool,
    pub prune: bool,
    pub oauth_clients: Vec<ResourceDiffItem>,
    pub webhook_endpoints: Vec<ResourceDiffItem>,
    pub governance_settings: Option<ResourceDiffAction>,
    pub email_smtp: Option<ResourceDiffAction>,
    pub generated_secrets: GeneratedSecretsOutput,
}

impl From<&OAuthClient> for ExportedOAuthClient {
    fn from(c: &OAuthClient) -> Self {
        Self {
            client_id: c.client_id.as_str().to_owned(),
            name: c.name.clone(),
            is_public: c.is_public,
            redirect_uris: c.redirect_uris.clone(),
            post_logout_redirect_uris: c.post_logout_redirect_uris.clone(),
            allowed_scopes: c.allowed_scopes.clone(),
            allowed_grants: c.allowed_grants.clone(),
            signing_algorithm: c.signing_algorithm,
            backchannel_logout_uri: c.backchannel_logout_uri.clone(),
            backchannel_logout_session_required: c.backchannel_logout_session_required,
            custom_claims_config: c.custom_claims_config.clone(),
            default_max_age_secs: c.default_max_age_secs,
            default_acr_values: c.default_acr_values.clone(),
            require_pushed_authorization_requests: c.require_pushed_authorization_requests,
            allow_pat_introspection: c.allow_pat_introspection,
            allowed_resources: c.allowed_resources.clone(),
            client_secret_env: None,
        }
    }
}

impl From<&StoredGovernanceSettings> for ExportedGovernanceSettings {
    fn from(g: &StoredGovernanceSettings) -> Self {
        Self {
            registration_mode: g.registration_mode,
            allowed_email_domains: g.allowed_email_domains.clone(),
            allow_existing_users_outside_domains: g.allow_existing_users_outside_domains,
            sensitive_action_max_age_secs: g.sensitive_action_max_age_secs,
            security_alerts_enabled: g.security_alerts_enabled,
            security_alerts_revoke_link_ttl_secs: g.security_alerts_revoke_link_ttl_secs,
            security_alerts_cooldown_secs: g.security_alerts_cooldown_secs,
            privacy_data_export_enabled: g.privacy_data_export_enabled,
            privacy_account_deletion_mode: g.privacy_account_deletion_mode,
            privacy_deletion_grace_period_days: g.privacy_deletion_grace_period_days,
            pat_enabled: g.pat_enabled,
            pat_max_active_per_user: g.pat_max_active_per_user,
            pat_max_ttl_days: g.pat_max_ttl_days,
            pat_allow_non_expiring: g.pat_allow_non_expiring,
            pat_custom_scopes: g.pat_custom_scopes.clone(),
            mcp_dcr_mode: g.mcp_dcr_mode,
            mcp_dcr_max_active_clients: g.mcp_dcr_max_active_clients,
            mcp_dcr_idle_ttl_days: g.mcp_dcr_idle_ttl_days,
            mcp_dcr_rate_limit_per_hour: g.mcp_dcr_rate_limit_per_hour,
            mcp_protected_resource_metadata_enabled: g.mcp_protected_resource_metadata_enabled,
        }
    }
}

impl From<&StoredEmailSmtpConfig> for ExportedEmailSmtpConfig {
    fn from(s: &StoredEmailSmtpConfig) -> Self {
        Self {
            enabled: s.enabled,
            host: s.host.clone(),
            port: s.port,
            tls_mode: s.tls_mode,
            username: s.username.clone(),
            from_address: s.from_address.clone(),
            from_name: s.from_name.clone(),
            timeout_secs: s.timeout_secs,
            magic_link_enabled: s.magic_link_enabled,
            otp_enabled: s.otp_enabled,
            password_env: None,
        }
    }
}

impl From<&WebhookEndpoint> for ExportedWebhookEndpoint {
    fn from(w: &WebhookEndpoint) -> Self {
        Self {
            id: Some(w.id),
            url: w.url.clone(),
            events: w.events.clone(),
            enabled: w.enabled,
            signing_secret_env: None,
        }
    }
}

/// Exports strictly non-secret instance configuration deterministically sorted for GitOps diffs.
pub async fn export_config_cli(storage: &dyn Storage) -> anyhow::Result<DeclarativeInstanceConfig> {
    let mut tx = storage
        .begin()
        .await
        .map_err(|err| anyhow::anyhow!("failed to start config export transaction: {err}"))?;

    let mut clients = tx
        .list_oauth_clients()
        .await
        .map_err(|err| anyhow::anyhow!("failed to list oauth_clients: {err}"))?;
    clients.sort_by(|a, b| a.client_id.as_str().cmp(b.client_id.as_str()));

    let governance = tx
        .get_governance_settings()
        .await
        .map_err(|err| anyhow::anyhow!("failed to load governance_settings: {err}"))?;

    let email_smtp = tx
        .get_email_smtp_config()
        .await
        .map_err(|err| anyhow::anyhow!("failed to load email_smtp_config: {err}"))?;

    let mut webhooks = tx
        .list_webhook_endpoints()
        .await
        .map_err(|err| anyhow::anyhow!("failed to list webhook_endpoints: {err}"))?;
    webhooks.sort_by(|a, b| a.url.cmp(&b.url).then_with(|| a.id.cmp(&b.id)));

    tx.commit()
        .await
        .map_err(|err| anyhow::anyhow!("failed to commit config export read tx: {err}"))?;

    Ok(DeclarativeInstanceConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        oauth_clients: clients.iter().map(ExportedOAuthClient::from).collect(),
        governance_settings: governance.as_ref().map(ExportedGovernanceSettings::from),
        email_smtp: email_smtp.as_ref().map(ExportedEmailSmtpConfig::from),
        webhook_endpoints: webhooks.iter().map(ExportedWebhookEndpoint::from).collect(),
    })
}

/// Serializes a declarative config document as YAML or pretty JSON.
pub fn serialize_config(
    config: &DeclarativeInstanceConfig,
    format: ConfigExportFormat,
) -> anyhow::Result<String> {
    match format {
        ConfigExportFormat::Yaml => serde_saphyr::to_string(config)
            .context("failed to serialize declarative config as YAML"),
        ConfigExportFormat::Json => serde_json::to_string_pretty(config)
            .context("failed to serialize declarative config as JSON"),
    }
}

/// Parses a YAML or JSON declarative config document, auto-detecting format and enforcing
/// `schema_version == 1`.
pub fn parse_declarative_config(
    raw: &str,
    format_hint: Option<ConfigExportFormat>,
) -> anyhow::Result<DeclarativeInstanceConfig> {
    let trimmed = raw.trim_start();
    let format = format_hint.unwrap_or_else(|| {
        if trimmed.starts_with('{') {
            ConfigExportFormat::Json
        } else {
            ConfigExportFormat::Yaml
        }
    });

    let parsed: DeclarativeInstanceConfig = match format {
        ConfigExportFormat::Json => serde_json::from_str(raw)
            .context("failed to parse declarative JSON config (check schema and unknown fields)")?,
        ConfigExportFormat::Yaml => serde_saphyr::from_str(raw)
            .context("failed to parse declarative YAML config (check schema and unknown fields)")?,
    };

    if parsed.schema_version != CONFIG_SCHEMA_VERSION {
        anyhow::bail!(
            "unsupported declarative config schema_version {} (expected {CONFIG_SCHEMA_VERSION})",
            parsed.schema_version
        );
    }

    Ok(parsed)
}

/// Imports declarative configuration using process environment variables for `*_env` secret pointers.
pub async fn import_config_cli(
    storage: &dyn Storage,
    cipher: &dyn KeyCipher,
    clock: &dyn Clock,
    raw_config: &str,
    format_hint: Option<ConfigExportFormat>,
    opts: &ConfigImportOptions,
) -> anyhow::Result<ConfigImportReport> {
    import_config_cli_with_secrets_out(storage, cipher, clock, raw_config, format_hint, opts, None)
        .await
}

/// Imports declarative configuration using process environment variables for `*_env` secret pointers
/// and, when `secrets_out` is provided and new secrets are generated, stages and fsyncs the
/// protected temporary secrets file BEFORE committing the database transaction, then atomically
/// renames it into place after commit.
pub async fn import_config_cli_with_secrets_out(
    storage: &dyn Storage,
    cipher: &dyn KeyCipher,
    clock: &dyn Clock,
    raw_config: &str,
    format_hint: Option<ConfigExportFormat>,
    opts: &ConfigImportOptions,
    secrets_out: Option<&Path>,
) -> anyhow::Result<ConfigImportReport> {
    import_config_cli_with_env_and_secrets_out(
        storage,
        cipher,
        clock,
        raw_config,
        format_hint,
        opts,
        |var_name| std::env::var(var_name).ok(),
        secrets_out,
    )
    .await
}

struct ValidatedClientSpec {
    client_id: ClientId,
    name: String,
    is_public: bool,
    redirect_uris: Vec<String>,
    post_logout_redirect_uris: Vec<String>,
    allowed_scopes: Vec<String>,
    allowed_grants: Vec<String>,
    signing_algorithm: SigningAlgorithm,
    backchannel_logout_uri: Option<String>,
    backchannel_logout_session_required: bool,
    custom_claims_config: Option<CustomClaimsConfig>,
    default_max_age_secs: Option<u64>,
    default_acr_values: Vec<String>,
    require_pushed_authorization_requests: bool,
    allow_pat_introspection: bool,
    allowed_resources: Vec<String>,
    client_secret_env: Option<String>,
}

struct ValidatedWebhookSpec {
    id: Option<WebhookEndpointId>,
    url: String,
    events: Vec<String>,
    enabled: bool,
    signing_secret_env: Option<String>,
}

struct ValidatedSmtpSpec {
    enabled: bool,
    host: String,
    port: u16,
    tls_mode: SmtpTlsMode,
    username: Option<String>,
    from_address: String,
    from_name: Option<String>,
    timeout_secs: u64,
    magic_link_enabled: bool,
    otp_enabled: bool,
    password_env: Option<String>,
}

fn validate_client_uris(
    uris: &[String],
    field_name: &str,
    require_non_empty: bool,
    allow_native_reverse_dns: bool,
    client_id: &str,
) -> anyhow::Result<Vec<String>> {
    if require_non_empty && uris.is_empty() {
        anyhow::bail!("oauth client '{client_id}': {field_name} must contain at least one URI");
    }
    if uris.len() > MAX_REDIRECT_URIS {
        anyhow::bail!(
            "oauth client '{client_id}': {field_name} must not exceed {MAX_REDIRECT_URIS} entries"
        );
    }
    let mut validated = Vec::with_capacity(uris.len());
    for uri in uris {
        if uri.contains('*') {
            anyhow::bail!(
                "oauth client '{client_id}': {field_name} entry '{uri}' must not contain wildcards"
            );
        }
        let syntax_res = if allow_native_reverse_dns {
            validate_oauth_redirect_uri_syntax(uri)
        } else {
            validate_redirect_uri_syntax(uri)
        };
        syntax_res.map_err(|err| {
            anyhow::anyhow!("oauth client '{client_id}': invalid {field_name} '{uri}': {err}")
        })?;
        if !validated.iter().any(|existing: &String| existing == uri) {
            validated.push(uri.clone());
        }
    }
    Ok(validated)
}

fn validate_client_scopes(
    scopes: &[String],
    default_openid: bool,
    client_id: &str,
) -> anyhow::Result<Vec<String>> {
    if scopes.len() > MAX_ALLOWED_SCOPES {
        anyhow::bail!(
            "oauth client '{client_id}': allowed_scopes must not exceed {MAX_ALLOWED_SCOPES} entries"
        );
    }
    let mut out = Vec::with_capacity(scopes.len());
    for scope in scopes {
        let trimmed = scope.trim();
        if trimmed.is_empty()
            || trimmed.len() > 64
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
        {
            anyhow::bail!("oauth client '{client_id}': invalid scope token '{scope}'");
        }
        if !out.iter().any(|existing: &String| existing == trimmed) {
            out.push(trimmed.to_owned());
        }
    }
    if default_openid && out.is_empty() {
        out.push("openid".to_owned());
    }
    Ok(out)
}

fn validate_client_grants(
    grants: &[String],
    is_public: bool,
    client_id: &str,
) -> anyhow::Result<Vec<String>> {
    if grants.is_empty() {
        anyhow::bail!(
            "oauth client '{client_id}': allowed_grants must contain at least one grant type"
        );
    }
    let mut out = Vec::with_capacity(grants.len());
    for grant in grants {
        let trimmed = grant.trim();
        if !SUPPORTED_OAUTH_GRANTS.contains(&trimmed) {
            anyhow::bail!("oauth client '{client_id}': unsupported grant type '{grant}'");
        }
        if !out.iter().any(|existing: &String| existing == trimmed) {
            out.push(trimmed.to_owned());
        }
    }
    if is_public && out.iter().any(|g| g == GRANT_CLIENT_CREDENTIALS) {
        anyhow::bail!(
            "oauth client '{client_id}': public clients cannot enable the client_credentials grant"
        );
    }
    Ok(out)
}

fn validate_env_var_name(raw: &str, context_label: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    let valid = !trimmed.is_empty()
        && trimmed.len() <= 128
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !valid {
        anyhow::bail!("{context_label}: invalid environment variable name '{raw}'");
    }
    Ok(trimmed.to_owned())
}

fn read_env_secret<F>(
    env_lookup: &F,
    var_name: &str,
    context_label: &str,
) -> anyhow::Result<SecretString>
where
    F: Fn(&str) -> Option<String>,
{
    let raw = env_lookup(var_name).ok_or_else(|| {
        anyhow::anyhow!("{context_label}: environment variable '{var_name}' is not set")
    })?;
    if raw.is_empty() || raw.len() > MAX_ENV_SECRET_LEN || raw.chars().any(char::is_control) {
        anyhow::bail!(
            "{context_label}: environment variable '{var_name}' must be a non-empty printable secret (<= {MAX_ENV_SECRET_LEN} bytes)"
        );
    }
    Ok(SecretString::from(raw))
}

fn validate_clients(
    clients: &[ExportedOAuthClient],
    allow_private_ips: bool,
) -> anyhow::Result<Vec<ValidatedClientSpec>> {
    let mut seen_ids = BTreeSet::new();
    let mut validated = Vec::with_capacity(clients.len());

    for raw in clients {
        let client_id = ClientId::new(&raw.client_id)
            .map_err(|err| anyhow::anyhow!("invalid client_id '{}': {err}", raw.client_id))?;
        if !seen_ids.insert(client_id.as_str().to_owned()) {
            anyhow::bail!(
                "duplicate oauth client_id '{}' in config",
                client_id.as_str()
            );
        }

        let name = raw.name.trim();
        if name.len() > MAX_CLIENT_NAME_LEN || name.chars().any(char::is_control) {
            anyhow::bail!(
                "oauth client '{}': name must be <= {MAX_CLIENT_NAME_LEN} printable bytes",
                client_id.as_str()
            );
        }

        let allowed_grants =
            validate_client_grants(&raw.allowed_grants, raw.is_public, client_id.as_str())?;
        let has_auth_code = allowed_grants.iter().any(|g| g == GRANT_AUTHORIZATION_CODE);

        let redirect_uris = validate_client_uris(
            &raw.redirect_uris,
            "redirect_uris",
            has_auth_code,
            true,
            client_id.as_str(),
        )?;
        let post_logout_redirect_uris = validate_client_uris(
            &raw.post_logout_redirect_uris,
            "post_logout_redirect_uris",
            false,
            false,
            client_id.as_str(),
        )?;

        let backchannel_logout_uri = match raw.backchannel_logout_uri.as_deref() {
            Some(uri) if !uri.trim().is_empty() => {
                let trimmed = uri.trim();
                if trimmed.contains('*') {
                    anyhow::bail!(
                        "oauth client '{}': backchannel_logout_uri must not contain wildcards",
                        client_id.as_str()
                    );
                }
                validate_redirect_uri_syntax(trimmed).map_err(|err| {
                    anyhow::anyhow!(
                        "oauth client '{}': invalid backchannel_logout_uri: {err}",
                        client_id.as_str()
                    )
                })?;
                validate_outbound_url(trimmed, allow_private_ips).map_err(|err| {
                    anyhow::anyhow!(
                        "oauth client '{}': backchannel_logout_uri failed SSRF check: {err}",
                        client_id.as_str()
                    )
                })?;
                Some(trimmed.to_owned())
            }
            _ => None,
        };

        let allowed_scopes =
            validate_client_scopes(&raw.allowed_scopes, has_auth_code, client_id.as_str())?;

        if let Some(ref cfg) = raw.custom_claims_config {
            validate_custom_claims_config(cfg).map_err(|err| {
                anyhow::anyhow!(
                    "oauth client '{}': invalid custom_claims_config: {err}",
                    client_id.as_str()
                )
            })?;
        }

        let default_max_age_secs = validate_default_max_age_secs(raw.default_max_age_secs)
            .map_err(|err| {
                anyhow::anyhow!(
                    "oauth client '{}': invalid default_max_age_secs: {err}",
                    client_id.as_str()
                )
            })?;
        let default_acr_values =
            validate_default_acr_values(&raw.default_acr_values).map_err(|err| {
                anyhow::anyhow!(
                    "oauth client '{}': invalid default_acr_values: {err}",
                    client_id.as_str()
                )
            })?;

        if raw.is_public && raw.allow_pat_introspection {
            anyhow::bail!(
                "oauth client '{}': public clients cannot enable allow_pat_introspection",
                client_id.as_str()
            );
        }
        let allowed_resources =
            validate_allowed_resources(&raw.allowed_resources).map_err(|err| {
                anyhow::anyhow!(
                    "oauth client '{}' invalid allowed_resources: {err}",
                    client_id.as_str()
                )
            })?;

        let client_secret_env = match raw.client_secret_env.as_deref() {
            Some(var) if raw.is_public => {
                anyhow::bail!(
                    "public oauth client '{}' must not specify client_secret_env ('{var}')",
                    client_id.as_str()
                );
            }
            Some(var) => Some(validate_env_var_name(
                var,
                &format!("oauth client '{}'", client_id.as_str()),
            )?),
            None => None,
        };

        validated.push(ValidatedClientSpec {
            client_id,
            name: name.to_owned(),
            is_public: raw.is_public,
            redirect_uris,
            post_logout_redirect_uris,
            allowed_scopes,
            allowed_grants,
            signing_algorithm: raw.signing_algorithm,
            backchannel_logout_uri,
            backchannel_logout_session_required: raw.backchannel_logout_session_required,
            custom_claims_config: raw.custom_claims_config.clone(),
            default_max_age_secs,
            default_acr_values,
            require_pushed_authorization_requests: raw.require_pushed_authorization_requests,
            allow_pat_introspection: raw.allow_pat_introspection,
            allowed_resources,
            client_secret_env,
        });
    }

    Ok(validated)
}

fn validate_governance(
    raw: &ExportedGovernanceSettings,
) -> anyhow::Result<ExportedGovernanceSettings> {
    let allowed_email_domains = normalize_allowed_email_domains(&raw.allowed_email_domains)
        .map_err(|err| anyhow::anyhow!("governance_settings: {err}"))?;
    let sensitive_action_max_age_secs =
        validate_sensitive_action_max_age_secs(raw.sensitive_action_max_age_secs)
            .map_err(|err| anyhow::anyhow!("governance_settings: {err}"))?;
    let security_alerts_revoke_link_ttl_secs =
        validate_security_alerts_revoke_link_ttl_secs(raw.security_alerts_revoke_link_ttl_secs)
            .map_err(|err| anyhow::anyhow!("governance_settings: {err}"))?;
    let security_alerts_cooldown_secs =
        validate_security_alerts_cooldown_secs(raw.security_alerts_cooldown_secs)
            .map_err(|err| anyhow::anyhow!("governance_settings: {err}"))?;
    let privacy_deletion_grace_period_days =
        validate_privacy_deletion_grace_period_days(raw.privacy_deletion_grace_period_days)
            .map_err(|err| anyhow::anyhow!("governance_settings: {err}"))?;
    let pat_max_active_per_user = validate_pat_max_active_per_user(raw.pat_max_active_per_user)
        .map_err(|err| anyhow::anyhow!("governance_settings: {err}"))?;
    let pat_max_ttl_days = validate_pat_max_ttl_days(raw.pat_max_ttl_days)
        .map_err(|err| anyhow::anyhow!("governance_settings: {err}"))?;
    let pat_custom_scopes = normalize_and_validate_pat_custom_scopes(&raw.pat_custom_scopes)
        .map_err(|err| anyhow::anyhow!("governance_settings: {err}"))?;
    let mcp_dcr_max_active_clients =
        validate_dcr_max_active_clients(raw.mcp_dcr_max_active_clients)
            .map_err(|err| anyhow::anyhow!("governance_settings: {err}"))?;
    let mcp_dcr_idle_ttl_days = validate_dcr_idle_ttl_days(raw.mcp_dcr_idle_ttl_days)
        .map_err(|err| anyhow::anyhow!("governance_settings: {err}"))?;
    let mcp_dcr_rate_limit_per_hour =
        validate_dcr_rate_limit_per_hour(raw.mcp_dcr_rate_limit_per_hour)
            .map_err(|err| anyhow::anyhow!("governance_settings: {err}"))?;

    Ok(ExportedGovernanceSettings {
        registration_mode: raw.registration_mode,
        allowed_email_domains,
        allow_existing_users_outside_domains: raw.allow_existing_users_outside_domains,
        sensitive_action_max_age_secs,
        security_alerts_enabled: raw.security_alerts_enabled,
        security_alerts_revoke_link_ttl_secs,
        security_alerts_cooldown_secs,
        privacy_data_export_enabled: raw.privacy_data_export_enabled,
        privacy_account_deletion_mode: raw.privacy_account_deletion_mode,
        privacy_deletion_grace_period_days,
        pat_enabled: raw.pat_enabled,
        pat_max_active_per_user,
        pat_max_ttl_days,
        pat_allow_non_expiring: raw.pat_allow_non_expiring,
        pat_custom_scopes,
        mcp_dcr_mode: raw.mcp_dcr_mode,
        mcp_dcr_max_active_clients,
        mcp_dcr_idle_ttl_days,
        mcp_dcr_rate_limit_per_hour,
        mcp_protected_resource_metadata_enabled: raw.mcp_protected_resource_metadata_enabled,
    })
}

fn validate_smtp(
    raw: &ExportedEmailSmtpConfig,
    allow_private_ips: bool,
) -> anyhow::Result<ValidatedSmtpSpec> {
    let host = raw.host.trim();
    if host.is_empty()
        || host.len() > 255
        || host.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        anyhow::bail!("email_smtp.host must be a valid non-empty hostname without whitespace");
    }
    validate_outbound_host(host, allow_private_ips)
        .map_err(|err| anyhow::anyhow!("email_smtp.host failed SSRF check: {err}"))?;
    if raw.port == 0 {
        anyhow::bail!("email_smtp.port must be between 1 and 65535");
    }
    let from_address = normalize_and_validate_email(&raw.from_address)
        .map_err(|err| anyhow::anyhow!("email_smtp.from_address: {err}"))?;
    let from_name = raw
        .from_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.len() > 128 || s.chars().any(char::is_control) {
                anyhow::bail!("email_smtp.from_name must be <= 128 printable characters");
            }
            Ok(s.to_owned())
        })
        .transpose()?;
    let username = raw
        .username
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.len() > 256 || s.chars().any(char::is_control) {
                anyhow::bail!("email_smtp.username must be <= 256 printable characters");
            }
            Ok(s.to_owned())
        })
        .transpose()?;
    if raw.timeout_secs == 0 || raw.timeout_secs > 120 {
        anyhow::bail!("email_smtp.timeout_secs must be between 1 and 120");
    }
    let password_env = raw
        .password_env
        .as_deref()
        .map(|v| validate_env_var_name(v, "email_smtp.password_env"))
        .transpose()?;

    Ok(ValidatedSmtpSpec {
        enabled: raw.enabled,
        host: host.to_owned(),
        port: raw.port,
        tls_mode: raw.tls_mode,
        username,
        from_address,
        from_name,
        timeout_secs: raw.timeout_secs,
        magic_link_enabled: raw.magic_link_enabled,
        otp_enabled: raw.otp_enabled,
        password_env,
    })
}

fn validate_webhooks(
    webhooks: &[ExportedWebhookEndpoint],
    allow_private_ips: bool,
) -> anyhow::Result<Vec<ValidatedWebhookSpec>> {
    let mut seen_ids = BTreeSet::new();
    let mut seen_unidentified_urls = BTreeSet::new();
    let mut validated = Vec::with_capacity(webhooks.len());

    for raw in webhooks {
        let parsed_url = validate_outbound_url(&raw.url, allow_private_ips)
            .map_err(|err| anyhow::anyhow!("webhook '{}': {err}", raw.url))?;
        let canonical_url = parsed_url.to_string();
        if let Some(id) = raw.id {
            if !seen_ids.insert(id) {
                anyhow::bail!("duplicate webhook_endpoints id '{id}' in config");
            }
        } else if !seen_unidentified_urls.insert(canonical_url.clone()) {
            anyhow::bail!(
                "duplicate webhook_endpoints url '{canonical_url}' without explicit 'id' in config"
            );
        }
        let events = validate_webhook_events(&raw.events)
            .map_err(|err| anyhow::anyhow!("webhook '{canonical_url}': {err}"))?;
        let signing_secret_env = raw
            .signing_secret_env
            .as_deref()
            .map(|v| validate_env_var_name(v, &format!("webhook '{canonical_url}'")))
            .transpose()?;
        validated.push(ValidatedWebhookSpec {
            id: raw.id,
            url: canonical_url,
            events,
            enabled: raw.enabled,
            signing_secret_env,
        });
    }

    Ok(validated)
}

fn client_metadata_matches(existing: &OAuthClient, spec: &ValidatedClientSpec) -> bool {
    existing.name == spec.name
        && existing.is_public == spec.is_public
        && existing.redirect_uris == spec.redirect_uris
        && existing.post_logout_redirect_uris == spec.post_logout_redirect_uris
        && existing.allowed_scopes == spec.allowed_scopes
        && existing.allowed_grants == spec.allowed_grants
        && existing.signing_algorithm == spec.signing_algorithm
        && existing.backchannel_logout_uri == spec.backchannel_logout_uri
        && existing.backchannel_logout_session_required == spec.backchannel_logout_session_required
        && existing.custom_claims_config == spec.custom_claims_config
        && existing.default_max_age_secs == spec.default_max_age_secs
        && existing.default_acr_values == spec.default_acr_values
        && existing.require_pushed_authorization_requests
            == spec.require_pushed_authorization_requests
        && existing.allow_pat_introspection == spec.allow_pat_introspection
        && existing.allowed_resources == spec.allowed_resources
}

fn governance_matches(
    existing: &StoredGovernanceSettings,
    spec: &ExportedGovernanceSettings,
) -> bool {
    existing.registration_mode == spec.registration_mode
        && existing.allowed_email_domains == spec.allowed_email_domains
        && existing.allow_existing_users_outside_domains
            == spec.allow_existing_users_outside_domains
        && existing.sensitive_action_max_age_secs == spec.sensitive_action_max_age_secs
        && existing.security_alerts_enabled == spec.security_alerts_enabled
        && existing.security_alerts_revoke_link_ttl_secs
            == spec.security_alerts_revoke_link_ttl_secs
        && existing.security_alerts_cooldown_secs == spec.security_alerts_cooldown_secs
        && existing.privacy_data_export_enabled == spec.privacy_data_export_enabled
        && existing.privacy_account_deletion_mode == spec.privacy_account_deletion_mode
        && existing.privacy_deletion_grace_period_days == spec.privacy_deletion_grace_period_days
        && existing.pat_enabled == spec.pat_enabled
        && existing.pat_max_active_per_user == spec.pat_max_active_per_user
        && existing.pat_max_ttl_days == spec.pat_max_ttl_days
        && existing.pat_allow_non_expiring == spec.pat_allow_non_expiring
        && existing.pat_custom_scopes == spec.pat_custom_scopes
        && existing.mcp_dcr_mode == spec.mcp_dcr_mode
        && existing.mcp_dcr_max_active_clients == spec.mcp_dcr_max_active_clients
        && existing.mcp_dcr_idle_ttl_days == spec.mcp_dcr_idle_ttl_days
        && existing.mcp_dcr_rate_limit_per_hour == spec.mcp_dcr_rate_limit_per_hour
        && existing.mcp_protected_resource_metadata_enabled
            == spec.mcp_protected_resource_metadata_enabled
}

fn smtp_metadata_matches(existing: &StoredEmailSmtpConfig, spec: &ValidatedSmtpSpec) -> bool {
    existing.enabled == spec.enabled
        && existing.host == spec.host
        && existing.port == spec.port
        && existing.tls_mode == spec.tls_mode
        && existing.username == spec.username
        && existing.from_address == spec.from_address
        && existing.from_name == spec.from_name
        && existing.timeout_secs == spec.timeout_secs
        && existing.magic_link_enabled == spec.magic_link_enabled
        && existing.otp_enabled == spec.otp_enabled
}

/// Imports declarative configuration using a caller-supplied environment lookup function
/// (allowing deterministic, parallel-safe tests without mutating process env vars).
pub async fn import_config_cli_with_env<F>(
    storage: &dyn Storage,
    cipher: &dyn KeyCipher,
    clock: &dyn Clock,
    raw_config: &str,
    format_hint: Option<ConfigExportFormat>,
    opts: &ConfigImportOptions,
    env_lookup: F,
) -> anyhow::Result<ConfigImportReport>
where
    F: Fn(&str) -> Option<String>,
{
    import_config_cli_with_env_and_secrets_out(
        storage,
        cipher,
        clock,
        raw_config,
        format_hint,
        opts,
        env_lookup,
        None,
    )
    .await
}

/// Imports declarative configuration with both a custom environment lookup function and an
/// optional `--secrets-out` destination staged before DB commit.
#[allow(clippy::too_many_arguments)]
pub async fn import_config_cli_with_env_and_secrets_out<F>(
    storage: &dyn Storage,
    cipher: &dyn KeyCipher,
    clock: &dyn Clock,
    raw_config: &str,
    format_hint: Option<ConfigExportFormat>,
    opts: &ConfigImportOptions,
    env_lookup: F,
    secrets_out: Option<&Path>,
) -> anyhow::Result<ConfigImportReport>
where
    F: Fn(&str) -> Option<String>,
{
    // Phase 1: Parse and validate EVERYTHING before touching the database.
    let parsed = parse_declarative_config(raw_config, format_hint)?;
    let validated_clients = validate_clients(&parsed.oauth_clients, opts.allow_private_ips)?;
    let validated_governance = parsed
        .governance_settings
        .as_ref()
        .map(validate_governance)
        .transpose()?;
    let validated_smtp = parsed
        .email_smtp
        .as_ref()
        .map(|s| validate_smtp(s, opts.allow_private_ips))
        .transpose()?;
    let validated_webhooks = validate_webhooks(&parsed.webhook_endpoints, opts.allow_private_ips)?;

    // Validate SMTP password_env early if specified.
    let smtp_env_password = match validated_smtp
        .as_ref()
        .and_then(|s| s.password_env.as_deref())
    {
        Some(var_name) => Some(read_env_secret(&env_lookup, var_name, "email_smtp")?),
        None => None,
    };

    // Phase 2 & 3: Plan and apply inside a SINGLE database transaction so concurrent edits
    // cannot produce stale audit counts or silently skip vanished records.
    let mut tx = storage
        .begin()
        .await
        .map_err(|err| anyhow::anyhow!("failed to start config import transaction: {err}"))?;

    let existing_clients = tx
        .list_oauth_clients()
        .await
        .map_err(|err| anyhow::anyhow!("failed to load existing oauth_clients: {err}"))?;
    let existing_governance = tx
        .get_governance_settings()
        .await
        .map_err(|err| anyhow::anyhow!("failed to load existing governance_settings: {err}"))?;
    let existing_smtp = tx
        .get_email_smtp_config()
        .await
        .map_err(|err| anyhow::anyhow!("failed to load existing email_smtp_config: {err}"))?;
    let existing_webhooks = tx
        .list_webhook_endpoints()
        .await
        .map_err(|err| anyhow::anyhow!("failed to load existing webhook_endpoints: {err}"))?;

    let existing_clients_map: BTreeMap<String, OAuthClient> = existing_clients
        .into_iter()
        .map(|c| (c.client_id.as_str().to_owned(), c))
        .collect();
    let existing_webhooks_by_id: BTreeMap<WebhookEndpointId, WebhookEndpoint> =
        existing_webhooks.into_iter().map(|w| (w.id, w)).collect();

    // Reserve existing webhook IDs claimed by explicit `id` entries so fallback URL matching
    // never collides with an explicitly addressed endpoint.
    let mut claimed_existing_webhook_ids: BTreeSet<WebhookEndpointId> = validated_webhooks
        .iter()
        .filter_map(|spec| spec.id)
        .filter(|id| existing_webhooks_by_id.contains_key(id))
        .collect();

    // Validate secret policy for every client and webhook before mutating anything.
    let mut client_env_secrets: BTreeMap<String, SecretString> = BTreeMap::new();
    let mut client_diffs: Vec<ResourceDiffItem> = Vec::new();
    let mut desired_client_ids: BTreeSet<String> = BTreeSet::new();

    for spec in &validated_clients {
        let cid = spec.client_id.as_str().to_owned();
        desired_client_ids.insert(cid.clone());

        match existing_clients_map.get(&cid) {
            Some(existing) => {
                let needs_new_secret = !spec.is_public && existing.client_secret_hash.is_none();
                let mut will_generate = false;
                if needs_new_secret {
                    if let Some(ref var_name) = spec.client_secret_env {
                        let secret = read_env_secret(
                            &env_lookup,
                            var_name,
                            &format!("oauth client '{cid}'"),
                        )?;
                        client_env_secrets.insert(cid.clone(), secret);
                    } else if opts.generate_missing_secrets {
                        will_generate = true;
                    } else {
                        anyhow::bail!(
                            "confidential oauth client '{cid}' has no existing client_secret_hash and no client_secret_env; set client_secret_env or pass --generate-missing-secrets"
                        );
                    }
                }
                let action = if client_metadata_matches(existing, spec) && !needs_new_secret {
                    ResourceDiffAction::Unchanged
                } else {
                    ResourceDiffAction::Update
                };
                client_diffs.push(ResourceDiffItem {
                    id: cid,
                    action,
                    secret_generated: will_generate,
                });
            }
            None => {
                let mut will_generate = false;
                if !spec.is_public {
                    if let Some(ref var_name) = spec.client_secret_env {
                        let secret = read_env_secret(
                            &env_lookup,
                            var_name,
                            &format!("oauth client '{cid}'"),
                        )?;
                        client_env_secrets.insert(cid.clone(), secret);
                    } else if opts.generate_missing_secrets {
                        will_generate = true;
                    } else {
                        anyhow::bail!(
                            "new confidential oauth client '{cid}' has no client_secret_env configured; set client_secret_env or pass --generate-missing-secrets"
                        );
                    }
                }
                client_diffs.push(ResourceDiffItem {
                    id: cid,
                    action: ResourceDiffAction::Create,
                    secret_generated: will_generate,
                });
            }
        }
    }

    let mut prune_client_ids: Vec<ClientId> = Vec::new();
    if opts.prune {
        for (cid, client) in &existing_clients_map {
            if !desired_client_ids.contains(cid) {
                prune_client_ids.push(client.client_id.clone());
                client_diffs.push(ResourceDiffItem {
                    id: cid.clone(),
                    action: ResourceDiffAction::Prune,
                    secret_generated: false,
                });
            }
        }
    }

    struct PlannedWebhook<'a> {
        spec: &'a ValidatedWebhookSpec,
        matched_id: Option<WebhookEndpointId>,
        diff_key: String,
        action: ResourceDiffAction,
    }

    let mut webhook_env_secrets: BTreeMap<String, SecretString> = BTreeMap::new();
    let mut webhook_diffs: Vec<ResourceDiffItem> = Vec::new();
    let mut planned_webhooks: Vec<PlannedWebhook<'_>> =
        Vec::with_capacity(validated_webhooks.len());

    for spec in &validated_webhooks {
        let (diff_key, matched_existing) = if let Some(id) = spec.id {
            (id.to_string(), existing_webhooks_by_id.get(&id))
        } else {
            let candidates: Vec<&WebhookEndpoint> = existing_webhooks_by_id
                .values()
                .filter(|w| w.url == spec.url && !claimed_existing_webhook_ids.contains(&w.id))
                .collect();
            match candidates.as_slice() {
                [] => (spec.url.clone(), None),
                [only] => {
                    claimed_existing_webhook_ids.insert(only.id);
                    (spec.url.clone(), Some(*only))
                }
                _ => {
                    anyhow::bail!(
                        "multiple existing webhook_endpoints share url '{}'; specify explicit 'id' to disambiguate",
                        spec.url
                    );
                }
            }
        };

        match matched_existing {
            Some(existing) => {
                let action = if existing.url == spec.url
                    && existing.events == spec.events
                    && existing.enabled == spec.enabled
                {
                    ResourceDiffAction::Unchanged
                } else {
                    ResourceDiffAction::Update
                };
                webhook_diffs.push(ResourceDiffItem {
                    id: diff_key.clone(),
                    action,
                    secret_generated: false,
                });
                planned_webhooks.push(PlannedWebhook {
                    spec,
                    matched_id: Some(existing.id),
                    diff_key,
                    action,
                });
            }
            None => {
                let mut will_generate = false;
                if let Some(ref var_name) = spec.signing_secret_env {
                    let secret =
                        read_env_secret(&env_lookup, var_name, &format!("webhook '{diff_key}'"))?;
                    webhook_env_secrets.insert(diff_key.clone(), secret);
                } else if opts.generate_missing_secrets {
                    will_generate = true;
                } else {
                    anyhow::bail!(
                        "new webhook endpoint '{diff_key}' has no signing_secret_env configured; set signing_secret_env or pass --generate-missing-secrets"
                    );
                }
                webhook_diffs.push(ResourceDiffItem {
                    id: diff_key.clone(),
                    action: ResourceDiffAction::Create,
                    secret_generated: will_generate,
                });
                planned_webhooks.push(PlannedWebhook {
                    spec,
                    matched_id: None,
                    diff_key,
                    action: ResourceDiffAction::Create,
                });
            }
        }
    }

    let mut prune_webhook_ids: Vec<WebhookEndpointId> = Vec::new();
    if opts.prune {
        for (id, ep) in &existing_webhooks_by_id {
            if !claimed_existing_webhook_ids.contains(id) {
                prune_webhook_ids.push(*id);
                webhook_diffs.push(ResourceDiffItem {
                    id: ep.id.to_string(),
                    action: ResourceDiffAction::Prune,
                    secret_generated: false,
                });
            }
        }
    }

    let governance_action = validated_governance
        .as_ref()
        .map(|spec| match &existing_governance {
            None => ResourceDiffAction::Create,
            Some(existing) if governance_matches(existing, spec) => ResourceDiffAction::Unchanged,
            Some(_) => ResourceDiffAction::Update,
        });

    let smtp_action = validated_smtp.as_ref().map(|spec| match &existing_smtp {
        None => ResourceDiffAction::Create,
        Some(existing) if smtp_metadata_matches(existing, spec) && smtp_env_password.is_none() => {
            ResourceDiffAction::Unchanged
        }
        Some(_) => ResourceDiffAction::Update,
    });

    // Dry-run stops here: rollback read-only transaction, zero DB writes, zero secret generation.
    if opts.dry_run {
        let _ = tx.rollback().await;
        return Ok(ConfigImportReport {
            dry_run: true,
            prune: opts.prune,
            oauth_clients: client_diffs,
            webhook_endpoints: webhook_diffs,
            governance_settings: governance_action,
            email_smtp: smtp_action,
            generated_secrets: GeneratedSecretsOutput::default(),
        });
    }

    // Apply all planned mutations inside the SAME transaction.
    let now = clock.now();
    let mut generated_secrets = GeneratedSecretsOutput::default();

    for spec in &validated_clients {
        let cid = spec.client_id.as_str();
        let existing = tx
            .find_oauth_client_for_update(&spec.client_id)
            .await
            .map_err(|err| anyhow::anyhow!("failed to load oauth client '{cid}': {err}"))?;

        match existing {
            Some(prev) => {
                let needs_new_secret = !spec.is_public && prev.client_secret_hash.is_none();
                if client_metadata_matches(&prev, spec) && !needs_new_secret {
                    continue;
                }
                let secret_hash = if spec.is_public {
                    None
                } else if let Some(existing_hash) = prev.client_secret_hash {
                    // Strictly preserve existing client_secret_hash untouched.
                    Some(existing_hash)
                } else if let Some(env_secret) = client_env_secrets.get(cid) {
                    Some(hash_client_secret(env_secret))
                } else {
                    let raw_secret = generate_opaque_token(32).map_err(|err| {
                        anyhow::anyhow!("failed to generate client secret: {err}")
                    })?;
                    let hash = hash_client_secret(&raw_secret);
                    generated_secrets
                        .oauth_clients
                        .insert(cid.to_owned(), raw_secret);
                    Some(hash)
                };

                let updated = OAuthClient {
                    client_id: spec.client_id.clone(),
                    name: spec.name.clone(),
                    client_secret_hash: secret_hash,
                    redirect_uris: spec.redirect_uris.clone(),
                    post_logout_redirect_uris: spec.post_logout_redirect_uris.clone(),
                    allowed_scopes: spec.allowed_scopes.clone(),
                    allowed_grants: spec.allowed_grants.clone(),
                    signing_algorithm: spec.signing_algorithm,
                    is_public: spec.is_public,
                    backchannel_logout_uri: spec.backchannel_logout_uri.clone(),
                    backchannel_logout_session_required: spec.backchannel_logout_session_required,
                    custom_claims_config: spec.custom_claims_config.clone(),
                    default_max_age_secs: spec.default_max_age_secs,
                    default_acr_values: spec.default_acr_values.clone(),
                    require_pushed_authorization_requests: spec
                        .require_pushed_authorization_requests,
                    allow_pat_introspection: spec.allow_pat_introspection,
                    allowed_resources: spec.allowed_resources.clone(),
                    dynamically_registered: prev.dynamically_registered,
                    dcr_expires_at: prev.dcr_expires_at,
                    created_at: prev.created_at,
                    updated_at: now,
                };
                tx.update_oauth_client(&updated).await.map_err(|err| {
                    anyhow::anyhow!("failed to update oauth client '{cid}': {err}")
                })?;
            }
            None => {
                let secret_hash = if spec.is_public {
                    None
                } else if let Some(env_secret) = client_env_secrets.get(cid) {
                    Some(hash_client_secret(env_secret))
                } else {
                    let raw_secret = generate_opaque_token(32).map_err(|err| {
                        anyhow::anyhow!("failed to generate client secret: {err}")
                    })?;
                    let hash = hash_client_secret(&raw_secret);
                    generated_secrets
                        .oauth_clients
                        .insert(cid.to_owned(), raw_secret);
                    Some(hash)
                };

                let created = OAuthClient {
                    client_id: spec.client_id.clone(),
                    name: spec.name.clone(),
                    client_secret_hash: secret_hash,
                    redirect_uris: spec.redirect_uris.clone(),
                    post_logout_redirect_uris: spec.post_logout_redirect_uris.clone(),
                    allowed_scopes: spec.allowed_scopes.clone(),
                    allowed_grants: spec.allowed_grants.clone(),
                    signing_algorithm: spec.signing_algorithm,
                    is_public: spec.is_public,
                    backchannel_logout_uri: spec.backchannel_logout_uri.clone(),
                    backchannel_logout_session_required: spec.backchannel_logout_session_required,
                    custom_claims_config: spec.custom_claims_config.clone(),
                    default_max_age_secs: spec.default_max_age_secs,
                    default_acr_values: spec.default_acr_values.clone(),
                    require_pushed_authorization_requests: spec
                        .require_pushed_authorization_requests,
                    allow_pat_introspection: spec.allow_pat_introspection,
                    allowed_resources: spec.allowed_resources.clone(),
                    dynamically_registered: false,
                    dcr_expires_at: None,
                    created_at: now,
                    updated_at: now,
                };
                tx.create_oauth_client(&created).await.map_err(|err| {
                    anyhow::anyhow!("failed to create oauth client '{cid}': {err}")
                })?;
            }
        }
    }

    if opts.prune {
        for cid in &prune_client_ids {
            tx.delete_oauth_client(cid).await.map_err(|err| {
                anyhow::anyhow!("failed to prune oauth client '{}': {err}", cid.as_str())
            })?;
        }
    }

    if let Some(ref gov) = validated_governance
        && !matches!(governance_action, Some(ResourceDiffAction::Unchanged))
    {
        let stored = StoredGovernanceSettings {
            registration_mode: gov.registration_mode,
            allowed_email_domains: gov.allowed_email_domains.clone(),
            allow_existing_users_outside_domains: gov.allow_existing_users_outside_domains,
            sensitive_action_max_age_secs: gov.sensitive_action_max_age_secs,
            security_alerts_enabled: gov.security_alerts_enabled,
            security_alerts_revoke_link_ttl_secs: gov.security_alerts_revoke_link_ttl_secs,
            security_alerts_cooldown_secs: gov.security_alerts_cooldown_secs,
            privacy_data_export_enabled: gov.privacy_data_export_enabled,
            privacy_account_deletion_mode: gov.privacy_account_deletion_mode,
            privacy_deletion_grace_period_days: gov.privacy_deletion_grace_period_days,
            pat_enabled: gov.pat_enabled,
            pat_max_active_per_user: gov.pat_max_active_per_user,
            pat_max_ttl_days: gov.pat_max_ttl_days,
            pat_allow_non_expiring: gov.pat_allow_non_expiring,
            pat_custom_scopes: gov.pat_custom_scopes.clone(),
            mcp_dcr_mode: gov.mcp_dcr_mode,
            mcp_dcr_max_active_clients: gov.mcp_dcr_max_active_clients,
            mcp_dcr_idle_ttl_days: gov.mcp_dcr_idle_ttl_days,
            mcp_dcr_rate_limit_per_hour: gov.mcp_dcr_rate_limit_per_hour,
            mcp_protected_resource_metadata_enabled: gov.mcp_protected_resource_metadata_enabled,
            updated_at: now,
        };
        tx.upsert_governance_settings(&stored)
            .await
            .map_err(|err| anyhow::anyhow!("failed to upsert governance_settings: {err}"))?;
    }

    if let Some(ref smtp) = validated_smtp
        && !matches!(smtp_action, Some(ResourceDiffAction::Unchanged))
    {
        let prev = tx
            .get_email_smtp_config()
            .await
            .map_err(|err| anyhow::anyhow!("failed to reload email_smtp_config: {err}"))?;
        let (kek_version, password_encrypted) = if let Some(ref raw_pass) = smtp_env_password {
            let (kv, ct) = cipher
                .encrypt(raw_pass.expose_secret().as_bytes())
                .map_err(|err| anyhow::anyhow!("failed to encrypt SMTP password: {err}"))?;
            (Some(kv), Some(ct))
        } else if let Some(existing) = prev {
            // Strictly preserve existing stored SMTP password untouched.
            (existing.kek_version, existing.password_encrypted)
        } else {
            (None, None)
        };

        let stored = StoredEmailSmtpConfig {
            enabled: smtp.enabled,
            host: smtp.host.clone(),
            port: smtp.port,
            username: smtp.username.clone(),
            kek_version,
            password_encrypted,
            tls_mode: smtp.tls_mode,
            from_address: smtp.from_address.clone(),
            from_name: smtp.from_name.clone(),
            timeout_secs: smtp.timeout_secs,
            magic_link_enabled: smtp.magic_link_enabled,
            otp_enabled: smtp.otp_enabled,
            updated_at: now,
        };
        tx.upsert_email_smtp_config(&stored)
            .await
            .map_err(|err| anyhow::anyhow!("failed to upsert email_smtp_config: {err}"))?;
    }

    for planned in &planned_webhooks {
        let spec = planned.spec;
        if let Some(existing_id) = planned.matched_id {
            if planned.action == ResourceDiffAction::Unchanged {
                continue;
            }
            let Some(mut locked) = tx
                .find_webhook_endpoint_for_update(existing_id)
                .await
                .map_err(|err| {
                    anyhow::anyhow!("failed to reload webhook '{}': {err}", planned.diff_key)
                })?
            else {
                anyhow::bail!(
                    "webhook endpoint '{}' vanished concurrently during import",
                    planned.diff_key
                );
            };
            // Strictly preserve existing signing_secret_encrypted & kek_version untouched.
            locked.url = spec.url.clone();
            locked.events = spec.events.clone();
            locked.enabled = spec.enabled;
            locked.updated_at = now;
            tx.update_webhook_endpoint(&locked).await.map_err(|err| {
                anyhow::anyhow!("failed to update webhook '{}': {err}", planned.diff_key)
            })?;
        } else {
            let signing_secret = if let Some(env_secret) =
                webhook_env_secrets.get(&planned.diff_key)
            {
                env_secret.clone()
            } else {
                let raw = generate_opaque_token(32)
                    .map_err(|err| anyhow::anyhow!("failed to generate webhook secret: {err}"))?;
                let prefixed = SecretString::from(format!("whsec_{}", raw.expose_secret()));
                generated_secrets
                    .webhook_endpoints
                    .insert(planned.diff_key.clone(), prefixed.clone());
                prefixed
            };

            let (kek_version, signing_secret_encrypted) = cipher
                .encrypt(signing_secret.expose_secret().as_bytes())
                .map_err(|err| {
                    anyhow::anyhow!(
                        "failed to encrypt webhook secret for '{}': {err}",
                        planned.diff_key
                    )
                })?;

            let endpoint = WebhookEndpoint {
                id: spec.id.unwrap_or_else(|| WebhookEndpointId::new_at(now)),
                url: spec.url.clone(),
                events: spec.events.clone(),
                signing_secret_encrypted,
                kek_version,
                enabled: spec.enabled,
                created_at: now,
                updated_at: now,
            };
            tx.create_webhook_endpoint(&endpoint).await.map_err(|err| {
                anyhow::anyhow!("failed to create webhook '{}': {err}", planned.diff_key)
            })?;
        }
    }

    if opts.prune {
        for id in &prune_webhook_ids {
            tx.delete_webhook_endpoint(*id)
                .await
                .map_err(|err| anyhow::anyhow!("failed to prune webhook {id}: {err}"))?;
        }
    }

    // Record durable audit log entry with safe summary counts (zero secrets / zero PII).
    let count_action = |items: &[ResourceDiffItem], target: ResourceDiffAction| -> usize {
        items.iter().filter(|i| i.action == target).count()
    };
    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: None,
        event_type: "config.imported".to_owned(),
        ip_address: None,
        user_agent: Some("idwick-cli".to_owned()),
        metadata: json!({
            "source": "cli",
            "schema_version": CONFIG_SCHEMA_VERSION,
            "prune": opts.prune,
            "oauth_clients": {
                "created": count_action(&client_diffs, ResourceDiffAction::Create),
                "updated": count_action(&client_diffs, ResourceDiffAction::Update),
                "unchanged": count_action(&client_diffs, ResourceDiffAction::Unchanged),
                "pruned": count_action(&client_diffs, ResourceDiffAction::Prune),
            },
            "webhook_endpoints": {
                "created": count_action(&webhook_diffs, ResourceDiffAction::Create),
                "updated": count_action(&webhook_diffs, ResourceDiffAction::Update),
                "unchanged": count_action(&webhook_diffs, ResourceDiffAction::Unchanged),
                "pruned": count_action(&webhook_diffs, ResourceDiffAction::Prune),
            },
            "governance_settings": governance_action.map(ResourceDiffAction::as_str),
            "email_smtp": smtp_action.map(ResourceDiffAction::as_str),
            "secrets_generated_count": generated_secrets.count(),
        }),
        created_at: now,
    })
    .await
    .map_err(|err| anyhow::anyhow!("failed to record config.imported audit log: {err}"))?;

    // Stage and fsync the protected temporary secrets file BEFORE committing the DB transaction
    // so a filesystem/permission failure aborts the transaction cleanly instead of losing one-time
    // generated secrets.
    let staged_secrets = if !generated_secrets.is_empty() {
        match secrets_out {
            Some(dest) => Some(stage_secrets_file(dest, &generated_secrets)?),
            None => None,
        }
    } else {
        None
    };

    tx.commit()
        .await
        .map_err(|err| anyhow::anyhow!("failed to commit atomic config import tx: {err}"))?;

    if let Some(staged) = staged_secrets {
        staged.commit_rename()?;
    }

    Ok(ConfigImportReport {
        dry_run: false,
        prune: opts.prune,
        oauth_clients: client_diffs,
        webhook_endpoints: webhook_diffs,
        governance_settings: governance_action,
        email_smtp: smtp_action,
        generated_secrets,
    })
}

struct StagedSecretsFile {
    tmp_path: PathBuf,
    dest_path: PathBuf,
    armed: bool,
}

impl Drop for StagedSecretsFile {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(&self.tmp_path);
        }
    }
}

impl StagedSecretsFile {
    fn commit_rename(mut self) -> anyhow::Result<()> {
        // Once the DB transaction has committed, never delete the temporary file if rename fails:
        // preserve it so the operator can recover the one-time generated secrets.
        self.armed = false;
        if let Err(err) = std::fs::rename(&self.tmp_path, &self.dest_path) {
            tracing::error!(
                tmp_path = %self.tmp_path.display(),
                dest_path = %self.dest_path.display(),
                error = %err,
                "config import committed, but atomic rename of generated secrets file failed; recover one-time secrets from temporary file"
            );
            return Err(anyhow::anyhow!(
                "config import committed, but failed to move generated secrets file into place at '{}' ({err}); one-time secrets are safely preserved at '{}'",
                self.dest_path.display(),
                self.tmp_path.display()
            ));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.dest_path, std::fs::Permissions::from_mode(0o600))
                .with_context(|| {
                    format!(
                        "failed to enforce 0600 permissions on '{}'",
                        self.dest_path.display()
                    )
                })?;
        }

        Ok(())
    }
}

fn stage_text_file_0600(path: &Path, payload: &str) -> anyhow::Result<StagedSecretsFile> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.is_dir() {
        anyhow::bail!(
            "secrets output directory '{}' does not exist",
            parent.display()
        );
    }

    let tmp_name = format!(".idwick-secrets-{}.tmp", Uuid::now_v7());
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> anyhow::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let mut file = opts.open(&tmp_path).with_context(|| {
            format!(
                "failed to create temporary secrets file '{}'",
                tmp_path.display()
            )
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .with_context(|| {
                    format!(
                        "failed to enforce 0600 permissions on '{}'",
                        tmp_path.display()
                    )
                })?;
        }

        use std::io::Write;
        file.write_all(payload.as_bytes())
            .and_then(|()| file.write_all(b"\n"))
            .and_then(|()| file.sync_all())
            .with_context(|| {
                format!(
                    "failed to write temporary secrets file '{}'",
                    tmp_path.display()
                )
            })?;
        drop(file);

        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(StagedSecretsFile {
        tmp_path,
        dest_path: path.to_path_buf(),
        armed: true,
    })
}

fn stage_secrets_file(
    path: &Path,
    secrets: &GeneratedSecretsOutput,
) -> anyhow::Result<StagedSecretsFile> {
    let payload = secrets.to_pretty_json()?;
    stage_text_file_0600(path, &payload)
}

/// Atomically writes secret text content (e.g., `.env`) to `path` with `0o600` file permissions on Unix.
pub fn write_text_file_atomic_0600(path: &Path, content: &str) -> anyhow::Result<()> {
    stage_text_file_0600(path, content)?.commit_rename()
}

/// Atomically writes generated secrets to `path` with `0o600` file permissions on Unix.
pub fn write_secrets_file_atomic(
    path: &Path,
    secrets: &GeneratedSecretsOutput,
) -> anyhow::Result<()> {
    stage_secrets_file(path, secrets)?.commit_rename()
}

/// Formats a human-readable diff report for `idwick config import` (zero secret material).
#[must_use]
pub fn format_import_report(report: &ConfigImportReport) -> String {
    let mode = if report.dry_run { "DRY-RUN" } else { "APPLIED" };
    let mut lines = vec![format!(
        "[{mode}] Declarative config import (prune={})",
        report.prune
    )];

    if !report.oauth_clients.is_empty() {
        lines.push("  oauth_clients:".to_owned());
        for item in &report.oauth_clients {
            let suffix = if item.secret_generated {
                if report.dry_run {
                    " [would generate secret]"
                } else {
                    " [secret generated]"
                }
            } else {
                ""
            };
            lines.push(format!(
                "    - [{}] {}{suffix}",
                item.action.as_str(),
                item.id
            ));
        }
    }

    if let Some(action) = report.governance_settings {
        lines.push(format!("  governance_settings: [{}]", action.as_str()));
    }

    if let Some(action) = report.email_smtp {
        lines.push(format!("  email_smtp: [{}]", action.as_str()));
    }

    if !report.webhook_endpoints.is_empty() {
        lines.push("  webhook_endpoints:".to_owned());
        for item in &report.webhook_endpoints {
            let suffix = if item.secret_generated {
                if report.dry_run {
                    " [would generate signing secret]"
                } else {
                    " [signing secret generated]"
                }
            } else {
                ""
            };
            lines.push(format!(
                "    - [{}] {}{suffix}",
                item.action.as_str(),
                item.id
            ));
        }
    }

    lines.join("\n")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use idwick_core::clock::FakeClock;
    use idwick_crypto::AesGcmCipher;
    use idwick_storage::MemoryStorage;
    use time::OffsetDateTime;

    use super::*;

    #[tokio::test]
    async fn duplicate_url_webhooks_round_trip_with_stable_ids() {
        let now = OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_700_000_000);
        let clock = FakeClock::new(now);
        let storage = MemoryStorage::new();
        let cipher = AesGcmCipher::from_single_key(
            1,
            &SecretString::from(
                "4242424242424242424242424242424242424242424242424242424242424242".to_owned(),
            ),
        )
        .unwrap();

        let shared_url = "https://hooks.example.com/shared";
        let wh1_id = WebhookEndpointId::new_at(now);
        let wh2_id = WebhookEndpointId::new_at(now + time::Duration::seconds(1));

        {
            let mut tx = storage.begin().await.unwrap();
            let (kv1, ct1) = cipher.encrypt(b"whsec_one").unwrap();
            let (kv2, ct2) = cipher.encrypt(b"whsec_two").unwrap();
            tx.create_webhook_endpoint(&WebhookEndpoint {
                id: wh1_id,
                url: shared_url.to_owned(),
                events: vec!["user.created".to_owned()],
                signing_secret_encrypted: ct1,
                kek_version: kv1,
                enabled: true,
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();
            tx.create_webhook_endpoint(&WebhookEndpoint {
                id: wh2_id,
                url: shared_url.to_owned(),
                events: vec!["user.deleted".to_owned()],
                signing_secret_encrypted: ct2,
                kek_version: kv2,
                enabled: false,
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }

        let exported = export_config_cli(&storage).await.unwrap();
        assert_eq!(exported.webhook_endpoints.len(), 2);
        assert!(exported.webhook_endpoints.iter().all(|w| w.id.is_some()));

        let yaml = serialize_config(&exported, ConfigExportFormat::Yaml).unwrap();
        let report = import_config_cli_with_env(
            &storage,
            &cipher,
            &clock,
            &yaml,
            Some(ConfigExportFormat::Yaml),
            &ConfigImportOptions::default(),
            |_| None,
        )
        .await
        .unwrap();

        assert_eq!(report.webhook_endpoints.len(), 2);
        assert!(
            report
                .webhook_endpoints
                .iter()
                .all(|d| d.action == ResourceDiffAction::Unchanged),
            "round-tripping two webhooks with the same URL and distinct IDs must be unchanged"
        );
    }

    #[tokio::test]
    async fn secrets_out_staging_failure_aborts_db_commit() {
        let now = OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_700_000_000);
        let clock = FakeClock::new(now);
        let storage = MemoryStorage::new();
        let cipher = AesGcmCipher::from_single_key(
            1,
            &SecretString::from(
                "2424242424242424242424242424242424242424242424242424242424242424".to_owned(),
            ),
        )
        .unwrap();

        let doc = r#"
schema_version: 1
oauth_clients:
  - client_id: atomic-secret-client
    name: Atomic Secret Client
    is_public: false
    redirect_uris:
      - https://atomic.example.com/cb
    allowed_scopes:
      - openid
    allowed_grants:
      - authorization_code
"#;
        let bad_secrets_out = std::env::temp_dir()
            .join(format!("idwick-nonexistent-dir-{}", Uuid::now_v7()))
            .join("secrets.json");

        let err = import_config_cli_with_env_and_secrets_out(
            &storage,
            &cipher,
            &clock,
            doc,
            Some(ConfigExportFormat::Yaml),
            &ConfigImportOptions {
                dry_run: false,
                prune: false,
                generate_missing_secrets: true,
                allow_private_ips: false,
            },
            |_| None,
            Some(&bad_secrets_out),
        )
        .await
        .expect_err("staging failure for --secrets-out must abort before DB commit");
        assert!(err.to_string().contains("does not exist"));

        // Verify the DB transaction was NOT committed.
        let mut tx = storage.begin().await.unwrap();
        let clients = tx.list_oauth_clients().await.unwrap();
        assert!(
            clients.is_empty(),
            "DB transaction must roll back when --secrets-out staging fails"
        );
        tx.commit().await.unwrap();
    }
}
