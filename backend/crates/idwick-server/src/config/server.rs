use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::Context;
use idwick_core::domain::OAuthClient;
use idwick_core::{ClientId, ExposeSecret, SecretString};
use idwick_oidc::{
    DEFAULT_DEVICE_CODE_TTL_SECS, DEFAULT_DEVICE_POLL_INTERVAL_SECS, validate_redirect_uri_syntax,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use super::AppConfig;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatabaseBackend {
    Postgres,
    Sqlite,
}

impl DatabaseBackend {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::Sqlite => "sqlite",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct DatabaseConfig {
    pub url: SecretString,
    pub max_connections: u32,
    pub connect_timeout_secs: u64,
    pub run_migrations: bool,
}

impl DatabaseConfig {
    /// Detects the configured database backend from `database.url` scheme.
    pub fn detect_backend(&self) -> anyhow::Result<DatabaseBackend> {
        let raw = self.url.expose_secret().trim();
        let lower = raw.to_ascii_lowercase();
        if lower.starts_with("postgres://") || lower.starts_with("postgresql://") {
            Ok(DatabaseBackend::Postgres)
        } else if lower.starts_with("sqlite://") || lower.starts_with("sqlite:") {
            Ok(DatabaseBackend::Sqlite)
        } else {
            anyhow::bail!(
                "unsupported database.url scheme (expected postgres://, postgresql://, or sqlite://)"
            );
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ValkeyConfig {
    pub url: SecretString,
    pub command_timeout_secs: u64,
}

/// Configured cache backend selection (`auto` default | `valkey` | `memory`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheBackend {
    #[default]
    Auto,
    Valkey,
    Memory,
}

impl std::str::FromStr for CacheBackend {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "valkey" | "redis" => Ok(Self::Valkey),
            "memory" => Ok(Self::Memory),
            other => anyhow::bail!(
                "invalid cache.backend '{other}': expected 'auto', 'valkey', or 'memory'"
            ),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CacheConfig {
    #[serde(default)]
    pub backend: CacheBackend,
}

/// Concrete cache backend resolved from `database.url`, `valkey.url`, and `cache.backend`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedCacheBackend {
    Valkey,
    Memory,
}

impl ResolvedCacheBackend {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Valkey => "valkey",
            Self::Memory => "memory",
        }
    }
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

pub(super) const fn default_device_code_ttl_secs() -> u64 {
    DEFAULT_DEVICE_CODE_TTL_SECS as u64
}

pub(super) const fn default_device_poll_interval_secs() -> u64 {
    DEFAULT_DEVICE_POLL_INTERVAL_SECS as u64
}

pub(super) const fn default_par_ttl_seconds() -> u64 {
    idwick_oidc::DEFAULT_PAR_TTL_SECS as u64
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
    #[serde(default = "default_par_ttl_seconds")]
    pub par_ttl_seconds: u64,
    #[serde(default)]
    pub require_pushed_authorization_requests: bool,
    pub session_ttl_secs: u64,
    pub session_cookie_name: String,
    pub csrf_cookie_name: String,
    #[serde(default)]
    pub login_url: Option<String>,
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

pub(super) fn default_otel_service_name() -> String {
    "idwick".to_owned()
}

pub(super) const fn default_otel_traces_sampler_arg() -> f64 {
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

/// Optional offline MaxMind `.mmdb` GeoIP enrichment configuration.
///
/// When `mmdb_path` is `None`, GeoIP enrichment is disabled with zero memory/CPU overhead.
/// Zero outbound network calls or automatic database downloads are ever performed.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GeoIpConfig {
    #[serde(default)]
    pub mmdb_path: Option<PathBuf>,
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
    #[serde(default)]
    pub default_max_age_secs: Option<u64>,
    #[serde(default)]
    pub default_acr_values: Vec<String>,
    #[serde(default)]
    pub require_pushed_authorization_requests: bool,
    #[serde(default)]
    pub allow_pat_introspection: bool,
    #[serde(default)]
    pub allowed_resources: Vec<String>,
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

        if self.is_public && self.allow_pat_introspection {
            anyhow::bail!(
                "public oauth client '{}' cannot enable allow_pat_introspection",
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
        let default_max_age_secs =
            idwick_core::domain::validate_default_max_age_secs(self.default_max_age_secs)
                .with_context(|| {
                    format!(
                        "invalid default_max_age_secs for oauth client '{}'",
                        id.as_str()
                    )
                })?;
        let default_acr_values =
            idwick_core::domain::validate_default_acr_values(&self.default_acr_values)
                .with_context(|| {
                    format!(
                        "invalid default_acr_values for oauth client '{}'",
                        id.as_str()
                    )
                })?;
        let allowed_resources = idwick_core::domain::validate_allowed_resources(
            &self.allowed_resources,
        )
        .with_context(|| {
            format!(
                "invalid allowed_resources for oauth client '{}'",
                id.as_str()
            )
        })?;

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
            default_max_age_secs,
            default_acr_values,
            require_pushed_authorization_requests: self.require_pushed_authorization_requests,
            allow_pat_introspection: self.allow_pat_introspection,
            allowed_resources,
            dynamically_registered: false,
            dcr_expires_at: None,
            created_at: now,
            updated_at: now,
        })
    }
}

impl AppConfig {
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

    /// Detects the configured storage backend when `database.url` is set.
    pub fn database_backend(&self) -> anyhow::Result<Option<DatabaseBackend>> {
        if self.database.url.expose_secret().trim().is_empty() {
            return Ok(None);
        }
        self.database.detect_backend().map(Some)
    }

    /// Resolves the concrete cache backend according to storage & cache selection rules:
    /// - `sqlite://` + empty `VALKEY_URL` (`auto` or `memory`) -> `Memory`
    /// - `postgres://` + empty `VALKEY_URL` -> fail fast unless `CACHE_BACKEND=memory`
    /// - any DB + non-empty `VALKEY_URL` -> `Valkey` (unless `CACHE_BACKEND=memory`)
    pub fn resolved_cache_backend(&self) -> anyhow::Result<ResolvedCacheBackend> {
        let has_valkey = !self.valkey.url.expose_secret().trim().is_empty();
        let db_backend = self.database_backend()?;

        match self.cache.backend {
            CacheBackend::Memory => Ok(ResolvedCacheBackend::Memory),
            CacheBackend::Valkey => {
                if has_valkey {
                    Ok(ResolvedCacheBackend::Valkey)
                } else {
                    anyhow::bail!(
                        "valkey.url (or VALKEY_URL) must be configured when cache.backend is 'valkey'"
                    );
                }
            }
            CacheBackend::Auto => {
                if has_valkey {
                    Ok(ResolvedCacheBackend::Valkey)
                } else if db_backend == Some(DatabaseBackend::Sqlite)
                    || (self.dev_mode && db_backend.is_none())
                {
                    Ok(ResolvedCacheBackend::Memory)
                } else {
                    anyhow::bail!(
                        "VALKEY_URL is required with PostgreSQL unless CACHE_BACKEND=memory is explicitly set"
                    );
                }
            }
        }
    }
}

pub(super) fn format_host_port(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}
