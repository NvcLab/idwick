use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::Context;
use figment::Figment;
use figment::providers::{Env, Serialized};
use idwick_core::SecretString;
use idwick_oidc::{
    DEFAULT_ACCESS_TOKEN_TTL_SECS, DEFAULT_AUTH_CODE_TTL_SECS, DEFAULT_ID_TOKEN_TTL_SECS,
    DEFAULT_REFRESH_TOKEN_TTL_SECS,
};
use serde::Serialize;

use super::server::{
    default_device_code_ttl_secs, default_device_poll_interval_secs, default_otel_service_name,
    default_otel_traces_sampler_arg, default_par_ttl_seconds,
};
use super::{
    AppConfig, BrandingConfig, CacheBackend, CacheConfig, DEFAULT_SESSION_TTL_SECS,
    DeclarativeTelegramBotConfig, GeoIpConfig, LanguageOption, MetricsConfig, OidcServerConfig,
    ProxyConfig, RateLimitConfig, RetentionConfig, ServerConfig,
};

#[derive(Serialize)]
struct DefaultConfig {
    server: ServerConfig,
    database: DefaultDatabaseConfig,
    valkey: DefaultValkeyConfig,
    cache: CacheConfig,
    crypto: DefaultCryptoConfig,
    oidc: OidcServerConfig,
    proxy: ProxyConfig,
    rate_limit: RateLimitConfig,
    retention: RetentionConfig,
    observability: DefaultObservabilityConfig,
    geoip: GeoIpConfig,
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
            cache: CacheConfig::default(),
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
                par_ttl_seconds: default_par_ttl_seconds(),
                require_pushed_authorization_requests: false,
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
            geoip: GeoIpConfig::default(),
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

pub(super) fn parse_bool_env(name: &str, raw: &str) -> anyhow::Result<bool> {
    match raw.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => anyhow::bail!("invalid boolean value for {name}: expected true/false/1/0"),
    }
}

/// Parses `PREVIOUS_MASTER_ENCRYPTION_KEYS` from either comma-separated `<version>:<key>`
/// entries (e.g. `1:<hex_or_b64>,2:<hex_or_b64>`) or a JSON object `{"1":"<key>"}`.
/// Error messages NEVER echo secret key material.
fn parse_previous_keks_env(raw: &str) -> anyhow::Result<BTreeMap<i16, String>> {
    let trimmed = raw.trim();
    let mut out = BTreeMap::new();
    if trimmed.starts_with('{') {
        let parsed: BTreeMap<String, String> = serde_json::from_str(trimmed).map_err(|_| {
            anyhow::anyhow!(
                "invalid PREVIOUS_MASTER_ENCRYPTION_KEYS JSON object; expected {{\"1\": \"<key>\"}}"
            )
        })?;
        for (k, v) in parsed {
            let version = k.trim().parse::<i16>().map_err(|_| {
                anyhow::anyhow!(
                    "invalid version '{k}' in PREVIOUS_MASTER_ENCRYPTION_KEYS: expected positive integer"
                )
            })?;
            if version <= 0 {
                anyhow::bail!(
                    "invalid version '{version}' in PREVIOUS_MASTER_ENCRYPTION_KEYS: must be > 0"
                );
            }
            let val = v.trim();
            if val.is_empty() {
                anyhow::bail!(
                    "empty key for version '{version}' in PREVIOUS_MASTER_ENCRYPTION_KEYS"
                );
            }
            if out.insert(version, val.to_owned()).is_some() {
                anyhow::bail!("duplicate version '{version}' in PREVIOUS_MASTER_ENCRYPTION_KEYS");
            }
        }
        return Ok(out);
    }

    for entry in trimmed.split(',') {
        let item = entry.trim();
        if item.is_empty() {
            continue;
        }
        let Some((ver_str, key_val)) = item.split_once(':') else {
            anyhow::bail!(
                "invalid entry in PREVIOUS_MASTER_ENCRYPTION_KEYS; expected '<version>:<key>' pairs"
            );
        };
        let version = ver_str.trim().parse::<i16>().map_err(|_| {
            anyhow::anyhow!(
                "invalid version '{}' in PREVIOUS_MASTER_ENCRYPTION_KEYS: expected positive integer",
                ver_str.trim()
            )
        })?;
        if version <= 0 {
            anyhow::bail!(
                "invalid version '{version}' in PREVIOUS_MASTER_ENCRYPTION_KEYS: must be > 0"
            );
        }
        let val = key_val.trim();
        if val.is_empty() {
            anyhow::bail!("empty key for version '{version}' in PREVIOUS_MASTER_ENCRYPTION_KEYS");
        }
        if out.insert(version, val.to_owned()).is_some() {
            anyhow::bail!("duplicate version '{version}' in PREVIOUS_MASTER_ENCRYPTION_KEYS");
        }
    }

    Ok(out)
}

pub(super) fn load_yaml_value(path: &Path) -> anyhow::Result<serde_json::Value> {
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
        if let Some(cache_backend) = non_empty_env("CACHE_BACKEND") {
            let parsed = cache_backend
                .parse::<CacheBackend>()
                .with_context(|| format!("invalid CACHE_BACKEND value: '{cache_backend}'"))?;
            figment = figment.merge(("cache.backend", parsed));
        }
        if let Some(master_key) = non_empty_env("MASTER_ENCRYPTION_KEY") {
            figment = figment.merge(("crypto.master_encryption_key", master_key));
        }
        if let Some(kek_version) = non_empty_env("KEK_VERSION") {
            let parsed = kek_version
                .parse::<i16>()
                .with_context(|| format!("invalid KEK_VERSION value: '{kek_version}'"))?;
            figment = figment.merge(("crypto.kek_version", parsed));
        }
        if let Some(prev_keks) = non_empty_env("PREVIOUS_MASTER_ENCRYPTION_KEYS") {
            let parsed_map = parse_previous_keks_env(&prev_keks)?;
            for (ver, key) in parsed_map {
                figment = figment.merge((format!("crypto.previous_encryption_keys.{ver}"), key));
            }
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
        if let Some(geoip_mmdb_path) = non_empty_env("GEOIP_MMDB_PATH") {
            figment = figment.merge(("geoip.mmdb_path", geoip_mmdb_path));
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
        if let Some(par_ttl) = non_empty_env("OIDC_PAR_TTL_SECONDS") {
            let parsed = par_ttl
                .parse::<u64>()
                .with_context(|| format!("invalid OIDC_PAR_TTL_SECONDS value: '{par_ttl}'"))?;
            figment = figment.merge(("oidc.par_ttl_seconds", parsed));
        }
        if let Some(req_par) = non_empty_env("OIDC_REQUIRE_PUSHED_AUTHORIZATION_REQUESTS") {
            let parsed = parse_bool_env("OIDC_REQUIRE_PUSHED_AUTHORIZATION_REQUESTS", &req_par)?;
            figment = figment.merge(("oidc.require_pushed_authorization_requests", parsed));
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
        if let Some(v) = non_empty_env("REGISTRATION_MODE") {
            figment = figment.merge(("registration.mode", v.to_ascii_lowercase()));
        }
        if let Some(v) = non_empty_env("REGISTRATION_ALLOWED_EMAIL_DOMAINS") {
            let list: Vec<String> = v
                .split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            figment = figment.merge(("registration.allowed_email_domains", list));
        }
        if let Some(v) = non_empty_env("REGISTRATION_ALLOW_EXISTING_OUTSIDE_DOMAINS") {
            let parsed = parse_bool_env("REGISTRATION_ALLOW_EXISTING_OUTSIDE_DOMAINS", &v)?;
            figment = figment.merge(("registration.allow_existing_users_outside_domains", parsed));
        }
        if let Some(v) = non_empty_env("SECURITY_SENSITIVE_ACTION_MAX_AGE_SECS") {
            let parsed = v.parse::<u64>().with_context(|| {
                format!("invalid SECURITY_SENSITIVE_ACTION_MAX_AGE_SECS value: '{v}'")
            })?;
            figment = figment.merge(("security.sensitive_action_max_age_secs", parsed));
        }
        if let Some(v) = non_empty_env("SECURITY_ALERTS_ENABLED") {
            let parsed = parse_bool_env("SECURITY_ALERTS_ENABLED", &v)?;
            figment = figment.merge(("security_alerts.enabled", parsed));
        }
        if let Some(v) = non_empty_env("SECURITY_ALERTS_REVOKE_LINK_TTL_SECS") {
            let parsed = v.parse::<u64>().with_context(|| {
                format!("invalid SECURITY_ALERTS_REVOKE_LINK_TTL_SECS value: '{v}'")
            })?;
            figment = figment.merge(("security_alerts.revoke_link_ttl_secs", parsed));
        }
        if let Some(v) = non_empty_env("SECURITY_ALERTS_COOLDOWN_SECS") {
            let parsed = v
                .parse::<u64>()
                .with_context(|| format!("invalid SECURITY_ALERTS_COOLDOWN_SECS value: '{v}'"))?;
            figment = figment.merge(("security_alerts.cooldown_secs", parsed));
        }
        if let Some(v) = non_empty_env("PRIVACY_DATA_EXPORT_ENABLED") {
            let parsed = parse_bool_env("PRIVACY_DATA_EXPORT_ENABLED", &v)?;
            figment = figment.merge(("privacy.data_export_enabled", parsed));
        }
        if let Some(v) = non_empty_env("PRIVACY_ACCOUNT_DELETION_MODE") {
            let mode = v.trim().to_ascii_lowercase();
            let parsed = mode
                .parse::<idwick_core::domain::AccountDeletionMode>()
                .with_context(|| format!("invalid PRIVACY_ACCOUNT_DELETION_MODE value: '{v}'"))?;
            figment = figment.merge(("privacy.account_deletion_mode", parsed.as_str()));
        }
        if let Some(v) = non_empty_env("PRIVACY_DELETION_GRACE_PERIOD_DAYS") {
            let parsed = v.parse::<u32>().with_context(|| {
                format!("invalid PRIVACY_DELETION_GRACE_PERIOD_DAYS value: '{v}'")
            })?;
            figment = figment.merge(("privacy.deletion_grace_period_days", parsed));
        }
        if let Some(v) = non_empty_env("PAT_ENABLED") {
            let parsed = parse_bool_env("PAT_ENABLED", &v)?;
            figment = figment.merge(("pat.enabled", parsed));
        }
        if let Some(v) = non_empty_env("PAT_MAX_ACTIVE_PER_USER") {
            let parsed = v
                .parse::<u32>()
                .with_context(|| format!("invalid PAT_MAX_ACTIVE_PER_USER value: '{v}'"))?;
            figment = figment.merge(("pat.max_active_per_user", parsed));
        }
        if let Some(v) = non_empty_env("PAT_MAX_TTL_DAYS") {
            let parsed = v
                .parse::<u32>()
                .with_context(|| format!("invalid PAT_MAX_TTL_DAYS value: '{v}'"))?;
            figment = figment.merge(("pat.max_ttl_days", parsed));
        }
        if let Some(v) = non_empty_env("PAT_ALLOW_NON_EXPIRING") {
            let parsed = parse_bool_env("PAT_ALLOW_NON_EXPIRING", &v)?;
            figment = figment.merge(("pat.allow_non_expiring", parsed));
        }
        if let Some(v) = non_empty_env("PAT_CUSTOM_SCOPES") {
            let scopes: Vec<String> = v
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();
            figment = figment.merge(("pat.custom_scopes", scopes));
        }
        if let Some(v) = non_empty_env("MCP_DCR_MODE") {
            let parsed = v
                .parse::<idwick_core::domain::DcrMode>()
                .with_context(|| format!("invalid MCP_DCR_MODE value: '{v}'"))?;
            figment = figment.merge(("mcp.dcr_mode", parsed.as_str()));
        }
        if let Some(v) = non_empty_env("MCP_DCR_MAX_ACTIVE_CLIENTS") {
            let parsed = v
                .parse::<u32>()
                .with_context(|| format!("invalid MCP_DCR_MAX_ACTIVE_CLIENTS value: '{v}'"))?;
            figment = figment.merge(("mcp.dcr_max_active_clients", parsed));
        }
        if let Some(v) = non_empty_env("MCP_DCR_IDLE_TTL_DAYS") {
            let parsed = v
                .parse::<u32>()
                .with_context(|| format!("invalid MCP_DCR_IDLE_TTL_DAYS value: '{v}'"))?;
            figment = figment.merge(("mcp.dcr_idle_ttl_days", parsed));
        }
        if let Some(v) = non_empty_env("MCP_DCR_RATE_LIMIT_PER_HOUR") {
            let parsed = v
                .parse::<u32>()
                .with_context(|| format!("invalid MCP_DCR_RATE_LIMIT_PER_HOUR value: '{v}'"))?;
            figment = figment.merge(("mcp.dcr_rate_limit_per_hour", parsed));
        }
        if let Some(v) = non_empty_env("MCP_PROTECTED_RESOURCE_METADATA_ENABLED") {
            let parsed = parse_bool_env("MCP_PROTECTED_RESOURCE_METADATA_ENABLED", &v)?;
            figment = figment.merge(("mcp.protected_resource_metadata_enabled", parsed));
        }
        if let Some(v) = non_empty_env("MCP_GATEWAY_ENABLED") {
            let parsed = parse_bool_env("MCP_GATEWAY_ENABLED", &v)?;
            figment = figment.merge(("mcp_gateway.enabled", parsed));
        }
        if let Some(v) = non_empty_env("MCP_GATEWAY_ALLOW_PRIVATE_UPSTREAMS") {
            let parsed = parse_bool_env("MCP_GATEWAY_ALLOW_PRIVATE_UPSTREAMS", &v)?;
            figment = figment.merge(("mcp_gateway.allow_private_upstreams", parsed));
        }
        if let Some(v) = non_empty_env("MCP_GATEWAY_DEFAULT_TIMEOUT_SECS") {
            let parsed = v.parse::<u32>().with_context(|| {
                format!("invalid MCP_GATEWAY_DEFAULT_TIMEOUT_SECS value: '{v}'")
            })?;
            figment = figment.merge(("mcp_gateway.default_timeout_secs", parsed));
        }
        if let Some(v) = non_empty_env("MCP_GATEWAY_MAX_RESPONSE_BYTES") {
            let parsed = v
                .parse::<usize>()
                .with_context(|| format!("invalid MCP_GATEWAY_MAX_RESPONSE_BYTES value: '{v}'"))?;
            figment = figment.merge(("mcp_gateway.max_response_bytes", parsed));
        }
        if let Some(v) = non_empty_env("MCP_GATEWAY_TOOL_RATE_LIMIT_PER_MINUTE") {
            let parsed = v.parse::<u32>().with_context(|| {
                format!("invalid MCP_GATEWAY_TOOL_RATE_LIMIT_PER_MINUTE value: '{v}'")
            })?;
            figment = figment.merge(("mcp_gateway.tool_rate_limit_per_minute", parsed));
        }
        if let Some(v) = non_empty_env("MCP_GATEWAY_USER_RATE_LIMIT_PER_MINUTE") {
            let parsed = v.parse::<u32>().with_context(|| {
                format!("invalid MCP_GATEWAY_USER_RATE_LIMIT_PER_MINUTE value: '{v}'")
            })?;
            figment = figment.merge(("mcp_gateway.user_rate_limit_per_minute", parsed));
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
}
