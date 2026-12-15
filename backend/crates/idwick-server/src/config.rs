use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use figment::Figment;
use figment::providers::{Env, Serialized};
use idwick_core::domain::OAuthClient;
use idwick_core::{ClientId, ExposeSecret, SecretString};
use idwick_crypto::{AesGcmCipher, KeyRotationPolicy, SigningAlgorithm};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// Top-level application configuration loaded from defaults, optional YAML, and environment variables.
#[derive(Debug, Clone, Deserialize)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    pub valkey: ValkeyConfig,
    pub crypto: CryptoConfig,
    pub retention: RetentionConfig,
    pub observability: ObservabilityConfig,
    #[serde(default)]
    pub oauth_clients: Vec<DeclarativeOAuthClientConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub serve_ui: bool,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionConfig {
    pub audit_retention_days: u32,
    pub cleanup_interval_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObservabilityConfig {
    pub log_level: String,
    pub log_format: String,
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
    pub allowed_scopes: Vec<String>,
    #[serde(default)]
    pub is_public: bool,
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
}

impl DeclarativeOAuthClientConfig {
    /// Validates and converts this declarative client config into a domain `OAuthClient`.
    pub fn to_domain(&self, now: OffsetDateTime) -> anyhow::Result<OAuthClient> {
        let id = ClientId::new(&self.client_id).with_context(|| {
            format!("invalid oauth_clients entry client_id '{}'", self.client_id)
        })?;

        let secret_hash = self
            .client_secret_hash
            .as_ref()
            .filter(|s| !s.expose_secret().trim().is_empty())
            .cloned();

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

        Ok(OAuthClient {
            client_id: id,
            name: self.name.clone(),
            client_secret_hash: secret_hash,
            redirect_uris: self.redirect_uris.clone(),
            allowed_scopes: self.allowed_scopes.clone(),
            is_public: self.is_public,
            backchannel_logout_uri: self.backchannel_logout_uri.clone(),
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
    retention: RetentionConfig,
    observability: ObservabilityConfig,
    oauth_clients: Vec<()>,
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
            retention: RetentionConfig {
                audit_retention_days: 90,
                cleanup_interval_secs: 3600,
            },
            observability: ObservabilityConfig {
                log_level: "info".to_owned(),
                log_format: "json".to_owned(),
            },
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
        Self::load_with_options(config_path, true)
    }

    /// Loads configuration for key management CLI subcommands (Valkey is not required).
    pub fn load_for_keys_cli(config_path: Option<&Path>) -> anyhow::Result<Self> {
        Self::load_with_options(config_path, false)
    }

    fn load_with_options(config_path: Option<&Path>, require_valkey: bool) -> anyhow::Result<Self> {
        let mut figment = Figment::from(Serialized::defaults(DefaultConfig::default()));

        let yaml_path: Option<PathBuf> = config_path
            .map(Path::to_path_buf)
            .or_else(|| non_empty_env("IDWICK_CONFIG").map(PathBuf::from));

        if let Some(path) = yaml_path {
            let yaml_value = load_yaml_value(&path)?;
            figment = figment.merge(Serialized::defaults(yaml_value));
        }

        figment = figment.merge(Env::prefixed("IDWICK_").split("__"));

        // Standard flat environment variable overrides for ergonomics in containers and PaaS.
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
        if let Some(port) = non_empty_env("PORT") {
            let parsed = port
                .parse::<u16>()
                .with_context(|| format!("invalid PORT value: '{port}'"))?;
            figment = figment.merge(("server.port", parsed));
        }
        if let Some(log_level) = non_empty_env("LOG_LEVEL") {
            figment = figment.merge(("observability.log_level", log_level));
        }
        if let Some(audit_retention_days) = non_empty_env("AUDIT_RETENTION_DAYS") {
            let parsed = audit_retention_days.parse::<u32>().with_context(|| {
                format!("invalid AUDIT_RETENTION_DAYS value: '{audit_retention_days}'")
            })?;
            figment = figment.merge(("retention.audit_retention_days", parsed));
        }

        let config: Self = figment
            .extract()
            .context("failed to load idwick configuration")?;

        config.validate_with_options(require_valkey)?;
        Ok(config)
    }

    /// Validates configuration invariants (fail-fast on missing/invalid `MASTER_ENCRYPTION_KEY`, etc.).
    pub fn validate(&self) -> anyhow::Result<()> {
        self.validate_with_options(true)
    }

    fn validate_with_options(&self, require_valkey: bool) -> anyhow::Result<()> {
        if self.database.url.expose_secret().trim().is_empty() {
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
        self.build_key_cipher()
            .context("invalid crypto configuration (check MASTER_ENCRYPTION_KEY)")?;
        self.key_rotation_policy()
            .context("invalid key rotation policy configuration")?;
        if self.retention.audit_retention_days == 0 || self.retention.audit_retention_days > 365_000
        {
            anyhow::bail!("retention.audit_retention_days must be between 1 and 365000");
        }
        if self.retention.cleanup_interval_secs == 0 {
            anyhow::bail!("retention.cleanup_interval_secs must be greater than zero");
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
        format!("{}:{}", self.server.host, self.server.port)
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
            allowed_scopes: vec!["openid".into(), "profile".into()],
            is_public: true,
            backchannel_logout_uri: None,
        };
        assert!(valid_public.to_domain(OffsetDateTime::UNIX_EPOCH).is_ok());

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
}
