use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use figment::Figment;
use figment::providers::{Env, Serialized};
use idwick_core::SecretString;
use serde::{Deserialize, Serialize};

/// Top-level application configuration loaded from defaults, optional YAML, and environment variables.
#[derive(Debug, Clone, Deserialize)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    pub valkey: ValkeyConfig,
    pub observability: ObservabilityConfig,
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
}

#[derive(Debug, Clone, Deserialize)]
pub struct ValkeyConfig {
    pub url: SecretString,
    pub command_timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObservabilityConfig {
    pub log_level: String,
    pub log_format: String,
}

#[derive(Serialize)]
struct DefaultConfig {
    server: ServerConfig,
    database: DefaultDatabaseConfig,
    valkey: DefaultValkeyConfig,
    observability: ObservabilityConfig,
}

#[derive(Serialize)]
struct DefaultDatabaseConfig {
    url: String,
    max_connections: u32,
    connect_timeout_secs: u64,
}

#[derive(Serialize)]
struct DefaultValkeyConfig {
    url: String,
    command_timeout_secs: u64,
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
            },
            valkey: DefaultValkeyConfig {
                url: String::new(),
                command_timeout_secs: 3,
            },
            observability: ObservabilityConfig {
                log_level: "info".to_owned(),
                log_format: "json".to_owned(),
            },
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
    /// Loads configuration with precedence: defaults < YAML file < `IDWICK_*` env < standard env vars.
    pub fn load(config_path: Option<&Path>) -> anyhow::Result<Self> {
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

        let config: Self = figment
            .extract()
            .context("failed to load idwick configuration")?;

        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> anyhow::Result<()> {
        use idwick_core::ExposeSecret;

        if self.database.url.expose_secret().trim().is_empty() {
            anyhow::bail!("database.url (or DATABASE_URL) must be configured");
        }
        if self.database.max_connections == 0 {
            anyhow::bail!("database.max_connections must be greater than zero");
        }
        if self.valkey.url.expose_secret().trim().is_empty() {
            anyhow::bail!("valkey.url (or VALKEY_URL) must be configured");
        }
        Ok(())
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
    }
}
