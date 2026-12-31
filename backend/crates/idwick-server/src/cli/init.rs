use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use anyhow::Context;
use idwick_core::ExposeSecret;
use idwick_crypto::{KekFormat, generate_master_key, generate_opaque_token};
use url::Url;

use super::config_io::write_text_file_atomic_0600;

/// Default local issuer URL for `idwick init`.
pub const DEFAULT_INIT_ISSUER: &str = "http://127.0.0.1:8080";
/// Default SQLite WAL database URL for `idwick init`.
pub const DEFAULT_SQLITE_URL: &str = "sqlite://./data/idwick.db";
/// Default PostgreSQL database URL template for `idwick init`.
pub const DEFAULT_POSTGRES_URL: &str = "postgres://idwick@127.0.0.1:5432/idwick";
/// Default Valkey URL template for `idwick init` when using PostgreSQL.
pub const DEFAULT_VALKEY_URL: &str = "redis://127.0.0.1:6379";

/// Storage backend selected during `idwick init`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitStorageBackend {
    Sqlite,
    Postgres,
}

impl InitStorageBackend {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sqlite => "sqlite",
            Self::Postgres => "postgres",
        }
    }
}

/// Options controlling `idwick init` generation.
#[derive(Debug, Clone)]
pub struct InitOptions {
    pub backend: InitStorageBackend,
    pub issuer: String,
    pub database_url: Option<String>,
    pub valkey_url: Option<String>,
    pub config_path: PathBuf,
    pub env_path: PathBuf,
    pub force: bool,
}

/// Summary returned by `run_init_wizard` (strictly non-secret).
#[derive(Debug, Clone)]
pub struct InitResult {
    pub backend: InitStorageBackend,
    pub issuer: String,
    pub config_path: PathBuf,
    pub env_path: PathBuf,
    pub sqlite_data_dir: Option<PathBuf>,
}

/// Validates and normalizes the public OIDC issuer URL (http/https, no trailing slash, no query/fragment).
pub fn normalize_issuer_url(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        anyhow::bail!("issuer URL must not be empty");
    }
    let parsed = Url::parse(trimmed).with_context(|| {
        format!("invalid issuer URL '{trimmed}' (expected http:// or https://)")
    })?;
    match parsed.scheme() {
        "http" | "https" => {}
        scheme => {
            anyhow::bail!("unsupported issuer scheme '{scheme}' (expected http:// or https://)")
        }
    }
    if parsed.host_str().is_none() {
        anyhow::bail!("issuer URL must include a host");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        anyhow::bail!("issuer URL must not contain query parameters or fragments");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        anyhow::bail!("issuer URL must not contain embedded credentials");
    }
    Ok(trimmed.to_owned())
}

/// Interactively prompts the user for storage backend, issuer URL, and optional connection URLs.
pub fn prompt_init_options<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    defaults: InitOptions,
) -> anyhow::Result<InitOptions> {
    writeln!(writer, "idwick interactive setup wizard")?;
    writeln!(
        writer,
        "Press Enter to accept the default shown in [brackets].\n"
    )?;

    let backend = loop {
        write!(
            writer,
            "Storage backend (sqlite / postgres) [{}]: ",
            defaults.backend.as_str()
        )?;
        writer.flush()?;
        let mut line = String::new();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            break defaults.backend;
        }
        let choice = line.trim().to_ascii_lowercase();
        match choice.as_str() {
            "" => break defaults.backend,
            "sqlite" | "sqlite3" => break InitStorageBackend::Sqlite,
            "postgres" | "postgresql" | "pg" => break InitStorageBackend::Postgres,
            _ => {
                writeln!(
                    writer,
                    "  Invalid choice '{choice}'. Enter 'sqlite' or 'postgres'."
                )?;
            }
        }
    };

    let issuer = loop {
        write!(writer, "Public OIDC issuer URL [{}]: ", defaults.issuer)?;
        writer.flush()?;
        let mut line = String::new();
        let read = reader.read_line(&mut line)?;
        let candidate = if read == 0 || line.trim().is_empty() {
            defaults.issuer.clone()
        } else {
            line.trim().to_owned()
        };
        match normalize_issuer_url(&candidate) {
            Ok(valid) => break valid,
            Err(err) => {
                writeln!(writer, "  {err}")?;
            }
        }
    };

    let (database_url, valkey_url) = match backend {
        InitStorageBackend::Sqlite => {
            let default_db = defaults
                .database_url
                .unwrap_or_else(|| DEFAULT_SQLITE_URL.to_owned());
            write!(writer, "SQLite database URL [{default_db}]: ")?;
            writer.flush()?;
            let mut line = String::new();
            let read = reader.read_line(&mut line)?;
            let db = if read == 0 || line.trim().is_empty() {
                default_db
            } else {
                line.trim().to_owned()
            };
            (Some(db), None)
        }
        InitStorageBackend::Postgres => {
            let default_db = defaults
                .database_url
                .unwrap_or_else(|| DEFAULT_POSTGRES_URL.to_owned());
            write!(writer, "PostgreSQL DATABASE_URL [{default_db}]: ")?;
            writer.flush()?;
            let mut line = String::new();
            let read = reader.read_line(&mut line)?;
            let db = if read == 0 || line.trim().is_empty() {
                default_db
            } else {
                line.trim().to_owned()
            };

            let default_vk = defaults
                .valkey_url
                .unwrap_or_else(|| DEFAULT_VALKEY_URL.to_owned());
            write!(writer, "Valkey/Redis VALKEY_URL [{default_vk}]: ")?;
            writer.flush()?;
            let mut vk_line = String::new();
            let vk_read = reader.read_line(&mut vk_line)?;
            let vk = if vk_read == 0 || vk_line.trim().is_empty() {
                default_vk
            } else {
                vk_line.trim().to_owned()
            };
            (Some(db), Some(vk))
        }
    };

    Ok(InitOptions {
        backend,
        issuer,
        database_url,
        valkey_url,
        config_path: defaults.config_path,
        env_path: defaults.env_path,
        force: defaults.force,
    })
}

/// Validates options, generates CSPRNG secrets, and atomically writes `config.yml` and `.env` (`0600`).
/// Never logs or echoes plaintext secrets.
pub fn run_init_wizard(opts: &InitOptions) -> anyhow::Result<InitResult> {
    let issuer = normalize_issuer_url(&opts.issuer)?;

    if !opts.force {
        if opts.config_path.exists() {
            anyhow::bail!(
                "configuration file '{}' already exists; pass --force to overwrite",
                opts.config_path.display()
            );
        }
        if opts.env_path.exists() {
            anyhow::bail!(
                "environment file '{}' already exists; pass --force to overwrite",
                opts.env_path.display()
            );
        }
    }

    let database_url = match opts.backend {
        InitStorageBackend::Sqlite => opts
            .database_url
            .clone()
            .unwrap_or_else(|| DEFAULT_SQLITE_URL.to_owned()),
        InitStorageBackend::Postgres => opts
            .database_url
            .clone()
            .unwrap_or_else(|| DEFAULT_POSTGRES_URL.to_owned()),
    };

    let valkey_url = match opts.backend {
        InitStorageBackend::Sqlite => opts.valkey_url.clone().unwrap_or_default(),
        InitStorageBackend::Postgres => opts
            .valkey_url
            .clone()
            .unwrap_or_else(|| DEFAULT_VALKEY_URL.to_owned()),
    };

    // Ensure parent directories exist for config.yml, .env, and SQLite data file (when local).
    ensure_parent_dir(&opts.config_path)?;
    ensure_parent_dir(&opts.env_path)?;

    let sqlite_data_dir = if opts.backend == InitStorageBackend::Sqlite {
        extract_sqlite_file_path(&database_url).and_then(|p| {
            p.parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .map(Path::to_path_buf)
        })
    } else {
        None
    };

    if let Some(ref data_dir) = sqlite_data_dir {
        std::fs::create_dir_all(data_dir).with_context(|| {
            format!(
                "failed to create SQLite data directory '{}'",
                data_dir.display()
            )
        })?;
    }

    let kek = generate_master_key(KekFormat::Hex)
        .map_err(|err| anyhow::anyhow!("failed to generate MASTER_ENCRYPTION_KEY: {err}"))?;
    let cookie_secret = generate_opaque_token(32)
        .map_err(|err| anyhow::anyhow!("failed to generate COOKIE_SECRET: {err}"))?;
    let csrf_secret = generate_opaque_token(32)
        .map_err(|err| anyhow::anyhow!("failed to generate CSRF_SECRET: {err}"))?;

    let config_yaml = render_config_yaml(opts.backend, &issuer);
    let env_content = render_env_file(
        opts.backend,
        &opts.config_path,
        &issuer,
        &database_url,
        &valkey_url,
        kek.expose_secret(),
        cookie_secret.expose_secret(),
        csrf_secret.expose_secret(),
    );

    write_config_file_atomic(&opts.config_path, &config_yaml)?;
    write_text_file_atomic_0600(&opts.env_path, &env_content)?;

    Ok(InitResult {
        backend: opts.backend,
        issuer,
        config_path: opts.config_path.clone(),
        env_path: opts.env_path.clone(),
        sqlite_data_dir,
    })
}

/// Formats a human-readable non-secret summary after `idwick init` completes.
#[must_use]
pub fn format_init_summary(result: &InitResult) -> String {
    let mut lines = vec![
        "idwick initialization complete.".to_owned(),
        format!("  Storage backend : {}", result.backend.as_str()),
        format!("  OIDC issuer     : {}", result.issuer),
        format!("  Config written  : {}", result.config_path.display()),
        format!(
            "  Secrets written : {} (mode 0600; secrets are never printed to stdout)",
            result.env_path.display()
        ),
    ];
    if let Some(ref dir) = result.sqlite_data_dir {
        lines.push(format!("  SQLite data dir : {}", dir.display()));
    }
    lines.push(String::new());
    lines.push("Next steps:".to_owned());
    lines.push(format!(
        "  1. Load environment variables from '{}' (e.g. `set -a; source {}; set +a`).",
        result.env_path.display(),
        result.env_path.display()
    ));
    lines.push(format!(
        "  2. Run `idwick --config {} doctor` to verify connectivity and posture.",
        result.config_path.display()
    ));
    lines.push(format!(
        "  3. Start the server with `idwick --config {} serve`.",
        result.config_path.display()
    ));
    lines.join("\n")
}

fn ensure_parent_dir(path: &Path) -> anyhow::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory '{}'", parent.display()))?;
    }
    Ok(())
}

/// Extracts the filesystem path from a `sqlite://...` or `sqlite:...` URL, returning `None` for `:memory:`.
pub(crate) fn extract_sqlite_file_path(url: &str) -> Option<PathBuf> {
    let trimmed = url.trim();
    let without_scheme = trimmed
        .strip_prefix("sqlite://")
        .or_else(|| trimmed.strip_prefix("sqlite:"))?;
    let path_part = without_scheme
        .split_once('?')
        .map_or(without_scheme, |(p, _)| p);
    if path_part.is_empty() || path_part == ":memory:" {
        return None;
    }
    Some(PathBuf::from(path_part))
}

fn render_config_yaml(backend: InitStorageBackend, issuer: &str) -> String {
    let is_https = issuer.starts_with("https://");
    let cache_backend = match backend {
        InitStorageBackend::Sqlite => "memory",
        InitStorageBackend::Postgres => "valkey",
    };
    let host = if is_https { "0.0.0.0" } else { "127.0.0.1" };
    let log_format = if is_https { "json" } else { "pretty" };
    let escaped_issuer = yaml_double_quote(issuer);

    format!(
        r#"# Generated by `idwick init`
# Keep secrets (DATABASE_URL, VALKEY_URL, MASTER_ENCRYPTION_KEY, COOKIE_SECRET, CSRF_SECRET)
# in your `.env` file or secret manager rather than committing them here.

server:
  host: "{host}"
  port: 8080
  serve_ui: true
  enable_docs: true

database:
  # Supplied via DATABASE_URL in .env
  url: ""
  max_connections: 20
  connect_timeout_secs: 5
  run_migrations: true

valkey:
  # Supplied via VALKEY_URL in .env (required for multi-replica PostgreSQL deployments)
  url: ""
  command_timeout_secs: 3

cache:
  backend: "{cache_backend}"

crypto:
  # Supplied via MASTER_ENCRYPTION_KEY in .env
  master_encryption_key: ""
  kek_version: 1
  max_token_ttl_secs: 3600
  key_rotation_buffer_secs: 3600
  jwks_cache_ttl_secs: 60

oidc:
  issuer: "{escaped_issuer}"
  access_token_ttl_secs: 900
  id_token_ttl_secs: 900
  refresh_token_ttl_secs: 2592000
  auth_code_ttl_secs: 60
  session_ttl_secs: 604800
  session_cookie_name: "idwick_session"
  csrf_cookie_name: "idwick_csrf"

proxy:
  trusted_proxies: []
  client_ip_header: "X-Forwarded-For"
  forward_auth_allowed_origins: []

rate_limit:
  token_max_requests: 30
  token_window_secs: 60
  auth_max_requests: 60
  auth_window_secs: 60

retention:
  audit_retention_days: 90
  cleanup_interval_secs: 3600

observability:
  log_level: "info"
  log_format: "{log_format}"
"#
    )
}

#[allow(clippy::too_many_arguments)]
fn render_env_file(
    backend: InitStorageBackend,
    config_path: &Path,
    issuer: &str,
    database_url: &str,
    valkey_url: &str,
    kek: &str,
    cookie_secret: &str,
    csrf_secret: &str,
) -> String {
    let mut lines = vec![
        "# Generated by `idwick init` (mode 0600 — DO NOT COMMIT)".to_owned(),
        format!(
            "IDWICK_CONFIG={}",
            dotenv_escape(&config_path.display().to_string())
        ),
        format!("OIDC_ISSUER={}", dotenv_escape(issuer)),
        format!("DATABASE_URL={}", dotenv_escape(database_url)),
    ];

    match backend {
        InitStorageBackend::Sqlite => {
            lines.push("CACHE_BACKEND=memory".to_owned());
            if !valkey_url.is_empty() {
                lines.push(format!("VALKEY_URL={}", dotenv_escape(valkey_url)));
            }
        }
        InitStorageBackend::Postgres => {
            lines.push("CACHE_BACKEND=valkey".to_owned());
            lines.push(format!("VALKEY_URL={}", dotenv_escape(valkey_url)));
        }
    }

    lines.push(String::new());
    lines.push("# Cryptographic secrets (generated via CSPRNG)".to_owned());
    lines.push(format!("MASTER_ENCRYPTION_KEY={kek}"));
    lines.push("KEK_VERSION=1".to_owned());
    lines.push(format!("COOKIE_SECRET={cookie_secret}"));
    lines.push(format!("CSRF_SECRET={csrf_secret}"));

    lines.join("\n")
}

fn yaml_double_quote(raw: &str) -> String {
    raw.replace('\\', "\\\\").replace('"', "\\\"")
}

fn dotenv_escape(raw: &str) -> String {
    if raw
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '#' | '"' | '\'' | '$' | '\\' | '`' | ';'))
    {
        format!(
            "\"{}\"",
            raw.replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('$', "\\$")
        )
    } else {
        raw.to_owned()
    }
}

fn write_config_file_atomic(path: &Path, content: &str) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_path = parent.join(format!(".idwick-config-{}.tmp", uuid::Uuid::now_v7()));

    let write_res = (|| -> anyhow::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .with_context(|| {
                format!(
                    "failed to create temporary config file '{}'",
                    tmp_path.display()
                )
            })?;
        file.write_all(content.as_bytes())
            .and_then(|()| file.sync_all())
            .with_context(|| {
                format!(
                    "failed to write temporary config file '{}'",
                    tmp_path.display()
                )
            })?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err).with_context(|| {
            format!(
                "failed to atomically move '{}' to '{}'",
                tmp_path.display(),
                path.display()
            )
        });
    }

    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn normalize_issuer_url_validates_scheme_and_strips_trailing_slash() {
        assert_eq!(
            normalize_issuer_url("https://auth.example.com/").unwrap(),
            "https://auth.example.com"
        );
        assert_eq!(
            normalize_issuer_url("http://127.0.0.1:8080/").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert!(normalize_issuer_url("ftp://auth.example.com").is_err());
        assert!(normalize_issuer_url("https://auth.example.com?foo=bar").is_err());
        assert!(normalize_issuer_url("https://user:pass@auth.example.com").is_err());
    }

    #[test]
    fn prompt_init_options_accepts_defaults_and_custom_values() {
        let input = b"postgres\nhttps://auth.example.com/\npostgres://idwick@db:5432/idwick\nredis://vk:6379\n";
        let mut reader = Cursor::new(&input[..]);
        let mut output = Vec::new();
        let opts = prompt_init_options(
            &mut reader,
            &mut output,
            InitOptions {
                backend: InitStorageBackend::Sqlite,
                issuer: DEFAULT_INIT_ISSUER.to_owned(),
                database_url: None,
                valkey_url: None,
                config_path: PathBuf::from("config.yml"),
                env_path: PathBuf::from(".env"),
                force: false,
            },
        )
        .unwrap();

        assert_eq!(opts.backend, InitStorageBackend::Postgres);
        assert_eq!(opts.issuer, "https://auth.example.com");
        assert_eq!(
            opts.database_url.as_deref(),
            Some("postgres://idwick@db:5432/idwick")
        );
        assert_eq!(opts.valkey_url.as_deref(), Some("redis://vk:6379"));
    }

    #[test]
    fn run_init_wizard_writes_0600_env_and_refuses_overwrite_without_force() {
        let tmp = std::env::temp_dir().join(format!("idwick-init-unit-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&tmp).unwrap();

        let config_path = tmp.join("config.yml");
        let env_path = tmp.join(".env");
        let db_path = tmp.join("data").join("idwick.db");

        let opts = InitOptions {
            backend: InitStorageBackend::Sqlite,
            issuer: DEFAULT_INIT_ISSUER.to_owned(),
            database_url: Some(format!("sqlite://{}", db_path.display())),
            valkey_url: None,
            config_path: config_path.clone(),
            env_path: env_path.clone(),
            force: false,
        };

        let result = run_init_wizard(&opts).unwrap();
        assert!(config_path.is_file());
        assert!(env_path.is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&env_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let summary = format_init_summary(&result);
        let env_body = std::fs::read_to_string(&env_path).unwrap();
        for key in ["MASTER_ENCRYPTION_KEY=", "COOKIE_SECRET=", "CSRF_SECRET="] {
            let value = env_body
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .expect("secret key present in .env");
            assert!(value.len() >= 32);
            assert!(
                !summary.contains(value),
                "summary must never leak secret {key}"
            );
        }

        // Second run without --force must fail
        assert!(run_init_wizard(&opts).is_err());

        // With --force it succeeds
        let mut forced = opts;
        forced.force = true;
        assert!(run_init_wizard(&forced).is_ok());

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
