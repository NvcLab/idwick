use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use arc_swap::ArcSwap;
use clap::{Parser, Subcommand, ValueEnum};
use idwick_core::ExposeSecret;
use idwick_core::clock::{Clock, SystemClock};
use idwick_core::domain::UserRole;
use idwick_core::events::{EventBus, NoopEventBus, SessionEventPublisher};
use idwick_core::ports::{AuthPolicy, CacheStore, ClaimsEnricher, KeyCipher, Storage};
use idwick_crypto::{AesGcmCipher, KekFormat, KeyManager, SigningAlgorithm, generate_master_key};
use idwick_oidc::OidcService;
use idwick_providers::DevMockProvider;
use idwick_server::cli::{
    ConfigExportFormat, ConfigImportOptions, DEFAULT_KEK_ROTATE_BATCH_SIZE, DEV_SANDBOX_CLIENT_ID,
    KekRotateOptions, change_user_role_cli, export_config_cli, format_import_report,
    format_kek_doctor_status, format_kek_rotate_report, import_config_cli, inspect_kek_state,
    rotate_kek_cli, seed_dev_sandbox, serialize_config, validate_dev_mode_safety,
    write_secrets_file_atomic,
};
use idwick_server::config::{AppConfig, DatabaseBackend, ResolvedCacheBackend};
use idwick_server::geoip::{build_geoip_lookup, format_geoip_doctor_metadata};
use idwick_server::http::rate_limit::HybridRateLimiter;
use idwick_server::observability::{
    Metrics, MetricsEventBus, build_metrics_router, init_otlp, init_sentry, init_tracing,
};
use idwick_server::outbox::{OutboxDispatcher, spawn_outbox_dispatcher_task};
use idwick_server::session_events::{MAX_SSE_GLOBAL, MAX_SSE_PER_SESSION, SessionEventHub};
use idwick_server::state::AppState;
use idwick_server::{build_router, shutdown_signal};
#[cfg(feature = "sqlite")]
use idwick_storage::SqliteStorage;
use idwick_storage::{
    MemoryCache, MemoryStorage, PostgresStorage, RetentionCleanupConfig, ValkeyCache,
    spawn_retention_cleanup_task,
};
use tokio::net::TcpListener;
use tokio::sync::{Notify, watch};

/// Self-hosted modular OIDC Identity Provider.
#[derive(Debug, Parser)]
#[command(name = "idwick", version, about)]
struct Cli {
    /// Optional path to YAML configuration file (overrides IDWICK_CONFIG).
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the HTTP/OIDC server (default when no subcommand is given).
    Serve {
        /// Enable local-only developer sandbox mode (mock login provider, pre-seeded dev client, ephemeral defaults).
        #[arg(long)]
        dev: bool,
        /// Explicitly bypass the --dev loopback/production-issuer safety guard (NOT for production).
        #[arg(long)]
        allow_unsafe_dev_bind: bool,
    },
    /// Run pre-flight diagnostics (config, KEK, database, cache).
    Doctor,
    /// Manage asymmetric OIDC signing keys and Key Encryption Keys (KEK).
    Keys {
        #[command(subcommand)]
        action: KeysCommand,
    },
    /// Manage RBAC administrator roles directly against storage.
    Admin {
        #[command(subcommand)]
        action: AdminCommand,
    },
    /// Export or import declarative non-secret instance configuration (GitOps).
    Config {
        #[command(subcommand)]
        action: ConfigCommand,
    },
    /// Print the OpenAPI 3.1 schema document as JSON to stdout (no database/Valkey required).
    Openapi,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliConfigFormat {
    /// YAML format (default).
    Yaml,
    /// Pretty-printed JSON format.
    Json,
}

impl From<CliConfigFormat> for ConfigExportFormat {
    fn from(value: CliConfigFormat) -> Self {
        match value {
            CliConfigFormat::Yaml => Self::Yaml,
            CliConfigFormat::Json => Self::Json,
        }
    }
}

#[derive(Debug, Subcommand)]
enum ConfigCommand {
    /// Export strictly non-secret instance configuration (OAuth clients, governance, SMTP metadata, webhooks).
    Export {
        /// Output serialization format (`yaml` or `json`; inferred from `--output` extension when omitted, default `yaml`).
        #[arg(long, value_enum)]
        format: Option<CliConfigFormat>,
        /// Optional destination file path (writes to stdout when omitted).
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,
    },
    /// Validate and atomically import declarative instance configuration from YAML or JSON.
    Import {
        /// Path to the declarative YAML or JSON configuration file.
        path: PathBuf,
        /// Validate and print planned diff without mutating storage or generating secrets.
        #[arg(long)]
        dry_run: bool,
        /// Delete unlisted `oauth_clients` and `webhook_endpoints` (never touches users, sessions, signing keys, or audit logs).
        #[arg(long)]
        prune: bool,
        /// Generate CSPRNG secrets for new confidential clients / webhooks lacking `*_env` pointers.
        #[arg(long)]
        generate_missing_secrets: bool,
        /// Write generated one-time secrets atomically to this file with `0600` permissions (instead of stdout).
        #[arg(long)]
        secrets_out: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum AdminCommand {
    /// Promote a user (by UUID or email) to the `admin` role with transactional audit logging.
    Promote {
        /// User UUID or exact email address.
        identifier: String,
    },
    /// Demote a user (by UUID or email) from `admin` to `user` (protected against removing the last admin).
    Demote {
        /// User UUID or exact email address.
        identifier: String,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum KekOutputFormat {
    /// 64 lowercase hexadecimal characters.
    Hex,
    /// 44 standard Base64 characters.
    Base64,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliSigningAlgorithm {
    /// Ed25519 / EdDSA (default).
    Eddsa,
    /// ECDSA P-256 / ES256.
    Es256,
    /// RSA-2048 / RS256.
    Rs256,
}

impl From<CliSigningAlgorithm> for SigningAlgorithm {
    fn from(value: CliSigningAlgorithm) -> Self {
        match value {
            CliSigningAlgorithm::Eddsa => Self::EdDsa,
            CliSigningAlgorithm::Es256 => Self::Es256,
            CliSigningAlgorithm::Rs256 => Self::Rs256,
        }
    }
}

#[derive(Debug, Subcommand)]
enum KeysCommand {
    /// Generate a cryptographically random 256-bit MASTER_ENCRYPTION_KEY (KEK).
    GenerateKek {
        /// Output encoding format for the generated 256-bit key.
        #[arg(long, value_enum, default_value_t = KekOutputFormat::Hex)]
        format: KekOutputFormat,
    },
    /// Rotate the active OIDC signing key without downtime.
    Rotate {
        /// Signing algorithm to rotate (`eddsa`, `es256`, or `rs256`).
        #[arg(long, value_enum, default_value_t = CliSigningAlgorithm::Eddsa)]
        alg: CliSigningAlgorithm,
    },
    /// Re-encrypt all KEK-encrypted stores to the active `KEK_VERSION` without downtime.
    RotateKek {
        /// Report planned rotation counts without mutating any rows.
        #[arg(long)]
        dry_run: bool,
        /// Number of rows updated per `UnitOfWork` transaction batch (must be >= 1).
        #[arg(long, default_value_t = DEFAULT_KEK_ROTATE_BATCH_SIZE)]
        batch_size: usize,
        /// Also re-encrypt `dead_letter` outbox events (`email.invite` / `security_alert.new_login`).
        #[arg(long)]
        reencrypt_dead_letter: bool,
        /// Print structured machine-readable JSON report to stdout.
        #[arg(long)]
        json: bool,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cli = Cli::parse();

    match cli.command.unwrap_or(Command::Serve {
        dev: false,
        allow_unsafe_dev_bind: false,
    }) {
        Command::Serve {
            dev,
            allow_unsafe_dev_bind,
        } => run_server(cli.config.as_deref(), dev, allow_unsafe_dev_bind).await,
        Command::Doctor => run_doctor(cli.config.as_deref()).await,
        Command::Keys {
            action: KeysCommand::GenerateKek { format },
        } => run_keys_generate_kek(format),
        Command::Keys {
            action: KeysCommand::Rotate { alg },
        } => run_keys_rotate(cli.config.as_deref(), alg.into()).await,
        Command::Keys {
            action:
                KeysCommand::RotateKek {
                    dry_run,
                    batch_size,
                    reencrypt_dead_letter,
                    json,
                },
        } => {
            run_keys_rotate_kek(
                cli.config.as_deref(),
                KekRotateOptions {
                    dry_run,
                    batch_size,
                    reencrypt_dead_letter,
                },
                json,
            )
            .await
        }
        Command::Admin {
            action: AdminCommand::Promote { identifier },
        } => run_admin_role_change(cli.config.as_deref(), &identifier, UserRole::Admin).await,
        Command::Admin {
            action: AdminCommand::Demote { identifier },
        } => run_admin_role_change(cli.config.as_deref(), &identifier, UserRole::User).await,
        Command::Config {
            action: ConfigCommand::Export { format, output },
        } => {
            run_config_export(
                cli.config.as_deref(),
                format.map(ConfigExportFormat::from),
                output.as_deref(),
            )
            .await
        }
        Command::Config {
            action:
                ConfigCommand::Import {
                    path,
                    dry_run,
                    prune,
                    generate_missing_secrets,
                    secrets_out,
                },
        } => {
            run_config_import(
                cli.config.as_deref(),
                &path,
                dry_run,
                prune,
                generate_missing_secrets,
                secrets_out.as_deref(),
            )
            .await
        }
        Command::Openapi => {
            use utoipa::OpenApi;
            let json = idwick_server::routes::openapi::ApiDoc::openapi()
                .to_pretty_json()
                .context("failed to serialize OpenAPI 3.1 document")?;
            println!("{json}");
            Ok(())
        }
    }
}

fn run_keys_generate_kek(format: KekOutputFormat) -> anyhow::Result<()> {
    let kek_format = match format {
        KekOutputFormat::Hex => KekFormat::Hex,
        KekOutputFormat::Base64 => KekFormat::Base64,
    };
    let key = generate_master_key(kek_format).map_err(|err| anyhow::anyhow!("{err}"))?;
    println!("{}", key.expose_secret());
    Ok(())
}

enum StorageHandle {
    Postgres(Arc<PostgresStorage>),
    #[cfg(feature = "sqlite")]
    Sqlite(Arc<SqliteStorage>),
    Memory(Arc<MemoryStorage>),
}

impl StorageHandle {
    async fn connect(
        config: &AppConfig,
        max_connections: u32,
        lazy_postgres: bool,
        allow_dev_memory: bool,
    ) -> anyhow::Result<Self> {
        let Some(backend) = config.database_backend()? else {
            if allow_dev_memory {
                return Ok(Self::Memory(Arc::new(MemoryStorage::new())));
            }
            anyhow::bail!("database.url (or DATABASE_URL) must be configured");
        };

        match backend {
            DatabaseBackend::Postgres => {
                let pg = if lazy_postgres {
                    PostgresStorage::connect_lazy(
                        config.database.url.expose_secret(),
                        max_connections,
                        config.db_connect_timeout(),
                    )
                    .context("failed to initialize postgres pool")?
                } else {
                    PostgresStorage::connect(
                        config.database.url.expose_secret(),
                        max_connections,
                        config.db_connect_timeout(),
                    )
                    .await
                    .context("failed to connect to postgres")?
                };
                Ok(Self::Postgres(Arc::new(pg)))
            }
            DatabaseBackend::Sqlite => {
                #[cfg(feature = "sqlite")]
                {
                    let sqlite = SqliteStorage::connect(
                        config.database.url.expose_secret(),
                        max_connections,
                        config.db_connect_timeout(),
                    )
                    .await
                    .context("failed to initialize sqlite WAL storage")?;
                    Ok(Self::Sqlite(Arc::new(sqlite)))
                }
                #[cfg(not(feature = "sqlite"))]
                {
                    anyhow::bail!(
                        "database.url uses sqlite://, but idwick was compiled without the 'sqlite' feature"
                    );
                }
            }
        }
    }

    fn as_storage(&self) -> Arc<dyn Storage> {
        match self {
            Self::Postgres(pg) => Arc::clone(pg) as Arc<dyn Storage>,
            #[cfg(feature = "sqlite")]
            Self::Sqlite(sqlite) => Arc::clone(sqlite) as Arc<dyn Storage>,
            Self::Memory(mem) => Arc::clone(mem) as Arc<dyn Storage>,
        }
    }

    const fn backend_name(&self) -> &'static str {
        match self {
            Self::Postgres(_) => "postgres",
            #[cfg(feature = "sqlite")]
            Self::Sqlite(_) => "sqlite",
            Self::Memory(_) => "memory",
        }
    }

    async fn migrate(&self) -> anyhow::Result<()> {
        match self {
            Self::Postgres(pg) => pg
                .migrate()
                .await
                .context("failed to apply PostgreSQL migrations"),
            #[cfg(feature = "sqlite")]
            Self::Sqlite(sqlite) => sqlite
                .migrate()
                .await
                .context("failed to apply SQLite migrations"),
            Self::Memory(_) => Ok(()),
        }
    }

    async fn close(&self) {
        match self {
            Self::Postgres(pg) => pg.close().await,
            #[cfg(feature = "sqlite")]
            Self::Sqlite(sqlite) => sqlite.close().await,
            Self::Memory(_) => {}
        }
    }
}

enum CacheHandle {
    Valkey(Arc<ValkeyCache>),
    Memory(Arc<MemoryCache>),
}

impl CacheHandle {
    async fn connect(config: &AppConfig) -> anyhow::Result<Self> {
        match config.resolved_cache_backend()? {
            ResolvedCacheBackend::Valkey => {
                let vk = ValkeyCache::connect(
                    config.valkey.url.expose_secret(),
                    config.valkey_command_timeout(),
                )
                .await
                .context("failed to initialize valkey client")?;
                Ok(Self::Valkey(Arc::new(vk)))
            }
            ResolvedCacheBackend::Memory => Ok(Self::Memory(Arc::new(MemoryCache::new()))),
        }
    }

    fn as_cache(&self) -> Arc<dyn CacheStore> {
        match self {
            Self::Valkey(vk) => Arc::clone(vk) as Arc<dyn CacheStore>,
            Self::Memory(mem) => Arc::clone(mem) as Arc<dyn CacheStore>,
        }
    }

    fn valkey(&self) -> Option<&Arc<ValkeyCache>> {
        match self {
            Self::Valkey(vk) => Some(vk),
            Self::Memory(_) => None,
        }
    }

    async fn close(&self) {
        if let Self::Valkey(vk) = self {
            vk.quit().await;
        }
    }
}

async fn run_doctor(config_path: Option<&std::path::Path>) -> anyhow::Result<()> {
    let config = match AppConfig::load(config_path) {
        Ok(cfg) => {
            let storage_backend = cfg
                .database_backend()
                .ok()
                .flatten()
                .map_or("unknown", DatabaseBackend::as_str);
            let cache_backend = cfg
                .resolved_cache_backend()
                .map_or("unknown", ResolvedCacheBackend::as_str);
            println!(
                "[OK] Configuration & KEK valid (issuer={}, kek_version={}, storage_backend={}, cache_backend={}, serve_ui={}, trusted_proxies={})",
                cfg.oidc.issuer,
                cfg.crypto.kek_version,
                storage_backend,
                cache_backend,
                cfg.server.serve_ui,
                cfg.proxy.trusted_proxies.len(),
            );
            cfg
        }
        Err(err) => {
            eprintln!("[FAIL] Configuration validation failed: {err:#}");
            return Err(err);
        }
    };

    let db_backend = config.database_backend()?;
    let cache_backend = config.resolved_cache_backend()?;

    if db_backend == Some(DatabaseBackend::Sqlite) || cache_backend == ResolvedCacheBackend::Memory
    {
        println!(
            "[WARN] Single-instance mode active (storage_backend={}, cache_backend={}): do not run multiple replicas against SQLite or in-memory cache",
            db_backend.map_or("none", DatabaseBackend::as_str),
            cache_backend.as_str(),
        );
    }

    let mut failures: u8 = 0;

    let geoip_path = config
        .geoip
        .mmdb_path
        .as_deref()
        .filter(|p| !p.as_os_str().is_empty());
    match geoip_path {
        None => {
            println!("[OK] GeoIP disabled (GEOIP_MMDB_PATH not set)");
        }
        Some(path) => match build_geoip_lookup(Some(path)) {
            Ok(lookup) => {
                if let Some(meta) = lookup.metadata() {
                    println!(
                        "[OK] GeoIP database valid ({})",
                        format_geoip_doctor_metadata(&meta)
                    );
                } else {
                    println!("[OK] GeoIP lookup initialized from '{}'", path.display());
                }
            }
            Err(err) => {
                eprintln!("[FAIL] GeoIP database validation failed: {err:#}");
                failures = failures.saturating_add(1);
            }
        },
    }

    match StorageHandle::connect(&config, 1, false, false).await {
        Ok(handle) => {
            let label = match handle.backend_name() {
                "sqlite" => "SQLite WAL",
                _ => "PostgreSQL",
            };
            match handle.as_storage().health_check().await {
                Ok(()) => {
                    println!("[OK] {label} storage reachable and healthy");
                    match inspect_kek_state(handle.as_storage().as_ref(), config.crypto.kek_version)
                        .await
                    {
                        Ok(report) => println!("{}", format_kek_doctor_status(&report)),
                        Err(err) => {
                            println!(
                                "[WARN] Could not inspect KEK encryption posture (have migrations been applied?): {err}"
                            );
                        }
                    }
                }
                Err(err) => {
                    eprintln!("[FAIL] {label} storage health check failed: {err}");
                    failures = failures.saturating_add(1);
                }
            }
            handle.close().await;
        }
        Err(err) => {
            eprintln!("[FAIL] Storage connection failed: {err:#}");
            failures = failures.saturating_add(1);
        }
    }

    match CacheHandle::connect(&config).await {
        Ok(handle) => {
            let label = match handle {
                CacheHandle::Valkey(_) => "Valkey/RESP",
                CacheHandle::Memory(_) => "In-memory",
            };
            match handle.as_cache().health_check().await {
                Ok(()) => println!("[OK] {label} cache reachable and healthy"),
                Err(err) => {
                    eprintln!("[FAIL] {label} cache health check failed: {err}");
                    failures = failures.saturating_add(1);
                }
            }
            let _ = tokio::time::timeout(Duration::from_secs(3), handle.close()).await;
        }
        Err(err) => {
            eprintln!("[FAIL] Cache client initialization failed: {err:#}");
            failures = failures.saturating_add(1);
        }
    }

    if failures > 0 {
        anyhow::bail!("doctor found {failures} failing check(s)");
    }

    println!("All idwick pre-flight checks passed.");
    Ok(())
}

async fn run_keys_rotate(
    config_path: Option<&std::path::Path>,
    algorithm: SigningAlgorithm,
) -> anyhow::Result<()> {
    let config = AppConfig::load_for_keys_cli(config_path)?;
    let _sentry_guard = init_sentry(&config.observability);
    init_tracing(
        &config.observability.log_level,
        &config.observability.log_format,
        _sentry_guard.is_some(),
        None,
    )?;
    if _sentry_guard.is_some() {
        tracing::info!("Sentry / GlitchTip error reporting enabled (strict PII scrubber active)");
    }

    let storage_handle = StorageHandle::connect(
        &config,
        config.database.max_connections.min(2),
        false,
        false,
    )
    .await
    .context("failed to connect to storage for key rotation")?;

    if config.database.run_migrations {
        storage_handle.migrate().await?;
    }

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let cipher: Arc<dyn KeyCipher> = Arc::new(config.build_key_cipher()?);
    let policy = config.key_rotation_policy()?;
    let key_manager = KeyManager::new(storage_handle.as_storage(), cipher, clock, policy);

    let result = key_manager
        .rotate_for(algorithm)
        .await
        .context("failed to rotate OIDC signing key")?;

    println!(
        "Rotated OIDC signing key ({}): active={}, previous_verify_only={}, retired_count={}",
        algorithm.as_str(),
        result.new_active_kid,
        result
            .previous_active_kid
            .as_ref()
            .map_or("none", |kid| kid.as_str()),
        result.retired_kids.len(),
    );

    storage_handle.close().await;
    Ok(())
}

async fn run_keys_rotate_kek(
    config_path: Option<&std::path::Path>,
    opts: KekRotateOptions,
    json_output: bool,
) -> anyhow::Result<()> {
    if opts.batch_size == 0 {
        anyhow::bail!("--batch-size must be at least 1");
    }

    let config = AppConfig::load_for_keys_cli(config_path)?;
    let storage_handle = StorageHandle::connect(
        &config,
        config.database.max_connections.min(2),
        false,
        false,
    )
    .await
    .context("failed to connect to storage for KEK rotation")?;

    if config.database.run_migrations {
        storage_handle.migrate().await?;
    }

    let clock = SystemClock;
    let cipher = config.build_key_cipher()?;
    let storage = storage_handle.as_storage();
    let result = rotate_kek_cli(storage.as_ref(), &cipher, &clock, &opts).await;
    storage_handle.close().await;
    let report = result?;

    if json_output {
        let rendered = serde_json::to_string_pretty(&report)
            .context("failed to serialize KEK rotation JSON report")?;
        println!("{rendered}");
    } else {
        println!("{}", format_kek_rotate_report(&report));
    }

    Ok(())
}

async fn run_config_export(
    config_path: Option<&std::path::Path>,
    format_override: Option<ConfigExportFormat>,
    output_path: Option<&std::path::Path>,
) -> anyhow::Result<()> {
    let config = AppConfig::load_for_admin_cli(config_path)?;
    let storage_handle = StorageHandle::connect(
        &config,
        config.database.max_connections.min(2),
        false,
        false,
    )
    .await
    .context("failed to connect to storage for config export")?;

    if config.database.run_migrations {
        storage_handle.migrate().await?;
    }

    let storage = storage_handle.as_storage();
    let exported = export_config_cli(storage.as_ref()).await;
    storage_handle.close().await;
    let exported = exported?;

    let format = format_override.unwrap_or_else(|| {
        output_path.map_or(ConfigExportFormat::Yaml, ConfigExportFormat::from_path_hint)
    });
    let rendered = serialize_config(&exported, format)?;

    if let Some(dest) = output_path {
        std::fs::write(dest, format!("{rendered}\n"))
            .with_context(|| format!("failed to write exported config to '{}'", dest.display()))?;
    } else {
        println!("{rendered}");
    }
    Ok(())
}

async fn run_config_import(
    config_path: Option<&std::path::Path>,
    input_path: &std::path::Path,
    dry_run: bool,
    prune: bool,
    generate_missing_secrets: bool,
    secrets_out: Option<&std::path::Path>,
) -> anyhow::Result<()> {
    if let Some(dest) = secrets_out {
        let parent = dest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        if !parent.is_dir() {
            anyhow::bail!(
                "--secrets-out parent directory '{}' does not exist",
                parent.display()
            );
        }
    }

    let raw = std::fs::read_to_string(input_path)
        .with_context(|| format!("failed to read config file '{}'", input_path.display()))?;
    let format_hint = match input_path
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("json") => Some(ConfigExportFormat::Json),
        Some("yaml" | "yml") => Some(ConfigExportFormat::Yaml),
        _ => None,
    };

    let config = AppConfig::load_for_keys_cli(config_path)?;
    let storage_handle = if dry_run && config.database_backend()? == Some(DatabaseBackend::Sqlite) {
        #[cfg(feature = "sqlite")]
        {
            let sqlite = SqliteStorage::connect_existing_read_only(
                config.database.url.expose_secret(),
                config.database.max_connections.min(2),
                config.db_connect_timeout(),
            )
            .await
            .context("failed to open existing sqlite database in read-only mode for dry-run")?;
            StorageHandle::Sqlite(Arc::new(sqlite))
        }
        #[cfg(not(feature = "sqlite"))]
        {
            anyhow::bail!(
                "database.url uses sqlite://, but idwick was compiled without the 'sqlite' feature"
            );
        }
    } else {
        StorageHandle::connect(
            &config,
            config.database.max_connections.min(2),
            false,
            false,
        )
        .await
        .context("failed to connect to storage for config import")?
    };

    if !dry_run && config.database.run_migrations {
        storage_handle.migrate().await?;
    }

    let clock = SystemClock;
    let cipher = config.build_key_cipher()?;
    let storage = storage_handle.as_storage();
    let opts = ConfigImportOptions {
        dry_run,
        prune,
        generate_missing_secrets,
        allow_private_ips: config.outbound.allow_private_ips,
    };
    let result = if secrets_out.is_some() {
        idwick_server::cli::config_io::import_config_cli_with_secrets_out(
            storage.as_ref(),
            &cipher,
            &clock,
            &raw,
            format_hint,
            &opts,
            secrets_out,
        )
        .await
    } else {
        import_config_cli(storage.as_ref(), &cipher, &clock, &raw, format_hint, &opts).await
    };
    storage_handle.close().await;
    let report = result?;

    println!("{}", format_import_report(&report));

    if !report.dry_run && !report.generated_secrets.is_empty() {
        if let Some(dest) = secrets_out {
            let _ = write_secrets_file_atomic;
            println!(
                "Generated {} one-time secret(s) written securely to '{}' (0600).",
                report.generated_secrets.count(),
                dest.display()
            );
        } else {
            println!("Generated one-time secrets (save immediately — never shown again):");
            println!("{}", report.generated_secrets.to_pretty_json()?);
        }
    }

    Ok(())
}

async fn run_admin_role_change(
    config_path: Option<&std::path::Path>,
    identifier: &str,
    target_role: UserRole,
) -> anyhow::Result<()> {
    let config = AppConfig::load_for_admin_cli(config_path)?;
    let storage_handle = StorageHandle::connect(
        &config,
        config.database.max_connections.min(2),
        false,
        false,
    )
    .await
    .context("failed to connect to storage for admin command")?;

    if config.database.run_migrations {
        storage_handle.migrate().await?;
    }

    let clock = SystemClock;
    let storage = storage_handle.as_storage();
    let result = change_user_role_cli(storage.as_ref(), &clock, identifier, target_role).await;
    storage_handle.close().await;
    let result = result?;

    println!(
        "Updated user {} ({}) role: {} -> {}",
        result.user_id,
        result.email.as_deref().unwrap_or("no-email"),
        result.old_role,
        result.new_role,
    );
    Ok(())
}

async fn run_server(
    config_path: Option<&std::path::Path>,
    dev_mode: bool,
    allow_unsafe_dev_bind: bool,
) -> anyhow::Result<()> {
    let config = if dev_mode {
        let cfg = AppConfig::load_for_dev(config_path)?;
        validate_dev_mode_safety(&cfg.server.host, &cfg.oidc.issuer, allow_unsafe_dev_bind)?;
        cfg
    } else {
        AppConfig::load(config_path)?
    };
    let _sentry_guard = init_sentry(&config.observability);
    let mut otlp_guard = init_otlp(&config.observability)?;
    init_tracing(
        &config.observability.log_level,
        &config.observability.log_format,
        _sentry_guard.is_some(),
        otlp_guard.as_ref(),
    )?;
    if _sentry_guard.is_some() {
        tracing::info!("Sentry / GlitchTip error reporting enabled (strict PII scrubber active)");
    }
    if otlp_guard.is_some() {
        tracing::info!(
            service_name = %config.observability.otel_service_name,
            "OpenTelemetry OTLP trace export enabled"
        );
    }

    let cipher: Arc<dyn KeyCipher> = if dev_mode
        && config
            .crypto
            .master_encryption_key
            .expose_secret()
            .trim()
            .is_empty()
    {
        let ephemeral_kek =
            generate_master_key(KekFormat::Hex).map_err(|err| anyhow::anyhow!("{err}"))?;
        Arc::new(
            AesGcmCipher::from_single_key(config.crypto.kek_version, &ephemeral_kek)
                .map_err(|err| anyhow::anyhow!("{err}"))?,
        )
    } else {
        Arc::new(config.build_key_cipher()?)
    };
    let rotation_policy = config.key_rotation_policy()?;

    let storage_handle =
        StorageHandle::connect(&config, config.database.max_connections, true, dev_mode).await?;
    if config.database.run_migrations {
        storage_handle.migrate().await?;
    }
    let storage = storage_handle.as_storage();

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);

    let key_manager = Arc::new(KeyManager::new(
        Arc::clone(&storage),
        cipher,
        Arc::clone(&clock),
        rotation_policy,
    ));
    key_manager
        .bootstrap()
        .await
        .context("failed to bootstrap initial OIDC signing key")?;

    let declarative_clients = config.declarative_oauth_clients(clock.now())?;
    if !declarative_clients.is_empty() {
        storage
            .sync_oauth_clients(&declarative_clients)
            .await
            .context("failed to synchronize declarative oauth_clients")?;
    }

    let declarative_bots = config.declarative_telegram_bots(key_manager.cipher(), clock.now())?;
    if !declarative_bots.is_empty() {
        storage
            .sync_telegram_bots(&declarative_bots)
            .await
            .context("failed to synchronize declarative telegram_bots")?;
    }

    let cache_handle = CacheHandle::connect(&config).await?;
    let cache = cache_handle.as_cache();

    let storage_backend_name = storage_handle.backend_name();
    let cache_backend_name = match cache_handle {
        CacheHandle::Valkey(_) => "valkey",
        CacheHandle::Memory(_) => "memory",
    };
    if !dev_mode {
        match (storage_backend_name, cache_backend_name) {
            ("sqlite", "memory") => {
                tracing::warn!(
                    storage_backend = storage_backend_name,
                    cache_backend = cache_backend_name,
                    "running in single-instance SQLite + in-memory cache mode; do not run multiple replicas"
                );
            }
            ("sqlite", "valkey") => {
                tracing::warn!(
                    storage_backend = storage_backend_name,
                    cache_backend = cache_backend_name,
                    "running with single-file SQLite WAL storage; single-instance only — do not run multiple replicas"
                );
            }
            ("postgres", "memory") => {
                tracing::warn!(
                    storage_backend = storage_backend_name,
                    cache_backend = cache_backend_name,
                    "running with single-instance memory cache (CACHE_BACKEND=memory); do not run multiple replicas"
                );
            }
            _ => {
                tracing::info!(
                    storage_backend = storage_backend_name,
                    cache_backend = cache_backend_name,
                    "storage and cache backends initialized"
                );
            }
        }
    }

    let runtime_cfg = config.runtime_config()?;
    let metrics = Arc::new(Metrics::new());
    let rate_limiter = Arc::new(HybridRateLimiter::with_metrics(
        &runtime_cfg.rate_limit,
        Arc::clone(&metrics),
    ));
    let runtime_config = Arc::new(ArcSwap::from_pointee(runtime_cfg));

    let events: Arc<dyn EventBus> = Arc::new(MetricsEventBus::new(
        Arc::new(NoopEventBus),
        Arc::clone(&metrics),
    ));
    let claims_enricher: Arc<dyn ClaimsEnricher> =
        Arc::new(idwick_oidc::RbacClaimsEnricher::new(Arc::clone(&storage)));
    let auth_policy: Arc<dyn AuthPolicy> = Arc::new(idwick_oidc::AccountStatusAuthPolicy::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let oidc = Arc::new(OidcService::with_hooks(
        Arc::clone(&storage),
        Arc::clone(&cache),
        Arc::clone(&key_manager),
        Arc::clone(&clock),
        Arc::clone(&events),
        claims_enricher,
        auth_policy,
    ));
    let mut provider_registry = config
        .build_provider_registry(Arc::clone(&clock))
        .context("failed to initialize identity providers")?;
    if dev_mode {
        provider_registry.register(Arc::new(DevMockProvider::new()));
        let dev_admin_id = seed_dev_sandbox(storage.as_ref(), clock.as_ref())
            .await
            .context("failed to seed --dev sandbox fixtures")?;
        tracing::warn!(
            dev_client_id = DEV_SANDBOX_CLIENT_ID,
            dev_admin_id = %dev_admin_id,
            mock_login_path = "/api/v1/auth/dev/login",
            "idwick started in --dev sandbox mode (NEVER use --dev in production)"
        );
    }
    let providers = Arc::new(provider_registry);
    let geoip_path = config
        .geoip
        .mmdb_path
        .as_deref()
        .filter(|p| !p.as_os_str().is_empty());
    let geoip =
        build_geoip_lookup(geoip_path).context("failed to initialize offline GeoIP database")?;
    if let Some(meta) = geoip.metadata() {
        tracing::info!(
            database_type = %meta.database_type,
            ip_version = meta.ip_version,
            build_epoch = meta.build_epoch,
            "offline MaxMind GeoIP database loaded"
        );
    }

    let (worker_shutdown_tx, worker_shutdown_rx) = watch::channel(false);
    let retention_config = RetentionCleanupConfig::from_days_and_interval(
        config.retention.audit_retention_days,
        config.retention_cleanup_interval(),
    );
    let mut retention_handle = spawn_retention_cleanup_task(
        Arc::clone(&storage),
        Arc::clone(&clock),
        retention_config,
        worker_shutdown_rx.clone(),
    );
    let mut key_retirement_handle = spawn_key_retirement_task(
        Arc::clone(&key_manager),
        config.retention_cleanup_interval(),
        worker_shutdown_rx.clone(),
    );
    let outbox_dispatcher = OutboxDispatcher::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
        Arc::clone(&key_manager),
        Arc::clone(&runtime_config),
        Arc::clone(&metrics),
    )
    .with_geoip(Arc::clone(&geoip));
    let outbox_poll_interval =
        Duration::from_millis(config.outbound.outbox_poll_interval_ms.max(100));
    let outbox_wake = Arc::new(Notify::new());
    let mut outbox_handle = spawn_outbox_dispatcher_task(
        outbox_dispatcher,
        outbox_poll_interval,
        Arc::clone(&outbox_wake),
        worker_shutdown_rx.clone(),
    );

    let remote_session_publisher: Option<Arc<dyn SessionEventPublisher>> = cache_handle
        .valkey()
        .map(|vk| Arc::clone(vk) as Arc<dyn SessionEventPublisher>);
    let (session_events_hub, session_events_tx) = SessionEventHub::with_config(
        MAX_SSE_PER_SESSION,
        MAX_SSE_GLOBAL,
        remote_session_publisher,
        worker_shutdown_rx.clone(),
    );
    let session_events = Arc::new(session_events_hub);
    let mut valkey_pubsub_handle = cache_handle.valkey().map(|vk| {
        vk.spawn_session_events_subscriber(session_events_tx, worker_shutdown_rx.clone())
    });

    let state = AppState {
        storage,
        cache,
        clock,
        events,
        key_manager,
        oidc,
        providers,
        geoip,
        runtime_config,
        rate_limiter,
        metrics,
        session_events,
        outbox_wake,
    };

    let mut account_deletion_handle =
        idwick_server::routes::v1::privacy::spawn_account_deletion_worker_task(
            state.clone(),
            config.retention_cleanup_interval(),
            worker_shutdown_rx.clone(),
        );

    let mut metrics_server_handle: Option<tokio::task::JoinHandle<()>> = None;
    if config.observability.metrics.enabled {
        let metrics_addr = config.metrics_bind_address();
        let metrics_listener = TcpListener::bind(&metrics_addr)
            .await
            .with_context(|| format!("failed to bind metrics TCP listener on {metrics_addr}"))?;
        let metrics_app = build_metrics_router(state.clone());
        let mut metrics_shutdown_rx = worker_shutdown_rx.clone();
        tracing::info!(
            metrics_addr = %metrics_addr,
            "idwick internal Prometheus /metrics listener started"
        );
        metrics_server_handle = Some(tokio::spawn(async move {
            let server =
                axum::serve(metrics_listener, metrics_app).with_graceful_shutdown(async move {
                    while !*metrics_shutdown_rx.borrow() {
                        if metrics_shutdown_rx.changed().await.is_err() {
                            break;
                        }
                    }
                });
            if let Err(err) = server.await {
                tracing::error!(error = %err, "internal metrics HTTP server exited with error");
            }
        }));
    }

    let app = build_router(state);
    let bind_addr = config.bind_address();
    let listener = TcpListener::bind(&bind_addr)
        .await
        .with_context(|| format!("failed to bind TCP listener on {bind_addr}"))?;

    tracing::info!(
        bind_addr = %bind_addr,
        serve_ui = config.server.serve_ui,
        "idwick server listening"
    );

    let shutdown_notify_tx = worker_shutdown_tx.clone();
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown_signal().await;
        tracing::info!("shutdown signal received; notifying active SSE streams and workers");
        let _ = shutdown_notify_tx.send(true);
    })
    .await
    .context("http server error")?;

    tracing::info!("stopping background workers and draining storage/cache connections");
    let _ = worker_shutdown_tx.send(true);
    let shutdown_timeout = Duration::from_secs(5);
    if let Some(mut handle) = metrics_server_handle
        && tokio::time::timeout(shutdown_timeout, &mut handle)
            .await
            .is_err()
    {
        tracing::warn!("timed out waiting for metrics HTTP server shutdown; aborting task");
        handle.abort();
    }
    if tokio::time::timeout(shutdown_timeout, &mut retention_handle)
        .await
        .is_err()
    {
        tracing::warn!("timed out waiting for retention cleanup worker shutdown; aborting task");
        retention_handle.abort();
    }
    if tokio::time::timeout(shutdown_timeout, &mut account_deletion_handle)
        .await
        .is_err()
    {
        tracing::warn!("timed out waiting for account deletion worker shutdown; aborting task");
        account_deletion_handle.abort();
    }
    if tokio::time::timeout(shutdown_timeout, &mut key_retirement_handle)
        .await
        .is_err()
    {
        tracing::warn!("timed out waiting for key retirement worker shutdown; aborting task");
        key_retirement_handle.abort();
    }
    if tokio::time::timeout(shutdown_timeout, &mut outbox_handle)
        .await
        .is_err()
    {
        tracing::warn!("timed out waiting for outbox dispatcher shutdown; aborting task");
        outbox_handle.abort();
    }
    if let Some(mut handle) = valkey_pubsub_handle.take()
        && tokio::time::timeout(shutdown_timeout, &mut handle)
            .await
            .is_err()
    {
        tracing::warn!("timed out waiting for valkey pubsub subscriber shutdown; aborting task");
        handle.abort();
    }
    if tokio::time::timeout(shutdown_timeout, cache_handle.close())
        .await
        .is_err()
    {
        tracing::warn!("timed out waiting for cache client shutdown");
    }
    if tokio::time::timeout(shutdown_timeout, storage_handle.close())
        .await
        .is_err()
    {
        tracing::warn!("timed out waiting for storage pool shutdown");
    }
    if let Some(ref mut guard) = otlp_guard {
        guard.shutdown();
    }
    tracing::info!("idwick shutdown complete");

    Ok(())
}

fn spawn_key_retirement_task(
    key_manager: Arc<KeyManager>,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Skip immediate tick; startup already bootstrapped keys.
        ticker.tick().await;

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    if let Err(err) = key_manager.retire_expired_keys().await {
                        tracing::warn!(error = %err, "periodic signing-key retirement pass failed");
                    }
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    })
}
