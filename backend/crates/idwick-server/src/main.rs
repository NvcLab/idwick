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
    CliCreateClientInput, ConfigExportFormat, ConfigImportOptions, DEFAULT_INIT_ISSUER,
    DEFAULT_KEK_ROTATE_BATCH_SIZE, DEV_SANDBOX_CLIENT_ID, DoctorCheck, DoctorReport, DoctorStatus,
    InitOptions, InitStorageBackend, KekRotateOptions, SignatureStatus,
    bind_listener_with_auto_port, change_user_role_cli, check_cache_health, check_geoip_status,
    check_kek_and_jwks_health, check_production_posture, check_smtp_readiness,
    check_sqlite_directory_permissions, create_oauth_client_cli, export_config_cli,
    format_client_create_env_snippet, format_client_list_table, format_doctor_report,
    format_import_report, format_init_summary, format_kek_rotate_report,
    format_token_inspect_report, import_config_cli, inspect_jwt_local, inspect_jwt_with_issuer,
    list_oauth_clients_cli, load_db_smtp_config_for_doctor, prompt_init_options,
    rewrite_dev_issuer_port, rotate_kek_cli, run_init_wizard, seed_dev_sandbox_for_port,
    serialize_config, validate_dev_mode_safety, write_secrets_file_atomic,
};
use idwick_server::config::{AppConfig, DatabaseBackend, ResolvedCacheBackend};
use idwick_server::geoip::build_geoip_lookup;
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
        /// Enable local-only developer sandbox mode (mock login provider, pre-seeded dev client, ephemeral defaults, loopback auto-port).
        #[arg(long)]
        dev: bool,
        /// Override HTTP bind host (defaults to `127.0.0.1` in `--dev` mode).
        #[arg(long)]
        host: Option<String>,
        /// Override HTTP bind port (`0` selects an available local port automatically).
        #[arg(long)]
        port: Option<u16>,
        /// Explicitly bypass the --dev loopback/production-issuer safety guard (NOT for production).
        #[arg(long)]
        allow_unsafe_dev_bind: bool,
    },
    /// Interactive or non-interactive setup wizard generating config.yml and a 0600 .env file.
    Init {
        /// Skip interactive prompts and use CLI flags / defaults directly.
        #[arg(long)]
        non_interactive: bool,
        /// Storage backend (`sqlite` WAL quickstart or `postgres`).
        #[arg(long, value_enum, default_value_t = CliInitBackend::Sqlite)]
        backend: CliInitBackend,
        /// Public OIDC issuer URL (e.g. `http://127.0.0.1:8080` or `https://auth.example.com`).
        #[arg(long, default_value = DEFAULT_INIT_ISSUER)]
        issuer: String,
        /// Explicit DATABASE_URL override (optional).
        #[arg(long)]
        database_url: Option<String>,
        /// Explicit VALKEY_URL override (optional, used with postgres).
        #[arg(long)]
        valkey_url: Option<String>,
        /// Output path for the generated `.env` secrets file (written atomically with mode 0600).
        #[arg(long, default_value = ".env")]
        env_file: PathBuf,
        /// Overwrite existing config.yml and .env files if present.
        #[arg(long)]
        force: bool,
    },
    /// Run pre-flight diagnostics (config, posture, storage, KEK/JWKS, cache, SMTP, GeoIP).
    Doctor {
        /// Print structured machine-readable JSON diagnostics report to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Manage OAuth2/OIDC clients directly against storage.
    Client {
        #[command(subcommand)]
        action: ClientCommand,
    },
    /// Inspect and optionally verify OIDC/OAuth2 JWT tokens.
    Token {
        #[command(subcommand)]
        action: TokenCommand,
    },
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
enum CliInitBackend {
    /// Embedded SQLite WAL quickstart (single-instance).
    Sqlite,
    /// PostgreSQL + Valkey (production multi-replica).
    Postgres,
}

impl From<CliInitBackend> for InitStorageBackend {
    fn from(value: CliInitBackend) -> Self {
        match value {
            CliInitBackend::Sqlite => Self::Sqlite,
            CliInitBackend::Postgres => Self::Postgres,
        }
    }
}

#[derive(Debug, Subcommand)]
enum ClientCommand {
    /// List registered OAuth2/OIDC clients.
    List {
        /// Print machine-readable JSON array to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Create a new OAuth2/OIDC client with transactional audit logging and print a `.env` snippet.
    Create {
        /// Unique OAuth client_id (defaults to preset's suggested ID when --preset is passed).
        #[arg(long)]
        client_id: Option<String>,
        /// Human-readable display name (defaults to preset name or client_id).
        #[arg(long)]
        name: Option<String>,
        /// Create a public PKCE client (no client secret).
        #[arg(long, conflicts_with = "confidential")]
        public: bool,
        /// Create a confidential client with a generated CSPRNG client secret.
        #[arg(long, conflicts_with = "public")]
        confidential: bool,
        /// Allowed exact redirect URI (repeatable; no wildcards).
        #[arg(long = "redirect-uri")]
        redirect_uris: Vec<String>,
        /// Allowed OAuth/OIDC scope (repeatable).
        #[arg(long = "scope")]
        scopes: Vec<String>,
        /// Allowed OAuth grant type (repeatable, e.g. authorization_code, refresh_token, client_credentials).
        #[arg(long = "grant")]
        grants: Vec<String>,
        /// Optional integration preset (grafana, forgejo, nextcloud, opencloud, immich, outline, portainer).
        #[arg(long)]
        preset: Option<String>,
        /// Base application URL used to expand redirect URI templates when --preset is passed.
        #[arg(long)]
        app_url: Option<String>,
        /// ID token signing algorithm (`eddsa`, `es256`, or `rs256`).
        #[arg(long, value_enum)]
        signing_alg: Option<CliSigningAlgorithm>,
        /// Print machine-readable JSON result (includes one-time client_secret for confidential clients).
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum TokenCommand {
    /// Decode a JWT locally and optionally verify its signature against an issuer's JWKS.
    Inspect {
        /// Compact JWT string to inspect.
        jwt: String,
        /// Optional OIDC issuer URL; when provided, fetches JWKS and verifies the JWT signature.
        #[arg(long)]
        issuer: Option<String>,
        /// Print machine-readable JSON report to stdout.
        #[arg(long)]
        json: bool,
    },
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
        host: None,
        port: None,
        allow_unsafe_dev_bind: false,
    }) {
        Command::Serve {
            dev,
            host,
            port,
            allow_unsafe_dev_bind,
        } => {
            run_server(
                cli.config.as_deref(),
                dev,
                host.as_deref(),
                port,
                allow_unsafe_dev_bind,
            )
            .await
        }
        Command::Init {
            non_interactive,
            backend,
            issuer,
            database_url,
            valkey_url,
            env_file,
            force,
        } => run_init(
            non_interactive,
            InitOptions {
                backend: backend.into(),
                issuer,
                database_url,
                valkey_url,
                config_path: cli.config.unwrap_or_else(|| PathBuf::from("config.yml")),
                env_path: env_file,
                force,
            },
        ),
        Command::Doctor { json } => run_doctor(cli.config.as_deref(), json).await,
        Command::Client {
            action: ClientCommand::List { json },
        } => run_client_list(cli.config.as_deref(), json).await,
        Command::Client {
            action:
                ClientCommand::Create {
                    client_id,
                    name,
                    public,
                    confidential,
                    redirect_uris,
                    scopes,
                    grants,
                    preset,
                    app_url,
                    signing_alg,
                    json,
                },
        } => {
            let is_public = if public {
                Some(true)
            } else if confidential {
                Some(false)
            } else {
                None
            };
            run_client_create(
                cli.config.as_deref(),
                CliCreateClientInput {
                    client_id,
                    name,
                    is_public,
                    redirect_uris,
                    scopes,
                    grants,
                    preset,
                    app_url,
                    signing_algorithm: signing_alg.map(SigningAlgorithm::from),
                },
                json,
            )
            .await
        }
        Command::Token {
            action: TokenCommand::Inspect { jwt, issuer, json },
        } => run_token_inspect(&jwt, issuer.as_deref(), json).await,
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

fn run_init(non_interactive: bool, defaults: InitOptions) -> anyhow::Result<()> {
    let opts = if non_interactive {
        defaults
    } else {
        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        let mut reader = stdin.lock();
        let mut writer = stdout.lock();
        prompt_init_options(&mut reader, &mut writer, defaults)?
    };
    let result = run_init_wizard(&opts)?;
    println!("{}", format_init_summary(&result));
    Ok(())
}

async fn run_doctor(
    config_path: Option<&std::path::Path>,
    json_output: bool,
) -> anyhow::Result<()> {
    let mut checks: Vec<DoctorCheck> = Vec::new();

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
            checks.push(DoctorCheck {
                name: "config".to_owned(),
                status: DoctorStatus::Pass,
                summary: format!(
                    "Configuration & KEK valid (issuer={}, kek_version={}, storage_backend={}, cache_backend={}, serve_ui={}, trusted_proxies={})",
                    cfg.oidc.issuer,
                    cfg.crypto.kek_version,
                    storage_backend,
                    cache_backend,
                    cfg.server.serve_ui,
                    cfg.proxy.trusted_proxies.len(),
                ),
                remediation: None,
            });
            cfg
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "config".to_owned(),
                status: DoctorStatus::Fail,
                summary: format!("Configuration validation failed: {err:#}"),
                remediation: Some(
                    "Check config.yml and environment variables (DATABASE_URL, MASTER_ENCRYPTION_KEY, OIDC_ISSUER), or run `idwick init`."
                        .to_owned(),
                ),
            });
            let report = DoctorReport::from_checks(checks);
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report)
                        .context("failed to serialize doctor report")?
                );
            } else {
                eprintln!("{}", format_doctor_report(&report));
            }
            return Err(err);
        }
    };

    let db_backend = config.database_backend()?;
    let cache_backend = config.resolved_cache_backend()?;

    checks.extend(check_production_posture(&config, db_backend, cache_backend));

    if db_backend == Some(DatabaseBackend::Sqlite)
        && let Some(dir_check) =
            check_sqlite_directory_permissions(config.database.url.expose_secret())
    {
        checks.push(dir_check);
    }

    let mut db_smtp_cfg = None;
    match StorageHandle::connect(&config, 1, false, false).await {
        Ok(handle) => {
            let label = match handle.backend_name() {
                "sqlite" => "SQLite WAL",
                _ => "PostgreSQL",
            };
            match handle.as_storage().health_check().await {
                Ok(()) => {
                    checks.push(DoctorCheck {
                        name: "storage".to_owned(),
                        status: DoctorStatus::Pass,
                        summary: format!("{label} storage reachable and healthy"),
                        remediation: None,
                    });
                    checks.extend(
                        check_kek_and_jwks_health(
                            handle.as_storage().as_ref(),
                            config.crypto.kek_version,
                        )
                        .await,
                    );
                    db_smtp_cfg =
                        load_db_smtp_config_for_doctor(handle.as_storage().as_ref()).await;
                }
                Err(err) => {
                    checks.push(DoctorCheck {
                        name: "storage".to_owned(),
                        status: DoctorStatus::Fail,
                        summary: format!("{label} storage health check failed: {err}"),
                        remediation: Some(
                            "Verify database connectivity, credentials, and disk space.".to_owned(),
                        ),
                    });
                }
            }
            handle.close().await;
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "storage".to_owned(),
                status: DoctorStatus::Fail,
                summary: format!("Storage connection failed: {err:#}"),
                remediation: Some(
                    "Verify DATABASE_URL is reachable and credentials/permissions are valid."
                        .to_owned(),
                ),
            });
        }
    }

    match CacheHandle::connect(&config).await {
        Ok(handle) => {
            let label = match handle {
                CacheHandle::Valkey(_) => "Valkey/RESP",
                CacheHandle::Memory(_) => "In-memory",
            };
            checks.push(check_cache_health(handle.as_cache().as_ref(), label).await);
            let _ = tokio::time::timeout(Duration::from_secs(3), handle.close()).await;
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "cache".to_owned(),
                status: DoctorStatus::Fail,
                summary: format!("Cache client initialization failed: {err:#}"),
                remediation: Some(
                    "Verify VALKEY_URL is valid or set CACHE_BACKEND=memory for single-instance mode."
                        .to_owned(),
                ),
            });
        }
    }

    checks.push(check_smtp_readiness(&config, db_smtp_cfg.as_ref()));
    checks.push(check_geoip_status(&config));

    let report = DoctorReport::from_checks(checks);
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).context("failed to serialize doctor report")?
        );
    } else {
        for check in &report.checks {
            if check.status == DoctorStatus::Fail {
                eprintln!("[{}] {}", check.status.tag(), check.summary);
                if let Some(ref hint) = check.remediation {
                    eprintln!("       Hint: {hint}");
                }
            } else {
                println!("[{}] {}", check.status.tag(), check.summary);
                if let Some(ref hint) = check.remediation {
                    println!("       Hint: {hint}");
                }
            }
        }
        println!(
            "\nDoctor summary: {} passed, {} warning(s), {} failed.",
            report.passed, report.warnings, report.failures
        );
    }

    if report.failures > 0 {
        anyhow::bail!("doctor found {} failing check(s)", report.failures);
    }

    Ok(())
}

async fn run_client_list(
    config_path: Option<&std::path::Path>,
    json_output: bool,
) -> anyhow::Result<()> {
    let config = AppConfig::load(config_path)?;
    let storage_handle = StorageHandle::connect(&config, 2, false, false).await?;
    if config.database.run_migrations {
        storage_handle.migrate().await?;
    }

    let result = list_oauth_clients_cli(storage_handle.as_storage().as_ref()).await;
    storage_handle.close().await;
    let clients = result?;

    if json_output {
        let json = serde_json::to_string_pretty(&clients)
            .context("failed to serialize OAuth client list")?;
        println!("{json}");
    } else {
        println!("{}", format_client_list_table(&clients));
    }
    Ok(())
}

async fn run_client_create(
    config_path: Option<&std::path::Path>,
    input: CliCreateClientInput,
    json_output: bool,
) -> anyhow::Result<()> {
    let config = AppConfig::load(config_path)?;
    let storage_handle = StorageHandle::connect(&config, 2, false, false).await?;
    if config.database.run_migrations {
        storage_handle.migrate().await?;
    }

    let clock = SystemClock;
    let result = create_oauth_client_cli(storage_handle.as_storage().as_ref(), &clock, input).await;
    storage_handle.close().await;
    let created = result?;

    if json_output {
        let payload = serde_json::json!({
            "client": created.client,
            "client_secret": created.plaintext_secret,
            "issuer": config.oidc.issuer,
            "preset": created.preset_used,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload)
                .context("failed to serialize created OAuth client")?
        );
    } else {
        println!(
            "{}",
            format_client_create_env_snippet(&config.oidc.issuer, &created)
        );
    }
    Ok(())
}

async fn run_token_inspect(
    jwt: &str,
    issuer: Option<&str>,
    json_output: bool,
) -> anyhow::Result<()> {
    let now = SystemClock.now();
    let report = match issuer {
        Some(iss) => inspect_jwt_with_issuer(jwt, iss, now).await?,
        None => inspect_jwt_local(jwt, now)?,
    };

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&report)
                .context("failed to serialize token inspection report")?
        );
    } else {
        println!("{}", format_token_inspect_report(&report));
    }

    if report.signature_status == SignatureStatus::Invalid {
        anyhow::bail!("JWT signature verification failed");
    }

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
    host_override: Option<&str>,
    port_override: Option<u16>,
    allow_unsafe_dev_bind: bool,
) -> anyhow::Result<()> {
    let mut config = if dev_mode {
        AppConfig::load_for_dev(config_path)?
    } else {
        AppConfig::load(config_path)?
    };
    if let Some(host) = host_override.filter(|h| !h.trim().is_empty()) {
        config.server.host = host.trim().to_owned();
    }
    if let Some(port) = port_override {
        config.server.port = port;
    }
    if dev_mode {
        validate_dev_mode_safety(
            &config.server.host,
            &config.oidc.issuer,
            allow_unsafe_dev_bind,
        )?;
    }

    let auto_port_fallback = dev_mode && port_override.is_none();
    let requested_port = config.server.port;
    let (listener, actual_port) =
        bind_listener_with_auto_port(&config.server.host, requested_port, auto_port_fallback)
            .await?;
    config.server.port = actual_port;
    if dev_mode {
        config.oidc.issuer = rewrite_dev_issuer_port(&config.oidc.issuer, actual_port);
    }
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
        let dev_admin_id = seed_dev_sandbox_for_port(storage.as_ref(), clock.as_ref(), actual_port)
            .await
            .context("failed to seed --dev sandbox fixtures")?;
        if requested_port != 0 && actual_port != requested_port {
            tracing::warn!(
                requested_port,
                actual_port,
                "requested dev port was unavailable; bound automatically to free loopback port"
            );
        }
        tracing::warn!(
            dev_client_id = DEV_SANDBOX_CLIENT_ID,
            dev_admin_id = %dev_admin_id,
            issuer = %config.oidc.issuer,
            discovery_url = %format!("{}/.well-known/openid-configuration", config.oidc.issuer),
            mock_login_path = "/api/v1/auth/dev/login",
            "idwick started in --dev sandbox mode (loopback-only; NEVER use --dev in production)"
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

    tracing::info!(
        bind_addr = %bind_addr,
        issuer = %config.oidc.issuer,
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
