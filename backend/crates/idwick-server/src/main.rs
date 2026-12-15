use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use arc_swap::ArcSwap;
use clap::{Parser, Subcommand};
use idwick_core::ExposeSecret;
use idwick_core::clock::{Clock, SystemClock};
use idwick_core::events::{EventBus, NoopEventBus};
use idwick_core::ports::{
    AuthPolicy, ClaimsEnricher, KeyCipher, NoopAuthPolicy, NoopClaimsEnricher, Storage,
};
use idwick_crypto::KeyManager;
use idwick_oidc::OidcService;
use idwick_providers::ProviderRegistry;
use idwick_server::config::AppConfig;
use idwick_server::http::rate_limit::HybridRateLimiter;
use idwick_server::observability::init_tracing;
use idwick_server::state::AppState;
use idwick_server::{build_router, shutdown_signal};
use idwick_storage::{
    PostgresStorage, RetentionCleanupConfig, ValkeyCache, spawn_retention_cleanup_task,
};
use tokio::net::TcpListener;
use tokio::sync::watch;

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
    Serve,
    /// Manage asymmetric OIDC signing keys.
    Keys {
        #[command(subcommand)]
        action: KeysCommand,
    },
}

#[derive(Debug, Subcommand)]
enum KeysCommand {
    /// Rotate the active OIDC signing key without downtime.
    Rotate,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command.unwrap_or(Command::Serve) {
        Command::Serve => run_server(cli.config.as_deref()).await,
        Command::Keys {
            action: KeysCommand::Rotate,
        } => run_keys_rotate(cli.config.as_deref()).await,
    }
}

async fn run_keys_rotate(config_path: Option<&std::path::Path>) -> anyhow::Result<()> {
    let config = AppConfig::load_for_keys_cli(config_path)?;
    init_tracing(
        &config.observability.log_level,
        &config.observability.log_format,
    )?;

    let pg_storage = Arc::new(
        PostgresStorage::connect(
            config.database.url.expose_secret(),
            config.database.max_connections.min(2),
            config.db_connect_timeout(),
        )
        .await
        .context("failed to connect to postgres for key rotation")?,
    );

    if config.database.run_migrations {
        pg_storage
            .migrate()
            .await
            .context("failed to apply database migrations")?;
    }

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let cipher: Arc<dyn KeyCipher> = Arc::new(config.build_key_cipher()?);
    let policy = config.key_rotation_policy()?;
    let key_manager = KeyManager::new(pg_storage.clone(), cipher, clock, policy);

    let result = key_manager
        .rotate()
        .await
        .context("failed to rotate OIDC signing key")?;

    println!(
        "Rotated OIDC signing key: active={}, previous_verify_only={}, retired_count={}",
        result.new_active_kid,
        result
            .previous_active_kid
            .as_ref()
            .map_or("none", |kid| kid.as_str()),
        result.retired_kids.len(),
    );

    pg_storage.close().await;
    Ok(())
}

async fn run_server(config_path: Option<&std::path::Path>) -> anyhow::Result<()> {
    let config = AppConfig::load(config_path)?;
    init_tracing(
        &config.observability.log_level,
        &config.observability.log_format,
    )?;

    let cipher: Arc<dyn KeyCipher> = Arc::new(config.build_key_cipher()?);
    let rotation_policy = config.key_rotation_policy()?;

    let pg_storage = Arc::new(
        PostgresStorage::connect_lazy(
            config.database.url.expose_secret(),
            config.database.max_connections,
            config.db_connect_timeout(),
        )
        .context("failed to initialize postgres pool")?,
    );

    if config.database.run_migrations {
        pg_storage
            .migrate()
            .await
            .context("failed to apply database migrations")?;
    }

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);

    let key_manager = Arc::new(KeyManager::new(
        pg_storage.clone(),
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
        pg_storage
            .sync_oauth_clients(&declarative_clients)
            .await
            .context("failed to synchronize declarative oauth_clients")?;
    }

    let valkey_cache = Arc::new(
        ValkeyCache::connect(
            config.valkey.url.expose_secret(),
            config.valkey_command_timeout(),
        )
        .context("failed to initialize valkey client")?,
    );

    let runtime_cfg = config.runtime_config()?;
    let rate_limiter = Arc::new(HybridRateLimiter::new(&runtime_cfg.rate_limit));
    let runtime_config = Arc::new(ArcSwap::from_pointee(runtime_cfg));

    let events: Arc<dyn EventBus> = Arc::new(NoopEventBus);
    let claims_enricher: Arc<dyn ClaimsEnricher> = Arc::new(NoopClaimsEnricher);
    let auth_policy: Arc<dyn AuthPolicy> = Arc::new(NoopAuthPolicy);
    let oidc = Arc::new(OidcService::with_hooks(
        pg_storage.clone(),
        valkey_cache.clone(),
        Arc::clone(&key_manager),
        Arc::clone(&clock),
        Arc::clone(&events),
        claims_enricher,
        auth_policy,
    ));
    let providers = Arc::new(ProviderRegistry::new());

    let (worker_shutdown_tx, worker_shutdown_rx) = watch::channel(false);
    let retention_config = RetentionCleanupConfig::from_days_and_interval(
        config.retention.audit_retention_days,
        config.retention_cleanup_interval(),
    );
    let mut retention_handle = spawn_retention_cleanup_task(
        pg_storage.clone(),
        Arc::clone(&clock),
        retention_config,
        worker_shutdown_rx.clone(),
    );
    let mut key_retirement_handle = spawn_key_retirement_task(
        Arc::clone(&key_manager),
        config.retention_cleanup_interval(),
        worker_shutdown_rx,
    );

    let state = AppState {
        storage: pg_storage.clone(),
        cache: valkey_cache.clone(),
        clock,
        events,
        key_manager,
        oidc,
        providers,
        runtime_config,
        rate_limiter,
    };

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

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .context("http server error")?;

    tracing::info!("stopping background workers and draining storage/cache connections");
    let _ = worker_shutdown_tx.send(true);
    let shutdown_timeout = Duration::from_secs(5);
    if tokio::time::timeout(shutdown_timeout, &mut retention_handle)
        .await
        .is_err()
    {
        tracing::warn!("timed out waiting for retention cleanup worker shutdown; aborting task");
        retention_handle.abort();
    }
    if tokio::time::timeout(shutdown_timeout, &mut key_retirement_handle)
        .await
        .is_err()
    {
        tracing::warn!("timed out waiting for key retirement worker shutdown; aborting task");
        key_retirement_handle.abort();
    }
    if tokio::time::timeout(shutdown_timeout, valkey_cache.quit())
        .await
        .is_err()
    {
        tracing::warn!("timed out waiting for valkey client shutdown");
    }
    if tokio::time::timeout(shutdown_timeout, pg_storage.close())
        .await
        .is_err()
    {
        tracing::warn!("timed out waiting for postgres pool shutdown");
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
