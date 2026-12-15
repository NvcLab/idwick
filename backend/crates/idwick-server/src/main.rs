use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use idwick_core::ExposeSecret;
use idwick_core::clock::{Clock, SystemClock};
use idwick_core::events::{EventBus, NoopEventBus};
use idwick_core::ports::Storage;
use idwick_oidc::OidcService;
use idwick_providers::ProviderRegistry;
use idwick_server::config::AppConfig;
use idwick_server::observability::init_tracing;
use idwick_server::state::AppState;
use idwick_server::{build_router, shutdown_signal};
use idwick_storage::{
    PostgresStorage, RetentionCleanupConfig, ValkeyCache, spawn_retention_cleanup_task,
};
use tokio::net::TcpListener;
use tokio::sync::watch;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let config = AppConfig::load(None)?;
    init_tracing(
        &config.observability.log_level,
        &config.observability.log_format,
    )?;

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

    let events: Arc<dyn EventBus> = Arc::new(NoopEventBus);
    let oidc = Arc::new(OidcService::new(Arc::clone(&clock), Arc::clone(&events)));
    let providers = Arc::new(ProviderRegistry::new());

    let (retention_shutdown_tx, retention_shutdown_rx) = watch::channel(false);
    let retention_config = RetentionCleanupConfig::from_days_and_interval(
        config.retention.audit_retention_days,
        config.retention_cleanup_interval(),
    );
    let mut retention_handle = spawn_retention_cleanup_task(
        pg_storage.clone(),
        Arc::clone(&clock),
        retention_config,
        retention_shutdown_rx,
    );

    let state = AppState {
        storage: pg_storage.clone(),
        cache: valkey_cache.clone(),
        clock,
        events,
        oidc,
        providers,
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

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("http server error")?;

    tracing::info!("stopping background workers and draining storage/cache connections");
    let _ = retention_shutdown_tx.send(true);
    let shutdown_timeout = Duration::from_secs(5);
    if tokio::time::timeout(shutdown_timeout, &mut retention_handle)
        .await
        .is_err()
    {
        tracing::warn!("timed out waiting for retention cleanup worker shutdown; aborting task");
        retention_handle.abort();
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
