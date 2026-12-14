use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use idwick_core::ExposeSecret;
use idwick_core::clock::{Clock, SystemClock};
use idwick_core::events::{EventBus, NoopEventBus};
use idwick_oidc::OidcService;
use idwick_providers::ProviderRegistry;
use idwick_server::config::AppConfig;
use idwick_server::observability::init_tracing;
use idwick_server::state::AppState;
use idwick_server::{build_router, shutdown_signal};
use idwick_storage::{PostgresStorage, ValkeyCache};
use tokio::net::TcpListener;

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

    let valkey_cache = Arc::new(
        ValkeyCache::connect(
            config.valkey.url.expose_secret(),
            config.valkey_command_timeout(),
        )
        .context("failed to initialize valkey client")?,
    );

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let events: Arc<dyn EventBus> = Arc::new(NoopEventBus);
    let oidc = Arc::new(OidcService::new(Arc::clone(&clock), Arc::clone(&events)));
    let providers = Arc::new(ProviderRegistry::new());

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

    tracing::info!("draining storage and cache connections");
    let shutdown_timeout = Duration::from_secs(5);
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
