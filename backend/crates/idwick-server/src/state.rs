use std::sync::Arc;

use arc_swap::ArcSwap;
use idwick_core::GeoIpLookup;
use idwick_core::clock::Clock;
use idwick_core::events::{EventBus, SessionInvalidationEvent};
use idwick_core::ports::{CacheStore, Storage};
use idwick_crypto::KeyManager;
use idwick_oidc::OidcService;
use idwick_providers::ProviderRegistry;
use tokio::sync::Notify;

use crate::config::RuntimeConfig;
use crate::http::rate_limit::HybridRateLimiter;
use crate::observability::Metrics;
use crate::session_events::SessionEventHub;

/// Shared dependency injection container passed to Axum route handlers.
#[derive(Clone)]
pub struct AppState {
    pub storage: Arc<dyn Storage>,
    pub cache: Arc<dyn CacheStore>,
    pub clock: Arc<dyn Clock>,
    pub events: Arc<dyn EventBus>,
    pub key_manager: Arc<KeyManager>,
    pub oidc: Arc<OidcService>,
    pub providers: Arc<ProviderRegistry>,
    pub geoip: Arc<dyn GeoIpLookup>,
    pub runtime_config: Arc<ArcSwap<RuntimeConfig>>,
    pub rate_limiter: Arc<HybridRateLimiter>,
    pub metrics: Arc<Metrics>,
    pub session_events: Arc<SessionEventHub>,
    pub outbox_wake: Arc<Notify>,
}

impl AppState {
    /// Broadcasts a real-time session invalidation event locally and (when Valkey is active) across
    /// replicas. Must be called AFTER the database revocation transaction commits.
    pub async fn publish_session_invalidation(&self, event: SessionInvalidationEvent) {
        self.session_events.publish(event).await;
    }

    /// Wakes the background outbox dispatcher immediately so newly enqueued Back-Channel Logout
    /// and webhook events dispatch within milliseconds instead of waiting for the poll interval.
    pub fn notify_outbox(&self) {
        self.outbox_wake.notify_one();
    }
}
