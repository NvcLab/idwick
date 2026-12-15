use std::sync::Arc;

use arc_swap::ArcSwap;
use idwick_core::clock::Clock;
use idwick_core::events::EventBus;
use idwick_core::ports::{CacheStore, Storage};
use idwick_crypto::KeyManager;
use idwick_oidc::OidcService;
use idwick_providers::ProviderRegistry;

use crate::config::RuntimeConfig;
use crate::http::rate_limit::HybridRateLimiter;
use crate::observability::Metrics;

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
    pub runtime_config: Arc<ArcSwap<RuntimeConfig>>,
    pub rate_limiter: Arc<HybridRateLimiter>,
    pub metrics: Arc<Metrics>,
}
