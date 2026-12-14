//! Pure OIDC Provider domain service for idwick.
//!
//! Intentionally depends only on `idwick-core` and `idwick-crypto` (no `sqlx`, no `axum`).

use std::sync::Arc;

use idwick_core::clock::Clock;
use idwick_core::events::EventBus;
pub use idwick_crypto::KeyCipher;

/// Core OIDC Provider service orchestrating discovery, authorization, token issuance, and JWKS.
pub struct OidcService {
    clock: Arc<dyn Clock>,
    events: Arc<dyn EventBus>,
}

impl OidcService {
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>, events: Arc<dyn EventBus>) -> Self {
        Self { clock, events }
    }

    #[must_use]
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    #[must_use]
    pub fn events(&self) -> &Arc<dyn EventBus> {
        &self.events
    }
}
