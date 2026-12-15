use std::collections::BTreeMap;
use std::sync::Arc;

use idwick_core::ports::IdentityProvider;

/// Config-driven runtime registry of enabled authentication providers.
#[derive(Default, Clone)]
pub struct ProviderRegistry {
    providers: BTreeMap<String, Arc<dyn IdentityProvider>>,
}

impl ProviderRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, provider: Arc<dyn IdentityProvider>) {
        self.providers.insert(provider.id().to_owned(), provider);
    }

    #[must_use]
    pub fn get(&self, id: &str) -> Option<&Arc<dyn IdentityProvider>> {
        self.providers.get(id)
    }

    #[must_use]
    pub fn enabled_ids(&self) -> Vec<&str> {
        self.providers.keys().map(String::as_str).collect()
    }

    #[must_use]
    pub fn list(&self) -> Vec<&Arc<dyn IdentityProvider>> {
        self.providers.values().collect()
    }
}
