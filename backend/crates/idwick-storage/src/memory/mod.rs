use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use idwick_core::CoreError;
use idwick_core::clock::{Clock, SystemClock};
use idwick_core::ports::{CacheStore, Storage, UnitOfWork};

/// In-memory `Storage` adapter for fast, Docker-free unit and contract tests.
#[derive(Debug, Clone)]
pub struct MemoryStorage {
    healthy: Arc<AtomicBool>,
}

impl Default for MemoryStorage {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryStorage {
    #[must_use]
    pub fn new() -> Self {
        Self {
            healthy: Arc::new(AtomicBool::new(true)),
        }
    }

    pub fn set_healthy(&self, healthy: bool) {
        self.healthy.store(healthy, Ordering::SeqCst);
    }
}

/// No-op in-memory transaction for unit tests.
pub struct MemoryUnitOfWork;

#[async_trait]
impl UnitOfWork for MemoryUnitOfWork {
    async fn commit(self: Box<Self>) -> Result<(), CoreError> {
        Ok(())
    }

    async fn rollback(self: Box<Self>) -> Result<(), CoreError> {
        Ok(())
    }
}

#[async_trait]
impl Storage for MemoryStorage {
    async fn begin(&self) -> Result<Box<dyn UnitOfWork>, CoreError> {
        if !self.healthy.load(Ordering::SeqCst) {
            return Err(CoreError::Storage(
                "in-memory storage marked unhealthy".into(),
            ));
        }
        Ok(Box::new(MemoryUnitOfWork))
    }

    async fn health_check(&self) -> Result<(), CoreError> {
        if self.healthy.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(CoreError::Storage(
                "in-memory storage marked unhealthy".into(),
            ))
        }
    }
}

struct CacheEntry {
    value: String,
    expires_at: DateTime<Utc>,
}

/// In-memory `CacheStore` adapter with `Clock`-driven TTL expiration for deterministic unit tests.
#[derive(Clone)]
pub struct MemoryCache {
    entries: Arc<RwLock<HashMap<String, CacheEntry>>>,
    clock: Arc<dyn Clock>,
    healthy: Arc<AtomicBool>,
}

impl Default for MemoryCache {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryCache {
    #[must_use]
    pub fn new() -> Self {
        Self::with_clock(Arc::new(SystemClock))
    }

    #[must_use]
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            entries: Arc::new(RwLock::new(HashMap::new())),
            clock,
            healthy: Arc::new(AtomicBool::new(true)),
        }
    }

    pub fn set_healthy(&self, healthy: bool) {
        self.healthy.store(healthy, Ordering::SeqCst);
    }
}

#[async_trait]
impl CacheStore for MemoryCache {
    async fn get(&self, key: &str) -> Result<Option<String>, CoreError> {
        if !self.healthy.load(Ordering::SeqCst) {
            return Err(CoreError::Cache("in-memory cache marked unhealthy".into()));
        }
        let now = self.clock.now();
        let mut guard = self
            .entries
            .write()
            .map_err(|_| CoreError::Cache("cache lock poisoned".into()))?;
        match guard.get(key) {
            Some(entry) if entry.expires_at > now => Ok(Some(entry.value.clone())),
            Some(_) => {
                guard.remove(key);
                Ok(None)
            }
            None => Ok(None),
        }
    }

    async fn set_ex(&self, key: &str, value: &str, ttl: Duration) -> Result<(), CoreError> {
        if !self.healthy.load(Ordering::SeqCst) {
            return Err(CoreError::Cache("in-memory cache marked unhealthy".into()));
        }
        if ttl.is_zero() {
            return Err(CoreError::InvalidInput(
                "cache ttl must be greater than zero".into(),
            ));
        }
        let chrono_ttl = chrono::Duration::from_std(ttl)
            .map_err(|_| CoreError::InvalidInput("cache ttl out of range".into()))?;
        let now = self.clock.now();
        let mut guard = self
            .entries
            .write()
            .map_err(|_| CoreError::Cache("cache lock poisoned".into()))?;
        guard.retain(|_, entry| entry.expires_at > now);
        guard.insert(
            key.to_owned(),
            CacheEntry {
                value: value.to_owned(),
                expires_at: now + chrono_ttl,
            },
        );
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<(), CoreError> {
        if !self.healthy.load(Ordering::SeqCst) {
            return Err(CoreError::Cache("in-memory cache marked unhealthy".into()));
        }
        let mut guard = self
            .entries
            .write()
            .map_err(|_| CoreError::Cache("cache lock poisoned".into()))?;
        guard.remove(key);
        Ok(())
    }

    async fn health_check(&self) -> Result<(), CoreError> {
        if self.healthy.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(CoreError::Cache("in-memory cache marked unhealthy".into()))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use idwick_core::clock::FakeClock;

    use super::*;

    #[tokio::test]
    async fn memory_cache_roundtrip_ttl_and_health() {
        let clock = Arc::new(FakeClock::new(DateTime::UNIX_EPOCH));
        let cache = MemoryCache::with_clock(clock.clone());
        assert!(cache.health_check().await.is_ok());

        // Zero TTL must be rejected.
        assert!(cache.set_ex("k0", "v0", Duration::ZERO).await.is_err());

        cache
            .set_ex("k1", "v1", Duration::from_secs(60))
            .await
            .unwrap();
        assert_eq!(cache.get("k1").await.unwrap().as_deref(), Some("v1"));

        // Deterministic expiration via FakeClock.
        clock.advance(chrono::Duration::seconds(61));
        assert_eq!(cache.get("k1").await.unwrap(), None);

        cache
            .set_ex("k2", "v2", Duration::from_secs(60))
            .await
            .unwrap();
        cache.delete("k2").await.unwrap();
        assert_eq!(cache.get("k2").await.unwrap(), None);

        cache.set_healthy(false);
        assert!(cache.health_check().await.is_err());
    }

    #[tokio::test]
    async fn memory_storage_uow_and_health() {
        let storage = MemoryStorage::new();
        assert!(storage.health_check().await.is_ok());

        let tx = storage.begin().await.unwrap();
        tx.commit().await.unwrap();

        storage.set_healthy(false);
        assert!(storage.health_check().await.is_err());
    }
}
