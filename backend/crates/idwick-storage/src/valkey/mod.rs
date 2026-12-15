use std::time::Duration;

use async_trait::async_trait;
use fred::prelude::*;
use idwick_core::CoreError;
use idwick_core::ports::CacheStore;

/// RESP-compatible Valkey/Redis cache adapter backed by `fred`.
#[derive(Clone)]
pub struct ValkeyCache {
    client: Client,
    health_timeout: Duration,
}

impl ValkeyCache {
    /// Builds a `fred` client from a `redis://` or `rediss://` URL and starts background connection management.
    pub fn connect(valkey_url: &str, command_timeout: Duration) -> Result<Self, CoreError> {
        let config = Config::from_url(valkey_url).map_err(|_| {
            CoreError::Cache(
                "invalid valkey connection URL (check scheme, host, and percent-encoded credentials)"
                    .into(),
            )
        })?;

        let mut builder = Builder::from_config(config);
        builder.with_connection_config(|cfg| {
            cfg.connection_timeout = command_timeout;
            cfg.internal_command_timeout = command_timeout;
            cfg.max_command_attempts = 2;
        });
        builder.with_performance_config(|cfg| {
            cfg.default_command_timeout = command_timeout;
        });
        builder.set_policy(ReconnectPolicy::new_exponential(0, 100, 5_000, 2));

        let client = builder
            .build()
            .map_err(|_| CoreError::Cache("failed to build valkey client".into()))?;

        let connection_task = client.connect();
        tokio::spawn(async move {
            match connection_task.await {
                Ok(Ok(())) => tracing::debug!("valkey background connection task stopped cleanly"),
                Ok(Err(err)) => {
                    tracing::error!(error = %err, "valkey background connection task exited with error");
                }
                Err(err) => {
                    tracing::error!(error = %err, "valkey background connection task panicked or cancelled");
                }
            }
        });

        Ok(Self {
            client,
            health_timeout: command_timeout,
        })
    }

    /// Gracefully closes the Valkey/Redis connection.
    pub async fn quit(&self) {
        if let Err(err) = self.client.quit().await {
            tracing::warn!(error = %err, "valkey client quit returned an error");
        }
    }
}

fn map_fred_error(err: &fred::error::Error, op: &str) -> CoreError {
    tracing::warn!(op = op, kind = ?err.kind(), "valkey command failed");
    CoreError::Cache(format!("valkey {op} failed"))
}

#[async_trait]
impl CacheStore for ValkeyCache {
    async fn get(&self, key: &str) -> Result<Option<String>, CoreError> {
        self.client
            .get(key)
            .await
            .map_err(|err| map_fred_error(&err, "GET"))
    }

    async fn set_ex(&self, key: &str, value: &str, ttl: Duration) -> Result<(), CoreError> {
        if ttl.is_zero() {
            return Err(CoreError::InvalidInput(
                "cache ttl must be greater than zero".into(),
            ));
        }
        let ttl_ms = i64::try_from(ttl.as_millis().max(1))
            .map_err(|_| CoreError::InvalidInput("cache ttl out of range".into()))?;
        self.client
            .set::<(), _, _>(key, value, Some(Expiration::PX(ttl_ms)), None, false)
            .await
            .map_err(|err| map_fred_error(&err, "SET PX"))
    }

    async fn get_del(&self, key: &str) -> Result<Option<String>, CoreError> {
        self.client
            .getdel(key)
            .await
            .map_err(|err| map_fred_error(&err, "GETDEL"))
    }

    async fn delete(&self, key: &str) -> Result<(), CoreError> {
        self.client
            .del::<(), _>(key)
            .await
            .map_err(|err| map_fred_error(&err, "DEL"))
    }

    async fn health_check(&self) -> Result<(), CoreError> {
        let ping = self.client.ping::<String>(None);
        tokio::time::timeout(self.health_timeout, ping)
            .await
            .map_err(|_| CoreError::Cache("valkey health check timed out".into()))?
            .map_err(|_| CoreError::Cache("valkey health check ping failed".into()))?;
        Ok(())
    }
}
