use std::time::Duration;

use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::ports::{Storage, UnitOfWork};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Postgres, Transaction};

/// PostgreSQL storage adapter backed by an `sqlx::PgPool`.
#[derive(Debug, Clone)]
pub struct PostgresStorage {
    pool: PgPool,
    health_timeout: Duration,
}

impl PostgresStorage {
    /// Connects eagerly to PostgreSQL and verifies initial connectivity.
    pub async fn connect(
        database_url: &str,
        max_connections: u32,
        acquire_timeout: Duration,
    ) -> Result<Self, CoreError> {
        if max_connections == 0 {
            return Err(CoreError::InvalidInput(
                "postgres max_connections must be greater than zero".into(),
            ));
        }
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(acquire_timeout)
            .connect(database_url)
            .await
            .map_err(|_| {
                CoreError::Storage(
                    "failed to connect to postgres (verify DATABASE_URL and server reachability)"
                        .into(),
                )
            })?;

        Ok(Self {
            pool,
            health_timeout: acquire_timeout,
        })
    }

    /// Creates a lazy PostgreSQL pool without blocking startup on DB reachability.
    pub fn connect_lazy(
        database_url: &str,
        max_connections: u32,
        acquire_timeout: Duration,
    ) -> Result<Self, CoreError> {
        if max_connections == 0 {
            return Err(CoreError::InvalidInput(
                "postgres max_connections must be greater than zero".into(),
            ));
        }
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(acquire_timeout)
            .connect_lazy(database_url)
            .map_err(|_| {
                CoreError::Storage(
                    "invalid postgres connection URL (check scheme, host, and percent-encoded credentials)"
                        .into(),
                )
            })?;

        Ok(Self {
            pool,
            health_timeout: acquire_timeout,
        })
    }

    /// Returns a reference to the underlying `PgPool` for storage-internal repository modules.
    #[allow(dead_code)]
    #[must_use]
    pub(crate) fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Gracefully closes all pooled connections.
    pub async fn close(&self) {
        self.pool.close().await;
    }
}

/// Active PostgreSQL SQL transaction implementing `UnitOfWork`.
pub struct PostgresUnitOfWork {
    tx: Transaction<'static, Postgres>,
}

impl PostgresUnitOfWork {
    /// Exposes the underlying SQLx transaction only to storage-internal repository implementations.
    #[allow(dead_code)]
    pub(crate) fn tx_mut(&mut self) -> &mut Transaction<'static, Postgres> {
        &mut self.tx
    }
}

#[async_trait]
impl UnitOfWork for PostgresUnitOfWork {
    async fn commit(self: Box<Self>) -> Result<(), CoreError> {
        self.tx
            .commit()
            .await
            .map_err(|err| CoreError::Storage(format!("failed to commit transaction: {err}")))
    }

    async fn rollback(self: Box<Self>) -> Result<(), CoreError> {
        self.tx
            .rollback()
            .await
            .map_err(|err| CoreError::Storage(format!("failed to rollback transaction: {err}")))
    }
}

#[async_trait]
impl Storage for PostgresStorage {
    async fn begin(&self) -> Result<Box<dyn UnitOfWork>, CoreError> {
        let tx = self
            .pool
            .begin()
            .await
            .map_err(|err| CoreError::Storage(format!("failed to begin transaction: {err}")))?;
        Ok(Box::new(PostgresUnitOfWork { tx }))
    }

    async fn health_check(&self) -> Result<(), CoreError> {
        let check = sqlx::query("SELECT 1").execute(&self.pool);
        tokio::time::timeout(self.health_timeout, check)
            .await
            .map_err(|_| CoreError::Storage("postgres health check timed out".into()))?
            .map_err(|_| CoreError::Storage("postgres health check query failed".into()))?;
        Ok(())
    }
}
