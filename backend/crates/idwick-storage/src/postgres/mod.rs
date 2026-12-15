mod repos;
mod rows;

use std::time::Duration;

use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::domain::{OAuthClient, RetentionCleanupReport};
use idwick_core::ports::{Storage, UnitOfWork};
use idwick_core::secrets::ExposeSecret;
use sqlx::migrate::Migrator;
use sqlx::postgres::PgPoolOptions;
use sqlx::{Acquire, PgPool, Postgres, Transaction};
use time::OffsetDateTime;

use crate::postgres::repos::UPSERT_OAUTH_CLIENT_SQL;
use crate::postgres::rows::{OAuthClientRow, map_sqlx_error};

/// Embedded PostgreSQL 16+ SQLx migrations.
static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

/// Stable advisory lock key guarding schema migrations during rolling deploys.
const MIGRATION_ADVISORY_LOCK_KEY: i64 = 0x4944_5749_434B_0001;

/// Stable advisory lock key guarding declarative `oauth_clients` startup sync.
const OAUTH_CLIENTS_SYNC_ADVISORY_LOCK_KEY: i64 = 0x4944_5749_434B_0002;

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

    /// Runs embedded SQLx migrations under a session-level `pg_advisory_lock`
    /// so concurrent rolling deploys never race on DDL.
    pub async fn migrate(&self) -> Result<(), CoreError> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|err| map_sqlx_error(&err, "acquire connection for migrations"))?;

        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(MIGRATION_ADVISORY_LOCK_KEY)
            .execute(&mut *conn)
            .await
            .map_err(|err| map_sqlx_error(&err, "acquire migration advisory lock"))?;

        let migrate_result = MIGRATOR
            .run_direct(&mut *conn)
            .await
            .map_err(|err| CoreError::Storage(format!("failed to run migrations: {err}")));

        if let Err(unlock_err) = sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(MIGRATION_ADVISORY_LOCK_KEY)
            .execute(&mut *conn)
            .await
        {
            tracing::warn!(error = %unlock_err, "failed to release migration advisory lock");
        }

        migrate_result
    }

    /// Returns a reference to the underlying `PgPool` for storage-internal modules.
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
    /// Exposes the underlying connection only to storage-internal repository implementations.
    pub(crate) fn conn(&mut self) -> &mut sqlx::PgConnection {
        &mut self.tx
    }
}

#[async_trait]
impl UnitOfWork for PostgresUnitOfWork {
    async fn commit(self: Box<Self>) -> Result<(), CoreError> {
        self.tx
            .commit()
            .await
            .map_err(|err| map_sqlx_error(&err, "commit transaction"))
    }

    async fn rollback(self: Box<Self>) -> Result<(), CoreError> {
        self.tx
            .rollback()
            .await
            .map_err(|err| map_sqlx_error(&err, "rollback transaction"))
    }
}

#[async_trait]
impl Storage for PostgresStorage {
    async fn begin(&self) -> Result<Box<dyn UnitOfWork>, CoreError> {
        let tx = self
            .pool
            .begin()
            .await
            .map_err(|err| map_sqlx_error(&err, "begin transaction"))?;
        Ok(Box::new(PostgresUnitOfWork { tx }))
    }

    async fn sync_oauth_clients(&self, clients: &[OAuthClient]) -> Result<usize, CoreError> {
        if clients.is_empty() {
            return Ok(0);
        }

        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|err| map_sqlx_error(&err, "acquire connection for oauth_clients sync"))?;

        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(OAUTH_CLIENTS_SYNC_ADVISORY_LOCK_KEY)
            .execute(&mut *conn)
            .await
            .map_err(|err| map_sqlx_error(&err, "acquire oauth_clients sync advisory lock"))?;

        let sync_result: Result<usize, CoreError> = async {
            let mut tx = conn
                .begin()
                .await
                .map_err(|err| map_sqlx_error(&err, "begin oauth_clients sync transaction"))?;

            for client in clients {
                let secret_hash = client
                    .client_secret_hash
                    .as_ref()
                    .map(|s| s.expose_secret().to_owned());

                sqlx::query_as::<_, OAuthClientRow>(UPSERT_OAUTH_CLIENT_SQL)
                    .bind(client.id.as_str())
                    .bind(&client.name)
                    .bind(secret_hash)
                    .bind(&client.redirect_uris)
                    .bind(&client.allowed_scopes)
                    .bind(client.is_public)
                    .bind(&client.backchannel_logout_uri)
                    .bind(client.created_at)
                    .bind(client.updated_at)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|err| map_sqlx_error(&err, "sync_oauth_clients upsert"))?;
            }

            tx.commit()
                .await
                .map_err(|err| map_sqlx_error(&err, "commit oauth_clients sync transaction"))?;

            Ok(clients.len())
        }
        .await;

        if let Err(unlock_err) = sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(OAUTH_CLIENTS_SYNC_ADVISORY_LOCK_KEY)
            .execute(&mut *conn)
            .await
        {
            tracing::warn!(error = %unlock_err, "failed to release oauth_clients sync advisory lock");
        }

        if let Ok(count) = &sync_result {
            tracing::info!(
                synced_clients = *count,
                "synchronized declarative oauth_clients"
            );
        }

        sync_result
    }

    async fn cleanup_expired(
        &self,
        now: OffsetDateTime,
        audit_retention: time::Duration,
    ) -> Result<RetentionCleanupReport, CoreError> {
        if audit_retention.is_negative() {
            return Err(CoreError::InvalidInput(
                "audit_retention must not be negative".into(),
            ));
        }

        let audit_cutoff = now - audit_retention;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| map_sqlx_error(&err, "begin retention cleanup transaction"))?;

        let expired_sessions = sqlx::query("DELETE FROM sessions WHERE expires_at < $1")
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|err| map_sqlx_error(&err, "cleanup expired sessions"))?
            .rows_affected();

        let expired_refresh_tokens =
            sqlx::query("DELETE FROM refresh_tokens WHERE expires_at < $1")
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(|err| map_sqlx_error(&err, "cleanup expired refresh_tokens"))?
                .rows_affected();

        let expired_audit_logs = sqlx::query("DELETE FROM audit_logs WHERE created_at < $1")
            .bind(audit_cutoff)
            .execute(&mut *tx)
            .await
            .map_err(|err| map_sqlx_error(&err, "cleanup expired audit_logs"))?
            .rows_affected();

        tx.commit()
            .await
            .map_err(|err| map_sqlx_error(&err, "commit retention cleanup transaction"))?;

        Ok(RetentionCleanupReport {
            expired_sessions,
            expired_refresh_tokens,
            expired_audit_logs,
        })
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
