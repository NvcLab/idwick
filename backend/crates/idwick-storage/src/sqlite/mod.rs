mod repos;
mod rows;

use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::domain::{OAuthClient, RetentionCleanupReport, Session, TelegramBot, User};
use idwick_core::ports::{Storage, UnitOfWork};
use idwick_core::secrets::ExposeSecret;
use sqlx::migrate::Migrator;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Sqlite, SqlitePool, Transaction};
use time::OffsetDateTime;

use crate::sqlite::repos::{UPSERT_OAUTH_CLIENT_SQL, UPSERT_TELEGRAM_BOT_SQL};
use crate::sqlite::rows::{
    ActiveSessionWithUserRow, OAuthClientRow, TelegramBotRow, encode_json, map_sqlite_error,
    to_db_ts, to_db_ts_opt,
};

/// Embedded SQLite WAL SQLx migrations.
static MIGRATOR: Migrator = sqlx::migrate!("./migrations_sqlite");

/// Maximum rows deleted per batch during retention cleanup.
const RETENTION_DELETE_BATCH_SIZE: i64 = 5_000;
/// Maximum batch iterations per table in a single cleanup pass.
const RETENTION_MAX_BATCHES_PER_PASS: usize = 200;

/// Extracts the filesystem path for a file-backed `sqlite://` or `sqlite:` URL.
/// Returns `None` for in-memory SQLite URLs (`sqlite::memory:`, `mode=memory`).
pub fn sqlite_file_path(database_url: &str) -> Option<PathBuf> {
    let trimmed = database_url.trim();
    let without_scheme = trimmed
        .strip_prefix("sqlite://")
        .or_else(|| trimmed.strip_prefix("sqlite:"))?;
    let (path_part, query_part) = match without_scheme.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (without_scheme, None),
    };
    if path_part.is_empty() || path_part == ":memory:" {
        return None;
    }
    if let Some(q) = query_part
        && q.split('&')
            .any(|pair| pair.eq_ignore_ascii_case("mode=memory"))
    {
        return None;
    }
    Some(PathBuf::from(path_part))
}

fn build_writer_options(database_url: &str) -> Result<SqliteConnectOptions, CoreError> {
    let opts = SqliteConnectOptions::from_str(database_url).map_err(|_| {
        CoreError::Storage(
            "invalid sqlite connection URL (expected sqlite:///path/to/idwick.db or sqlite::memory:)"
                .into(),
        )
    })?;
    Ok(opts
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5))
        .synchronous(SqliteSynchronous::Normal)
        .pragma("temp_store", "MEMORY"))
}

fn build_reader_options(database_url: &str) -> Result<SqliteConnectOptions, CoreError> {
    let opts = SqliteConnectOptions::from_str(database_url).map_err(|_| {
        CoreError::Storage(
            "invalid sqlite connection URL (expected sqlite:///path/to/idwick.db or sqlite::memory:)"
                .into(),
        )
    })?;
    Ok(opts
        .read_only(true)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5))
        .pragma("temp_store", "MEMORY"))
}

/// Embedded single-file SQLite WAL storage adapter backed by a dedicated single-writer pool
/// (serializing write transactions with `BEGIN IMMEDIATE` to eliminate `SQLITE_BUSY` errors)
/// and a concurrent read-only pool for WAL reads (`find_active_session_with_user`, `health_check`).
#[derive(Debug, Clone)]
pub struct SqliteStorage {
    writer_pool: SqlitePool,
    reader_pool: SqlitePool,
    is_memory: bool,
    is_read_only: bool,
    health_timeout: Duration,
}

impl SqliteStorage {
    /// Connects to a SQLite database (creating parent directories and enabling WAL mode),
    /// with a dedicated single-writer pool and a concurrent read-only pool for file-backed DBs.
    pub async fn connect(
        database_url: &str,
        max_reader_connections: u32,
        acquire_timeout: Duration,
    ) -> Result<Self, CoreError> {
        if max_reader_connections == 0 {
            return Err(CoreError::InvalidInput(
                "sqlite max_connections must be greater than zero".into(),
            ));
        }

        let file_path = sqlite_file_path(database_url);
        if let Some(ref path) = file_path
            && let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|err| {
                CoreError::Storage(format!(
                    "failed to create sqlite parent directory '{}': {err}",
                    parent.display()
                ))
            })?;
        }

        let writer_options = build_writer_options(database_url)?;
        let writer_pool = SqlitePoolOptions::new()
            .max_connections(1)
            .acquire_timeout(acquire_timeout)
            .connect_with(writer_options)
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "failed to connect sqlite writer pool");
                CoreError::Storage(
                    "failed to connect to sqlite database (verify DATABASE_URL and directory permissions)"
                        .into(),
                )
            })?;

        let (reader_pool, is_memory) = if file_path.is_some() {
            let reader_options = build_reader_options(database_url)?;
            let reader_conns = max_reader_connections.clamp(1, 16);
            let pool = SqlitePoolOptions::new()
                .max_connections(reader_conns)
                .acquire_timeout(acquire_timeout)
                .connect_with(reader_options)
                .await
                .map_err(|err| {
                    tracing::error!(error = %err, "failed to connect sqlite reader pool");
                    CoreError::Storage("failed to initialize sqlite read-only pool".into())
                })?;
            (pool, false)
        } else {
            (writer_pool.clone(), true)
        };

        Ok(Self {
            writer_pool,
            reader_pool,
            is_memory,
            is_read_only: false,
            health_timeout: acquire_timeout,
        })
    }

    /// Connects to an **existing** SQLite database in strict read-only mode (`create_if_missing(false)`,
    /// `read_only(true)`), never creating directories, database files, or mutating the DB header.
    /// Intended for read-only CLI inspection such as `idwick config import --dry-run`.
    pub async fn connect_existing_read_only(
        database_url: &str,
        max_reader_connections: u32,
        acquire_timeout: Duration,
    ) -> Result<Self, CoreError> {
        if max_reader_connections == 0 {
            return Err(CoreError::InvalidInput(
                "sqlite max_connections must be greater than zero".into(),
            ));
        }

        let file_path = sqlite_file_path(database_url);
        if let Some(ref path) = file_path
            && !path.exists()
        {
            return Err(CoreError::Storage(format!(
                "sqlite database file '{}' does not exist (refusing to create it in read-only mode)",
                path.display()
            )));
        }

        let opts = SqliteConnectOptions::from_str(database_url)
            .map_err(|_| {
                CoreError::Storage(
                    "invalid sqlite connection URL (expected sqlite:///path/to/idwick.db or sqlite::memory:)"
                        .into(),
                )
            })?
            .create_if_missing(false)
            .read_only(true)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5))
            .pragma("temp_store", "MEMORY");

        let conns = max_reader_connections.clamp(1, 16);
        let pool = SqlitePoolOptions::new()
            .max_connections(conns)
            .acquire_timeout(acquire_timeout)
            .connect_with(opts)
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "failed to connect sqlite read-only pool");
                CoreError::Storage(
                    "failed to open existing sqlite database in read-only mode".into(),
                )
            })?;

        Ok(Self {
            writer_pool: pool.clone(),
            reader_pool: pool,
            is_memory: file_path.is_none(),
            is_read_only: true,
            health_timeout: acquire_timeout,
        })
    }

    /// Runs embedded SQLite SQLx migrations sequentially on the single-writer pool.
    pub async fn migrate(&self) -> Result<(), CoreError> {
        MIGRATOR
            .run(&self.writer_pool)
            .await
            .map_err(|err| CoreError::Storage(format!("failed to run sqlite migrations: {err}")))
    }

    /// Gracefully closes both writer and reader SQLite connection pools.
    pub async fn close(&self) {
        if !self.is_memory {
            self.reader_pool.close().await;
        }
        self.writer_pool.close().await;
    }
}

/// Active SQLite `BEGIN IMMEDIATE` transaction implementing `UnitOfWork`.
pub struct SqliteUnitOfWork {
    tx: Transaction<'static, Sqlite>,
}

impl SqliteUnitOfWork {
    /// Exposes the underlying connection only to storage-internal repository implementations.
    pub(crate) fn conn(&mut self) -> &mut sqlx::SqliteConnection {
        &mut self.tx
    }
}

#[async_trait]
impl UnitOfWork for SqliteUnitOfWork {
    async fn commit(self: Box<Self>) -> Result<(), CoreError> {
        self.tx
            .commit()
            .await
            .map_err(|err| map_sqlite_error(&err, "commit transaction"))
    }

    async fn rollback(self: Box<Self>) -> Result<(), CoreError> {
        self.tx
            .rollback()
            .await
            .map_err(|err| map_sqlite_error(&err, "rollback transaction"))
    }
}

#[async_trait]
impl Storage for SqliteStorage {
    async fn begin(&self) -> Result<Box<dyn UnitOfWork>, CoreError> {
        let tx = if self.is_read_only {
            self.reader_pool
                .begin()
                .await
                .map_err(|err| map_sqlite_error(&err, "begin read-only transaction"))?
        } else {
            self.writer_pool
                .begin_with("BEGIN IMMEDIATE")
                .await
                .map_err(|err| map_sqlite_error(&err, "begin transaction"))?
        };
        Ok(Box::new(SqliteUnitOfWork { tx }))
    }

    async fn begin_read(&self) -> Result<Box<dyn UnitOfWork>, CoreError> {
        let tx = self
            .reader_pool
            .begin()
            .await
            .map_err(|err| map_sqlite_error(&err, "begin read-only transaction"))?;
        Ok(Box::new(SqliteUnitOfWork { tx }))
    }

    async fn find_active_session_with_user(
        &self,
        session_hash: &str,
        now: OffsetDateTime,
    ) -> Result<Option<(Session, User)>, CoreError> {
        let now_us = to_db_ts(now)?;
        let row = sqlx::query_as::<_, ActiveSessionWithUserRow>(
            "SELECT \
                 s.id AS s_id, \
                 s.user_id AS s_user_id, \
                 s.session_hash AS s_session_hash, \
                 s.user_agent AS s_user_agent, \
                 s.ip_address AS s_ip_address, \
                 s.amr AS s_amr, \
                 s.auth_time AS s_auth_time, \
                 s.acr AS s_acr, \
                 s.step_up_at AS s_step_up_at, \
                 s.impersonated_by AS s_impersonated_by, \
                 s.impersonation_reason AS s_impersonation_reason, \
                 s.last_seen_at AS s_last_seen_at, \
                 s.expires_at AS s_expires_at, \
                 s.revoked_at AS s_revoked_at, \
                 s.created_at AS s_created_at, \
                 u.id AS u_id, \
                 u.username AS u_username, \
                 u.display_name AS u_display_name, \
                 u.avatar_url AS u_avatar_url, \
                 u.email AS u_email, \
                 u.email_verified_at AS u_email_verified_at, \
                 u.role AS u_role, \
                 u.status AS u_status, \
                 u.suspended_until AS u_suspended_until, \
                 u.suspended_reason AS u_suspended_reason, \
                 u.suspended_reason_public AS u_suspended_reason_public, \
                 u.suspended_by AS u_suspended_by, \
                 u.suspended_at AS u_suspended_at, \
                 u.deletion_requested_at AS u_deletion_requested_at, \
                 u.scheduled_deletion_at AS u_scheduled_deletion_at, \
                 u.locale AS u_locale, \
                 u.zoneinfo AS u_zoneinfo, \
                 u.preferences AS u_preferences, \
                 u.created_at AS u_created_at, \
                 u.updated_at AS u_updated_at \
             FROM sessions s \
             INNER JOIN users u ON u.id = s.user_id \
             WHERE s.session_hash = ?1 \
               AND s.revoked_at IS NULL \
               AND s.expires_at > ?2",
        )
        .bind(session_hash)
        .bind(now_us)
        .fetch_optional(&self.reader_pool)
        .await
        .map_err(|err| map_sqlite_error(&err, "find active session with user"))?;

        row.map(TryInto::try_into).transpose()
    }

    async fn sync_oauth_clients(&self, clients: &[OAuthClient]) -> Result<usize, CoreError> {
        if clients.is_empty() {
            return Ok(0);
        }

        let mut tx = self
            .writer_pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|err| map_sqlite_error(&err, "begin oauth_clients sync transaction"))?;

        for client in clients {
            if let Some(cfg) = &client.custom_claims_config {
                idwick_core::domain::validate_custom_claims_config(cfg)?;
            }
            idwick_core::domain::validate_default_max_age_secs(client.default_max_age_secs)?;
            idwick_core::domain::validate_default_acr_values(&client.default_acr_values)?;
            let default_max_age_i64 = client
                .default_max_age_secs
                .map(|v| {
                    i32::try_from(v).map(i64::from).map_err(|_| {
                        CoreError::InvalidInput(
                            "default_max_age_secs exceeds allowed integer range".into(),
                        )
                    })
                })
                .transpose()?;
            let secret_hash = client
                .client_secret_hash
                .as_ref()
                .map(ExposeSecret::expose_secret);

            sqlx::query_as::<_, OAuthClientRow>(UPSERT_OAUTH_CLIENT_SQL)
                .bind(client.client_id.as_str())
                .bind(&client.name)
                .bind(secret_hash)
                .bind(encode_json(&client.redirect_uris)?)
                .bind(encode_json(&client.post_logout_redirect_uris)?)
                .bind(encode_json(&client.allowed_scopes)?)
                .bind(encode_json(&client.allowed_grants)?)
                .bind(client.signing_algorithm.as_str())
                .bind(client.is_public)
                .bind(&client.backchannel_logout_uri)
                .bind(client.backchannel_logout_session_required)
                .bind(
                    client
                        .custom_claims_config
                        .as_ref()
                        .map(encode_json)
                        .transpose()?,
                )
                .bind(default_max_age_i64)
                .bind(encode_json(&client.default_acr_values)?)
                .bind(client.require_pushed_authorization_requests)
                .bind(client.allow_pat_introspection)
                .bind(encode_json(&client.allowed_resources)?)
                .bind(client.dynamically_registered)
                .bind(to_db_ts_opt(client.dcr_expires_at)?)
                .bind(to_db_ts(client.created_at)?)
                .bind(to_db_ts(client.updated_at)?)
                .fetch_one(&mut *tx)
                .await
                .map_err(|err| map_sqlite_error(&err, "sync_oauth_clients upsert"))?;
        }

        tx.commit()
            .await
            .map_err(|err| map_sqlite_error(&err, "commit oauth_clients sync transaction"))?;

        tracing::info!(
            synced_clients = clients.len(),
            "synchronized declarative oauth_clients (sqlite)"
        );
        Ok(clients.len())
    }

    async fn sync_telegram_bots(&self, bots: &[TelegramBot]) -> Result<usize, CoreError> {
        if bots.is_empty() {
            return Ok(0);
        }

        let mut tx = self
            .writer_pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|err| map_sqlite_error(&err, "begin telegram_bots sync transaction"))?;

        for bot in bots {
            sqlx::query_as::<_, TelegramBotRow>(UPSERT_TELEGRAM_BOT_SQL)
                .bind(bot.bot_id.as_str())
                .bind(&bot.bot_username)
                .bind(i64::from(bot.kek_version))
                .bind(&bot.bot_token_encrypted)
                .bind(bot.enabled)
                .bind(to_db_ts(bot.created_at)?)
                .bind(to_db_ts(bot.updated_at)?)
                .fetch_one(&mut *tx)
                .await
                .map_err(|err| map_sqlite_error(&err, "sync_telegram_bots upsert"))?;
        }

        tx.commit()
            .await
            .map_err(|err| map_sqlite_error(&err, "commit telegram_bots sync transaction"))?;

        tracing::info!(
            synced_bots = bots.len(),
            "synchronized declarative telegram_bots (sqlite)"
        );
        Ok(bots.len())
    }

    async fn cleanup_expired(
        &self,
        now: OffsetDateTime,
        audit_retention: time::Duration,
    ) -> Result<RetentionCleanupReport, CoreError> {
        if audit_retention <= time::Duration::ZERO {
            return Err(CoreError::InvalidInput(
                "audit_retention must be greater than zero".into(),
            ));
        }

        let audit_cutoff = now
            .checked_sub(audit_retention)
            .ok_or_else(|| CoreError::InvalidInput("audit_retention out of range".into()))?;
        let now_us = to_db_ts(now)?;
        let audit_cutoff_us = to_db_ts(audit_cutoff)?;
        let batch_limit = u64::try_from(RETENTION_DELETE_BATCH_SIZE).unwrap_or(5_000);

        let mut expired_sessions = 0_u64;
        for _ in 0..RETENTION_MAX_BATCHES_PER_PASS {
            let deleted = sqlx::query(
                r#"
                DELETE FROM sessions
                WHERE id IN (
                    SELECT id FROM sessions
                    WHERE expires_at < ?1
                    ORDER BY expires_at ASC
                    LIMIT ?2
                )
                "#,
            )
            .bind(now_us)
            .bind(RETENTION_DELETE_BATCH_SIZE)
            .execute(&self.writer_pool)
            .await
            .map_err(|err| map_sqlite_error(&err, "cleanup expired sessions"))?
            .rows_affected();
            expired_sessions = expired_sessions.saturating_add(deleted);
            if deleted < batch_limit {
                break;
            }
        }

        let mut expired_refresh_tokens = 0_u64;
        for _ in 0..RETENTION_MAX_BATCHES_PER_PASS {
            let deleted = sqlx::query(
                r#"
                DELETE FROM refresh_tokens
                WHERE id IN (
                    SELECT id FROM refresh_tokens
                    WHERE expires_at < ?1
                    ORDER BY expires_at ASC
                    LIMIT ?2
                )
                "#,
            )
            .bind(now_us)
            .bind(RETENTION_DELETE_BATCH_SIZE)
            .execute(&self.writer_pool)
            .await
            .map_err(|err| map_sqlite_error(&err, "cleanup expired refresh_tokens"))?
            .rows_affected();
            expired_refresh_tokens = expired_refresh_tokens.saturating_add(deleted);
            if deleted < batch_limit {
                break;
            }
        }

        let mut expired_audit_logs = 0_u64;
        for _ in 0..RETENTION_MAX_BATCHES_PER_PASS {
            let deleted = sqlx::query(
                r#"
                DELETE FROM audit_logs
                WHERE id IN (
                    SELECT id FROM audit_logs
                    WHERE created_at < ?1
                    ORDER BY created_at ASC
                    LIMIT ?2
                )
                "#,
            )
            .bind(audit_cutoff_us)
            .bind(RETENTION_DELETE_BATCH_SIZE)
            .execute(&self.writer_pool)
            .await
            .map_err(|err| map_sqlite_error(&err, "cleanup expired audit_logs"))?
            .rows_affected();
            expired_audit_logs = expired_audit_logs.saturating_add(deleted);
            if deleted < batch_limit {
                break;
            }
        }

        let mut expired_outbox_events = 0_u64;
        for _ in 0..RETENTION_MAX_BATCHES_PER_PASS {
            let deleted = sqlx::query(
                r#"
                DELETE FROM outbox_events
                WHERE id IN (
                    SELECT id FROM outbox_events
                    WHERE (status = 'delivered' AND delivered_at < ?1)
                       OR (status = 'dead_letter' AND created_at < ?1)
                    ORDER BY created_at ASC
                    LIMIT ?2
                )
                "#,
            )
            .bind(audit_cutoff_us)
            .bind(RETENTION_DELETE_BATCH_SIZE)
            .execute(&self.writer_pool)
            .await
            .map_err(|err| map_sqlite_error(&err, "cleanup expired outbox_events"))?
            .rows_affected();
            expired_outbox_events = expired_outbox_events.saturating_add(deleted);
            if deleted < batch_limit {
                break;
            }
        }

        let mut expired_personal_access_tokens = 0_u64;
        for _ in 0..RETENTION_MAX_BATCHES_PER_PASS {
            let deleted = sqlx::query(
                r#"
                DELETE FROM personal_access_tokens
                WHERE id IN (
                    SELECT id FROM personal_access_tokens
                    WHERE (revoked_at IS NOT NULL AND revoked_at < ?1)
                       OR (expires_at IS NOT NULL AND expires_at < ?1)
                    ORDER BY created_at ASC
                    LIMIT ?2
                )
                "#,
            )
            .bind(audit_cutoff_us)
            .bind(RETENTION_DELETE_BATCH_SIZE)
            .execute(&self.writer_pool)
            .await
            .map_err(|err| map_sqlite_error(&err, "cleanup expired personal_access_tokens"))?
            .rows_affected();
            expired_personal_access_tokens = expired_personal_access_tokens.saturating_add(deleted);
            if deleted < batch_limit {
                break;
            }
        }

        let mut expired_dcr_clients = 0_u64;
        for _ in 0..RETENTION_MAX_BATCHES_PER_PASS {
            let deleted = sqlx::query(
                r#"
                DELETE FROM oauth_clients
                WHERE client_id IN (
                    SELECT client_id FROM oauth_clients
                    WHERE dynamically_registered = 1
                      AND dcr_expires_at IS NOT NULL
                      AND dcr_expires_at <= ?1
                    ORDER BY dcr_expires_at ASC
                    LIMIT ?2
                )
                "#,
            )
            .bind(now_us)
            .bind(RETENTION_DELETE_BATCH_SIZE)
            .execute(&self.writer_pool)
            .await
            .map_err(|err| map_sqlite_error(&err, "cleanup expired dcr oauth_clients"))?
            .rows_affected();
            expired_dcr_clients = expired_dcr_clients.saturating_add(deleted);
            if deleted < batch_limit {
                break;
            }
        }

        let mut expired_dcr_tokens = 0_u64;
        for _ in 0..RETENTION_MAX_BATCHES_PER_PASS {
            let deleted = sqlx::query(
                r#"
                DELETE FROM dcr_initial_access_tokens
                WHERE id IN (
                    SELECT id FROM dcr_initial_access_tokens
                    WHERE (revoked_at IS NOT NULL AND revoked_at < ?1)
                       OR (expires_at IS NOT NULL AND expires_at < ?1)
                    ORDER BY created_at ASC
                    LIMIT ?2
                )
                "#,
            )
            .bind(audit_cutoff_us)
            .bind(RETENTION_DELETE_BATCH_SIZE)
            .execute(&self.writer_pool)
            .await
            .map_err(|err| map_sqlite_error(&err, "cleanup expired dcr_initial_access_tokens"))?
            .rows_affected();
            expired_dcr_tokens = expired_dcr_tokens.saturating_add(deleted);
            if deleted < batch_limit {
                break;
            }
        }

        sqlx::query(
            r#"
            UPDATE users
            SET
                status = 'active',
                suspended_until = NULL,
                suspended_reason = NULL,
                suspended_reason_public = 0,
                suspended_by = NULL,
                suspended_at = NULL,
                updated_at = ?1
            WHERE status = 'suspended'
              AND suspended_until IS NOT NULL
              AND suspended_until <= ?1
            "#,
        )
        .bind(now_us)
        .execute(&self.writer_pool)
        .await
        .map_err(|err| map_sqlite_error(&err, "reset expired user suspensions"))?;

        Ok(RetentionCleanupReport {
            expired_sessions,
            expired_refresh_tokens,
            expired_audit_logs,
            expired_outbox_events,
            expired_personal_access_tokens,
            expired_dcr_clients,
            expired_dcr_tokens,
        })
    }

    async fn health_check(&self) -> Result<(), CoreError> {
        let check = sqlx::query("SELECT 1").execute(&self.reader_pool);
        tokio::time::timeout(self.health_timeout, check)
            .await
            .map_err(|_| CoreError::Storage("sqlite health check timed out".into()))?
            .map_err(|_| CoreError::Storage("sqlite health check query failed".into()))?;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn connect_existing_read_only_refuses_to_create_missing_db() {
        let missing_dir =
            std::env::temp_dir().join(format!("idwick-sqlite-ro-missing-{}", uuid::Uuid::now_v7()));
        let missing_file = missing_dir.join("dry-run.db");
        let url = format!("sqlite://{}", missing_file.display());

        let err = SqliteStorage::connect_existing_read_only(&url, 1, Duration::from_secs(5))
            .await
            .expect_err("connect_existing_read_only must fail when database file is missing");
        assert!(
            err.to_string().contains("does not exist"),
            "unexpected error: {err}"
        );
        assert!(
            !missing_file.exists(),
            "read-only connect must never create the SQLite database file"
        );
        assert!(
            !missing_dir.exists(),
            "read-only connect must never create parent directories"
        );
    }
}
