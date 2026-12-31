mod repos;
mod rows;

use std::str::FromStr;
use std::time::Duration;

use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::domain::{OAuthClient, RetentionCleanupReport, Session, TelegramBot, User};
use idwick_core::ports::{Storage, UnitOfWork};
use idwick_core::secrets::ExposeSecret;
use sqlx::migrate::Migrator;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{Connection, PgPool, Postgres, Transaction};
use time::OffsetDateTime;

/// Maximum rows deleted per batch transaction during retention cleanup to avoid long table locks and WAL spikes.
const RETENTION_DELETE_BATCH_SIZE: i64 = 5_000;
/// Maximum batch iterations per table in a single cleanup pass.
const RETENTION_MAX_BATCHES_PER_PASS: usize = 200;

fn build_connect_options(database_url: &str) -> Result<PgConnectOptions, CoreError> {
    let opts = PgConnectOptions::from_str(database_url).map_err(|_| {
        CoreError::Storage(
            "invalid postgres connection URL (check scheme, host, and percent-encoded credentials)"
                .into(),
        )
    })?;
    Ok(opts.options([
        ("statement_timeout", "15000"),
        ("lock_timeout", "5000"),
        ("idle_in_transaction_session_timeout", "30000"),
    ]))
}

use crate::postgres::repos::{UPSERT_OAUTH_CLIENT_SQL, UPSERT_TELEGRAM_BOT_SQL};
use crate::postgres::rows::{
    ActiveSessionWithUserRow, OAuthClientRow, TelegramBotRow, map_sqlx_error,
};

/// Embedded PostgreSQL 16+ SQLx migrations.
static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

/// Stable advisory lock key guarding schema migrations during rolling deploys.
const MIGRATION_ADVISORY_LOCK_KEY: i64 = 0x4944_5749_434B_0001;

/// Stable advisory lock key guarding declarative `oauth_clients` startup sync.
const OAUTH_CLIENTS_SYNC_ADVISORY_LOCK_KEY: i64 = 0x4944_5749_434B_0002;

/// Stable advisory lock key guarding signing-key bootstrap and rotation.
pub(crate) const SIGNING_KEYS_ADVISORY_LOCK_KEY: i64 = 0x4944_5749_434B_0003;

/// Stable advisory lock key serializing admin role promotions/demotions (last-admin invariant).
pub(crate) const ADMIN_ROLE_ADVISORY_LOCK_KEY: i64 = 0x4944_5749_434B_0004;

/// Stable advisory lock key guarding declarative `telegram_bots` startup sync.
const TELEGRAM_BOTS_SYNC_ADVISORY_LOCK_KEY: i64 = 0x4944_5749_434B_0005;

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
        let connect_options = build_connect_options(database_url)?;
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(acquire_timeout)
            .connect_with(connect_options)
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
        let connect_options = build_connect_options(database_url)?;
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(acquire_timeout)
            .connect_lazy_with(connect_options);

        Ok(Self {
            pool,
            health_timeout: acquire_timeout,
        })
    }

    /// Runs embedded SQLx migrations under a session-level `pg_advisory_lock`
    /// on a **detached** connection so concurrent rolling deploys never race on DDL
    /// and a cancelled/panicked future can never return a locked connection to `PgPool`.
    pub async fn migrate(&self) -> Result<(), CoreError> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|err| map_sqlx_error(&err, "acquire connection for migrations"))?
            .detach();

        // Override pooled request timeouts on the detached migration connection so rolling
        // deploys wait cleanly for pg_advisory_lock and longer DDL instead of aborting at 5s/15s.
        sqlx::query("SET lock_timeout = '60s'")
            .execute(&mut conn)
            .await
            .map_err(|err| map_sqlx_error(&err, "set migration lock_timeout"))?;
        sqlx::query("SET statement_timeout = '0'")
            .execute(&mut conn)
            .await
            .map_err(|err| map_sqlx_error(&err, "set migration statement_timeout"))?;

        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(MIGRATION_ADVISORY_LOCK_KEY)
            .execute(&mut conn)
            .await
            .map_err(|err| map_sqlx_error(&err, "acquire migration advisory lock"))?;

        let migrate_result = MIGRATOR
            .run_direct(None, &mut conn, false)
            .await
            .map_err(|err| CoreError::Storage(format!("failed to run migrations: {err}")));

        if let Err(unlock_err) = sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(MIGRATION_ADVISORY_LOCK_KEY)
            .execute(&mut conn)
            .await
        {
            tracing::warn!(error = %unlock_err, "failed to release migration advisory lock");
        }

        if let Err(close_err) = conn.close().await {
            tracing::warn!(error = %close_err, "failed to close detached migration connection");
        }

        migrate_result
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

    async fn find_active_session_with_user(
        &self,
        session_hash: &str,
        now: OffsetDateTime,
    ) -> Result<Option<(Session, User)>, CoreError> {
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
             WHERE s.session_hash = $1 \
               AND s.revoked_at IS NULL \
               AND s.expires_at > $2",
        )
        .bind(session_hash)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| map_sqlx_error(&err, "find active session with user"))?;

        row.map(TryInto::try_into).transpose()
    }

    async fn sync_oauth_clients(&self, clients: &[OAuthClient]) -> Result<usize, CoreError> {
        if clients.is_empty() {
            return Ok(0);
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| map_sqlx_error(&err, "begin oauth_clients sync transaction"))?;

        // Transaction-scoped advisory lock: PostgreSQL automatically releases it on commit,
        // rollback, error, cancellation, or connection drop.
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(OAUTH_CLIENTS_SYNC_ADVISORY_LOCK_KEY)
            .execute(&mut *tx)
            .await
            .map_err(|err| map_sqlx_error(&err, "acquire oauth_clients sync advisory lock"))?;

        for client in clients {
            if let Some(cfg) = &client.custom_claims_config {
                idwick_core::domain::validate_custom_claims_config(cfg)?;
            }
            idwick_core::domain::validate_default_max_age_secs(client.default_max_age_secs)?;
            idwick_core::domain::validate_default_acr_values(&client.default_acr_values)?;
            let default_max_age_i32 = client
                .default_max_age_secs
                .map(|v| {
                    i32::try_from(v).map_err(|_| {
                        CoreError::InvalidInput(
                            "default_max_age_secs exceeds PostgreSQL integer range".into(),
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
                .bind(&client.redirect_uris)
                .bind(&client.post_logout_redirect_uris)
                .bind(&client.allowed_scopes)
                .bind(&client.allowed_grants)
                .bind(client.signing_algorithm.as_str())
                .bind(client.is_public)
                .bind(&client.backchannel_logout_uri)
                .bind(client.backchannel_logout_session_required)
                .bind(client.custom_claims_config.as_ref().map(sqlx::types::Json))
                .bind(default_max_age_i32)
                .bind(&client.default_acr_values)
                .bind(client.require_pushed_authorization_requests)
                .bind(client.allow_pat_introspection)
                .bind(&client.allowed_resources)
                .bind(client.dynamically_registered)
                .bind(client.dcr_expires_at)
                .bind(client.created_at)
                .bind(client.updated_at)
                .fetch_one(&mut *tx)
                .await
                .map_err(|err| map_sqlx_error(&err, "sync_oauth_clients upsert"))?;
        }

        tx.commit()
            .await
            .map_err(|err| map_sqlx_error(&err, "commit oauth_clients sync transaction"))?;

        tracing::info!(
            synced_clients = clients.len(),
            "synchronized declarative oauth_clients"
        );
        Ok(clients.len())
    }

    async fn sync_telegram_bots(&self, bots: &[TelegramBot]) -> Result<usize, CoreError> {
        if bots.is_empty() {
            return Ok(0);
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| map_sqlx_error(&err, "begin telegram_bots sync transaction"))?;

        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(TELEGRAM_BOTS_SYNC_ADVISORY_LOCK_KEY)
            .execute(&mut *tx)
            .await
            .map_err(|err| map_sqlx_error(&err, "acquire telegram_bots sync advisory lock"))?;

        for bot in bots {
            sqlx::query_as::<_, TelegramBotRow>(UPSERT_TELEGRAM_BOT_SQL)
                .bind(bot.bot_id.as_str())
                .bind(&bot.bot_username)
                .bind(bot.kek_version)
                .bind(&bot.bot_token_encrypted)
                .bind(bot.enabled)
                .bind(bot.created_at)
                .bind(bot.updated_at)
                .fetch_one(&mut *tx)
                .await
                .map_err(|err| map_sqlx_error(&err, "sync_telegram_bots upsert"))?;
        }

        tx.commit()
            .await
            .map_err(|err| map_sqlx_error(&err, "commit telegram_bots sync transaction"))?;

        tracing::info!(
            synced_bots = bots.len(),
            "synchronized declarative telegram_bots"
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

        let batch_limit = u64::try_from(RETENTION_DELETE_BATCH_SIZE).unwrap_or(5_000);
        let mut expired_sessions = 0_u64;
        for _ in 0..RETENTION_MAX_BATCHES_PER_PASS {
            let deleted = sqlx::query(
                r#"
                DELETE FROM sessions
                WHERE ctid = ANY (
                    ARRAY(
                        SELECT ctid FROM sessions
                        WHERE expires_at < $1
                        ORDER BY expires_at
                        LIMIT $2
                        FOR UPDATE SKIP LOCKED
                    )
                )
                "#,
            )
            .bind(now)
            .bind(RETENTION_DELETE_BATCH_SIZE)
            .execute(&self.pool)
            .await
            .map_err(|err| map_sqlx_error(&err, "cleanup expired sessions"))?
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
                WHERE ctid = ANY (
                    ARRAY(
                        SELECT ctid FROM refresh_tokens
                        WHERE expires_at < $1
                        ORDER BY expires_at
                        LIMIT $2
                        FOR UPDATE SKIP LOCKED
                    )
                )
                "#,
            )
            .bind(now)
            .bind(RETENTION_DELETE_BATCH_SIZE)
            .execute(&self.pool)
            .await
            .map_err(|err| map_sqlx_error(&err, "cleanup expired refresh_tokens"))?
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
                WHERE ctid = ANY (
                    ARRAY(
                        SELECT ctid FROM audit_logs
                        WHERE created_at < $1
                        ORDER BY created_at
                        LIMIT $2
                        FOR UPDATE SKIP LOCKED
                    )
                )
                "#,
            )
            .bind(audit_cutoff)
            .bind(RETENTION_DELETE_BATCH_SIZE)
            .execute(&self.pool)
            .await
            .map_err(|err| map_sqlx_error(&err, "cleanup expired audit_logs"))?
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
                WHERE ctid = ANY (
                    ARRAY(
                        SELECT ctid FROM outbox_events
                        WHERE (status = 'delivered' AND delivered_at < $1)
                           OR (status = 'dead_letter' AND created_at < $1)
                        ORDER BY created_at
                        LIMIT $2
                        FOR UPDATE SKIP LOCKED
                    )
                )
                "#,
            )
            .bind(audit_cutoff)
            .bind(RETENTION_DELETE_BATCH_SIZE)
            .execute(&self.pool)
            .await
            .map_err(|err| map_sqlx_error(&err, "cleanup expired outbox_events"))?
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
                WHERE ctid = ANY (
                    ARRAY(
                        SELECT ctid FROM personal_access_tokens
                        WHERE (revoked_at IS NOT NULL AND revoked_at < $1)
                           OR (expires_at IS NOT NULL AND expires_at < $1)
                        ORDER BY created_at
                        LIMIT $2
                        FOR UPDATE SKIP LOCKED
                    )
                )
                "#,
            )
            .bind(audit_cutoff)
            .bind(RETENTION_DELETE_BATCH_SIZE)
            .execute(&self.pool)
            .await
            .map_err(|err| map_sqlx_error(&err, "cleanup expired personal_access_tokens"))?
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
                WHERE ctid = ANY (
                    ARRAY(
                        SELECT ctid FROM oauth_clients
                        WHERE dynamically_registered = TRUE
                          AND dcr_expires_at IS NOT NULL
                          AND dcr_expires_at <= $1
                        ORDER BY dcr_expires_at
                        LIMIT $2
                        FOR UPDATE SKIP LOCKED
                    )
                )
                "#,
            )
            .bind(now)
            .bind(RETENTION_DELETE_BATCH_SIZE)
            .execute(&self.pool)
            .await
            .map_err(|err| map_sqlx_error(&err, "cleanup expired dcr oauth_clients"))?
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
                WHERE ctid = ANY (
                    ARRAY(
                        SELECT ctid FROM dcr_initial_access_tokens
                        WHERE (revoked_at IS NOT NULL AND revoked_at < $1)
                           OR (expires_at IS NOT NULL AND expires_at < $1)
                        ORDER BY created_at
                        LIMIT $2
                        FOR UPDATE SKIP LOCKED
                    )
                )
                "#,
            )
            .bind(audit_cutoff)
            .bind(RETENTION_DELETE_BATCH_SIZE)
            .execute(&self.pool)
            .await
            .map_err(|err| map_sqlx_error(&err, "cleanup expired dcr_initial_access_tokens"))?
            .rows_affected();
            expired_dcr_tokens = expired_dcr_tokens.saturating_add(deleted);
            if deleted < batch_limit {
                break;
            }
        }

        // Periodically reset expired temporary suspensions back to active.
        sqlx::query(
            r#"
            UPDATE users
            SET
                status = 'active',
                suspended_until = NULL,
                suspended_reason = NULL,
                suspended_reason_public = FALSE,
                suspended_by = NULL,
                suspended_at = NULL,
                updated_at = $1
            WHERE status = 'suspended'
              AND suspended_until IS NOT NULL
              AND suspended_until <= $1
            "#,
        )
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|err| map_sqlx_error(&err, "reset expired user suspensions"))?;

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
        let check = sqlx::query("SELECT 1").execute(&self.pool);
        tokio::time::timeout(self.health_timeout, check)
            .await
            .map_err(|_| CoreError::Storage("postgres health check timed out".into()))?
            .map_err(|_| CoreError::Storage("postgres health check query failed".into()))?;
        Ok(())
    }
}
