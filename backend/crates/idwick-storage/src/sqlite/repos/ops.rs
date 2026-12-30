use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::domain::{
    AuditLogEntry, SigningKey, SigningKeyStatus, StoredEmailSmtpConfig, TelegramBot,
};
use idwick_core::ids::{KeyId, TelegramBotId, UserId};
use idwick_core::ports::{
    AuditLogFilter, AuditLogRepo, EmailSmtpConfigRepo, Paginated, SigningKeyRepo, TelegramBotRepo,
};
use time::OffsetDateTime;

use crate::sqlite::SqliteUnitOfWork;
use crate::sqlite::rows::{
    AuditLogRow, EmailSmtpConfigRow, SigningKeyRow, TelegramBotRow, encode_json, map_sqlite_error,
    to_db_ts, to_db_ts_opt,
};

#[async_trait]
impl SigningKeyRepo for SqliteUnitOfWork {
    async fn lock_signing_keys(&mut self) -> Result<(), CoreError> {
        // Write transactions already hold the single-writer BEGIN IMMEDIATE lock.
        Ok(())
    }

    async fn create_signing_key(&mut self, key: &SigningKey) -> Result<SigningKey, CoreError> {
        let row = sqlx::query_as::<_, SigningKeyRow>(
            r#"
            INSERT INTO signing_keys (
                kid, algorithm, kek_version, public_jwk, private_key_encrypted,
                status, created_at, rotated_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            RETURNING
                kid, algorithm, kek_version, public_jwk, private_key_encrypted,
                status, created_at, rotated_at
            "#,
        )
        .bind(key.kid.as_str())
        .bind(&key.algorithm)
        .bind(i64::from(key.kek_version))
        .bind(encode_json(&key.public_jwk)?)
        .bind(&key.private_key_encrypted)
        .bind(key.status.as_str())
        .bind(to_db_ts(key.created_at)?)
        .bind(to_db_ts_opt(key.rotated_at)?)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "create_signing_key"))?;

        SigningKey::try_from(row)
    }

    async fn find_signing_key(&mut self, kid: &KeyId) -> Result<Option<SigningKey>, CoreError> {
        let row = sqlx::query_as::<_, SigningKeyRow>(
            r#"
            SELECT
                kid, algorithm, kek_version, public_jwk, private_key_encrypted,
                status, created_at, rotated_at
            FROM signing_keys
            WHERE kid = ?1
            "#,
        )
        .bind(kid.as_str())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "find_signing_key"))?;

        row.map(SigningKey::try_from).transpose()
    }

    async fn find_active_signing_key(
        &mut self,
        algorithm: &str,
    ) -> Result<Option<SigningKey>, CoreError> {
        let row = sqlx::query_as::<_, SigningKeyRow>(
            r#"
            SELECT
                kid, algorithm, kek_version, public_jwk, private_key_encrypted,
                status, created_at, rotated_at
            FROM signing_keys
            WHERE algorithm = ?1 AND status = 'active'
            "#,
        )
        .bind(algorithm)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "find_active_signing_key"))?;

        row.map(SigningKey::try_from).transpose()
    }

    async fn list_signing_keys(&mut self) -> Result<Vec<SigningKey>, CoreError> {
        let rows = sqlx::query_as::<_, SigningKeyRow>(
            r#"
            SELECT
                kid, algorithm, kek_version, public_jwk, private_key_encrypted,
                status, created_at, rotated_at
            FROM signing_keys
            ORDER BY created_at DESC, kid DESC
            "#,
        )
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "list_signing_keys"))?;

        rows.into_iter().map(SigningKey::try_from).collect()
    }

    async fn update_signing_key_status(
        &mut self,
        kid: &KeyId,
        status: SigningKeyStatus,
        rotated_at: Option<OffsetDateTime>,
    ) -> Result<Option<SigningKey>, CoreError> {
        let row = sqlx::query_as::<_, SigningKeyRow>(
            r#"
            UPDATE signing_keys
            SET status = ?2, rotated_at = COALESCE(?3, rotated_at)
            WHERE kid = ?1
            RETURNING
                kid, algorithm, kek_version, public_jwk, private_key_encrypted,
                status, created_at, rotated_at
            "#,
        )
        .bind(kid.as_str())
        .bind(status.as_str())
        .bind(to_db_ts_opt(rotated_at)?)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "update_signing_key_status"))?;

        row.map(SigningKey::try_from).transpose()
    }

    async fn update_signing_key_encryption(
        &mut self,
        kid: &KeyId,
        kek_version: i16,
        private_key_encrypted: &[u8],
    ) -> Result<Option<SigningKey>, CoreError> {
        if kek_version <= 0 {
            return Err(CoreError::InvalidInput(
                "signing_keys_kek_version_check violated".into(),
            ));
        }
        let row = sqlx::query_as::<_, SigningKeyRow>(
            r#"
            UPDATE signing_keys
            SET kek_version = ?2, private_key_encrypted = ?3
            WHERE kid = ?1
            RETURNING
                kid, algorithm, kek_version, public_jwk, private_key_encrypted,
                status, created_at, rotated_at
            "#,
        )
        .bind(kid.as_str())
        .bind(i64::from(kek_version))
        .bind(private_key_encrypted)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "update_signing_key_encryption"))?;

        row.map(SigningKey::try_from).transpose()
    }
}

#[async_trait]
impl AuditLogRepo for SqliteUnitOfWork {
    async fn insert_audit_log(
        &mut self,
        entry: &AuditLogEntry,
    ) -> Result<AuditLogEntry, CoreError> {
        let row = sqlx::query_as::<_, AuditLogRow>(
            r#"
            INSERT INTO audit_logs (id, user_id, event_type, ip_address, user_agent, metadata, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            RETURNING id, user_id, event_type, ip_address, user_agent, metadata, created_at
            "#,
        )
        .bind(entry.id.as_uuid().to_string())
        .bind(entry.user_id.map(|id| id.as_uuid().to_string()))
        .bind(&entry.event_type)
        .bind(&entry.ip_address)
        .bind(&entry.user_agent)
        .bind(encode_json(&entry.metadata)?)
        .bind(to_db_ts(entry.created_at)?)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "insert_audit_log"))?;

        AuditLogEntry::try_from(row)
    }

    async fn list_audit_logs_for_user(
        &mut self,
        user_id: UserId,
        limit: u32,
    ) -> Result<Vec<AuditLogEntry>, CoreError> {
        let limit = i64::from(limit.min(500));
        let rows = sqlx::query_as::<_, AuditLogRow>(
            r#"
            SELECT id, user_id, event_type, ip_address, user_agent, metadata, created_at
            FROM audit_logs
            WHERE user_id = ?1
            ORDER BY created_at DESC, id DESC
            LIMIT ?2
            "#,
        )
        .bind(user_id.as_uuid().to_string())
        .bind(limit)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "list_audit_logs_for_user"))?;

        rows.into_iter().map(AuditLogEntry::try_from).collect()
    }

    async fn list_user_activity_logs(
        &mut self,
        user_id: UserId,
        event_types: &[&str],
        limit: u32,
        offset: u64,
    ) -> Result<Paginated<AuditLogEntry>, CoreError> {
        let limit = i64::from(limit.min(500));
        let offset = i64::try_from(offset)
            .map_err(|_| CoreError::InvalidInput("offset out of range".into()))?;
        if event_types.is_empty() {
            return Ok(Paginated {
                items: Vec::new(),
                total: 0,
            });
        }

        let user_id_str = user_id.as_uuid().to_string();
        let event_types_json = encode_json(&event_types)?;

        let total: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM audit_logs
            WHERE user_id = ?1
              AND event_type IN (SELECT value FROM json_each(?2))
            "#,
        )
        .bind(&user_id_str)
        .bind(&event_types_json)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "list_user_activity_logs_count"))?;

        let rows = sqlx::query_as::<_, AuditLogRow>(
            r#"
            SELECT id, user_id, event_type, ip_address, user_agent, metadata, created_at
            FROM audit_logs
            WHERE user_id = ?1
              AND event_type IN (SELECT value FROM json_each(?2))
            ORDER BY created_at DESC, id DESC
            LIMIT ?3 OFFSET ?4
            "#,
        )
        .bind(&user_id_str)
        .bind(&event_types_json)
        .bind(limit)
        .bind(offset)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "list_user_activity_logs"))?;

        let items = rows
            .into_iter()
            .map(AuditLogEntry::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Paginated {
            items,
            total: u64::try_from(total).unwrap_or(0),
        })
    }

    async fn list_audit_logs(
        &mut self,
        filter: &AuditLogFilter,
    ) -> Result<Paginated<AuditLogEntry>, CoreError> {
        let user_uuid = filter.user_id.map(|id| id.as_uuid().to_string());
        let event_type = filter
            .event_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let from_us = to_db_ts_opt(filter.from)?;
        let to_us = to_db_ts_opt(filter.to)?;
        let limit = i64::from(filter.limit.min(500));
        let offset = i64::try_from(filter.offset)
            .map_err(|_| CoreError::InvalidInput("offset out of range".into()))?;

        let total: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM audit_logs
            WHERE (?1 IS NULL OR user_id = ?1)
              AND (?2 IS NULL OR event_type = ?2)
              AND (?3 IS NULL OR created_at >= ?3)
              AND (?4 IS NULL OR created_at <= ?4)
            "#,
        )
        .bind(&user_uuid)
        .bind(event_type)
        .bind(from_us)
        .bind(to_us)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "list_audit_logs_count"))?;

        let rows = sqlx::query_as::<_, AuditLogRow>(
            r#"
            SELECT id, user_id, event_type, ip_address, user_agent, metadata, created_at
            FROM audit_logs
            WHERE (?1 IS NULL OR user_id = ?1)
              AND (?2 IS NULL OR event_type = ?2)
              AND (?3 IS NULL OR created_at >= ?3)
              AND (?4 IS NULL OR created_at <= ?4)
            ORDER BY created_at DESC, id DESC
            LIMIT ?5 OFFSET ?6
            "#,
        )
        .bind(&user_uuid)
        .bind(event_type)
        .bind(from_us)
        .bind(to_us)
        .bind(limit)
        .bind(offset)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "list_audit_logs"))?;

        let items = rows
            .into_iter()
            .map(AuditLogEntry::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Paginated {
            items,
            total: u64::try_from(total).unwrap_or(0),
        })
    }
}

pub(crate) const UPSERT_TELEGRAM_BOT_SQL: &str = r#"
INSERT INTO telegram_bots (
    bot_id, bot_username, kek_version, bot_token_encrypted, enabled, created_at, updated_at
)
VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
ON CONFLICT (bot_id) DO UPDATE SET
    bot_username        = EXCLUDED.bot_username,
    kek_version         = EXCLUDED.kek_version,
    bot_token_encrypted = EXCLUDED.bot_token_encrypted,
    enabled             = EXCLUDED.enabled,
    updated_at          = EXCLUDED.updated_at
RETURNING
    bot_id, bot_username, kek_version, bot_token_encrypted, enabled, created_at, updated_at
"#;

#[async_trait]
impl TelegramBotRepo for SqliteUnitOfWork {
    async fn create_telegram_bot(&mut self, bot: &TelegramBot) -> Result<TelegramBot, CoreError> {
        let row = sqlx::query_as::<_, TelegramBotRow>(
            r#"
            INSERT INTO telegram_bots (
                bot_id, bot_username, kek_version, bot_token_encrypted, enabled, created_at, updated_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            RETURNING
                bot_id, bot_username, kek_version, bot_token_encrypted, enabled, created_at, updated_at
            "#,
        )
        .bind(bot.bot_id.as_str())
        .bind(&bot.bot_username)
        .bind(i64::from(bot.kek_version))
        .bind(&bot.bot_token_encrypted)
        .bind(bot.enabled)
        .bind(to_db_ts(bot.created_at)?)
        .bind(to_db_ts(bot.updated_at)?)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "create_telegram_bot"))?;

        TelegramBot::try_from(row)
    }

    async fn upsert_telegram_bot(&mut self, bot: &TelegramBot) -> Result<TelegramBot, CoreError> {
        let row = sqlx::query_as::<_, TelegramBotRow>(UPSERT_TELEGRAM_BOT_SQL)
            .bind(bot.bot_id.as_str())
            .bind(&bot.bot_username)
            .bind(i64::from(bot.kek_version))
            .bind(&bot.bot_token_encrypted)
            .bind(bot.enabled)
            .bind(to_db_ts(bot.created_at)?)
            .bind(to_db_ts(bot.updated_at)?)
            .fetch_one(self.conn())
            .await
            .map_err(|err| map_sqlite_error(&err, "upsert_telegram_bot"))?;

        TelegramBot::try_from(row)
    }

    async fn update_telegram_bot(&mut self, bot: &TelegramBot) -> Result<TelegramBot, CoreError> {
        let row = sqlx::query_as::<_, TelegramBotRow>(
            r#"
            UPDATE telegram_bots
            SET bot_username = ?2,
                kek_version = ?3,
                bot_token_encrypted = ?4,
                enabled = ?5,
                updated_at = ?6
            WHERE bot_id = ?1
            RETURNING
                bot_id, bot_username, kek_version, bot_token_encrypted, enabled, created_at, updated_at
            "#,
        )
        .bind(bot.bot_id.as_str())
        .bind(&bot.bot_username)
        .bind(i64::from(bot.kek_version))
        .bind(&bot.bot_token_encrypted)
        .bind(bot.enabled)
        .bind(to_db_ts(bot.updated_at)?)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "update_telegram_bot"))?
        .ok_or_else(|| CoreError::NotFound("telegram bot not found".into()))?;

        TelegramBot::try_from(row)
    }

    async fn find_telegram_bot(
        &mut self,
        bot_id: &TelegramBotId,
    ) -> Result<Option<TelegramBot>, CoreError> {
        let row = sqlx::query_as::<_, TelegramBotRow>(
            r#"
            SELECT
                bot_id, bot_username, kek_version, bot_token_encrypted, enabled, created_at, updated_at
            FROM telegram_bots
            WHERE bot_id = ?1
            "#,
        )
        .bind(bot_id.as_str())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "find_telegram_bot"))?;

        row.map(TelegramBot::try_from).transpose()
    }

    async fn find_telegram_bot_for_update(
        &mut self,
        bot_id: &TelegramBotId,
    ) -> Result<Option<TelegramBot>, CoreError> {
        self.find_telegram_bot(bot_id).await
    }

    async fn list_telegram_bots(&mut self) -> Result<Vec<TelegramBot>, CoreError> {
        let rows = sqlx::query_as::<_, TelegramBotRow>(
            r#"
            SELECT
                bot_id, bot_username, kek_version, bot_token_encrypted, enabled, created_at, updated_at
            FROM telegram_bots
            ORDER BY created_at ASC, bot_id ASC
            "#,
        )
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "list_telegram_bots"))?;

        rows.into_iter().map(TelegramBot::try_from).collect()
    }

    async fn count_telegram_bots(&mut self) -> Result<u64, CoreError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM telegram_bots")
            .fetch_one(self.conn())
            .await
            .map_err(|err| map_sqlite_error(&err, "count_telegram_bots"))?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    async fn delete_telegram_bot(&mut self, bot_id: &TelegramBotId) -> Result<bool, CoreError> {
        let res = sqlx::query("DELETE FROM telegram_bots WHERE bot_id = ?1")
            .bind(bot_id.as_str())
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlite_error(&err, "delete_telegram_bot"))?;

        Ok(res.rows_affected() > 0)
    }
}

#[async_trait]
impl EmailSmtpConfigRepo for SqliteUnitOfWork {
    async fn get_email_smtp_config(&mut self) -> Result<Option<StoredEmailSmtpConfig>, CoreError> {
        let row = sqlx::query_as::<_, EmailSmtpConfigRow>(
            r#"
            SELECT
                enabled, host, port, username, kek_version, password_encrypted, tls_mode,
                from_address, from_name, timeout_secs, magic_link_enabled, otp_enabled, updated_at
            FROM email_smtp_config
            WHERE id = 'default'
            "#,
        )
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "get_email_smtp_config"))?;

        row.map(StoredEmailSmtpConfig::try_from).transpose()
    }

    async fn upsert_email_smtp_config(
        &mut self,
        config: &StoredEmailSmtpConfig,
    ) -> Result<StoredEmailSmtpConfig, CoreError> {
        let port = i64::from(config.port);
        let timeout_secs = i64::try_from(config.timeout_secs).map_err(|_| {
            CoreError::InvalidInput("SMTP timeout_secs exceeds allowed range".into())
        })?;
        let kek_version = config.kek_version.map(i64::from);
        let row = sqlx::query_as::<_, EmailSmtpConfigRow>(
            r#"
            INSERT INTO email_smtp_config (
                id, enabled, host, port, username, kek_version, password_encrypted, tls_mode,
                from_address, from_name, timeout_secs, magic_link_enabled, otp_enabled, updated_at
            )
            VALUES ('default', ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
            ON CONFLICT (id) DO UPDATE SET
                enabled = EXCLUDED.enabled,
                host = EXCLUDED.host,
                port = EXCLUDED.port,
                username = EXCLUDED.username,
                kek_version = EXCLUDED.kek_version,
                password_encrypted = EXCLUDED.password_encrypted,
                tls_mode = EXCLUDED.tls_mode,
                from_address = EXCLUDED.from_address,
                from_name = EXCLUDED.from_name,
                timeout_secs = EXCLUDED.timeout_secs,
                magic_link_enabled = EXCLUDED.magic_link_enabled,
                otp_enabled = EXCLUDED.otp_enabled,
                updated_at = EXCLUDED.updated_at
            RETURNING
                enabled, host, port, username, kek_version, password_encrypted, tls_mode,
                from_address, from_name, timeout_secs, magic_link_enabled, otp_enabled, updated_at
            "#,
        )
        .bind(config.enabled)
        .bind(&config.host)
        .bind(port)
        .bind(&config.username)
        .bind(kek_version)
        .bind(&config.password_encrypted)
        .bind(config.tls_mode.as_str())
        .bind(&config.from_address)
        .bind(&config.from_name)
        .bind(timeout_secs)
        .bind(config.magic_link_enabled)
        .bind(config.otp_enabled)
        .bind(to_db_ts(config.updated_at)?)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "upsert_email_smtp_config"))?;

        StoredEmailSmtpConfig::try_from(row)
    }

    async fn delete_email_smtp_config(&mut self) -> Result<bool, CoreError> {
        let res = sqlx::query("DELETE FROM email_smtp_config WHERE id = 'default'")
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlite_error(&err, "delete_email_smtp_config"))?;

        Ok(res.rows_affected() > 0)
    }
}
