use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::domain::{UserCredential, UserIdentity, UserMfaBackupCode, UserMfaSettings};
use idwick_core::ids::{CredentialId, IdentityId, UserId};
use idwick_core::ports::{CredentialRepo, IdentityRepo, MfaRepo, Paginated};
use idwick_core::secrets::ExposeSecret;
use time::OffsetDateTime;

use crate::sqlite::SqliteUnitOfWork;
use crate::sqlite::rows::{
    UserCredentialRow, UserIdentityRow, UserMfaSettingsRow, encode_json, map_sqlite_error,
    to_db_ts, to_db_ts_opt,
};

#[async_trait]
impl IdentityRepo for SqliteUnitOfWork {
    async fn create_identity(
        &mut self,
        identity: &UserIdentity,
    ) -> Result<UserIdentity, CoreError> {
        let row = sqlx::query_as::<_, UserIdentityRow>(
            r#"
            INSERT INTO user_identities (id, user_id, provider, provider_user_id, metadata, linked_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            RETURNING id, user_id, provider, provider_user_id, metadata, linked_at
            "#,
        )
        .bind(identity.id.as_uuid().to_string())
        .bind(identity.user_id.as_uuid().to_string())
        .bind(&identity.provider)
        .bind(&identity.provider_user_id)
        .bind(encode_json(&identity.metadata)?)
        .bind(to_db_ts(identity.linked_at)?)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "create_identity"))?;

        UserIdentity::try_from(row)
    }

    async fn find_identity_by_provider(
        &mut self,
        provider: &str,
        provider_user_id: &str,
    ) -> Result<Option<UserIdentity>, CoreError> {
        let row = sqlx::query_as::<_, UserIdentityRow>(
            r#"
            SELECT id, user_id, provider, provider_user_id, metadata, linked_at
            FROM user_identities
            WHERE provider = ?1 AND provider_user_id = ?2
            "#,
        )
        .bind(provider)
        .bind(provider_user_id)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "find_identity_by_provider"))?;

        row.map(UserIdentity::try_from).transpose()
    }

    async fn list_identities_for_user(
        &mut self,
        user_id: UserId,
    ) -> Result<Vec<UserIdentity>, CoreError> {
        let rows = sqlx::query_as::<_, UserIdentityRow>(
            r#"
            SELECT id, user_id, provider, provider_user_id, metadata, linked_at
            FROM user_identities
            WHERE user_id = ?1
            ORDER BY linked_at ASC, id ASC
            "#,
        )
        .bind(user_id.as_uuid().to_string())
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "list_identities_for_user"))?;

        rows.into_iter().map(UserIdentity::try_from).collect()
    }

    async fn delete_identity(&mut self, id: IdentityId) -> Result<bool, CoreError> {
        let res = sqlx::query("DELETE FROM user_identities WHERE id = ?1")
            .bind(id.as_uuid().to_string())
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlite_error(&err, "delete_identity"))?;

        Ok(res.rows_affected() > 0)
    }
}

#[async_trait]
impl CredentialRepo for SqliteUnitOfWork {
    async fn create_credential(
        &mut self,
        credential: &UserCredential,
    ) -> Result<UserCredential, CoreError> {
        let row = sqlx::query_as::<_, UserCredentialRow>(
            r#"
            INSERT INTO user_credentials (
                id, user_id, kind, external_id, label, transports,
                backup_eligible, backup_state, secret_data, created_at, last_used_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            RETURNING
                id, user_id, kind, external_id, label, transports,
                backup_eligible, backup_state, secret_data, created_at, last_used_at
            "#,
        )
        .bind(credential.id.as_uuid().to_string())
        .bind(credential.user_id.as_uuid().to_string())
        .bind(&credential.kind)
        .bind(&credential.external_id)
        .bind(&credential.label)
        .bind(encode_json(&credential.transports)?)
        .bind(credential.backup_eligible)
        .bind(credential.backup_state)
        .bind(credential.secret_data.expose_secret())
        .bind(to_db_ts(credential.created_at)?)
        .bind(to_db_ts_opt(credential.last_used_at)?)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "create_credential"))?;

        UserCredential::try_from(row)
    }

    async fn find_credential_by_external_id(
        &mut self,
        kind: &str,
        external_id: &str,
    ) -> Result<Option<UserCredential>, CoreError> {
        let row = sqlx::query_as::<_, UserCredentialRow>(
            r#"
            SELECT
                id, user_id, kind, external_id, label, transports,
                backup_eligible, backup_state, secret_data, created_at, last_used_at
            FROM user_credentials
            WHERE kind = ?1 AND external_id = ?2
            "#,
        )
        .bind(kind)
        .bind(external_id)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "find_credential_by_external_id"))?;

        row.map(UserCredential::try_from).transpose()
    }

    async fn find_credential_by_id_for_update(
        &mut self,
        id: CredentialId,
    ) -> Result<Option<UserCredential>, CoreError> {
        let row = sqlx::query_as::<_, UserCredentialRow>(
            r#"
            SELECT
                id, user_id, kind, external_id, label, transports,
                backup_eligible, backup_state, secret_data, created_at, last_used_at
            FROM user_credentials
            WHERE id = ?1
            "#,
        )
        .bind(id.as_uuid().to_string())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "find_credential_by_id_for_update"))?;

        row.map(UserCredential::try_from).transpose()
    }

    async fn list_credentials_for_user(
        &mut self,
        user_id: UserId,
    ) -> Result<Vec<UserCredential>, CoreError> {
        let rows = sqlx::query_as::<_, UserCredentialRow>(
            r#"
            SELECT
                id, user_id, kind, external_id, label, transports,
                backup_eligible, backup_state, secret_data, created_at, last_used_at
            FROM user_credentials
            WHERE user_id = ?1
            ORDER BY created_at ASC, id ASC
            "#,
        )
        .bind(user_id.as_uuid().to_string())
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "list_credentials_for_user"))?;

        rows.into_iter().map(UserCredential::try_from).collect()
    }

    async fn list_credentials_by_kind(
        &mut self,
        kind: &str,
        limit: u32,
        offset: u64,
    ) -> Result<Paginated<UserCredential>, CoreError> {
        let limit_i64 = i64::from(limit.clamp(1, 1000));
        let offset_i64 = i64::try_from(offset)
            .map_err(|_| CoreError::InvalidInput("offset out of range".into()))?;

        let total: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM user_credentials
            WHERE kind = ?1
            "#,
        )
        .bind(kind)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "count_credentials_by_kind"))?;

        let rows = sqlx::query_as::<_, UserCredentialRow>(
            r#"
            SELECT
                id, user_id, kind, external_id, label, transports,
                backup_eligible, backup_state, secret_data, created_at, last_used_at
            FROM user_credentials
            WHERE kind = ?1
            ORDER BY created_at ASC, id ASC
            LIMIT ?2 OFFSET ?3
            "#,
        )
        .bind(kind)
        .bind(limit_i64)
        .bind(offset_i64)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "list_credentials_by_kind"))?;

        let items = rows
            .into_iter()
            .map(UserCredential::try_from)
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Paginated {
            items,
            total: u64::try_from(total).unwrap_or(0),
        })
    }

    async fn touch_credential_last_used(
        &mut self,
        id: CredentialId,
        used_at: OffsetDateTime,
    ) -> Result<bool, CoreError> {
        let res = sqlx::query("UPDATE user_credentials SET last_used_at = ?2 WHERE id = ?1")
            .bind(id.as_uuid().to_string())
            .bind(to_db_ts(used_at)?)
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlite_error(&err, "touch_credential_last_used"))?;

        Ok(res.rows_affected() > 0)
    }

    async fn update_credential_secret_data(
        &mut self,
        id: CredentialId,
        secret_data: &[u8],
    ) -> Result<bool, CoreError> {
        let res = sqlx::query("UPDATE user_credentials SET secret_data = ?2 WHERE id = ?1")
            .bind(id.as_uuid().to_string())
            .bind(secret_data)
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlite_error(&err, "update_credential_secret_data"))?;

        Ok(res.rows_affected() > 0)
    }

    async fn update_credential_secret_and_last_used(
        &mut self,
        id: CredentialId,
        secret_data: &[u8],
        backup_eligible: Option<bool>,
        backup_state: Option<bool>,
        used_at: OffsetDateTime,
    ) -> Result<bool, CoreError> {
        let res = sqlx::query(
            r#"
            UPDATE user_credentials
            SET secret_data = ?2,
                backup_eligible = ?3,
                backup_state = ?4,
                last_used_at = ?5
            WHERE id = ?1
            "#,
        )
        .bind(id.as_uuid().to_string())
        .bind(secret_data)
        .bind(backup_eligible)
        .bind(backup_state)
        .bind(to_db_ts(used_at)?)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "update_credential_secret_and_last_used"))?;

        Ok(res.rows_affected() > 0)
    }

    async fn update_credential_label(
        &mut self,
        id: CredentialId,
        label: Option<&str>,
    ) -> Result<Option<UserCredential>, CoreError> {
        let row = sqlx::query_as::<_, UserCredentialRow>(
            r#"
            UPDATE user_credentials
            SET label = ?2
            WHERE id = ?1
            RETURNING
                id, user_id, kind, external_id, label, transports,
                backup_eligible, backup_state, secret_data, created_at, last_used_at
            "#,
        )
        .bind(id.as_uuid().to_string())
        .bind(label)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "update_credential_label"))?;

        row.map(UserCredential::try_from).transpose()
    }

    async fn delete_credential(&mut self, id: CredentialId) -> Result<bool, CoreError> {
        let res = sqlx::query("DELETE FROM user_credentials WHERE id = ?1")
            .bind(id.as_uuid().to_string())
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlite_error(&err, "delete_credential"))?;

        Ok(res.rows_affected() > 0)
    }
}

#[async_trait]
impl MfaRepo for SqliteUnitOfWork {
    async fn get_mfa_settings(
        &mut self,
        user_id: UserId,
    ) -> Result<Option<UserMfaSettings>, CoreError> {
        let row = sqlx::query_as::<_, UserMfaSettingsRow>(
            r#"
            SELECT
                user_id, totp_enabled, email_otp_enabled, webauthn_enabled,
                require_mfa_on_magic_link, require_mfa_after_passkey, totp_last_step, updated_at
            FROM user_mfa_settings
            WHERE user_id = ?1
            "#,
        )
        .bind(user_id.as_uuid().to_string())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "get_mfa_settings"))?;

        row.map(UserMfaSettings::try_from).transpose()
    }

    async fn upsert_mfa_settings(
        &mut self,
        settings: &UserMfaSettings,
    ) -> Result<UserMfaSettings, CoreError> {
        let row = sqlx::query_as::<_, UserMfaSettingsRow>(
            r#"
            INSERT INTO user_mfa_settings (
                user_id, totp_enabled, email_otp_enabled, webauthn_enabled,
                require_mfa_on_magic_link, require_mfa_after_passkey, totp_last_step, updated_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            ON CONFLICT (user_id) DO UPDATE SET
                totp_enabled = EXCLUDED.totp_enabled,
                email_otp_enabled = EXCLUDED.email_otp_enabled,
                webauthn_enabled = EXCLUDED.webauthn_enabled,
                require_mfa_on_magic_link = EXCLUDED.require_mfa_on_magic_link,
                require_mfa_after_passkey = EXCLUDED.require_mfa_after_passkey,
                totp_last_step = EXCLUDED.totp_last_step,
                updated_at = EXCLUDED.updated_at
            RETURNING
                user_id, totp_enabled, email_otp_enabled, webauthn_enabled,
                require_mfa_on_magic_link, require_mfa_after_passkey, totp_last_step, updated_at
            "#,
        )
        .bind(settings.user_id.as_uuid().to_string())
        .bind(settings.totp_enabled)
        .bind(settings.email_otp_enabled)
        .bind(settings.webauthn_enabled)
        .bind(settings.require_mfa_on_magic_link)
        .bind(settings.require_mfa_after_passkey)
        .bind(settings.totp_last_step)
        .bind(to_db_ts(settings.updated_at)?)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "upsert_mfa_settings"))?;

        UserMfaSettings::try_from(row)
    }

    async fn replace_backup_codes(
        &mut self,
        user_id: UserId,
        codes: &[UserMfaBackupCode],
    ) -> Result<(), CoreError> {
        let user_id_str = user_id.as_uuid().to_string();
        sqlx::query("DELETE FROM user_mfa_backup_codes WHERE user_id = ?1")
            .bind(&user_id_str)
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlite_error(&err, "replace_backup_codes.delete"))?;

        for code in codes {
            sqlx::query(
                r#"
                INSERT INTO user_mfa_backup_codes (id, user_id, code_hash, used_at, created_at)
                VALUES (?1, ?2, ?3, ?4, ?5)
                "#,
            )
            .bind(code.id.as_uuid().to_string())
            .bind(&user_id_str)
            .bind(code.code_hash.expose_secret())
            .bind(to_db_ts_opt(code.used_at)?)
            .bind(to_db_ts(code.created_at)?)
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlite_error(&err, "replace_backup_codes.insert"))?;
        }

        Ok(())
    }

    async fn count_unused_backup_codes(&mut self, user_id: UserId) -> Result<u64, CoreError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM user_mfa_backup_codes WHERE user_id = ?1 AND used_at IS NULL",
        )
        .bind(user_id.as_uuid().to_string())
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "count_unused_backup_codes"))?;

        u64::try_from(count).map_err(|_| CoreError::Storage("negative backup code count".into()))
    }

    async fn consume_backup_code(
        &mut self,
        user_id: UserId,
        code_hash: &str,
        used_at: OffsetDateTime,
    ) -> Result<bool, CoreError> {
        let res = sqlx::query(
            r#"
            UPDATE user_mfa_backup_codes
            SET used_at = ?3
            WHERE user_id = ?1 AND code_hash = ?2 AND used_at IS NULL
            "#,
        )
        .bind(user_id.as_uuid().to_string())
        .bind(code_hash)
        .bind(to_db_ts(used_at)?)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "consume_backup_code"))?;

        Ok(res.rows_affected() > 0)
    }

    async fn delete_all_backup_codes(&mut self, user_id: UserId) -> Result<u64, CoreError> {
        let res = sqlx::query("DELETE FROM user_mfa_backup_codes WHERE user_id = ?1")
            .bind(user_id.as_uuid().to_string())
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlite_error(&err, "delete_all_backup_codes"))?;

        Ok(res.rows_affected())
    }
}
