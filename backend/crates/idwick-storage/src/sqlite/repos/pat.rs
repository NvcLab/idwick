use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::domain::{PersonalAccessToken, validate_pat_name};
use idwick_core::ids::{PersonalAccessTokenId, UserId};
use idwick_core::ports::PersonalAccessTokenRepo;
use idwick_core::secrets::ExposeSecret;
use time::OffsetDateTime;

use crate::sqlite::SqliteUnitOfWork;
use crate::sqlite::rows::{
    PersonalAccessTokenRow, encode_json, map_sqlite_error, to_db_ts, to_db_ts_opt,
};

#[async_trait]
impl PersonalAccessTokenRepo for SqliteUnitOfWork {
    async fn create_pat(&mut self, token: &PersonalAccessToken) -> Result<(), CoreError> {
        validate_pat_name(&token.name)?;

        sqlx::query(
            r#"
            INSERT INTO personal_access_tokens (
                id, user_id, name, token_prefix, token_hash, scopes,
                expires_at, last_used_at, last_used_ip, created_at, revoked_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            "#,
        )
        .bind(token.id.to_string())
        .bind(token.user_id.to_string())
        .bind(&token.name)
        .bind(&token.token_prefix)
        .bind(token.token_hash.expose_secret())
        .bind(encode_json(&token.scopes)?)
        .bind(to_db_ts_opt(token.expires_at)?)
        .bind(to_db_ts_opt(token.last_used_at)?)
        .bind(&token.last_used_ip)
        .bind(to_db_ts(token.created_at)?)
        .bind(to_db_ts_opt(token.revoked_at)?)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "create_pat"))?;

        Ok(())
    }

    async fn find_pat_by_id(
        &mut self,
        id: PersonalAccessTokenId,
    ) -> Result<Option<PersonalAccessToken>, CoreError> {
        let row = sqlx::query_as::<_, PersonalAccessTokenRow>(
            r#"
            SELECT
                id, user_id, name, token_prefix, token_hash, scopes,
                expires_at, last_used_at, last_used_ip, created_at, revoked_at
            FROM personal_access_tokens
            WHERE id = ?1
            "#,
        )
        .bind(id.to_string())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "find_pat_by_id"))?;

        row.map(PersonalAccessToken::try_from).transpose()
    }

    async fn find_pat_by_hash(
        &mut self,
        token_hash: &str,
    ) -> Result<Option<PersonalAccessToken>, CoreError> {
        let row = sqlx::query_as::<_, PersonalAccessTokenRow>(
            r#"
            SELECT
                id, user_id, name, token_prefix, token_hash, scopes,
                expires_at, last_used_at, last_used_ip, created_at, revoked_at
            FROM personal_access_tokens
            WHERE token_hash = ?1
            "#,
        )
        .bind(token_hash)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "find_pat_by_hash"))?;

        row.map(PersonalAccessToken::try_from).transpose()
    }

    async fn list_pats_for_user(
        &mut self,
        user_id: UserId,
    ) -> Result<Vec<PersonalAccessToken>, CoreError> {
        let rows = sqlx::query_as::<_, PersonalAccessTokenRow>(
            r#"
            SELECT
                id, user_id, name, token_prefix, token_hash, scopes,
                expires_at, last_used_at, last_used_ip, created_at, revoked_at
            FROM personal_access_tokens
            WHERE user_id = ?1
            ORDER BY created_at DESC, id DESC
            "#,
        )
        .bind(user_id.to_string())
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "list_pats_for_user"))?;

        rows.into_iter()
            .map(PersonalAccessToken::try_from)
            .collect()
    }

    async fn count_active_pats_for_user(
        &mut self,
        user_id: UserId,
        now: OffsetDateTime,
    ) -> Result<u64, CoreError> {
        let count: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM personal_access_tokens
            WHERE user_id = ?1
              AND revoked_at IS NULL
              AND (expires_at IS NULL OR expires_at > ?2)
            "#,
        )
        .bind(user_id.to_string())
        .bind(to_db_ts(now)?)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "count_active_pats_for_user"))?;

        Ok(u64::try_from(count).unwrap_or(0))
    }

    async fn touch_pat_last_used(
        &mut self,
        id: PersonalAccessTokenId,
        now: OffsetDateTime,
        ip_address: Option<&str>,
    ) -> Result<(), CoreError> {
        sqlx::query(
            r#"
            UPDATE personal_access_tokens
            SET last_used_at = ?2,
                last_used_ip = COALESCE(?3, last_used_ip)
            WHERE id = ?1
            "#,
        )
        .bind(id.to_string())
        .bind(to_db_ts(now)?)
        .bind(ip_address)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "touch_pat_last_used"))?;

        Ok(())
    }

    async fn revoke_pat(
        &mut self,
        id: PersonalAccessTokenId,
        user_id: UserId,
        revoked_at: OffsetDateTime,
    ) -> Result<bool, CoreError> {
        let res = sqlx::query(
            r#"
            UPDATE personal_access_tokens
            SET revoked_at = ?3
            WHERE id = ?1
              AND user_id = ?2
              AND revoked_at IS NULL
            "#,
        )
        .bind(id.to_string())
        .bind(user_id.to_string())
        .bind(to_db_ts(revoked_at)?)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "revoke_pat"))?;

        Ok(res.rows_affected() > 0)
    }

    async fn revoke_pat_by_id(
        &mut self,
        id: PersonalAccessTokenId,
        revoked_at: OffsetDateTime,
    ) -> Result<bool, CoreError> {
        let res = sqlx::query(
            r#"
            UPDATE personal_access_tokens
            SET revoked_at = ?2
            WHERE id = ?1
              AND revoked_at IS NULL
            "#,
        )
        .bind(id.to_string())
        .bind(to_db_ts(revoked_at)?)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "revoke_pat_by_id"))?;

        Ok(res.rows_affected() > 0)
    }

    async fn revoke_all_pats_for_user(
        &mut self,
        user_id: UserId,
        revoked_at: OffsetDateTime,
    ) -> Result<u64, CoreError> {
        let res = sqlx::query(
            r#"
            UPDATE personal_access_tokens
            SET revoked_at = ?2
            WHERE user_id = ?1
              AND revoked_at IS NULL
            "#,
        )
        .bind(user_id.to_string())
        .bind(to_db_ts(revoked_at)?)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "revoke_all_pats_for_user"))?;

        Ok(res.rows_affected())
    }
}
