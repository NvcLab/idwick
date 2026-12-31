use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::domain::DcrInitialAccessToken;
use idwick_core::ids::DcrInitialAccessTokenId;
use idwick_core::ports::DcrInitialAccessTokenRepo;
use idwick_core::secrets::ExposeSecret;
use time::OffsetDateTime;

use crate::sqlite::SqliteUnitOfWork;
use crate::sqlite::rows::{DcrInitialAccessTokenRow, map_sqlite_error, to_db_ts, to_db_ts_opt};

#[async_trait]
impl DcrInitialAccessTokenRepo for SqliteUnitOfWork {
    async fn create_dcr_token(&mut self, token: &DcrInitialAccessToken) -> Result<(), CoreError> {
        sqlx::query(
            r#"
            INSERT INTO dcr_initial_access_tokens (
                id, name, token_prefix, token_hash, created_by, max_uses, uses_count,
                expires_at, revoked_at, created_at, last_used_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            "#,
        )
        .bind(token.id.as_uuid().to_string())
        .bind(&token.name)
        .bind(&token.token_prefix)
        .bind(token.token_hash.expose_secret())
        .bind(token.created_by.map(|u| u.as_uuid().to_string()))
        .bind(token.max_uses.map(i64::from))
        .bind(i64::from(token.uses_count))
        .bind(to_db_ts_opt(token.expires_at)?)
        .bind(to_db_ts_opt(token.revoked_at)?)
        .bind(to_db_ts(token.created_at)?)
        .bind(to_db_ts_opt(token.last_used_at)?)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "create_dcr_token"))?;

        Ok(())
    }

    async fn find_dcr_token_by_id(
        &mut self,
        id: DcrInitialAccessTokenId,
    ) -> Result<Option<DcrInitialAccessToken>, CoreError> {
        let row = sqlx::query_as::<_, DcrInitialAccessTokenRow>(
            r#"
            SELECT id, name, token_prefix, token_hash, created_by, max_uses, uses_count,
                   expires_at, revoked_at, created_at, last_used_at
            FROM dcr_initial_access_tokens
            WHERE id = ?1
            "#,
        )
        .bind(id.as_uuid().to_string())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "find_dcr_token_by_id"))?;

        row.map(DcrInitialAccessToken::try_from).transpose()
    }

    async fn find_dcr_token_by_hash(
        &mut self,
        token_hash: &str,
    ) -> Result<Option<DcrInitialAccessToken>, CoreError> {
        let row = sqlx::query_as::<_, DcrInitialAccessTokenRow>(
            r#"
            SELECT id, name, token_prefix, token_hash, created_by, max_uses, uses_count,
                   expires_at, revoked_at, created_at, last_used_at
            FROM dcr_initial_access_tokens
            WHERE token_hash = ?1
            "#,
        )
        .bind(token_hash)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "find_dcr_token_by_hash"))?;

        row.map(DcrInitialAccessToken::try_from).transpose()
    }

    async fn list_dcr_tokens(&mut self) -> Result<Vec<DcrInitialAccessToken>, CoreError> {
        let rows = sqlx::query_as::<_, DcrInitialAccessTokenRow>(
            r#"
            SELECT id, name, token_prefix, token_hash, created_by, max_uses, uses_count,
                   expires_at, revoked_at, created_at, last_used_at
            FROM dcr_initial_access_tokens
            ORDER BY created_at DESC, id DESC
            "#,
        )
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "list_dcr_tokens"))?;

        rows.into_iter()
            .map(DcrInitialAccessToken::try_from)
            .collect()
    }

    async fn consume_dcr_token(
        &mut self,
        token_hash: &str,
        now: OffsetDateTime,
    ) -> Result<Option<DcrInitialAccessToken>, CoreError> {
        let now_us = to_db_ts(now)?;
        let row = sqlx::query_as::<_, DcrInitialAccessTokenRow>(
            r#"
            UPDATE dcr_initial_access_tokens
            SET uses_count = uses_count + 1,
                last_used_at = ?2
            WHERE token_hash = ?1
              AND revoked_at IS NULL
              AND (expires_at IS NULL OR expires_at > ?2)
              AND (max_uses IS NULL OR uses_count < max_uses)
            RETURNING id, name, token_prefix, token_hash, created_by, max_uses, uses_count,
                      expires_at, revoked_at, created_at, last_used_at
            "#,
        )
        .bind(token_hash)
        .bind(now_us)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "consume_dcr_token"))?;

        row.map(DcrInitialAccessToken::try_from).transpose()
    }

    async fn revoke_dcr_token(
        &mut self,
        id: DcrInitialAccessTokenId,
        revoked_at: OffsetDateTime,
    ) -> Result<bool, CoreError> {
        let res = sqlx::query(
            r#"
            UPDATE dcr_initial_access_tokens
            SET revoked_at = ?2
            WHERE id = ?1 AND revoked_at IS NULL
            "#,
        )
        .bind(id.as_uuid().to_string())
        .bind(to_db_ts(revoked_at)?)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "revoke_dcr_token"))?;

        Ok(res.rows_affected() > 0)
    }
}
