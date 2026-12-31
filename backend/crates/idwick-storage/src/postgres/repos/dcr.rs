use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::domain::DcrInitialAccessToken;
use idwick_core::ids::DcrInitialAccessTokenId;
use idwick_core::ports::DcrInitialAccessTokenRepo;
use idwick_core::secrets::ExposeSecret;
use time::OffsetDateTime;

use crate::postgres::PostgresUnitOfWork;
use crate::postgres::rows::{DcrInitialAccessTokenRow, map_sqlx_error};

#[async_trait]
impl DcrInitialAccessTokenRepo for PostgresUnitOfWork {
    async fn create_dcr_token(&mut self, token: &DcrInitialAccessToken) -> Result<(), CoreError> {
        sqlx::query(
            r#"
            INSERT INTO dcr_initial_access_tokens (
                id, name, token_prefix, token_hash, created_by, max_uses, uses_count,
                expires_at, revoked_at, created_at, last_used_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            "#,
        )
        .bind(token.id.as_uuid())
        .bind(&token.name)
        .bind(&token.token_prefix)
        .bind(token.token_hash.expose_secret())
        .bind(token.created_by.map(|u| u.as_uuid()))
        .bind(token.max_uses)
        .bind(token.uses_count)
        .bind(token.expires_at)
        .bind(token.revoked_at)
        .bind(token.created_at)
        .bind(token.last_used_at)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "create_dcr_token"))?;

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
            WHERE id = $1
            "#,
        )
        .bind(id.as_uuid())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_dcr_token_by_id"))?;

        Ok(row.map(DcrInitialAccessToken::from))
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
            WHERE token_hash = $1
            "#,
        )
        .bind(token_hash)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_dcr_token_by_hash"))?;

        Ok(row.map(DcrInitialAccessToken::from))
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
        .map_err(|err| map_sqlx_error(&err, "list_dcr_tokens"))?;

        Ok(rows.into_iter().map(DcrInitialAccessToken::from).collect())
    }

    async fn consume_dcr_token(
        &mut self,
        token_hash: &str,
        now: OffsetDateTime,
    ) -> Result<Option<DcrInitialAccessToken>, CoreError> {
        let row = sqlx::query_as::<_, DcrInitialAccessTokenRow>(
            r#"
            UPDATE dcr_initial_access_tokens
            SET uses_count = uses_count + 1,
                last_used_at = $2
            WHERE token_hash = $1
              AND revoked_at IS NULL
              AND (expires_at IS NULL OR expires_at > $2)
              AND (max_uses IS NULL OR uses_count < max_uses)
            RETURNING id, name, token_prefix, token_hash, created_by, max_uses, uses_count,
                      expires_at, revoked_at, created_at, last_used_at
            "#,
        )
        .bind(token_hash)
        .bind(now)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "consume_dcr_token"))?;

        Ok(row.map(DcrInitialAccessToken::from))
    }

    async fn revoke_dcr_token(
        &mut self,
        id: DcrInitialAccessTokenId,
        revoked_at: OffsetDateTime,
    ) -> Result<bool, CoreError> {
        let res = sqlx::query(
            r#"
            UPDATE dcr_initial_access_tokens
            SET revoked_at = $2
            WHERE id = $1 AND revoked_at IS NULL
            "#,
        )
        .bind(id.as_uuid())
        .bind(revoked_at)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "revoke_dcr_token"))?;

        Ok(res.rows_affected() > 0)
    }
}
