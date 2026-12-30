use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::domain::{OidcClientSession, Session};
use idwick_core::ids::{ClientSessionId, SessionId, UserId};
use idwick_core::ports::{OidcClientSessionRepo, SessionRepo};
use idwick_core::secrets::ExposeSecret;
use time::OffsetDateTime;

use crate::postgres::PostgresUnitOfWork;
use crate::postgres::rows::{OidcClientSessionRow, SessionRow, map_sqlx_error};

#[async_trait]
impl SessionRepo for PostgresUnitOfWork {
    async fn create_session(&mut self, session: &Session) -> Result<Session, CoreError> {
        let row = sqlx::query_as::<_, SessionRow>(
            r#"
            INSERT INTO sessions (
                id, user_id, session_hash, user_agent, ip_address, amr,
                auth_time, acr, step_up_at,
                impersonated_by, impersonation_reason, last_seen_at, expires_at, revoked_at, created_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
            RETURNING
                id, user_id, session_hash, user_agent, ip_address, amr,
                auth_time, acr, step_up_at,
                impersonated_by, impersonation_reason, last_seen_at, expires_at, revoked_at, created_at
            "#,
        )
        .bind(session.id.as_uuid())
        .bind(session.user_id.as_uuid())
        .bind(session.session_hash.expose_secret())
        .bind(&session.user_agent)
        .bind(&session.ip_address)
        .bind(&session.amr)
        .bind(session.auth_time)
        .bind(&session.acr)
        .bind(session.step_up_at)
        .bind(session.impersonated_by.as_ref().map(UserId::as_uuid))
        .bind(&session.impersonation_reason)
        .bind(session.last_seen_at)
        .bind(session.expires_at)
        .bind(session.revoked_at)
        .bind(session.created_at)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "create_session"))?;

        Ok(Session::from(row))
    }

    async fn find_session_by_id(&mut self, id: SessionId) -> Result<Option<Session>, CoreError> {
        let row = sqlx::query_as::<_, SessionRow>(
            r#"
            SELECT
                id, user_id, session_hash, user_agent, ip_address, amr,
                auth_time, acr, step_up_at,
                impersonated_by, impersonation_reason, last_seen_at, expires_at, revoked_at, created_at
            FROM sessions
            WHERE id = $1
            "#,
        )
        .bind(id.as_uuid())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_session_by_id"))?;

        Ok(row.map(Session::from))
    }

    async fn find_session_by_hash(
        &mut self,
        session_hash: &str,
    ) -> Result<Option<Session>, CoreError> {
        let row = sqlx::query_as::<_, SessionRow>(
            r#"
            SELECT
                id, user_id, session_hash, user_agent, ip_address, amr,
                auth_time, acr, step_up_at,
                impersonated_by, impersonation_reason, last_seen_at, expires_at, revoked_at, created_at
            FROM sessions
            WHERE session_hash = $1
            "#,
        )
        .bind(session_hash)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_session_by_hash"))?;

        Ok(row.map(Session::from))
    }

    async fn list_sessions_for_user(&mut self, user_id: UserId) -> Result<Vec<Session>, CoreError> {
        let rows = sqlx::query_as::<_, SessionRow>(
            r#"
            SELECT
                id, user_id, session_hash, user_agent, ip_address, amr,
                auth_time, acr, step_up_at,
                impersonated_by, impersonation_reason, last_seen_at, expires_at, revoked_at, created_at
            FROM sessions
            WHERE user_id = $1
            ORDER BY created_at DESC, id DESC
            LIMIT 500
            "#,
        )
        .bind(user_id.as_uuid())
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_sessions_for_user"))?;

        Ok(rows.into_iter().map(Session::from).collect())
    }

    async fn list_active_sessions_for_user(
        &mut self,
        user_id: UserId,
        now: OffsetDateTime,
    ) -> Result<Vec<Session>, CoreError> {
        let rows = sqlx::query_as::<_, SessionRow>(
            r#"
            SELECT
                id, user_id, session_hash, user_agent, ip_address, amr,
                auth_time, acr, step_up_at,
                impersonated_by, impersonation_reason, last_seen_at, expires_at, revoked_at, created_at
            FROM sessions
            WHERE user_id = $1
              AND revoked_at IS NULL
              AND expires_at > $2
            ORDER BY created_at DESC, id DESC
            LIMIT 500
            "#,
        )
        .bind(user_id.as_uuid())
        .bind(now)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_active_sessions_for_user"))?;

        Ok(rows.into_iter().map(Session::from).collect())
    }

    async fn list_active_impersonation_sessions_for_user(
        &mut self,
        user_id: UserId,
        now: OffsetDateTime,
    ) -> Result<Vec<Session>, CoreError> {
        let rows = sqlx::query_as::<_, SessionRow>(
            r#"
            SELECT
                id, user_id, session_hash, user_agent, ip_address, amr,
                auth_time, acr, step_up_at,
                impersonated_by, impersonation_reason, last_seen_at, expires_at, revoked_at, created_at
            FROM sessions
            WHERE user_id = $1
              AND impersonated_by IS NOT NULL
              AND revoked_at IS NULL
              AND expires_at > $2
            ORDER BY expires_at DESC, id DESC
            LIMIT 50
            "#,
        )
        .bind(user_id.as_uuid())
        .bind(now)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_active_impersonation_sessions_for_user"))?;

        Ok(rows.into_iter().map(Session::from).collect())
    }

    async fn touch_session_last_seen(
        &mut self,
        id: SessionId,
        last_seen_at: OffsetDateTime,
    ) -> Result<bool, CoreError> {
        let res = sqlx::query(
            "UPDATE sessions SET last_seen_at = $2 WHERE id = $1 AND revoked_at IS NULL AND expires_at > $2",
        )
        .bind(id.as_uuid())
        .bind(last_seen_at)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "touch_session_last_seen"))?;

        Ok(res.rows_affected() > 0)
    }

    async fn rotate_session_step_up(
        &mut self,
        session_id: SessionId,
        new_session_hash: &str,
        auth_time: OffsetDateTime,
        step_up_at: OffsetDateTime,
        acr: &str,
        amr: &[String],
    ) -> Result<Option<Session>, CoreError> {
        let row = sqlx::query_as::<_, SessionRow>(
            r#"
            UPDATE sessions
            SET
                session_hash = $2,
                auth_time = $3,
                step_up_at = $4,
                acr = $5,
                amr = $6,
                last_seen_at = $4
            WHERE id = $1
              AND revoked_at IS NULL
              AND expires_at > $4
            RETURNING
                id, user_id, session_hash, user_agent, ip_address, amr,
                auth_time, acr, step_up_at,
                impersonated_by, impersonation_reason, last_seen_at, expires_at, revoked_at, created_at
            "#,
        )
        .bind(session_id.as_uuid())
        .bind(new_session_hash)
        .bind(auth_time)
        .bind(step_up_at)
        .bind(acr)
        .bind(amr)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "rotate_session_step_up"))?;

        Ok(row.map(Session::from))
    }

    async fn revoke_session(
        &mut self,
        id: SessionId,
        revoked_at: OffsetDateTime,
    ) -> Result<bool, CoreError> {
        let res =
            sqlx::query("UPDATE sessions SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL")
                .bind(id.as_uuid())
                .bind(revoked_at)
                .execute(self.conn())
                .await
                .map_err(|err| map_sqlx_error(&err, "revoke_session"))?;

        Ok(res.rows_affected() > 0)
    }

    async fn revoke_other_user_sessions(
        &mut self,
        user_id: UserId,
        keep_session_id: SessionId,
        revoked_at: OffsetDateTime,
    ) -> Result<u64, CoreError> {
        let res = sqlx::query(
            "UPDATE sessions SET revoked_at = $3 WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL AND expires_at > $3",
        )
        .bind(user_id.as_uuid())
        .bind(keep_session_id.as_uuid())
        .bind(revoked_at)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "revoke_other_user_sessions"))?;

        Ok(res.rows_affected())
    }

    async fn revoke_all_user_sessions(
        &mut self,
        user_id: UserId,
        revoked_at: OffsetDateTime,
    ) -> Result<u64, CoreError> {
        let res = sqlx::query(
            "UPDATE sessions SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id.as_uuid())
        .bind(revoked_at)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "revoke_all_user_sessions"))?;

        Ok(res.rows_affected())
    }
}

#[async_trait]
impl OidcClientSessionRepo for PostgresUnitOfWork {
    async fn create_client_session(
        &mut self,
        session: &OidcClientSession,
    ) -> Result<OidcClientSession, CoreError> {
        let row = sqlx::query_as::<_, OidcClientSessionRow>(
            r#"
            INSERT INTO oidc_client_sessions (sid, session_id, user_id, client_id, created_at, revoked_at)
            VALUES ($1, $2, $3, $4, $5, $6)
            RETURNING sid, session_id, user_id, client_id, created_at, revoked_at
            "#,
        )
        .bind(session.sid.as_uuid())
        .bind(session.session_id.as_uuid())
        .bind(session.user_id.as_uuid())
        .bind(session.client_id.as_str())
        .bind(session.created_at)
        .bind(session.revoked_at)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "create_client_session"))?;

        OidcClientSession::try_from(row)
    }

    async fn find_client_session_by_sid(
        &mut self,
        sid: ClientSessionId,
    ) -> Result<Option<OidcClientSession>, CoreError> {
        let row = sqlx::query_as::<_, OidcClientSessionRow>(
            r#"
            SELECT sid, session_id, user_id, client_id, created_at, revoked_at
            FROM oidc_client_sessions
            WHERE sid = $1
            "#,
        )
        .bind(sid.as_uuid())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_client_session_by_sid"))?;

        row.map(OidcClientSession::try_from).transpose()
    }

    async fn list_active_client_sessions_for_sso_session(
        &mut self,
        session_id: SessionId,
    ) -> Result<Vec<OidcClientSession>, CoreError> {
        let rows = sqlx::query_as::<_, OidcClientSessionRow>(
            r#"
            SELECT sid, session_id, user_id, client_id, created_at, revoked_at
            FROM oidc_client_sessions
            WHERE session_id = $1 AND revoked_at IS NULL
            ORDER BY created_at ASC
            "#,
        )
        .bind(session_id.as_uuid())
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_active_client_sessions_for_sso_session"))?;

        rows.into_iter().map(OidcClientSession::try_from).collect()
    }

    async fn list_active_client_sessions_for_user(
        &mut self,
        user_id: UserId,
    ) -> Result<Vec<OidcClientSession>, CoreError> {
        let rows = sqlx::query_as::<_, OidcClientSessionRow>(
            r#"
            SELECT sid, session_id, user_id, client_id, created_at, revoked_at
            FROM oidc_client_sessions
            WHERE user_id = $1 AND revoked_at IS NULL
            ORDER BY created_at ASC
            "#,
        )
        .bind(user_id.as_uuid())
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_active_client_sessions_for_user"))?;

        rows.into_iter().map(OidcClientSession::try_from).collect()
    }

    async fn revoke_client_sessions_for_sso_session(
        &mut self,
        session_id: SessionId,
        revoked_at: OffsetDateTime,
    ) -> Result<Vec<OidcClientSession>, CoreError> {
        let rows = sqlx::query_as::<_, OidcClientSessionRow>(
            r#"
            UPDATE oidc_client_sessions
            SET revoked_at = $2
            WHERE session_id = $1 AND revoked_at IS NULL
            RETURNING sid, session_id, user_id, client_id, created_at, revoked_at
            "#,
        )
        .bind(session_id.as_uuid())
        .bind(revoked_at)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "revoke_client_sessions_for_sso_session"))?;

        rows.into_iter().map(OidcClientSession::try_from).collect()
    }

    async fn revoke_client_sessions_for_user(
        &mut self,
        user_id: UserId,
        revoked_at: OffsetDateTime,
    ) -> Result<Vec<OidcClientSession>, CoreError> {
        let rows = sqlx::query_as::<_, OidcClientSessionRow>(
            r#"
            UPDATE oidc_client_sessions
            SET revoked_at = $2
            WHERE user_id = $1 AND revoked_at IS NULL
            RETURNING sid, session_id, user_id, client_id, created_at, revoked_at
            "#,
        )
        .bind(user_id.as_uuid())
        .bind(revoked_at)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "revoke_client_sessions_for_user"))?;

        rows.into_iter().map(OidcClientSession::try_from).collect()
    }

    async fn revoke_other_client_sessions_for_user(
        &mut self,
        user_id: UserId,
        keep_session_id: SessionId,
        revoked_at: OffsetDateTime,
    ) -> Result<Vec<OidcClientSession>, CoreError> {
        let rows = sqlx::query_as::<_, OidcClientSessionRow>(
            r#"
            UPDATE oidc_client_sessions
            SET revoked_at = $3
            WHERE user_id = $1 AND session_id <> $2 AND revoked_at IS NULL
            RETURNING sid, session_id, user_id, client_id, created_at, revoked_at
            "#,
        )
        .bind(user_id.as_uuid())
        .bind(keep_session_id.as_uuid())
        .bind(revoked_at)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "revoke_other_client_sessions_for_user"))?;

        rows.into_iter().map(OidcClientSession::try_from).collect()
    }
}
