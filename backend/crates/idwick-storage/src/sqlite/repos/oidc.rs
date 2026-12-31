use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::domain::{
    ClientRoleAssignment, OAuthClient, RefreshToken, validate_client_role,
    validate_custom_claims_config, validate_default_acr_values, validate_default_max_age_secs,
};
use idwick_core::ids::{ClientId, RefreshTokenId, TokenFamilyId, UserId};
use idwick_core::ports::{OAuthClientRepo, RefreshTokenRepo, UserClientRoleRepo};
use idwick_core::secrets::ExposeSecret;
use time::OffsetDateTime;

use crate::sqlite::SqliteUnitOfWork;
use crate::sqlite::rows::{
    OAuthClientRow, RefreshTokenRow, UserClientRoleRow, encode_json, map_sqlite_error, to_db_ts,
    to_db_ts_opt,
};

pub(crate) const UPSERT_OAUTH_CLIENT_SQL: &str = r#"
INSERT INTO oauth_clients (
    client_id, name, client_secret_hash, redirect_uris, post_logout_redirect_uris, allowed_scopes,
    allowed_grants, signing_algorithm, is_public, backchannel_logout_uri,
    backchannel_logout_session_required, custom_claims_config,
    default_max_age_secs, default_acr_values, require_pushed_authorization_requests,
    allow_pat_introspection, allowed_resources, dynamically_registered, dcr_expires_at,
    created_at, updated_at
)
VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)
ON CONFLICT (client_id) DO UPDATE SET
    name = EXCLUDED.name,
    client_secret_hash = EXCLUDED.client_secret_hash,
    redirect_uris = EXCLUDED.redirect_uris,
    post_logout_redirect_uris = EXCLUDED.post_logout_redirect_uris,
    allowed_scopes = EXCLUDED.allowed_scopes,
    allowed_grants = EXCLUDED.allowed_grants,
    signing_algorithm = EXCLUDED.signing_algorithm,
    is_public = EXCLUDED.is_public,
    backchannel_logout_uri = EXCLUDED.backchannel_logout_uri,
    backchannel_logout_session_required = EXCLUDED.backchannel_logout_session_required,
    custom_claims_config = EXCLUDED.custom_claims_config,
    default_max_age_secs = EXCLUDED.default_max_age_secs,
    default_acr_values = EXCLUDED.default_acr_values,
    require_pushed_authorization_requests = EXCLUDED.require_pushed_authorization_requests,
    allow_pat_introspection = EXCLUDED.allow_pat_introspection,
    allowed_resources = EXCLUDED.allowed_resources,
    dynamically_registered = EXCLUDED.dynamically_registered,
    dcr_expires_at = EXCLUDED.dcr_expires_at,
    updated_at = EXCLUDED.updated_at
RETURNING
    client_id, name, client_secret_hash, redirect_uris, post_logout_redirect_uris, allowed_scopes,
    allowed_grants, signing_algorithm, is_public, backchannel_logout_uri,
    backchannel_logout_session_required, custom_claims_config,
    default_max_age_secs, default_acr_values, require_pushed_authorization_requests,
    allow_pat_introspection, allowed_resources, dynamically_registered, dcr_expires_at,
    created_at, updated_at
"#;

fn default_max_age_to_i64(secs: Option<u64>) -> Result<Option<i64>, CoreError> {
    validate_default_max_age_secs(secs)?;
    secs.map(|v| {
        i32::try_from(v).map(i64::from).map_err(|_| {
            CoreError::InvalidInput("default_max_age_secs exceeds allowed integer range".into())
        })
    })
    .transpose()
}

#[async_trait]
impl OAuthClientRepo for SqliteUnitOfWork {
    async fn create_oauth_client(
        &mut self,
        client: &OAuthClient,
    ) -> Result<OAuthClient, CoreError> {
        if let Some(cfg) = &client.custom_claims_config {
            validate_custom_claims_config(cfg)?;
        }
        let default_max_age = default_max_age_to_i64(client.default_max_age_secs)?;
        validate_default_acr_values(&client.default_acr_values)?;
        let secret_hash = client
            .client_secret_hash
            .as_ref()
            .map(ExposeSecret::expose_secret);

        let row = sqlx::query_as::<_, OAuthClientRow>(
            r#"
            INSERT INTO oauth_clients (
                client_id, name, client_secret_hash, redirect_uris, post_logout_redirect_uris,
                allowed_scopes, allowed_grants, signing_algorithm, is_public,
                backchannel_logout_uri, backchannel_logout_session_required, custom_claims_config,
                default_max_age_secs, default_acr_values, require_pushed_authorization_requests,
                allow_pat_introspection, allowed_resources, dynamically_registered, dcr_expires_at,
                created_at, updated_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)
            RETURNING
                client_id, name, client_secret_hash, redirect_uris, post_logout_redirect_uris,
                allowed_scopes, allowed_grants, signing_algorithm, is_public,
                backchannel_logout_uri, backchannel_logout_session_required, custom_claims_config,
                default_max_age_secs, default_acr_values, require_pushed_authorization_requests,
                allow_pat_introspection, allowed_resources, dynamically_registered, dcr_expires_at,
                created_at, updated_at
            "#,
        )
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
        .bind(default_max_age)
        .bind(encode_json(&client.default_acr_values)?)
        .bind(client.require_pushed_authorization_requests)
        .bind(client.allow_pat_introspection)
        .bind(encode_json(&client.allowed_resources)?)
        .bind(client.dynamically_registered)
        .bind(to_db_ts_opt(client.dcr_expires_at)?)
        .bind(to_db_ts(client.created_at)?)
        .bind(to_db_ts(client.updated_at)?)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "create_oauth_client"))?;

        OAuthClient::try_from(row)
    }

    async fn upsert_oauth_client(
        &mut self,
        client: &OAuthClient,
    ) -> Result<OAuthClient, CoreError> {
        if let Some(cfg) = &client.custom_claims_config {
            validate_custom_claims_config(cfg)?;
        }
        let default_max_age = default_max_age_to_i64(client.default_max_age_secs)?;
        validate_default_acr_values(&client.default_acr_values)?;
        let secret_hash = client
            .client_secret_hash
            .as_ref()
            .map(ExposeSecret::expose_secret);

        let row = sqlx::query_as::<_, OAuthClientRow>(UPSERT_OAUTH_CLIENT_SQL)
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
            .bind(default_max_age)
            .bind(encode_json(&client.default_acr_values)?)
            .bind(client.require_pushed_authorization_requests)
            .bind(client.allow_pat_introspection)
            .bind(encode_json(&client.allowed_resources)?)
            .bind(client.dynamically_registered)
            .bind(to_db_ts_opt(client.dcr_expires_at)?)
            .bind(to_db_ts(client.created_at)?)
            .bind(to_db_ts(client.updated_at)?)
            .fetch_one(self.conn())
            .await
            .map_err(|err| map_sqlite_error(&err, "upsert_oauth_client"))?;

        OAuthClient::try_from(row)
    }

    async fn update_oauth_client(
        &mut self,
        client: &OAuthClient,
    ) -> Result<OAuthClient, CoreError> {
        if let Some(cfg) = &client.custom_claims_config {
            validate_custom_claims_config(cfg)?;
        }
        let default_max_age = default_max_age_to_i64(client.default_max_age_secs)?;
        validate_default_acr_values(&client.default_acr_values)?;
        let secret_hash = client
            .client_secret_hash
            .as_ref()
            .map(ExposeSecret::expose_secret);

        let row = sqlx::query_as::<_, OAuthClientRow>(
            r#"
            UPDATE oauth_clients
            SET
                name = ?2,
                client_secret_hash = ?3,
                redirect_uris = ?4,
                post_logout_redirect_uris = ?5,
                allowed_scopes = ?6,
                allowed_grants = ?7,
                signing_algorithm = ?8,
                is_public = ?9,
                backchannel_logout_uri = ?10,
                backchannel_logout_session_required = ?11,
                custom_claims_config = ?12,
                default_max_age_secs = ?13,
                default_acr_values = ?14,
                require_pushed_authorization_requests = ?15,
                allow_pat_introspection = ?16,
                allowed_resources = ?17,
                dynamically_registered = ?18,
                dcr_expires_at = ?19,
                updated_at = ?20
            WHERE client_id = ?1
            RETURNING
                client_id, name, client_secret_hash, redirect_uris, post_logout_redirect_uris,
                allowed_scopes, allowed_grants, signing_algorithm, is_public,
                backchannel_logout_uri, backchannel_logout_session_required, custom_claims_config,
                default_max_age_secs, default_acr_values, require_pushed_authorization_requests,
                allow_pat_introspection, allowed_resources, dynamically_registered, dcr_expires_at,
                created_at, updated_at
            "#,
        )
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
        .bind(default_max_age)
        .bind(encode_json(&client.default_acr_values)?)
        .bind(client.require_pushed_authorization_requests)
        .bind(client.allow_pat_introspection)
        .bind(encode_json(&client.allowed_resources)?)
        .bind(client.dynamically_registered)
        .bind(to_db_ts_opt(client.dcr_expires_at)?)
        .bind(to_db_ts(client.updated_at)?)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "update_oauth_client"))?
        .ok_or_else(|| CoreError::NotFound(format!("oauth client {}", client.client_id)))?;

        OAuthClient::try_from(row)
    }

    async fn find_oauth_client(
        &mut self,
        client_id: &ClientId,
    ) -> Result<Option<OAuthClient>, CoreError> {
        let row = sqlx::query_as::<_, OAuthClientRow>(
            r#"
            SELECT
                client_id, name, client_secret_hash, redirect_uris, post_logout_redirect_uris,
                allowed_scopes, allowed_grants, signing_algorithm, is_public,
                backchannel_logout_uri, backchannel_logout_session_required, custom_claims_config,
                default_max_age_secs, default_acr_values, require_pushed_authorization_requests,
                allow_pat_introspection, allowed_resources, dynamically_registered, dcr_expires_at,
                created_at, updated_at
            FROM oauth_clients
            WHERE client_id = ?1
            "#,
        )
        .bind(client_id.as_str())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "find_oauth_client"))?;

        row.map(OAuthClient::try_from).transpose()
    }

    async fn find_oauth_client_for_update(
        &mut self,
        client_id: &ClientId,
    ) -> Result<Option<OAuthClient>, CoreError> {
        self.find_oauth_client(client_id).await
    }

    async fn list_oauth_clients(&mut self) -> Result<Vec<OAuthClient>, CoreError> {
        let rows = sqlx::query_as::<_, OAuthClientRow>(
            r#"
            SELECT
                client_id, name, client_secret_hash, redirect_uris, post_logout_redirect_uris,
                allowed_scopes, allowed_grants, signing_algorithm, is_public,
                backchannel_logout_uri, backchannel_logout_session_required, custom_claims_config,
                default_max_age_secs, default_acr_values, require_pushed_authorization_requests,
                allow_pat_introspection, allowed_resources, dynamically_registered, dcr_expires_at,
                created_at, updated_at
            FROM oauth_clients
            ORDER BY client_id ASC
            "#,
        )
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "list_oauth_clients"))?;

        rows.into_iter().map(OAuthClient::try_from).collect()
    }

    async fn count_oauth_clients(&mut self) -> Result<u64, CoreError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM oauth_clients")
            .fetch_one(self.conn())
            .await
            .map_err(|err| map_sqlite_error(&err, "count_oauth_clients"))?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    async fn count_active_dcr_clients(&mut self, now: OffsetDateTime) -> Result<u64, CoreError> {
        let count: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*) FROM oauth_clients
            WHERE dynamically_registered = 1
              AND (dcr_expires_at IS NULL OR dcr_expires_at > ?1)
            "#,
        )
        .bind(to_db_ts(now)?)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "count_active_dcr_clients"))?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    async fn touch_dcr_client_expiry(
        &mut self,
        client_id: &ClientId,
        new_expires_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<(), CoreError> {
        sqlx::query(
            r#"
            UPDATE oauth_clients
            SET dcr_expires_at = ?2, updated_at = ?3
            WHERE client_id = ?1 AND dynamically_registered = 1
            "#,
        )
        .bind(client_id.as_str())
        .bind(to_db_ts(new_expires_at)?)
        .bind(to_db_ts(now)?)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "touch_dcr_client_expiry"))?;
        Ok(())
    }

    async fn delete_oauth_client(&mut self, client_id: &ClientId) -> Result<bool, CoreError> {
        let res = sqlx::query("DELETE FROM oauth_clients WHERE client_id = ?1")
            .bind(client_id.as_str())
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlite_error(&err, "delete_oauth_client"))?;

        Ok(res.rows_affected() > 0)
    }
}

#[async_trait]
impl RefreshTokenRepo for SqliteUnitOfWork {
    async fn create_refresh_token(
        &mut self,
        token: &RefreshToken,
    ) -> Result<RefreshToken, CoreError> {
        let row = sqlx::query_as::<_, RefreshTokenRow>(
            r#"
            INSERT INTO refresh_tokens (
                id, family_id, user_id, client_id, token_hash, scopes, resource,
                expires_at, used_at, revoked_at, created_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            RETURNING
                id, family_id, user_id, client_id, token_hash, scopes, resource,
                expires_at, used_at, revoked_at, created_at
            "#,
        )
        .bind(token.id.as_uuid().to_string())
        .bind(token.family_id.as_uuid().to_string())
        .bind(token.user_id.as_uuid().to_string())
        .bind(token.client_id.as_str())
        .bind(token.token_hash.expose_secret())
        .bind(encode_json(&token.scopes)?)
        .bind(&token.resource)
        .bind(to_db_ts(token.expires_at)?)
        .bind(to_db_ts_opt(token.used_at)?)
        .bind(to_db_ts_opt(token.revoked_at)?)
        .bind(to_db_ts(token.created_at)?)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "create_refresh_token"))?;

        RefreshToken::try_from(row)
    }

    async fn find_refresh_token_by_hash(
        &mut self,
        token_hash: &str,
    ) -> Result<Option<RefreshToken>, CoreError> {
        let row = sqlx::query_as::<_, RefreshTokenRow>(
            r#"
            SELECT
                id, family_id, user_id, client_id, token_hash, scopes, resource,
                expires_at, used_at, revoked_at, created_at
            FROM refresh_tokens
            WHERE token_hash = ?1
            "#,
        )
        .bind(token_hash)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "find_refresh_token_by_hash"))?;

        row.map(RefreshToken::try_from).transpose()
    }

    async fn consume_refresh_token(
        &mut self,
        id: RefreshTokenId,
        used_at: OffsetDateTime,
    ) -> Result<Option<RefreshToken>, CoreError> {
        let used_us = to_db_ts(used_at)?;
        let row = sqlx::query_as::<_, RefreshTokenRow>(
            r#"
            UPDATE refresh_tokens
            SET used_at = ?2
            WHERE id = ?1
              AND used_at IS NULL
              AND revoked_at IS NULL
              AND expires_at > ?2
            RETURNING
                id, family_id, user_id, client_id, token_hash, scopes, resource,
                expires_at, used_at, revoked_at, created_at
            "#,
        )
        .bind(id.as_uuid().to_string())
        .bind(used_us)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "consume_refresh_token"))?;

        row.map(RefreshToken::try_from).transpose()
    }

    async fn revoke_refresh_token_family(
        &mut self,
        family_id: TokenFamilyId,
        revoked_at: OffsetDateTime,
    ) -> Result<u64, CoreError> {
        let res = sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = ?2 WHERE family_id = ?1 AND revoked_at IS NULL",
        )
        .bind(family_id.as_uuid().to_string())
        .bind(to_db_ts(revoked_at)?)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "revoke_refresh_token_family"))?;

        Ok(res.rows_affected())
    }

    async fn revoke_all_user_refresh_tokens(
        &mut self,
        user_id: UserId,
        revoked_at: OffsetDateTime,
    ) -> Result<u64, CoreError> {
        let res = sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = ?2 WHERE user_id = ?1 AND revoked_at IS NULL",
        )
        .bind(user_id.as_uuid().to_string())
        .bind(to_db_ts(revoked_at)?)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "revoke_all_user_refresh_tokens"))?;

        Ok(res.rows_affected())
    }
}

#[async_trait]
impl UserClientRoleRepo for SqliteUnitOfWork {
    async fn grant_user_client_role(
        &mut self,
        assignment: &ClientRoleAssignment,
    ) -> Result<ClientRoleAssignment, CoreError> {
        let validated_role = validate_client_role(&assignment.role)?;
        let row = sqlx::query_as::<_, UserClientRoleRow>(
            r#"
            INSERT INTO user_client_roles (user_id, client_id, role, granted_by, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5)
            RETURNING user_id, client_id, role, granted_by, created_at
            "#,
        )
        .bind(assignment.user_id.as_uuid().to_string())
        .bind(assignment.client_id.as_str())
        .bind(validated_role)
        .bind(assignment.granted_by.map(|id| id.as_uuid().to_string()))
        .bind(to_db_ts(assignment.created_at)?)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "grant_user_client_role"))?;

        ClientRoleAssignment::try_from(row)
    }

    async fn revoke_user_client_role(
        &mut self,
        user_id: UserId,
        client_id: &ClientId,
        role: &str,
    ) -> Result<bool, CoreError> {
        let res = sqlx::query(
            "DELETE FROM user_client_roles WHERE user_id = ?1 AND client_id = ?2 AND role = ?3",
        )
        .bind(user_id.as_uuid().to_string())
        .bind(client_id.as_str())
        .bind(role)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "revoke_user_client_role"))?;

        Ok(res.rows_affected() > 0)
    }

    async fn list_user_client_roles(
        &mut self,
        user_id: UserId,
        client_id: Option<&ClientId>,
    ) -> Result<Vec<ClientRoleAssignment>, CoreError> {
        let rows = match client_id {
            Some(cid) => sqlx::query_as::<_, UserClientRoleRow>(
                r#"
                SELECT user_id, client_id, role, granted_by, created_at
                FROM user_client_roles
                WHERE user_id = ?1 AND client_id = ?2
                ORDER BY client_id ASC, role ASC
                "#,
            )
            .bind(user_id.as_uuid().to_string())
            .bind(cid.as_str())
            .fetch_all(self.conn())
            .await
            .map_err(|err| map_sqlite_error(&err, "list_user_client_roles"))?,
            None => sqlx::query_as::<_, UserClientRoleRow>(
                r#"
                SELECT user_id, client_id, role, granted_by, created_at
                FROM user_client_roles
                WHERE user_id = ?1
                ORDER BY client_id ASC, role ASC
                "#,
            )
            .bind(user_id.as_uuid().to_string())
            .fetch_all(self.conn())
            .await
            .map_err(|err| map_sqlite_error(&err, "list_user_client_roles"))?,
        };

        rows.into_iter()
            .map(ClientRoleAssignment::try_from)
            .collect()
    }

    async fn list_client_role_assignments(
        &mut self,
        client_id: &ClientId,
    ) -> Result<Vec<ClientRoleAssignment>, CoreError> {
        let rows = sqlx::query_as::<_, UserClientRoleRow>(
            r#"
            SELECT user_id, client_id, role, granted_by, created_at
            FROM user_client_roles
            WHERE client_id = ?1
            ORDER BY role ASC, created_at DESC, user_id ASC
            "#,
        )
        .bind(client_id.as_str())
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "list_client_role_assignments"))?;

        rows.into_iter()
            .map(ClientRoleAssignment::try_from)
            .collect()
    }
}
