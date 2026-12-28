use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::domain::{
    AuditLogEntry, ClientRoleAssignment, MAX_OUTBOX_ERROR_LEN, OAuthClient, OidcClientSession,
    OutboxEvent, OutboxStatus, OutboxStatusCounts, RefreshToken, Session, SigningKey,
    SigningKeyStatus, StoredEmailSmtpConfig, TelegramBot, User, UserCredential, UserIdentity,
    UserMfaBackupCode, UserMfaSettings, WebhookEndpoint, validate_client_role,
    validate_custom_claims_config, validate_user_preferences,
};
use idwick_core::ids::{
    ClientId, CredentialId, IdentityId, KeyId, OutboxEventId, RefreshTokenId, SessionId,
    TelegramBotId, TokenFamilyId, UserId, WebhookEndpointId,
};
use idwick_core::ports::{
    AuditLogFilter, AuditLogRepo, CredentialRepo, EmailSmtpConfigRepo, IdentityRepo, MfaRepo,
    OAuthClientRepo, OidcClientSessionRepo, OutboxListFilter, OutboxRepo, Paginated,
    RefreshTokenRepo, SessionRepo, SigningKeyRepo, TelegramBotRepo, UserClientRoleRepo,
    UserListFilter, UserRepo, WebhookEndpointRepo,
};
use idwick_core::secrets::ExposeSecret;
use sqlx::types::Json;
use time::OffsetDateTime;

use crate::postgres::rows::{
    AuditLogRow, EmailSmtpConfigRow, OAuthClientRow, OidcClientSessionRow, OutboxEventRow,
    RefreshTokenRow, SessionRow, SigningKeyRow, TelegramBotRow, UserClientRoleRow,
    UserCredentialRow, UserIdentityRow, UserMfaSettingsRow, UserRow, WebhookEndpointRow,
    map_sqlx_error,
};
use crate::postgres::{ADMIN_ROLE_ADVISORY_LOCK_KEY, PostgresUnitOfWork};

pub(crate) const UPSERT_OAUTH_CLIENT_SQL: &str = r#"
INSERT INTO oauth_clients (
    client_id, name, client_secret_hash, redirect_uris, post_logout_redirect_uris, allowed_scopes,
    allowed_grants, signing_algorithm, is_public, backchannel_logout_uri,
    backchannel_logout_session_required, custom_claims_config, created_at, updated_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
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
    updated_at = EXCLUDED.updated_at
RETURNING
    client_id, name, client_secret_hash, redirect_uris, post_logout_redirect_uris, allowed_scopes,
    allowed_grants, signing_algorithm, is_public, backchannel_logout_uri,
    backchannel_logout_session_required, custom_claims_config, created_at, updated_at
"#;

fn escape_like_pattern(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('%');
    for ch in input.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    out.push('%');
    out
}

fn validate_username(username: Option<&str>) -> Result<(), CoreError> {
    if let Some(name) = username
        && name.trim().is_empty()
    {
        return Err(CoreError::InvalidInput(
            "username must not be blank when provided".into(),
        ));
    }
    Ok(())
}

#[async_trait]
impl UserRepo for PostgresUnitOfWork {
    async fn create_user(&mut self, user: &User) -> Result<User, CoreError> {
        validate_username(user.username.as_deref())?;
        validate_user_preferences(&user.preferences)?;

        let row = sqlx::query_as::<_, UserRow>(
            r#"
            INSERT INTO users (
                id, username, display_name, avatar_url, email, email_verified_at,
                role, locale, zoneinfo, preferences, created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
            RETURNING
                id, username, display_name, avatar_url, email, email_verified_at,
                role, locale, zoneinfo, preferences, created_at, updated_at
            "#,
        )
        .bind(user.id.as_uuid())
        .bind(&user.username)
        .bind(&user.display_name)
        .bind(&user.avatar_url)
        .bind(&user.email)
        .bind(user.email_verified_at)
        .bind(user.role.as_str())
        .bind(&user.locale)
        .bind(&user.zoneinfo)
        .bind(Json(&user.preferences))
        .bind(user.created_at)
        .bind(user.updated_at)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "create_user"))?;

        User::try_from(row)
    }

    async fn find_user_by_id(&mut self, id: UserId) -> Result<Option<User>, CoreError> {
        let row = sqlx::query_as::<_, UserRow>(
            r#"
            SELECT
                id, username, display_name, avatar_url, email, email_verified_at,
                role, locale, zoneinfo, preferences, created_at, updated_at
            FROM users
            WHERE id = $1
            "#,
        )
        .bind(id.as_uuid())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_user_by_id"))?;

        row.map(User::try_from).transpose()
    }

    async fn find_user_by_id_for_update(&mut self, id: UserId) -> Result<Option<User>, CoreError> {
        let row = sqlx::query_as::<_, UserRow>(
            r#"
            SELECT
                id, username, display_name, avatar_url, email, email_verified_at,
                role, locale, zoneinfo, preferences, created_at, updated_at
            FROM users
            WHERE id = $1
            FOR UPDATE
            "#,
        )
        .bind(id.as_uuid())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_user_by_id_for_update"))?;

        row.map(User::try_from).transpose()
    }

    async fn find_users_by_ids(&mut self, ids: &[UserId]) -> Result<Vec<User>, CoreError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let raw_ids: Vec<uuid::Uuid> = ids.iter().map(|id| id.as_uuid()).collect();
        let rows = sqlx::query_as::<_, UserRow>(
            r#"
            SELECT
                id, username, display_name, avatar_url, email, email_verified_at,
                role, locale, zoneinfo, preferences, created_at, updated_at
            FROM users
            WHERE id = ANY($1)
            ORDER BY created_at DESC, id DESC
            "#,
        )
        .bind(&raw_ids)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_users_by_ids"))?;

        rows.into_iter().map(User::try_from).collect()
    }

    async fn find_user_by_username(&mut self, username: &str) -> Result<Option<User>, CoreError> {
        let row = sqlx::query_as::<_, UserRow>(
            r#"
            SELECT
                id, username, display_name, avatar_url, email, email_verified_at,
                role, locale, zoneinfo, preferences, created_at, updated_at
            FROM users
            WHERE LOWER(username) = LOWER($1)
            "#,
        )
        .bind(username)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_user_by_username"))?;

        row.map(User::try_from).transpose()
    }

    async fn find_users_by_email(&mut self, email: &str) -> Result<Vec<User>, CoreError> {
        let rows = sqlx::query_as::<_, UserRow>(
            r#"
            SELECT
                id, username, display_name, avatar_url, email, email_verified_at,
                role, locale, zoneinfo, preferences, created_at, updated_at
            FROM users
            WHERE LOWER(email) = LOWER($1)
            ORDER BY created_at ASC, id ASC
            "#,
        )
        .bind(email)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_users_by_email"))?;

        rows.into_iter().map(User::try_from).collect()
    }

    async fn list_users(&mut self, filter: &UserListFilter) -> Result<Paginated<User>, CoreError> {
        let search_pattern = filter
            .query
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(escape_like_pattern);
        let role_str = filter.role.map(|r| r.as_str());
        let limit = i64::from(filter.limit.min(500));
        let offset = i64::try_from(filter.offset)
            .map_err(|_| CoreError::InvalidInput("offset out of range".into()))?;

        let total: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM users
            WHERE ($1::text IS NULL OR role = $1)
              AND (
                    $2::text IS NULL
                    OR username ILIKE $2 ESCAPE '\'
                    OR email ILIKE $2 ESCAPE '\'
                    OR display_name ILIKE $2 ESCAPE '\'
                  )
            "#,
        )
        .bind(role_str)
        .bind(&search_pattern)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_users_count"))?;

        let rows = sqlx::query_as::<_, UserRow>(
            r#"
            SELECT
                id, username, display_name, avatar_url, email, email_verified_at,
                role, locale, zoneinfo, preferences, created_at, updated_at
            FROM users
            WHERE ($1::text IS NULL OR role = $1)
              AND (
                    $2::text IS NULL
                    OR username ILIKE $2 ESCAPE '\'
                    OR email ILIKE $2 ESCAPE '\'
                    OR display_name ILIKE $2 ESCAPE '\'
                  )
            ORDER BY created_at DESC, id DESC
            LIMIT $3 OFFSET $4
            "#,
        )
        .bind(role_str)
        .bind(&search_pattern)
        .bind(limit)
        .bind(offset)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_users"))?;

        let items = rows
            .into_iter()
            .map(User::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Paginated {
            items,
            total: u64::try_from(total).unwrap_or(0),
        })
    }

    async fn count_admins(&mut self) -> Result<u64, CoreError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE role = 'admin'")
            .fetch_one(self.conn())
            .await
            .map_err(|err| map_sqlx_error(&err, "count_admins"))?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    async fn lock_admin_role_changes(&mut self) -> Result<(), CoreError> {
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(ADMIN_ROLE_ADVISORY_LOCK_KEY)
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlx_error(&err, "lock_admin_role_changes"))?;
        Ok(())
    }

    async fn update_user(&mut self, user: &User) -> Result<User, CoreError> {
        validate_username(user.username.as_deref())?;
        validate_user_preferences(&user.preferences)?;

        let row = sqlx::query_as::<_, UserRow>(
            r#"
            UPDATE users
            SET
                username = $2,
                display_name = $3,
                avatar_url = $4,
                email = $5,
                email_verified_at = $6,
                role = $7,
                locale = $8,
                zoneinfo = $9,
                preferences = $10,
                updated_at = $11
            WHERE id = $1
            RETURNING
                id, username, display_name, avatar_url, email, email_verified_at,
                role, locale, zoneinfo, preferences, created_at, updated_at
            "#,
        )
        .bind(user.id.as_uuid())
        .bind(&user.username)
        .bind(&user.display_name)
        .bind(&user.avatar_url)
        .bind(&user.email)
        .bind(user.email_verified_at)
        .bind(user.role.as_str())
        .bind(&user.locale)
        .bind(&user.zoneinfo)
        .bind(Json(&user.preferences))
        .bind(user.updated_at)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "update_user"))?
        .ok_or_else(|| CoreError::NotFound(format!("user {}", user.id)))?;

        User::try_from(row)
    }

    async fn delete_user(&mut self, id: UserId) -> Result<bool, CoreError> {
        let res = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(id.as_uuid())
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlx_error(&err, "delete_user"))?;

        Ok(res.rows_affected() > 0)
    }
}

#[async_trait]
impl IdentityRepo for PostgresUnitOfWork {
    async fn create_identity(
        &mut self,
        identity: &UserIdentity,
    ) -> Result<UserIdentity, CoreError> {
        let row = sqlx::query_as::<_, UserIdentityRow>(
            r#"
            INSERT INTO user_identities (id, user_id, provider, provider_user_id, metadata, linked_at)
            VALUES ($1, $2, $3, $4, $5, $6)
            RETURNING id, user_id, provider, provider_user_id, metadata, linked_at
            "#,
        )
        .bind(identity.id.as_uuid())
        .bind(identity.user_id.as_uuid())
        .bind(&identity.provider)
        .bind(&identity.provider_user_id)
        .bind(Json(&identity.metadata))
        .bind(identity.linked_at)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "create_identity"))?;

        Ok(UserIdentity::from(row))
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
            WHERE provider = $1 AND provider_user_id = $2
            "#,
        )
        .bind(provider)
        .bind(provider_user_id)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_identity_by_provider"))?;

        Ok(row.map(UserIdentity::from))
    }

    async fn list_identities_for_user(
        &mut self,
        user_id: UserId,
    ) -> Result<Vec<UserIdentity>, CoreError> {
        let rows = sqlx::query_as::<_, UserIdentityRow>(
            r#"
            SELECT id, user_id, provider, provider_user_id, metadata, linked_at
            FROM user_identities
            WHERE user_id = $1
            ORDER BY linked_at ASC, id ASC
            "#,
        )
        .bind(user_id.as_uuid())
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_identities_for_user"))?;

        Ok(rows.into_iter().map(UserIdentity::from).collect())
    }

    async fn delete_identity(&mut self, id: IdentityId) -> Result<bool, CoreError> {
        let res = sqlx::query("DELETE FROM user_identities WHERE id = $1")
            .bind(id.as_uuid())
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlx_error(&err, "delete_identity"))?;

        Ok(res.rows_affected() > 0)
    }
}

#[async_trait]
impl CredentialRepo for PostgresUnitOfWork {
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
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            RETURNING
                id, user_id, kind, external_id, label, transports,
                backup_eligible, backup_state, secret_data, created_at, last_used_at
            "#,
        )
        .bind(credential.id.as_uuid())
        .bind(credential.user_id.as_uuid())
        .bind(&credential.kind)
        .bind(&credential.external_id)
        .bind(&credential.label)
        .bind(&credential.transports)
        .bind(credential.backup_eligible)
        .bind(credential.backup_state)
        .bind(credential.secret_data.expose_secret())
        .bind(credential.created_at)
        .bind(credential.last_used_at)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "create_credential"))?;

        Ok(UserCredential::from(row))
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
            WHERE kind = $1 AND external_id = $2
            "#,
        )
        .bind(kind)
        .bind(external_id)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_credential_by_external_id"))?;

        Ok(row.map(UserCredential::from))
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
            WHERE id = $1
            FOR UPDATE
            "#,
        )
        .bind(id.as_uuid())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_credential_by_id_for_update"))?;

        Ok(row.map(UserCredential::from))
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
            WHERE user_id = $1
            ORDER BY created_at ASC, id ASC
            "#,
        )
        .bind(user_id.as_uuid())
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_credentials_for_user"))?;

        Ok(rows.into_iter().map(UserCredential::from).collect())
    }

    async fn touch_credential_last_used(
        &mut self,
        id: CredentialId,
        used_at: OffsetDateTime,
    ) -> Result<bool, CoreError> {
        let res = sqlx::query("UPDATE user_credentials SET last_used_at = $2 WHERE id = $1")
            .bind(id.as_uuid())
            .bind(used_at)
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlx_error(&err, "touch_credential_last_used"))?;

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
            SET secret_data = $2,
                backup_eligible = $3,
                backup_state = $4,
                last_used_at = $5
            WHERE id = $1
            "#,
        )
        .bind(id.as_uuid())
        .bind(secret_data)
        .bind(backup_eligible)
        .bind(backup_state)
        .bind(used_at)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "update_credential_secret_and_last_used"))?;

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
            SET label = $2
            WHERE id = $1
            RETURNING
                id, user_id, kind, external_id, label, transports,
                backup_eligible, backup_state, secret_data, created_at, last_used_at
            "#,
        )
        .bind(id.as_uuid())
        .bind(label)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "update_credential_label"))?;

        Ok(row.map(UserCredential::from))
    }

    async fn delete_credential(&mut self, id: CredentialId) -> Result<bool, CoreError> {
        let res = sqlx::query("DELETE FROM user_credentials WHERE id = $1")
            .bind(id.as_uuid())
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlx_error(&err, "delete_credential"))?;

        Ok(res.rows_affected() > 0)
    }
}

#[async_trait]
impl OAuthClientRepo for PostgresUnitOfWork {
    async fn create_oauth_client(
        &mut self,
        client: &OAuthClient,
    ) -> Result<OAuthClient, CoreError> {
        if let Some(cfg) = &client.custom_claims_config {
            validate_custom_claims_config(cfg)?;
        }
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
                created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
            RETURNING
                client_id, name, client_secret_hash, redirect_uris, post_logout_redirect_uris,
                allowed_scopes, allowed_grants, signing_algorithm, is_public,
                backchannel_logout_uri, backchannel_logout_session_required, custom_claims_config,
                created_at, updated_at
            "#,
        )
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
        .bind(client.custom_claims_config.as_ref().map(Json))
        .bind(client.created_at)
        .bind(client.updated_at)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "create_oauth_client"))?;

        OAuthClient::try_from(row)
    }

    async fn upsert_oauth_client(
        &mut self,
        client: &OAuthClient,
    ) -> Result<OAuthClient, CoreError> {
        if let Some(cfg) = &client.custom_claims_config {
            validate_custom_claims_config(cfg)?;
        }
        let secret_hash = client
            .client_secret_hash
            .as_ref()
            .map(ExposeSecret::expose_secret);

        let row = sqlx::query_as::<_, OAuthClientRow>(UPSERT_OAUTH_CLIENT_SQL)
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
            .bind(client.custom_claims_config.as_ref().map(Json))
            .bind(client.created_at)
            .bind(client.updated_at)
            .fetch_one(self.conn())
            .await
            .map_err(|err| map_sqlx_error(&err, "upsert_oauth_client"))?;

        OAuthClient::try_from(row)
    }

    async fn update_oauth_client(
        &mut self,
        client: &OAuthClient,
    ) -> Result<OAuthClient, CoreError> {
        if let Some(cfg) = &client.custom_claims_config {
            validate_custom_claims_config(cfg)?;
        }
        let secret_hash = client
            .client_secret_hash
            .as_ref()
            .map(ExposeSecret::expose_secret);

        let row = sqlx::query_as::<_, OAuthClientRow>(
            r#"
            UPDATE oauth_clients
            SET
                name = $2,
                client_secret_hash = $3,
                redirect_uris = $4,
                post_logout_redirect_uris = $5,
                allowed_scopes = $6,
                allowed_grants = $7,
                signing_algorithm = $8,
                is_public = $9,
                backchannel_logout_uri = $10,
                backchannel_logout_session_required = $11,
                custom_claims_config = $12,
                updated_at = $13
            WHERE client_id = $1
            RETURNING
                client_id, name, client_secret_hash, redirect_uris, post_logout_redirect_uris,
                allowed_scopes, allowed_grants, signing_algorithm, is_public,
                backchannel_logout_uri, backchannel_logout_session_required, custom_claims_config,
                created_at, updated_at
            "#,
        )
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
        .bind(client.custom_claims_config.as_ref().map(Json))
        .bind(client.updated_at)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "update_oauth_client"))?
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
                created_at, updated_at
            FROM oauth_clients
            WHERE client_id = $1
            "#,
        )
        .bind(client_id.as_str())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_oauth_client"))?;

        row.map(OAuthClient::try_from).transpose()
    }

    async fn find_oauth_client_for_update(
        &mut self,
        client_id: &ClientId,
    ) -> Result<Option<OAuthClient>, CoreError> {
        let row = sqlx::query_as::<_, OAuthClientRow>(
            r#"
            SELECT
                client_id, name, client_secret_hash, redirect_uris, post_logout_redirect_uris,
                allowed_scopes, allowed_grants, signing_algorithm, is_public,
                backchannel_logout_uri, backchannel_logout_session_required, custom_claims_config,
                created_at, updated_at
            FROM oauth_clients
            WHERE client_id = $1
            FOR UPDATE
            "#,
        )
        .bind(client_id.as_str())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_oauth_client_for_update"))?;

        row.map(OAuthClient::try_from).transpose()
    }

    async fn list_oauth_clients(&mut self) -> Result<Vec<OAuthClient>, CoreError> {
        let rows = sqlx::query_as::<_, OAuthClientRow>(
            r#"
            SELECT
                client_id, name, client_secret_hash, redirect_uris, post_logout_redirect_uris,
                allowed_scopes, allowed_grants, signing_algorithm, is_public,
                backchannel_logout_uri, backchannel_logout_session_required, custom_claims_config,
                created_at, updated_at
            FROM oauth_clients
            ORDER BY client_id ASC
            "#,
        )
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_oauth_clients"))?;

        rows.into_iter().map(OAuthClient::try_from).collect()
    }

    async fn delete_oauth_client(&mut self, client_id: &ClientId) -> Result<bool, CoreError> {
        let res = sqlx::query("DELETE FROM oauth_clients WHERE client_id = $1")
            .bind(client_id.as_str())
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlx_error(&err, "delete_oauth_client"))?;

        Ok(res.rows_affected() > 0)
    }
}

#[async_trait]
impl SessionRepo for PostgresUnitOfWork {
    async fn create_session(&mut self, session: &Session) -> Result<Session, CoreError> {
        let row = sqlx::query_as::<_, SessionRow>(
            r#"
            INSERT INTO sessions (
                id, user_id, session_hash, user_agent, ip_address, amr,
                impersonated_by, impersonation_reason, last_seen_at, expires_at, revoked_at, created_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
            RETURNING
                id, user_id, session_hash, user_agent, ip_address, amr,
                impersonated_by, impersonation_reason, last_seen_at, expires_at, revoked_at, created_at
            "#,
        )
        .bind(session.id.as_uuid())
        .bind(session.user_id.as_uuid())
        .bind(session.session_hash.expose_secret())
        .bind(&session.user_agent)
        .bind(&session.ip_address)
        .bind(&session.amr)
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

    async fn list_active_impersonation_sessions_for_user(
        &mut self,
        user_id: UserId,
        now: OffsetDateTime,
    ) -> Result<Vec<Session>, CoreError> {
        let rows = sqlx::query_as::<_, SessionRow>(
            r#"
            SELECT
                id, user_id, session_hash, user_agent, ip_address, amr,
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
impl RefreshTokenRepo for PostgresUnitOfWork {
    async fn create_refresh_token(
        &mut self,
        token: &RefreshToken,
    ) -> Result<RefreshToken, CoreError> {
        let row = sqlx::query_as::<_, RefreshTokenRow>(
            r#"
            INSERT INTO refresh_tokens (
                id, family_id, user_id, client_id, token_hash, scopes,
                expires_at, used_at, revoked_at, created_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
            RETURNING
                id, family_id, user_id, client_id, token_hash, scopes,
                expires_at, used_at, revoked_at, created_at
            "#,
        )
        .bind(token.id.as_uuid())
        .bind(token.family_id.as_uuid())
        .bind(token.user_id.as_uuid())
        .bind(token.client_id.as_str())
        .bind(token.token_hash.expose_secret())
        .bind(&token.scopes)
        .bind(token.expires_at)
        .bind(token.used_at)
        .bind(token.revoked_at)
        .bind(token.created_at)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "create_refresh_token"))?;

        RefreshToken::try_from(row)
    }

    async fn find_refresh_token_by_hash(
        &mut self,
        token_hash: &str,
    ) -> Result<Option<RefreshToken>, CoreError> {
        let row = sqlx::query_as::<_, RefreshTokenRow>(
            r#"
            SELECT
                id, family_id, user_id, client_id, token_hash, scopes,
                expires_at, used_at, revoked_at, created_at
            FROM refresh_tokens
            WHERE token_hash = $1
            "#,
        )
        .bind(token_hash)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_refresh_token_by_hash"))?;

        row.map(RefreshToken::try_from).transpose()
    }

    async fn consume_refresh_token(
        &mut self,
        id: RefreshTokenId,
        used_at: OffsetDateTime,
    ) -> Result<Option<RefreshToken>, CoreError> {
        let row = sqlx::query_as::<_, RefreshTokenRow>(
            r#"
            UPDATE refresh_tokens
            SET used_at = $2
            WHERE id = $1
              AND used_at IS NULL
              AND revoked_at IS NULL
              AND expires_at > $2
            RETURNING
                id, family_id, user_id, client_id, token_hash, scopes,
                expires_at, used_at, revoked_at, created_at
            "#,
        )
        .bind(id.as_uuid())
        .bind(used_at)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "consume_refresh_token"))?;

        row.map(RefreshToken::try_from).transpose()
    }

    async fn revoke_refresh_token_family(
        &mut self,
        family_id: TokenFamilyId,
        revoked_at: OffsetDateTime,
    ) -> Result<u64, CoreError> {
        let res = sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = $2 WHERE family_id = $1 AND revoked_at IS NULL",
        )
        .bind(family_id.as_uuid())
        .bind(revoked_at)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "revoke_refresh_token_family"))?;

        Ok(res.rows_affected())
    }

    async fn revoke_all_user_refresh_tokens(
        &mut self,
        user_id: UserId,
        revoked_at: OffsetDateTime,
    ) -> Result<u64, CoreError> {
        let res = sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id.as_uuid())
        .bind(revoked_at)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "revoke_all_user_refresh_tokens"))?;

        Ok(res.rows_affected())
    }
}

#[async_trait]
impl SigningKeyRepo for PostgresUnitOfWork {
    async fn lock_signing_keys(&mut self) -> Result<(), CoreError> {
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(crate::postgres::SIGNING_KEYS_ADVISORY_LOCK_KEY)
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlx_error(&err, "lock_signing_keys"))?;
        Ok(())
    }

    async fn create_signing_key(&mut self, key: &SigningKey) -> Result<SigningKey, CoreError> {
        let row = sqlx::query_as::<_, SigningKeyRow>(
            r#"
            INSERT INTO signing_keys (
                kid, algorithm, kek_version, public_jwk, private_key_encrypted,
                status, created_at, rotated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            RETURNING
                kid, algorithm, kek_version, public_jwk, private_key_encrypted,
                status, created_at, rotated_at
            "#,
        )
        .bind(key.kid.as_str())
        .bind(&key.algorithm)
        .bind(key.kek_version)
        .bind(Json(&key.public_jwk))
        .bind(&key.private_key_encrypted)
        .bind(key.status.as_str())
        .bind(key.created_at)
        .bind(key.rotated_at)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "create_signing_key"))?;

        SigningKey::try_from(row)
    }

    async fn find_signing_key(&mut self, kid: &KeyId) -> Result<Option<SigningKey>, CoreError> {
        let row = sqlx::query_as::<_, SigningKeyRow>(
            r#"
            SELECT
                kid, algorithm, kek_version, public_jwk, private_key_encrypted,
                status, created_at, rotated_at
            FROM signing_keys
            WHERE kid = $1
            "#,
        )
        .bind(kid.as_str())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_signing_key"))?;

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
            WHERE algorithm = $1 AND status = 'active'
            "#,
        )
        .bind(algorithm)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_active_signing_key"))?;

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
        .map_err(|err| map_sqlx_error(&err, "list_signing_keys"))?;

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
            SET status = $2, rotated_at = COALESCE($3, rotated_at)
            WHERE kid = $1
            RETURNING
                kid, algorithm, kek_version, public_jwk, private_key_encrypted,
                status, created_at, rotated_at
            "#,
        )
        .bind(kid.as_str())
        .bind(status.as_str())
        .bind(rotated_at)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "update_signing_key_status"))?;

        row.map(SigningKey::try_from).transpose()
    }
}

#[async_trait]
impl AuditLogRepo for PostgresUnitOfWork {
    async fn insert_audit_log(
        &mut self,
        entry: &AuditLogEntry,
    ) -> Result<AuditLogEntry, CoreError> {
        let row = sqlx::query_as::<_, AuditLogRow>(
            r#"
            INSERT INTO audit_logs (id, user_id, event_type, ip_address, user_agent, metadata, created_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            RETURNING id, user_id, event_type, ip_address, user_agent, metadata, created_at
            "#,
        )
        .bind(entry.id.as_uuid())
        .bind(entry.user_id.map(|id| id.as_uuid()))
        .bind(&entry.event_type)
        .bind(&entry.ip_address)
        .bind(&entry.user_agent)
        .bind(Json(&entry.metadata))
        .bind(entry.created_at)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "insert_audit_log"))?;

        Ok(AuditLogEntry::from(row))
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
            WHERE user_id = $1
            ORDER BY created_at DESC, id DESC
            LIMIT $2
            "#,
        )
        .bind(user_id.as_uuid())
        .bind(limit)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_audit_logs_for_user"))?;

        Ok(rows.into_iter().map(AuditLogEntry::from).collect())
    }

    async fn list_audit_logs(
        &mut self,
        filter: &AuditLogFilter,
    ) -> Result<Paginated<AuditLogEntry>, CoreError> {
        let user_uuid = filter.user_id.map(|id| id.as_uuid());
        let event_type = filter
            .event_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let limit = i64::from(filter.limit.min(500));
        let offset = i64::try_from(filter.offset)
            .map_err(|_| CoreError::InvalidInput("offset out of range".into()))?;

        let total: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM audit_logs
            WHERE ($1::uuid IS NULL OR user_id = $1)
              AND ($2::text IS NULL OR event_type = $2)
              AND ($3::timestamptz IS NULL OR created_at >= $3)
              AND ($4::timestamptz IS NULL OR created_at <= $4)
            "#,
        )
        .bind(user_uuid)
        .bind(event_type)
        .bind(filter.from)
        .bind(filter.to)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_audit_logs_count"))?;

        let rows = sqlx::query_as::<_, AuditLogRow>(
            r#"
            SELECT id, user_id, event_type, ip_address, user_agent, metadata, created_at
            FROM audit_logs
            WHERE ($1::uuid IS NULL OR user_id = $1)
              AND ($2::text IS NULL OR event_type = $2)
              AND ($3::timestamptz IS NULL OR created_at >= $3)
              AND ($4::timestamptz IS NULL OR created_at <= $4)
            ORDER BY created_at DESC, id DESC
            LIMIT $5 OFFSET $6
            "#,
        )
        .bind(user_uuid)
        .bind(event_type)
        .bind(filter.from)
        .bind(filter.to)
        .bind(limit)
        .bind(offset)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_audit_logs"))?;

        Ok(Paginated {
            items: rows.into_iter().map(AuditLogEntry::from).collect(),
            total: u64::try_from(total).unwrap_or(0),
        })
    }
}

pub(crate) const UPSERT_TELEGRAM_BOT_SQL: &str = r#"
INSERT INTO telegram_bots (
    bot_id, bot_username, kek_version, bot_token_encrypted, enabled, created_at, updated_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7)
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
impl TelegramBotRepo for PostgresUnitOfWork {
    async fn create_telegram_bot(&mut self, bot: &TelegramBot) -> Result<TelegramBot, CoreError> {
        let row = sqlx::query_as::<_, TelegramBotRow>(
            r#"
            INSERT INTO telegram_bots (
                bot_id, bot_username, kek_version, bot_token_encrypted, enabled, created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            RETURNING
                bot_id, bot_username, kek_version, bot_token_encrypted, enabled, created_at, updated_at
            "#,
        )
        .bind(bot.bot_id.as_str())
        .bind(&bot.bot_username)
        .bind(bot.kek_version)
        .bind(&bot.bot_token_encrypted)
        .bind(bot.enabled)
        .bind(bot.created_at)
        .bind(bot.updated_at)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "create_telegram_bot"))?;

        TelegramBot::try_from(row)
    }

    async fn upsert_telegram_bot(&mut self, bot: &TelegramBot) -> Result<TelegramBot, CoreError> {
        let row = sqlx::query_as::<_, TelegramBotRow>(UPSERT_TELEGRAM_BOT_SQL)
            .bind(bot.bot_id.as_str())
            .bind(&bot.bot_username)
            .bind(bot.kek_version)
            .bind(&bot.bot_token_encrypted)
            .bind(bot.enabled)
            .bind(bot.created_at)
            .bind(bot.updated_at)
            .fetch_one(self.conn())
            .await
            .map_err(|err| map_sqlx_error(&err, "upsert_telegram_bot"))?;

        TelegramBot::try_from(row)
    }

    async fn update_telegram_bot(&mut self, bot: &TelegramBot) -> Result<TelegramBot, CoreError> {
        let row = sqlx::query_as::<_, TelegramBotRow>(
            r#"
            UPDATE telegram_bots
            SET bot_username = $2,
                kek_version = $3,
                bot_token_encrypted = $4,
                enabled = $5,
                updated_at = $6
            WHERE bot_id = $1
            RETURNING
                bot_id, bot_username, kek_version, bot_token_encrypted, enabled, created_at, updated_at
            "#,
        )
        .bind(bot.bot_id.as_str())
        .bind(&bot.bot_username)
        .bind(bot.kek_version)
        .bind(&bot.bot_token_encrypted)
        .bind(bot.enabled)
        .bind(bot.updated_at)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "update_telegram_bot"))?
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
            WHERE bot_id = $1
            "#,
        )
        .bind(bot_id.as_str())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_telegram_bot"))?;

        row.map(TelegramBot::try_from).transpose()
    }

    async fn find_telegram_bot_for_update(
        &mut self,
        bot_id: &TelegramBotId,
    ) -> Result<Option<TelegramBot>, CoreError> {
        let row = sqlx::query_as::<_, TelegramBotRow>(
            r#"
            SELECT
                bot_id, bot_username, kek_version, bot_token_encrypted, enabled, created_at, updated_at
            FROM telegram_bots
            WHERE bot_id = $1
            FOR UPDATE
            "#,
        )
        .bind(bot_id.as_str())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_telegram_bot_for_update"))?;

        row.map(TelegramBot::try_from).transpose()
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
        .map_err(|err| map_sqlx_error(&err, "list_telegram_bots"))?;

        rows.into_iter().map(TelegramBot::try_from).collect()
    }

    async fn delete_telegram_bot(&mut self, bot_id: &TelegramBotId) -> Result<bool, CoreError> {
        let res = sqlx::query("DELETE FROM telegram_bots WHERE bot_id = $1")
            .bind(bot_id.as_str())
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlx_error(&err, "delete_telegram_bot"))?;

        Ok(res.rows_affected() > 0)
    }
}

#[async_trait]
impl EmailSmtpConfigRepo for PostgresUnitOfWork {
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
        .map_err(|err| map_sqlx_error(&err, "get_email_smtp_config"))?;

        row.map(StoredEmailSmtpConfig::try_from).transpose()
    }

    async fn upsert_email_smtp_config(
        &mut self,
        config: &StoredEmailSmtpConfig,
    ) -> Result<StoredEmailSmtpConfig, CoreError> {
        let port = i32::from(config.port);
        let timeout_secs = i32::try_from(config.timeout_secs).map_err(|_| {
            CoreError::InvalidInput("SMTP timeout_secs exceeds allowed range".into())
        })?;
        let row = sqlx::query_as::<_, EmailSmtpConfigRow>(
            r#"
            INSERT INTO email_smtp_config (
                id, enabled, host, port, username, kek_version, password_encrypted, tls_mode,
                from_address, from_name, timeout_secs, magic_link_enabled, otp_enabled, updated_at
            )
            VALUES ('default', $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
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
        .bind(config.kek_version)
        .bind(&config.password_encrypted)
        .bind(config.tls_mode.as_str())
        .bind(&config.from_address)
        .bind(&config.from_name)
        .bind(timeout_secs)
        .bind(config.magic_link_enabled)
        .bind(config.otp_enabled)
        .bind(config.updated_at)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "upsert_email_smtp_config"))?;

        StoredEmailSmtpConfig::try_from(row)
    }

    async fn delete_email_smtp_config(&mut self) -> Result<bool, CoreError> {
        let res = sqlx::query("DELETE FROM email_smtp_config WHERE id = 'default'")
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlx_error(&err, "delete_email_smtp_config"))?;

        Ok(res.rows_affected() > 0)
    }
}

#[async_trait]
impl MfaRepo for PostgresUnitOfWork {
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
            WHERE user_id = $1
            "#,
        )
        .bind(user_id.as_uuid())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "get_mfa_settings"))?;

        Ok(row.map(UserMfaSettings::from))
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
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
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
        .bind(settings.user_id.as_uuid())
        .bind(settings.totp_enabled)
        .bind(settings.email_otp_enabled)
        .bind(settings.webauthn_enabled)
        .bind(settings.require_mfa_on_magic_link)
        .bind(settings.require_mfa_after_passkey)
        .bind(settings.totp_last_step)
        .bind(settings.updated_at)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "upsert_mfa_settings"))?;

        Ok(UserMfaSettings::from(row))
    }

    async fn replace_backup_codes(
        &mut self,
        user_id: UserId,
        codes: &[UserMfaBackupCode],
    ) -> Result<(), CoreError> {
        sqlx::query("DELETE FROM user_mfa_backup_codes WHERE user_id = $1")
            .bind(user_id.as_uuid())
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlx_error(&err, "replace_backup_codes.delete"))?;

        for code in codes {
            sqlx::query(
                r#"
                INSERT INTO user_mfa_backup_codes (id, user_id, code_hash, used_at, created_at)
                VALUES ($1, $2, $3, $4, $5)
                "#,
            )
            .bind(code.id.as_uuid())
            .bind(user_id.as_uuid())
            .bind(code.code_hash.expose_secret())
            .bind(code.used_at)
            .bind(code.created_at)
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlx_error(&err, "replace_backup_codes.insert"))?;
        }

        Ok(())
    }

    async fn count_unused_backup_codes(&mut self, user_id: UserId) -> Result<u64, CoreError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM user_mfa_backup_codes WHERE user_id = $1 AND used_at IS NULL",
        )
        .bind(user_id.as_uuid())
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "count_unused_backup_codes"))?;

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
            SET used_at = $3
            WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL
            "#,
        )
        .bind(user_id.as_uuid())
        .bind(code_hash)
        .bind(used_at)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "consume_backup_code"))?;

        Ok(res.rows_affected() > 0)
    }

    async fn delete_all_backup_codes(&mut self, user_id: UserId) -> Result<u64, CoreError> {
        let res = sqlx::query("DELETE FROM user_mfa_backup_codes WHERE user_id = $1")
            .bind(user_id.as_uuid())
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlx_error(&err, "delete_all_backup_codes"))?;

        Ok(res.rows_affected())
    }
}

#[async_trait]
impl UserClientRoleRepo for PostgresUnitOfWork {
    async fn grant_user_client_role(
        &mut self,
        assignment: &ClientRoleAssignment,
    ) -> Result<ClientRoleAssignment, CoreError> {
        let validated_role = validate_client_role(&assignment.role)?;
        let row = sqlx::query_as::<_, UserClientRoleRow>(
            r#"
            INSERT INTO user_client_roles (user_id, client_id, role, granted_by, created_at)
            VALUES ($1, $2, $3, $4, $5)
            RETURNING user_id, client_id, role, granted_by, created_at
            "#,
        )
        .bind(assignment.user_id.as_uuid())
        .bind(assignment.client_id.as_str())
        .bind(validated_role)
        .bind(assignment.granted_by.as_ref().map(UserId::as_uuid))
        .bind(assignment.created_at)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "grant_user_client_role"))?;

        ClientRoleAssignment::try_from(row)
    }

    async fn revoke_user_client_role(
        &mut self,
        user_id: UserId,
        client_id: &ClientId,
        role: &str,
    ) -> Result<bool, CoreError> {
        let res = sqlx::query(
            "DELETE FROM user_client_roles WHERE user_id = $1 AND client_id = $2 AND role = $3",
        )
        .bind(user_id.as_uuid())
        .bind(client_id.as_str())
        .bind(role)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "revoke_user_client_role"))?;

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
                WHERE user_id = $1 AND client_id = $2
                ORDER BY client_id ASC, role ASC
                "#,
            )
            .bind(user_id.as_uuid())
            .bind(cid.as_str())
            .fetch_all(self.conn())
            .await
            .map_err(|err| map_sqlx_error(&err, "list_user_client_roles"))?,
            None => sqlx::query_as::<_, UserClientRoleRow>(
                r#"
                SELECT user_id, client_id, role, granted_by, created_at
                FROM user_client_roles
                WHERE user_id = $1
                ORDER BY client_id ASC, role ASC
                "#,
            )
            .bind(user_id.as_uuid())
            .fetch_all(self.conn())
            .await
            .map_err(|err| map_sqlx_error(&err, "list_user_client_roles"))?,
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
            WHERE client_id = $1
            ORDER BY role ASC, created_at DESC, user_id ASC
            "#,
        )
        .bind(client_id.as_str())
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_client_role_assignments"))?;

        rows.into_iter()
            .map(ClientRoleAssignment::try_from)
            .collect()
    }
}

fn truncate_outbox_error(raw: &str) -> String {
    if raw.len() <= MAX_OUTBOX_ERROR_LEN {
        return raw.to_owned();
    }
    let mut end = MAX_OUTBOX_ERROR_LEN;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    raw[..end].to_owned()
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

#[async_trait]
impl OutboxRepo for PostgresUnitOfWork {
    async fn enqueue_outbox_event(
        &mut self,
        event: &OutboxEvent,
    ) -> Result<OutboxEvent, CoreError> {
        let attempts = i32::try_from(event.attempts)
            .map_err(|_| CoreError::InvalidInput("outbox attempts out of range".into()))?;
        let max_attempts = i32::try_from(event.max_attempts.max(1))
            .map_err(|_| CoreError::InvalidInput("outbox max_attempts out of range".into()))?;
        let last_error = event.last_error.as_deref().map(truncate_outbox_error);

        let row = sqlx::query_as::<_, OutboxEventRow>(
            r#"
            INSERT INTO outbox_events (
                id, topic, payload, status, attempts, max_attempts,
                next_attempt_at, last_error, created_at, delivered_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
            RETURNING
                id, topic, payload, status, attempts, max_attempts,
                next_attempt_at, last_error, created_at, delivered_at
            "#,
        )
        .bind(event.id.as_uuid())
        .bind(&event.topic)
        .bind(Json(&event.payload))
        .bind(event.status.as_str())
        .bind(attempts)
        .bind(max_attempts)
        .bind(event.next_attempt_at)
        .bind(last_error)
        .bind(event.created_at)
        .bind(event.delivered_at)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "enqueue_outbox_event"))?;

        OutboxEvent::try_from(row)
    }

    async fn claim_due_outbox_events(
        &mut self,
        now: OffsetDateTime,
        limit: u32,
    ) -> Result<Vec<OutboxEvent>, CoreError> {
        const OUTBOX_LEASE_SECS: i64 = 120;
        let limit_i64 = i64::from(limit.clamp(1, 500));
        let lease_until = now + time::Duration::seconds(OUTBOX_LEASE_SECS);
        let rows = sqlx::query_as::<_, OutboxEventRow>(
            r#"
            WITH claimed AS (
                SELECT id
                FROM outbox_events
                WHERE (status = 'pending' AND next_attempt_at <= $1)
                   OR (status = 'processing' AND next_attempt_at <= $1)
                ORDER BY next_attempt_at ASC, created_at ASC
                LIMIT $2
                FOR UPDATE SKIP LOCKED
            )
            UPDATE outbox_events o
            SET status = 'processing',
                next_attempt_at = $3
            FROM claimed
            WHERE o.id = claimed.id
            RETURNING
                o.id, o.topic, o.payload, o.status, o.attempts, o.max_attempts,
                o.next_attempt_at, o.last_error, o.created_at, o.delivered_at
            "#,
        )
        .bind(now)
        .bind(limit_i64)
        .bind(lease_until)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "claim_due_outbox_events"))?;

        rows.into_iter().map(OutboxEvent::try_from).collect()
    }

    async fn mark_outbox_delivered(
        &mut self,
        id: OutboxEventId,
        delivered_at: OffsetDateTime,
    ) -> Result<bool, CoreError> {
        let res = sqlx::query(
            r#"
            UPDATE outbox_events
            SET status = 'delivered', delivered_at = $2, last_error = NULL
            WHERE id = $1
            "#,
        )
        .bind(id.as_uuid())
        .bind(delivered_at)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "mark_outbox_delivered"))?;

        Ok(res.rows_affected() > 0)
    }

    async fn mark_outbox_failed(
        &mut self,
        id: OutboxEventId,
        attempts: u32,
        next_attempt_at: OffsetDateTime,
        dead_letter: bool,
        last_error: &str,
    ) -> Result<bool, CoreError> {
        let attempts_i32 = i32::try_from(attempts)
            .map_err(|_| CoreError::InvalidInput("outbox attempts out of range".into()))?;
        let status = if dead_letter {
            OutboxStatus::DeadLetter.as_str()
        } else {
            OutboxStatus::Pending.as_str()
        };
        let sanitized_error = truncate_outbox_error(last_error);

        let res = sqlx::query(
            r#"
            UPDATE outbox_events
            SET status = $2, attempts = $3, next_attempt_at = $4, last_error = $5
            WHERE id = $1
            "#,
        )
        .bind(id.as_uuid())
        .bind(status)
        .bind(attempts_i32)
        .bind(next_attempt_at)
        .bind(sanitized_error)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "mark_outbox_failed"))?;

        Ok(res.rows_affected() > 0)
    }

    async fn retry_outbox_event(
        &mut self,
        id: OutboxEventId,
        now: OffsetDateTime,
    ) -> Result<Option<OutboxEvent>, CoreError> {
        let row = sqlx::query_as::<_, OutboxEventRow>(
            r#"
            UPDATE outbox_events
            SET status = 'pending', attempts = 0, next_attempt_at = $2, last_error = NULL, delivered_at = NULL
            WHERE id = $1 AND status IN ('dead_letter', 'pending', 'processing')
            RETURNING
                id, topic, payload, status, attempts, max_attempts,
                next_attempt_at, last_error, created_at, delivered_at
            "#,
        )
        .bind(id.as_uuid())
        .bind(now)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "retry_outbox_event"))?;

        row.map(OutboxEvent::try_from).transpose()
    }

    async fn find_outbox_event(
        &mut self,
        id: OutboxEventId,
    ) -> Result<Option<OutboxEvent>, CoreError> {
        let row = sqlx::query_as::<_, OutboxEventRow>(
            r#"
            SELECT
                id, topic, payload, status, attempts, max_attempts,
                next_attempt_at, last_error, created_at, delivered_at
            FROM outbox_events
            WHERE id = $1
            "#,
        )
        .bind(id.as_uuid())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_outbox_event"))?;

        row.map(OutboxEvent::try_from).transpose()
    }

    async fn list_outbox_events(
        &mut self,
        filter: &OutboxListFilter,
    ) -> Result<Paginated<OutboxEvent>, CoreError> {
        let status_str = filter.status.map(|s| s.as_str().to_owned());
        let topic_str = filter.topic.as_deref();
        let limit_i64 = i64::from(filter.limit.clamp(1, 200));
        let offset_i64 = i64::try_from(filter.offset).unwrap_or(i64::MAX);

        let total: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM outbox_events
            WHERE ($1::TEXT IS NULL OR status = $1)
              AND ($2::TEXT IS NULL OR topic = $2)
            "#,
        )
        .bind(status_str.as_deref())
        .bind(topic_str)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "count_outbox_events"))?;

        let rows = sqlx::query_as::<_, OutboxEventRow>(
            r#"
            SELECT
                id, topic, payload, status, attempts, max_attempts,
                next_attempt_at, last_error, created_at, delivered_at
            FROM outbox_events
            WHERE ($1::TEXT IS NULL OR status = $1)
              AND ($2::TEXT IS NULL OR topic = $2)
            ORDER BY created_at DESC, id DESC
            LIMIT $3 OFFSET $4
            "#,
        )
        .bind(status_str.as_deref())
        .bind(topic_str)
        .bind(limit_i64)
        .bind(offset_i64)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_outbox_events"))?;

        let items = rows
            .into_iter()
            .map(OutboxEvent::try_from)
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Paginated {
            items,
            total: u64::try_from(total).unwrap_or(0),
        })
    }

    async fn count_outbox_by_status(&mut self) -> Result<OutboxStatusCounts, CoreError> {
        let rows: Vec<(String, i64)> = sqlx::query_as(
            r#"
            SELECT status, COUNT(*)
            FROM outbox_events
            GROUP BY status
            "#,
        )
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "count_outbox_by_status"))?;

        let mut counts = OutboxStatusCounts::default();
        for (status, count) in rows {
            let val = u64::try_from(count).unwrap_or(0);
            match status.as_str() {
                "pending" => counts.pending = val,
                "processing" => counts.processing = val,
                "delivered" => counts.delivered = val,
                "dead_letter" => counts.dead_letter = val,
                _ => {}
            }
        }
        Ok(counts)
    }
}

#[async_trait]
impl WebhookEndpointRepo for PostgresUnitOfWork {
    async fn create_webhook_endpoint(
        &mut self,
        endpoint: &WebhookEndpoint,
    ) -> Result<WebhookEndpoint, CoreError> {
        let row = sqlx::query_as::<_, WebhookEndpointRow>(
            r#"
            INSERT INTO webhook_endpoints (
                id, url, events, signing_secret_encrypted, kek_version, enabled, created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            RETURNING
                id, url, events, signing_secret_encrypted, kek_version, enabled, created_at, updated_at
            "#,
        )
        .bind(endpoint.id.as_uuid())
        .bind(&endpoint.url)
        .bind(&endpoint.events)
        .bind(&endpoint.signing_secret_encrypted)
        .bind(endpoint.kek_version)
        .bind(endpoint.enabled)
        .bind(endpoint.created_at)
        .bind(endpoint.updated_at)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "create_webhook_endpoint"))?;

        Ok(WebhookEndpoint::from(row))
    }

    async fn find_webhook_endpoint(
        &mut self,
        id: WebhookEndpointId,
    ) -> Result<Option<WebhookEndpoint>, CoreError> {
        let row = sqlx::query_as::<_, WebhookEndpointRow>(
            r#"
            SELECT
                id, url, events, signing_secret_encrypted, kek_version, enabled, created_at, updated_at
            FROM webhook_endpoints
            WHERE id = $1
            "#,
        )
        .bind(id.as_uuid())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_webhook_endpoint"))?;

        Ok(row.map(WebhookEndpoint::from))
    }

    async fn find_webhook_endpoint_for_update(
        &mut self,
        id: WebhookEndpointId,
    ) -> Result<Option<WebhookEndpoint>, CoreError> {
        let row = sqlx::query_as::<_, WebhookEndpointRow>(
            r#"
            SELECT
                id, url, events, signing_secret_encrypted, kek_version, enabled, created_at, updated_at
            FROM webhook_endpoints
            WHERE id = $1
            FOR UPDATE
            "#,
        )
        .bind(id.as_uuid())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_webhook_endpoint_for_update"))?;

        Ok(row.map(WebhookEndpoint::from))
    }

    async fn list_webhook_endpoints(&mut self) -> Result<Vec<WebhookEndpoint>, CoreError> {
        let rows = sqlx::query_as::<_, WebhookEndpointRow>(
            r#"
            SELECT
                id, url, events, signing_secret_encrypted, kek_version, enabled, created_at, updated_at
            FROM webhook_endpoints
            ORDER BY created_at DESC, id DESC
            "#,
        )
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_webhook_endpoints"))?;

        Ok(rows.into_iter().map(WebhookEndpoint::from).collect())
    }

    async fn list_enabled_webhooks_for_event(
        &mut self,
        event_type: &str,
    ) -> Result<Vec<WebhookEndpoint>, CoreError> {
        let rows = sqlx::query_as::<_, WebhookEndpointRow>(
            r#"
            SELECT
                id, url, events, signing_secret_encrypted, kek_version, enabled, created_at, updated_at
            FROM webhook_endpoints
            WHERE enabled = TRUE AND $1 = ANY(events)
            ORDER BY created_at ASC, id ASC
            "#,
        )
        .bind(event_type)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_enabled_webhooks_for_event"))?;

        Ok(rows.into_iter().map(WebhookEndpoint::from).collect())
    }

    async fn update_webhook_endpoint(
        &mut self,
        endpoint: &WebhookEndpoint,
    ) -> Result<WebhookEndpoint, CoreError> {
        let row = sqlx::query_as::<_, WebhookEndpointRow>(
            r#"
            UPDATE webhook_endpoints
            SET
                url = $2,
                events = $3,
                signing_secret_encrypted = $4,
                kek_version = $5,
                enabled = $6,
                updated_at = $7
            WHERE id = $1
            RETURNING
                id, url, events, signing_secret_encrypted, kek_version, enabled, created_at, updated_at
            "#,
        )
        .bind(endpoint.id.as_uuid())
        .bind(&endpoint.url)
        .bind(&endpoint.events)
        .bind(&endpoint.signing_secret_encrypted)
        .bind(endpoint.kek_version)
        .bind(endpoint.enabled)
        .bind(endpoint.updated_at)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "update_webhook_endpoint"))?
        .ok_or_else(|| CoreError::NotFound(format!("webhook endpoint {}", endpoint.id)))?;

        Ok(WebhookEndpoint::from(row))
    }

    async fn delete_webhook_endpoint(&mut self, id: WebhookEndpointId) -> Result<bool, CoreError> {
        let res = sqlx::query("DELETE FROM webhook_endpoints WHERE id = $1")
            .bind(id.as_uuid())
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlx_error(&err, "delete_webhook_endpoint"))?;

        Ok(res.rows_affected() > 0)
    }
}
