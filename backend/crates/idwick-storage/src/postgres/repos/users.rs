use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::domain::{
    User, UserAccountStatus, UserCredential, UserIdentity, UserMfaBackupCode, UserMfaSettings,
    validate_suspended_reason, validate_user_preferences,
};
use idwick_core::ids::{CredentialId, IdentityId, UserId};
use idwick_core::ports::{
    CredentialRepo, IdentityRepo, MfaRepo, Paginated, UserListFilter, UserRepo,
};
use idwick_core::secrets::ExposeSecret;
use sqlx::types::Json;
use time::OffsetDateTime;

use crate::postgres::rows::{
    UserCredentialRow, UserIdentityRow, UserMfaSettingsRow, UserRow, map_sqlx_error,
};
use crate::postgres::{ADMIN_ROLE_ADVISORY_LOCK_KEY, PostgresUnitOfWork};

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

fn validate_user_status_fields(user: &User) -> Result<(), CoreError> {
    if let Some(ref reason) = user.suspended_reason {
        let _ = validate_suspended_reason(Some(reason))?;
    }
    match user.status {
        UserAccountStatus::Active => {
            if user.suspended_until.is_some()
                || user.suspended_at.is_some()
                || user.suspended_by.is_some()
                || user.suspended_reason.is_some()
                || user.suspended_reason_public
                || user.deletion_requested_at.is_some()
                || user.scheduled_deletion_at.is_some()
            {
                return Err(CoreError::InvalidInput(
                    "active user must not have suspension or deletion metadata".into(),
                ));
            }
        }
        UserAccountStatus::Banned => {
            if user.suspended_until.is_some()
                || user.deletion_requested_at.is_some()
                || user.scheduled_deletion_at.is_some()
            {
                return Err(CoreError::InvalidInput(
                    "banned user must not have suspended_until or deletion metadata".into(),
                ));
            }
        }
        UserAccountStatus::Suspended => {
            if user.deletion_requested_at.is_some() || user.scheduled_deletion_at.is_some() {
                return Err(CoreError::InvalidInput(
                    "suspended user must not have deletion metadata".into(),
                ));
            }
        }
        UserAccountStatus::PendingDeletion => {
            if user.suspended_until.is_some()
                || user.suspended_at.is_some()
                || user.suspended_by.is_some()
                || user.suspended_reason.is_some()
                || user.suspended_reason_public
            {
                return Err(CoreError::InvalidInput(
                    "pending_deletion user must not have suspension metadata".into(),
                ));
            }
            match (user.deletion_requested_at, user.scheduled_deletion_at) {
                (Some(requested), Some(scheduled)) if scheduled >= requested => {}
                _ => {
                    return Err(CoreError::InvalidInput(
                        "pending_deletion user must have valid deletion_requested_at and scheduled_deletion_at".into(),
                    ));
                }
            }
        }
    }
    Ok(())
}

#[async_trait]
impl UserRepo for PostgresUnitOfWork {
    async fn create_user(&mut self, user: &User) -> Result<User, CoreError> {
        validate_username(user.username.as_deref())?;
        validate_user_preferences(&user.preferences)?;
        validate_user_status_fields(user)?;

        let row = sqlx::query_as::<_, UserRow>(
            r#"
            INSERT INTO users (
                id, username, display_name, avatar_url, email, email_verified_at,
                role, status, suspended_until, suspended_reason, suspended_reason_public,
                suspended_by, suspended_at, deletion_requested_at, scheduled_deletion_at,
                locale, zoneinfo, preferences, created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)
            RETURNING
                id, username, display_name, avatar_url, email, email_verified_at,
                role, status, suspended_until, suspended_reason, suspended_reason_public,
                suspended_by, suspended_at, deletion_requested_at, scheduled_deletion_at,
                locale, zoneinfo, preferences, created_at, updated_at
            "#,
        )
        .bind(user.id.as_uuid())
        .bind(&user.username)
        .bind(&user.display_name)
        .bind(&user.avatar_url)
        .bind(&user.email)
        .bind(user.email_verified_at)
        .bind(user.role.as_str())
        .bind(user.status.as_str())
        .bind(user.suspended_until)
        .bind(&user.suspended_reason)
        .bind(user.suspended_reason_public)
        .bind(user.suspended_by.map(|id| id.as_uuid()))
        .bind(user.suspended_at)
        .bind(user.deletion_requested_at)
        .bind(user.scheduled_deletion_at)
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
                role, status, suspended_until, suspended_reason, suspended_reason_public,
                suspended_by, suspended_at, deletion_requested_at, scheduled_deletion_at,
                locale, zoneinfo, preferences, created_at, updated_at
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
                role, status, suspended_until, suspended_reason, suspended_reason_public,
                suspended_by, suspended_at, deletion_requested_at, scheduled_deletion_at,
                locale, zoneinfo, preferences, created_at, updated_at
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
                role, status, suspended_until, suspended_reason, suspended_reason_public,
                suspended_by, suspended_at, deletion_requested_at, scheduled_deletion_at,
                locale, zoneinfo, preferences, created_at, updated_at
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
                role, status, suspended_until, suspended_reason, suspended_reason_public,
                suspended_by, suspended_at, deletion_requested_at, scheduled_deletion_at,
                locale, zoneinfo, preferences, created_at, updated_at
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
                role, status, suspended_until, suspended_reason, suspended_reason_public,
                suspended_by, suspended_at, deletion_requested_at, scheduled_deletion_at,
                locale, zoneinfo, preferences, created_at, updated_at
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
        let status_str = filter.status.map(|s| s.as_str());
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
              AND (
                    $3::text IS NULL
                    OR ($4::timestamptz IS NULL AND status = $3)
                    OR (
                        $4::timestamptz IS NOT NULL
                        AND (
                            ($3 = 'active' AND (status = 'active' OR (status = 'suspended' AND suspended_until IS NOT NULL AND suspended_until <= $4)))
                            OR ($3 = 'suspended' AND status = 'suspended' AND (suspended_until IS NULL OR suspended_until > $4))
                            OR ($3 = 'banned' AND status = 'banned')
                            OR ($3 = 'pending_deletion' AND status = 'pending_deletion')
                        )
                    )
                  )
            "#,
        )
        .bind(role_str)
        .bind(&search_pattern)
        .bind(status_str)
        .bind(filter.now)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_users_count"))?;

        let rows = sqlx::query_as::<_, UserRow>(
            r#"
            SELECT
                id, username, display_name, avatar_url, email, email_verified_at,
                role, status, suspended_until, suspended_reason, suspended_reason_public,
                suspended_by, suspended_at, deletion_requested_at, scheduled_deletion_at,
                locale, zoneinfo, preferences, created_at, updated_at
            FROM users
            WHERE ($1::text IS NULL OR role = $1)
              AND (
                    $2::text IS NULL
                    OR username ILIKE $2 ESCAPE '\'
                    OR email ILIKE $2 ESCAPE '\'
                    OR display_name ILIKE $2 ESCAPE '\'
                  )
              AND (
                    $3::text IS NULL
                    OR ($4::timestamptz IS NULL AND status = $3)
                    OR (
                        $4::timestamptz IS NOT NULL
                        AND (
                            ($3 = 'active' AND (status = 'active' OR (status = 'suspended' AND suspended_until IS NOT NULL AND suspended_until <= $4)))
                            OR ($3 = 'suspended' AND status = 'suspended' AND (suspended_until IS NULL OR suspended_until > $4))
                            OR ($3 = 'banned' AND status = 'banned')
                            OR ($3 = 'pending_deletion' AND status = 'pending_deletion')
                        )
                    )
                  )
            ORDER BY created_at DESC, id DESC
            LIMIT $5 OFFSET $6
            "#,
        )
        .bind(role_str)
        .bind(&search_pattern)
        .bind(status_str)
        .bind(filter.now)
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

    async fn count_active_admins(&mut self, now: OffsetDateTime) -> Result<u64, CoreError> {
        let count: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM users
            WHERE role = 'admin'
              AND (
                    status = 'active'
                    OR (status = 'suspended' AND suspended_until IS NOT NULL AND suspended_until <= $1)
                  )
            "#,
        )
        .bind(now)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "count_active_admins"))?;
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
        validate_user_status_fields(user)?;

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
                status = $8,
                suspended_until = $9,
                suspended_reason = $10,
                suspended_reason_public = $11,
                suspended_by = $12,
                suspended_at = $13,
                deletion_requested_at = $14,
                scheduled_deletion_at = $15,
                locale = $16,
                zoneinfo = $17,
                preferences = $18,
                updated_at = $19
            WHERE id = $1
            RETURNING
                id, username, display_name, avatar_url, email, email_verified_at,
                role, status, suspended_until, suspended_reason, suspended_reason_public,
                suspended_by, suspended_at, deletion_requested_at, scheduled_deletion_at,
                locale, zoneinfo, preferences, created_at, updated_at
            "#,
        )
        .bind(user.id.as_uuid())
        .bind(&user.username)
        .bind(&user.display_name)
        .bind(&user.avatar_url)
        .bind(&user.email)
        .bind(user.email_verified_at)
        .bind(user.role.as_str())
        .bind(user.status.as_str())
        .bind(user.suspended_until)
        .bind(&user.suspended_reason)
        .bind(user.suspended_reason_public)
        .bind(user.suspended_by.map(|id| id.as_uuid()))
        .bind(user.suspended_at)
        .bind(user.deletion_requested_at)
        .bind(user.scheduled_deletion_at)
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

    async fn suspend_user(
        &mut self,
        id: UserId,
        suspended_until: Option<OffsetDateTime>,
        reason: Option<&str>,
        reason_public: bool,
        actor_id: Option<UserId>,
        now: OffsetDateTime,
    ) -> Result<User, CoreError> {
        let validated_reason = validate_suspended_reason(reason)?;
        let row = sqlx::query_as::<_, UserRow>(
            r#"
            UPDATE users
            SET
                status = 'suspended',
                suspended_until = $2,
                suspended_reason = $3,
                suspended_reason_public = $4,
                suspended_by = $5,
                suspended_at = $6,
                deletion_requested_at = NULL,
                scheduled_deletion_at = NULL,
                updated_at = $6
            WHERE id = $1
            RETURNING
                id, username, display_name, avatar_url, email, email_verified_at,
                role, status, suspended_until, suspended_reason, suspended_reason_public,
                suspended_by, suspended_at, deletion_requested_at, scheduled_deletion_at,
                locale, zoneinfo, preferences, created_at, updated_at
            "#,
        )
        .bind(id.as_uuid())
        .bind(suspended_until)
        .bind(&validated_reason)
        .bind(reason_public && validated_reason.is_some())
        .bind(actor_id.map(|uid| uid.as_uuid()))
        .bind(now)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "suspend_user"))?
        .ok_or_else(|| CoreError::NotFound(format!("user {id}")))?;

        User::try_from(row)
    }

    async fn ban_user(
        &mut self,
        id: UserId,
        reason: Option<&str>,
        reason_public: bool,
        actor_id: Option<UserId>,
        now: OffsetDateTime,
    ) -> Result<User, CoreError> {
        let validated_reason = validate_suspended_reason(reason)?;
        let row = sqlx::query_as::<_, UserRow>(
            r#"
            UPDATE users
            SET
                status = 'banned',
                suspended_until = NULL,
                suspended_reason = $2,
                suspended_reason_public = $3,
                suspended_by = $4,
                suspended_at = $5,
                deletion_requested_at = NULL,
                scheduled_deletion_at = NULL,
                updated_at = $5
            WHERE id = $1
            RETURNING
                id, username, display_name, avatar_url, email, email_verified_at,
                role, status, suspended_until, suspended_reason, suspended_reason_public,
                suspended_by, suspended_at, deletion_requested_at, scheduled_deletion_at,
                locale, zoneinfo, preferences, created_at, updated_at
            "#,
        )
        .bind(id.as_uuid())
        .bind(&validated_reason)
        .bind(reason_public && validated_reason.is_some())
        .bind(actor_id.map(|uid| uid.as_uuid()))
        .bind(now)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "ban_user"))?
        .ok_or_else(|| CoreError::NotFound(format!("user {id}")))?;

        User::try_from(row)
    }

    async fn unsuspend_user(&mut self, id: UserId, now: OffsetDateTime) -> Result<User, CoreError> {
        let row = sqlx::query_as::<_, UserRow>(
            r#"
            UPDATE users
            SET
                status = 'active',
                suspended_until = NULL,
                suspended_reason = NULL,
                suspended_reason_public = FALSE,
                suspended_by = NULL,
                suspended_at = NULL,
                deletion_requested_at = NULL,
                scheduled_deletion_at = NULL,
                updated_at = $2
            WHERE id = $1
            RETURNING
                id, username, display_name, avatar_url, email, email_verified_at,
                role, status, suspended_until, suspended_reason, suspended_reason_public,
                suspended_by, suspended_at, deletion_requested_at, scheduled_deletion_at,
                locale, zoneinfo, preferences, created_at, updated_at
            "#,
        )
        .bind(id.as_uuid())
        .bind(now)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "unsuspend_user"))?
        .ok_or_else(|| CoreError::NotFound(format!("user {id}")))?;

        User::try_from(row)
    }

    async fn reset_expired_suspensions(&mut self, now: OffsetDateTime) -> Result<u64, CoreError> {
        let res = sqlx::query(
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
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "reset_expired_suspensions"))?;

        Ok(res.rows_affected())
    }

    async fn schedule_user_deletion(
        &mut self,
        id: UserId,
        requested_at: OffsetDateTime,
        scheduled_deletion_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<User, CoreError> {
        if scheduled_deletion_at < requested_at {
            return Err(CoreError::InvalidInput(
                "scheduled_deletion_at must not be before deletion_requested_at".into(),
            ));
        }
        let row = sqlx::query_as::<_, UserRow>(
            r#"
            UPDATE users
            SET
                status = 'pending_deletion',
                suspended_until = NULL,
                suspended_reason = NULL,
                suspended_reason_public = FALSE,
                suspended_by = NULL,
                suspended_at = NULL,
                deletion_requested_at = $2,
                scheduled_deletion_at = $3,
                updated_at = $4
            WHERE id = $1
            RETURNING
                id, username, display_name, avatar_url, email, email_verified_at,
                role, status, suspended_until, suspended_reason, suspended_reason_public,
                suspended_by, suspended_at, deletion_requested_at, scheduled_deletion_at,
                locale, zoneinfo, preferences, created_at, updated_at
            "#,
        )
        .bind(id.as_uuid())
        .bind(requested_at)
        .bind(scheduled_deletion_at)
        .bind(now)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "schedule_user_deletion"))?
        .ok_or_else(|| CoreError::NotFound(format!("user {id}")))?;

        User::try_from(row)
    }

    async fn cancel_user_deletion(
        &mut self,
        id: UserId,
        now: OffsetDateTime,
    ) -> Result<User, CoreError> {
        let row = sqlx::query_as::<_, UserRow>(
            r#"
            UPDATE users
            SET
                status = 'active',
                suspended_until = NULL,
                suspended_reason = NULL,
                suspended_reason_public = FALSE,
                suspended_by = NULL,
                suspended_at = NULL,
                deletion_requested_at = NULL,
                scheduled_deletion_at = NULL,
                updated_at = $2
            WHERE id = $1
            RETURNING
                id, username, display_name, avatar_url, email, email_verified_at,
                role, status, suspended_until, suspended_reason, suspended_reason_public,
                suspended_by, suspended_at, deletion_requested_at, scheduled_deletion_at,
                locale, zoneinfo, preferences, created_at, updated_at
            "#,
        )
        .bind(id.as_uuid())
        .bind(now)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "cancel_user_deletion"))?
        .ok_or_else(|| CoreError::NotFound(format!("user {id}")))?;

        User::try_from(row)
    }

    async fn find_users_due_for_deletion(
        &mut self,
        now: OffsetDateTime,
        limit: u32,
    ) -> Result<Vec<User>, CoreError> {
        let limit = i64::from(limit.clamp(1, 500));
        let rows = sqlx::query_as::<_, UserRow>(
            r#"
            SELECT
                id, username, display_name, avatar_url, email, email_verified_at,
                role, status, suspended_until, suspended_reason, suspended_reason_public,
                suspended_by, suspended_at, deletion_requested_at, scheduled_deletion_at,
                locale, zoneinfo, preferences, created_at, updated_at
            FROM users
            WHERE status = 'pending_deletion'
              AND scheduled_deletion_at IS NOT NULL
              AND scheduled_deletion_at <= $1
            ORDER BY scheduled_deletion_at ASC, id ASC
            LIMIT $2
            "#,
        )
        .bind(now)
        .bind(limit)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_users_due_for_deletion"))?;

        rows.into_iter().map(User::try_from).collect()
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
            WHERE kind = $1
            "#,
        )
        .bind(kind)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "count_credentials_by_kind"))?;

        let rows = sqlx::query_as::<_, UserCredentialRow>(
            r#"
            SELECT
                id, user_id, kind, external_id, label, transports,
                backup_eligible, backup_state, secret_data, created_at, last_used_at
            FROM user_credentials
            WHERE kind = $1
            ORDER BY created_at ASC, id ASC
            LIMIT $2 OFFSET $3
            "#,
        )
        .bind(kind)
        .bind(limit_i64)
        .bind(offset_i64)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_credentials_by_kind"))?;

        Ok(Paginated {
            items: rows.into_iter().map(UserCredential::from).collect(),
            total: u64::try_from(total).unwrap_or(0),
        })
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

    async fn update_credential_secret_data(
        &mut self,
        id: CredentialId,
        secret_data: &[u8],
    ) -> Result<bool, CoreError> {
        let res = sqlx::query("UPDATE user_credentials SET secret_data = $2 WHERE id = $1")
            .bind(id.as_uuid())
            .bind(secret_data)
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlx_error(&err, "update_credential_secret_data"))?;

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
