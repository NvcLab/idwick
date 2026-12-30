use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::domain::{
    User, UserAccountStatus, validate_suspended_reason, validate_user_preferences,
};
use idwick_core::ids::UserId;
use idwick_core::ports::{Paginated, UserListFilter, UserRepo};
use time::OffsetDateTime;

use crate::sqlite::SqliteUnitOfWork;
use crate::sqlite::rows::{UserRow, encode_json, map_sqlite_error, to_db_ts, to_db_ts_opt};

fn escape_like_pattern_lower(input: &str) -> String {
    let lower = input.to_lowercase();
    let mut out = String::with_capacity(lower.len() + 2);
    out.push('%');
    for ch in lower.chars() {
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
impl UserRepo for SqliteUnitOfWork {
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
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)
            RETURNING
                id, username, display_name, avatar_url, email, email_verified_at,
                role, status, suspended_until, suspended_reason, suspended_reason_public,
                suspended_by, suspended_at, deletion_requested_at, scheduled_deletion_at,
                locale, zoneinfo, preferences, created_at, updated_at
            "#,
        )
        .bind(user.id.as_uuid().to_string())
        .bind(&user.username)
        .bind(&user.display_name)
        .bind(&user.avatar_url)
        .bind(&user.email)
        .bind(to_db_ts_opt(user.email_verified_at)?)
        .bind(user.role.as_str())
        .bind(user.status.as_str())
        .bind(to_db_ts_opt(user.suspended_until)?)
        .bind(&user.suspended_reason)
        .bind(user.suspended_reason_public)
        .bind(user.suspended_by.map(|id| id.as_uuid().to_string()))
        .bind(to_db_ts_opt(user.suspended_at)?)
        .bind(to_db_ts_opt(user.deletion_requested_at)?)
        .bind(to_db_ts_opt(user.scheduled_deletion_at)?)
        .bind(&user.locale)
        .bind(&user.zoneinfo)
        .bind(encode_json(&user.preferences)?)
        .bind(to_db_ts(user.created_at)?)
        .bind(to_db_ts(user.updated_at)?)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "create_user"))?;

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
            WHERE id = ?1
            "#,
        )
        .bind(id.as_uuid().to_string())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "find_user_by_id"))?;

        row.map(User::try_from).transpose()
    }

    async fn find_user_by_id_for_update(&mut self, id: UserId) -> Result<Option<User>, CoreError> {
        self.find_user_by_id(id).await
    }

    async fn find_users_by_ids(&mut self, ids: &[UserId]) -> Result<Vec<User>, CoreError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let raw_ids: Vec<String> = ids.iter().map(|id| id.as_uuid().to_string()).collect();
        let ids_json = encode_json(&raw_ids)?;
        let rows = sqlx::query_as::<_, UserRow>(
            r#"
            SELECT
                id, username, display_name, avatar_url, email, email_verified_at,
                role, status, suspended_until, suspended_reason, suspended_reason_public,
                suspended_by, suspended_at, deletion_requested_at, scheduled_deletion_at,
                locale, zoneinfo, preferences, created_at, updated_at
            FROM users
            WHERE id IN (SELECT value FROM json_each(?1))
            ORDER BY created_at DESC, id DESC
            "#,
        )
        .bind(ids_json)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "find_users_by_ids"))?;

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
            WHERE LOWER(username) = LOWER(?1)
            "#,
        )
        .bind(username)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "find_user_by_username"))?;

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
            WHERE LOWER(email) = LOWER(?1)
            ORDER BY created_at ASC, id ASC
            "#,
        )
        .bind(email)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "find_users_by_email"))?;

        rows.into_iter().map(User::try_from).collect()
    }

    async fn list_users(&mut self, filter: &UserListFilter) -> Result<Paginated<User>, CoreError> {
        let trimmed_query = filter
            .query
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty());
        let role_str = filter.role.map(|r| r.as_str());
        let status_str = filter.status.map(|s| s.as_str());
        let now_us = to_db_ts_opt(filter.now)?;
        let limit = i64::from(filter.limit.min(500));
        let offset = i64::try_from(filter.offset)
            .map_err(|_| CoreError::InvalidInput("offset out of range".into()))?;

        // SQLite's built-in `LOWER()` only folds ASCII A-Z. When the search query contains
        // non-ASCII Unicode characters (e.g. Cyrillic `Ирина`), filter role/status in SQL and
        // apply full Unicode case-folding in Rust so `Ирина` matches `Ирина`, `ирина`, and `ИРИНА`
        // with accurate pagination and total counts.
        if let Some(raw_query) = trimmed_query
            && !raw_query.is_ascii()
        {
            let needle = raw_query.to_lowercase();
            let rows = sqlx::query_as::<_, UserRow>(
                r#"
                SELECT
                    id, username, display_name, avatar_url, email, email_verified_at,
                    role, status, suspended_until, suspended_reason, suspended_reason_public,
                    suspended_by, suspended_at, deletion_requested_at, scheduled_deletion_at,
                    locale, zoneinfo, preferences, created_at, updated_at
                FROM users
                WHERE (?1 IS NULL OR role = ?1)
                  AND (
                        ?2 IS NULL
                        OR (?3 IS NULL AND status = ?2)
                        OR (
                            ?3 IS NOT NULL
                            AND (
                                (?2 = 'active' AND (status = 'active' OR (status = 'suspended' AND suspended_until IS NOT NULL AND suspended_until <= ?3)))
                                OR (?2 = 'suspended' AND status = 'suspended' AND (suspended_until IS NULL OR suspended_until > ?3))
                                OR (?2 = 'banned' AND status = 'banned')
                                OR (?2 = 'pending_deletion' AND status = 'pending_deletion')
                            )
                        )
                      )
                ORDER BY created_at DESC, id DESC
                "#,
            )
            .bind(role_str)
            .bind(status_str)
            .bind(now_us)
            .fetch_all(self.conn())
            .await
            .map_err(|err| map_sqlite_error(&err, "list_users_unicode"))?;

            let matched: Vec<User> = rows
                .into_iter()
                .map(User::try_from)
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .filter(|u| {
                    u.username
                        .as_deref()
                        .is_some_and(|s| s.to_lowercase().contains(&needle))
                        || u.email
                            .as_deref()
                            .is_some_and(|s| s.to_lowercase().contains(&needle))
                        || u.display_name
                            .as_deref()
                            .is_some_and(|s| s.to_lowercase().contains(&needle))
                })
                .collect();

            let total = u64::try_from(matched.len()).unwrap_or(u64::MAX);
            let offset_usize = usize::try_from(offset).unwrap_or(usize::MAX);
            let limit_usize = usize::try_from(limit).unwrap_or(0);
            let items = matched
                .into_iter()
                .skip(offset_usize)
                .take(limit_usize)
                .collect();
            return Ok(Paginated { items, total });
        }

        let search_pattern = trimmed_query.map(escape_like_pattern_lower);

        let total: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM users
            WHERE (?1 IS NULL OR role = ?1)
              AND (
                    ?2 IS NULL
                    OR LOWER(username) LIKE ?2 ESCAPE '\'
                    OR LOWER(email) LIKE ?2 ESCAPE '\'
                    OR LOWER(display_name) LIKE ?2 ESCAPE '\'
                  )
              AND (
                    ?3 IS NULL
                    OR (?4 IS NULL AND status = ?3)
                    OR (
                        ?4 IS NOT NULL
                        AND (
                            (?3 = 'active' AND (status = 'active' OR (status = 'suspended' AND suspended_until IS NOT NULL AND suspended_until <= ?4)))
                            OR (?3 = 'suspended' AND status = 'suspended' AND (suspended_until IS NULL OR suspended_until > ?4))
                            OR (?3 = 'banned' AND status = 'banned')
                            OR (?3 = 'pending_deletion' AND status = 'pending_deletion')
                        )
                    )
                  )
            "#,
        )
        .bind(role_str)
        .bind(&search_pattern)
        .bind(status_str)
        .bind(now_us)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "list_users_count"))?;

        let rows = sqlx::query_as::<_, UserRow>(
            r#"
            SELECT
                id, username, display_name, avatar_url, email, email_verified_at,
                role, status, suspended_until, suspended_reason, suspended_reason_public,
                suspended_by, suspended_at, deletion_requested_at, scheduled_deletion_at,
                locale, zoneinfo, preferences, created_at, updated_at
            FROM users
            WHERE (?1 IS NULL OR role = ?1)
              AND (
                    ?2 IS NULL
                    OR LOWER(username) LIKE ?2 ESCAPE '\'
                    OR LOWER(email) LIKE ?2 ESCAPE '\'
                    OR LOWER(display_name) LIKE ?2 ESCAPE '\'
                  )
              AND (
                    ?3 IS NULL
                    OR (?4 IS NULL AND status = ?3)
                    OR (
                        ?4 IS NOT NULL
                        AND (
                            (?3 = 'active' AND (status = 'active' OR (status = 'suspended' AND suspended_until IS NOT NULL AND suspended_until <= ?4)))
                            OR (?3 = 'suspended' AND status = 'suspended' AND (suspended_until IS NULL OR suspended_until > ?4))
                            OR (?3 = 'banned' AND status = 'banned')
                            OR (?3 = 'pending_deletion' AND status = 'pending_deletion')
                        )
                    )
                  )
            ORDER BY created_at DESC, id DESC
            LIMIT ?5 OFFSET ?6
            "#,
        )
        .bind(role_str)
        .bind(&search_pattern)
        .bind(status_str)
        .bind(now_us)
        .bind(limit)
        .bind(offset)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "list_users"))?;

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
            .map_err(|err| map_sqlite_error(&err, "count_admins"))?;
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
                    OR (status = 'suspended' AND suspended_until IS NOT NULL AND suspended_until <= ?1)
                  )
            "#,
        )
        .bind(to_db_ts(now)?)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "count_active_admins"))?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    async fn lock_admin_role_changes(&mut self) -> Result<(), CoreError> {
        // Write transactions already hold the single-writer BEGIN IMMEDIATE lock.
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
                username = ?2,
                display_name = ?3,
                avatar_url = ?4,
                email = ?5,
                email_verified_at = ?6,
                role = ?7,
                status = ?8,
                suspended_until = ?9,
                suspended_reason = ?10,
                suspended_reason_public = ?11,
                suspended_by = ?12,
                suspended_at = ?13,
                deletion_requested_at = ?14,
                scheduled_deletion_at = ?15,
                locale = ?16,
                zoneinfo = ?17,
                preferences = ?18,
                updated_at = ?19
            WHERE id = ?1
            RETURNING
                id, username, display_name, avatar_url, email, email_verified_at,
                role, status, suspended_until, suspended_reason, suspended_reason_public,
                suspended_by, suspended_at, deletion_requested_at, scheduled_deletion_at,
                locale, zoneinfo, preferences, created_at, updated_at
            "#,
        )
        .bind(user.id.as_uuid().to_string())
        .bind(&user.username)
        .bind(&user.display_name)
        .bind(&user.avatar_url)
        .bind(&user.email)
        .bind(to_db_ts_opt(user.email_verified_at)?)
        .bind(user.role.as_str())
        .bind(user.status.as_str())
        .bind(to_db_ts_opt(user.suspended_until)?)
        .bind(&user.suspended_reason)
        .bind(user.suspended_reason_public)
        .bind(user.suspended_by.map(|id| id.as_uuid().to_string()))
        .bind(to_db_ts_opt(user.suspended_at)?)
        .bind(to_db_ts_opt(user.deletion_requested_at)?)
        .bind(to_db_ts_opt(user.scheduled_deletion_at)?)
        .bind(&user.locale)
        .bind(&user.zoneinfo)
        .bind(encode_json(&user.preferences)?)
        .bind(to_db_ts(user.updated_at)?)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "update_user"))?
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
        let now_us = to_db_ts(now)?;
        let row = sqlx::query_as::<_, UserRow>(
            r#"
            UPDATE users
            SET
                status = 'suspended',
                suspended_until = ?2,
                suspended_reason = ?3,
                suspended_reason_public = ?4,
                suspended_by = ?5,
                suspended_at = ?6,
                deletion_requested_at = NULL,
                scheduled_deletion_at = NULL,
                updated_at = ?6
            WHERE id = ?1
            RETURNING
                id, username, display_name, avatar_url, email, email_verified_at,
                role, status, suspended_until, suspended_reason, suspended_reason_public,
                suspended_by, suspended_at, deletion_requested_at, scheduled_deletion_at,
                locale, zoneinfo, preferences, created_at, updated_at
            "#,
        )
        .bind(id.as_uuid().to_string())
        .bind(to_db_ts_opt(suspended_until)?)
        .bind(&validated_reason)
        .bind(reason_public && validated_reason.is_some())
        .bind(actor_id.map(|uid| uid.as_uuid().to_string()))
        .bind(now_us)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "suspend_user"))?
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
        let now_us = to_db_ts(now)?;
        let row = sqlx::query_as::<_, UserRow>(
            r#"
            UPDATE users
            SET
                status = 'banned',
                suspended_until = NULL,
                suspended_reason = ?2,
                suspended_reason_public = ?3,
                suspended_by = ?4,
                suspended_at = ?5,
                deletion_requested_at = NULL,
                scheduled_deletion_at = NULL,
                updated_at = ?5
            WHERE id = ?1
            RETURNING
                id, username, display_name, avatar_url, email, email_verified_at,
                role, status, suspended_until, suspended_reason, suspended_reason_public,
                suspended_by, suspended_at, deletion_requested_at, scheduled_deletion_at,
                locale, zoneinfo, preferences, created_at, updated_at
            "#,
        )
        .bind(id.as_uuid().to_string())
        .bind(&validated_reason)
        .bind(reason_public && validated_reason.is_some())
        .bind(actor_id.map(|uid| uid.as_uuid().to_string()))
        .bind(now_us)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "ban_user"))?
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
                suspended_reason_public = 0,
                suspended_by = NULL,
                suspended_at = NULL,
                deletion_requested_at = NULL,
                scheduled_deletion_at = NULL,
                updated_at = ?2
            WHERE id = ?1
            RETURNING
                id, username, display_name, avatar_url, email, email_verified_at,
                role, status, suspended_until, suspended_reason, suspended_reason_public,
                suspended_by, suspended_at, deletion_requested_at, scheduled_deletion_at,
                locale, zoneinfo, preferences, created_at, updated_at
            "#,
        )
        .bind(id.as_uuid().to_string())
        .bind(to_db_ts(now)?)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "unsuspend_user"))?
        .ok_or_else(|| CoreError::NotFound(format!("user {id}")))?;

        User::try_from(row)
    }

    async fn reset_expired_suspensions(&mut self, now: OffsetDateTime) -> Result<u64, CoreError> {
        let now_us = to_db_ts(now)?;
        let res = sqlx::query(
            r#"
            UPDATE users
            SET
                status = 'active',
                suspended_until = NULL,
                suspended_reason = NULL,
                suspended_reason_public = 0,
                suspended_by = NULL,
                suspended_at = NULL,
                updated_at = ?1
            WHERE status = 'suspended'
              AND suspended_until IS NOT NULL
              AND suspended_until <= ?1
            "#,
        )
        .bind(now_us)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "reset_expired_suspensions"))?;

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
                suspended_reason_public = 0,
                suspended_by = NULL,
                suspended_at = NULL,
                deletion_requested_at = ?2,
                scheduled_deletion_at = ?3,
                updated_at = ?4
            WHERE id = ?1
            RETURNING
                id, username, display_name, avatar_url, email, email_verified_at,
                role, status, suspended_until, suspended_reason, suspended_reason_public,
                suspended_by, suspended_at, deletion_requested_at, scheduled_deletion_at,
                locale, zoneinfo, preferences, created_at, updated_at
            "#,
        )
        .bind(id.as_uuid().to_string())
        .bind(to_db_ts(requested_at)?)
        .bind(to_db_ts(scheduled_deletion_at)?)
        .bind(to_db_ts(now)?)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "schedule_user_deletion"))?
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
                suspended_reason_public = 0,
                suspended_by = NULL,
                suspended_at = NULL,
                deletion_requested_at = NULL,
                scheduled_deletion_at = NULL,
                updated_at = ?2
            WHERE id = ?1
            RETURNING
                id, username, display_name, avatar_url, email, email_verified_at,
                role, status, suspended_until, suspended_reason, suspended_reason_public,
                suspended_by, suspended_at, deletion_requested_at, scheduled_deletion_at,
                locale, zoneinfo, preferences, created_at, updated_at
            "#,
        )
        .bind(id.as_uuid().to_string())
        .bind(to_db_ts(now)?)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "cancel_user_deletion"))?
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
              AND scheduled_deletion_at <= ?1
            ORDER BY scheduled_deletion_at ASC, id ASC
            LIMIT ?2
            "#,
        )
        .bind(to_db_ts(now)?)
        .bind(limit)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "find_users_due_for_deletion"))?;

        rows.into_iter().map(User::try_from).collect()
    }

    async fn delete_user(&mut self, id: UserId) -> Result<bool, CoreError> {
        let res = sqlx::query("DELETE FROM users WHERE id = ?1")
            .bind(id.as_uuid().to_string())
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlite_error(&err, "delete_user"))?;

        Ok(res.rows_affected() > 0)
    }
}
