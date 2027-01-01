use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::domain::{McpAccessBundle, McpServer, UserMcpConnection};
use idwick_core::ids::{McpAccessBundleId, McpServerId, UserId};
use idwick_core::ports::{McpAccessBundleRepo, McpServerRepo, Paginated, UserMcpConnectionRepo};

use crate::sqlite::SqliteUnitOfWork;
use crate::sqlite::rows::{
    McpAccessBundleRow, McpServerRow, UserMcpConnectionRow, encode_json, map_sqlite_error,
    to_db_ts, to_db_ts_opt,
};

#[async_trait]
impl McpServerRepo for SqliteUnitOfWork {
    async fn create_mcp_server(&mut self, server: &McpServer) -> Result<(), CoreError> {
        sqlx::query(
            r#"
            INSERT INTO mcp_gateway_servers (
                id, slug, name, upstream_url, auth_type, kek_version, encrypted_credentials,
                enabled, timeout_secs, allowed_roles, allowed_tools, denied_tools,
                created_at, updated_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
            "#,
        )
        .bind(server.id.as_uuid().to_string())
        .bind(&server.slug)
        .bind(&server.name)
        .bind(&server.upstream_url)
        .bind(server.auth_type.as_str())
        .bind(server.kek_version.map(i64::from))
        .bind(&server.encrypted_credentials)
        .bind(i64::from(server.enabled))
        .bind(i64::from(server.timeout_secs))
        .bind(encode_json(&server.allowed_roles)?)
        .bind(encode_json(&server.allowed_tools)?)
        .bind(encode_json(&server.denied_tools)?)
        .bind(to_db_ts(server.created_at)?)
        .bind(to_db_ts(server.updated_at)?)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "create_mcp_server"))?;

        Ok(())
    }

    async fn find_mcp_server_by_id(
        &mut self,
        id: McpServerId,
    ) -> Result<Option<McpServer>, CoreError> {
        let row = sqlx::query_as::<_, McpServerRow>(
            r#"
            SELECT id, slug, name, upstream_url, auth_type, kek_version, encrypted_credentials,
                   enabled, timeout_secs, allowed_roles, allowed_tools, denied_tools,
                   created_at, updated_at
            FROM mcp_gateway_servers
            WHERE id = ?1
            "#,
        )
        .bind(id.as_uuid().to_string())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "find_mcp_server_by_id"))?;

        row.map(McpServer::try_from).transpose()
    }

    async fn find_mcp_server_by_slug(
        &mut self,
        slug: &str,
    ) -> Result<Option<McpServer>, CoreError> {
        let row = sqlx::query_as::<_, McpServerRow>(
            r#"
            SELECT id, slug, name, upstream_url, auth_type, kek_version, encrypted_credentials,
                   enabled, timeout_secs, allowed_roles, allowed_tools, denied_tools,
                   created_at, updated_at
            FROM mcp_gateway_servers
            WHERE slug = ?1
            "#,
        )
        .bind(slug)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "find_mcp_server_by_slug"))?;

        row.map(McpServer::try_from).transpose()
    }

    async fn list_mcp_servers(&mut self) -> Result<Vec<McpServer>, CoreError> {
        let rows = sqlx::query_as::<_, McpServerRow>(
            r#"
            SELECT id, slug, name, upstream_url, auth_type, kek_version, encrypted_credentials,
                   enabled, timeout_secs, allowed_roles, allowed_tools, denied_tools,
                   created_at, updated_at
            FROM mcp_gateway_servers
            ORDER BY slug ASC, id ASC
            "#,
        )
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "list_mcp_servers"))?;

        rows.into_iter().map(McpServer::try_from).collect()
    }

    async fn update_mcp_server(&mut self, server: &McpServer) -> Result<bool, CoreError> {
        let res = sqlx::query(
            r#"
            UPDATE mcp_gateway_servers
            SET slug = ?2,
                name = ?3,
                upstream_url = ?4,
                auth_type = ?5,
                kek_version = ?6,
                encrypted_credentials = ?7,
                enabled = ?8,
                timeout_secs = ?9,
                allowed_roles = ?10,
                allowed_tools = ?11,
                denied_tools = ?12,
                updated_at = ?13
            WHERE id = ?1
            "#,
        )
        .bind(server.id.as_uuid().to_string())
        .bind(&server.slug)
        .bind(&server.name)
        .bind(&server.upstream_url)
        .bind(server.auth_type.as_str())
        .bind(server.kek_version.map(i64::from))
        .bind(&server.encrypted_credentials)
        .bind(i64::from(server.enabled))
        .bind(i64::from(server.timeout_secs))
        .bind(encode_json(&server.allowed_roles)?)
        .bind(encode_json(&server.allowed_tools)?)
        .bind(encode_json(&server.denied_tools)?)
        .bind(to_db_ts(server.updated_at)?)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "update_mcp_server"))?;

        Ok(res.rows_affected() > 0)
    }

    async fn delete_mcp_server(&mut self, id: McpServerId) -> Result<bool, CoreError> {
        let res = sqlx::query(
            r#"
            DELETE FROM mcp_gateway_servers
            WHERE id = ?1
            "#,
        )
        .bind(id.as_uuid().to_string())
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "delete_mcp_server"))?;

        Ok(res.rows_affected() > 0)
    }
}

#[async_trait]
impl McpAccessBundleRepo for SqliteUnitOfWork {
    async fn create_mcp_access_bundle(
        &mut self,
        bundle: &McpAccessBundle,
    ) -> Result<(), CoreError> {
        let server_ids: Vec<String> = bundle
            .server_ids
            .iter()
            .map(|id| id.as_uuid().to_string())
            .collect();
        let allowed_user_ids: Vec<String> = bundle
            .allowed_user_ids
            .iter()
            .map(|id| id.as_uuid().to_string())
            .collect();

        sqlx::query(
            r#"
            INSERT INTO mcp_access_bundles (
                id, slug, name, description, enabled, server_ids, allowed_roles,
                allowed_user_ids, allow_tools, deny_tools, step_up_tools,
                created_at, updated_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
            "#,
        )
        .bind(bundle.id.as_uuid().to_string())
        .bind(&bundle.slug)
        .bind(&bundle.name)
        .bind(&bundle.description)
        .bind(i64::from(bundle.enabled))
        .bind(encode_json(&server_ids)?)
        .bind(encode_json(&bundle.allowed_roles)?)
        .bind(encode_json(&allowed_user_ids)?)
        .bind(encode_json(&bundle.allow_tools)?)
        .bind(encode_json(&bundle.deny_tools)?)
        .bind(encode_json(&bundle.step_up_tools)?)
        .bind(to_db_ts(bundle.created_at)?)
        .bind(to_db_ts(bundle.updated_at)?)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "create_mcp_access_bundle"))?;

        Ok(())
    }

    async fn find_mcp_access_bundle_by_id(
        &mut self,
        id: McpAccessBundleId,
    ) -> Result<Option<McpAccessBundle>, CoreError> {
        let row = sqlx::query_as::<_, McpAccessBundleRow>(
            r#"
            SELECT id, slug, name, description, enabled, server_ids, allowed_roles,
                   allowed_user_ids, allow_tools, deny_tools, step_up_tools,
                   created_at, updated_at
            FROM mcp_access_bundles
            WHERE id = ?1
            "#,
        )
        .bind(id.as_uuid().to_string())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "find_mcp_access_bundle_by_id"))?;

        row.map(McpAccessBundle::try_from).transpose()
    }

    async fn find_mcp_access_bundle_by_slug(
        &mut self,
        slug: &str,
    ) -> Result<Option<McpAccessBundle>, CoreError> {
        let row = sqlx::query_as::<_, McpAccessBundleRow>(
            r#"
            SELECT id, slug, name, description, enabled, server_ids, allowed_roles,
                   allowed_user_ids, allow_tools, deny_tools, step_up_tools,
                   created_at, updated_at
            FROM mcp_access_bundles
            WHERE slug = ?1
            "#,
        )
        .bind(slug)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "find_mcp_access_bundle_by_slug"))?;

        row.map(McpAccessBundle::try_from).transpose()
    }

    async fn list_mcp_access_bundles(&mut self) -> Result<Vec<McpAccessBundle>, CoreError> {
        let rows = sqlx::query_as::<_, McpAccessBundleRow>(
            r#"
            SELECT id, slug, name, description, enabled, server_ids, allowed_roles,
                   allowed_user_ids, allow_tools, deny_tools, step_up_tools,
                   created_at, updated_at
            FROM mcp_access_bundles
            ORDER BY slug ASC, id ASC
            "#,
        )
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "list_mcp_access_bundles"))?;

        rows.into_iter().map(McpAccessBundle::try_from).collect()
    }

    async fn update_mcp_access_bundle(
        &mut self,
        bundle: &McpAccessBundle,
    ) -> Result<bool, CoreError> {
        let server_ids: Vec<String> = bundle
            .server_ids
            .iter()
            .map(|id| id.as_uuid().to_string())
            .collect();
        let allowed_user_ids: Vec<String> = bundle
            .allowed_user_ids
            .iter()
            .map(|id| id.as_uuid().to_string())
            .collect();

        let res = sqlx::query(
            r#"
            UPDATE mcp_access_bundles
            SET slug = ?2,
                name = ?3,
                description = ?4,
                enabled = ?5,
                server_ids = ?6,
                allowed_roles = ?7,
                allowed_user_ids = ?8,
                allow_tools = ?9,
                deny_tools = ?10,
                step_up_tools = ?11,
                updated_at = ?12
            WHERE id = ?1
            "#,
        )
        .bind(bundle.id.as_uuid().to_string())
        .bind(&bundle.slug)
        .bind(&bundle.name)
        .bind(&bundle.description)
        .bind(i64::from(bundle.enabled))
        .bind(encode_json(&server_ids)?)
        .bind(encode_json(&bundle.allowed_roles)?)
        .bind(encode_json(&allowed_user_ids)?)
        .bind(encode_json(&bundle.allow_tools)?)
        .bind(encode_json(&bundle.deny_tools)?)
        .bind(encode_json(&bundle.step_up_tools)?)
        .bind(to_db_ts(bundle.updated_at)?)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "update_mcp_access_bundle"))?;

        Ok(res.rows_affected() > 0)
    }

    async fn delete_mcp_access_bundle(&mut self, id: McpAccessBundleId) -> Result<bool, CoreError> {
        let res = sqlx::query(
            r#"
            DELETE FROM mcp_access_bundles
            WHERE id = ?1
            "#,
        )
        .bind(id.as_uuid().to_string())
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "delete_mcp_access_bundle"))?;

        Ok(res.rows_affected() > 0)
    }
}

#[async_trait]
impl UserMcpConnectionRepo for SqliteUnitOfWork {
    async fn upsert_user_mcp_connection(
        &mut self,
        conn: &UserMcpConnection,
    ) -> Result<(), CoreError> {
        sqlx::query(
            r#"
            INSERT INTO user_mcp_connections (
                id, user_id, mcp_server_id, kek_version, encrypted_credentials,
                external_account_label, expires_at, created_at, updated_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
            ON CONFLICT (user_id, mcp_server_id) DO UPDATE
            SET kek_version = excluded.kek_version,
                encrypted_credentials = excluded.encrypted_credentials,
                external_account_label = excluded.external_account_label,
                expires_at = excluded.expires_at,
                updated_at = excluded.updated_at
            "#,
        )
        .bind(conn.id.as_uuid().to_string())
        .bind(conn.user_id.as_uuid().to_string())
        .bind(conn.mcp_server_id.as_uuid().to_string())
        .bind(i64::from(conn.kek_version))
        .bind(&conn.encrypted_credentials)
        .bind(&conn.external_account_label)
        .bind(to_db_ts_opt(conn.expires_at)?)
        .bind(to_db_ts(conn.created_at)?)
        .bind(to_db_ts(conn.updated_at)?)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "upsert_user_mcp_connection"))?;

        Ok(())
    }

    async fn find_user_mcp_connection(
        &mut self,
        user_id: UserId,
        mcp_server_id: McpServerId,
    ) -> Result<Option<UserMcpConnection>, CoreError> {
        let row = sqlx::query_as::<_, UserMcpConnectionRow>(
            r#"
            SELECT id, user_id, mcp_server_id, kek_version, encrypted_credentials,
                   external_account_label, expires_at, created_at, updated_at
            FROM user_mcp_connections
            WHERE user_id = ?1 AND mcp_server_id = ?2
            "#,
        )
        .bind(user_id.as_uuid().to_string())
        .bind(mcp_server_id.as_uuid().to_string())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "find_user_mcp_connection"))?;

        row.map(UserMcpConnection::try_from).transpose()
    }

    async fn list_user_mcp_connections(
        &mut self,
        user_id: UserId,
    ) -> Result<Vec<UserMcpConnection>, CoreError> {
        let rows = sqlx::query_as::<_, UserMcpConnectionRow>(
            r#"
            SELECT id, user_id, mcp_server_id, kek_version, encrypted_credentials,
                   external_account_label, expires_at, created_at, updated_at
            FROM user_mcp_connections
            WHERE user_id = ?1
            ORDER BY created_at ASC, id ASC
            "#,
        )
        .bind(user_id.as_uuid().to_string())
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "list_user_mcp_connections"))?;

        rows.into_iter().map(UserMcpConnection::try_from).collect()
    }

    async fn list_all_user_mcp_connections(
        &mut self,
        limit: u32,
        offset: u64,
    ) -> Result<Paginated<UserMcpConnection>, CoreError> {
        let limit_i64 = i64::from(limit.clamp(1, 1000));
        let offset_i64 = i64::try_from(offset)
            .map_err(|_| CoreError::InvalidInput("offset out of range".into()))?;

        let total: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM user_mcp_connections
            "#,
        )
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "count_all_user_mcp_connections"))?;

        let rows = sqlx::query_as::<_, UserMcpConnectionRow>(
            r#"
            SELECT id, user_id, mcp_server_id, kek_version, encrypted_credentials,
                   external_account_label, expires_at, created_at, updated_at
            FROM user_mcp_connections
            ORDER BY created_at ASC, id ASC
            LIMIT ?1 OFFSET ?2
            "#,
        )
        .bind(limit_i64)
        .bind(offset_i64)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "list_all_user_mcp_connections"))?;

        let items = rows
            .into_iter()
            .map(UserMcpConnection::try_from)
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Paginated {
            items,
            total: u64::try_from(total).unwrap_or(0),
        })
    }

    async fn delete_user_mcp_connection(
        &mut self,
        user_id: UserId,
        mcp_server_id: McpServerId,
    ) -> Result<bool, CoreError> {
        let res = sqlx::query(
            r#"
            DELETE FROM user_mcp_connections
            WHERE user_id = ?1 AND mcp_server_id = ?2
            "#,
        )
        .bind(user_id.as_uuid().to_string())
        .bind(mcp_server_id.as_uuid().to_string())
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlite_error(&err, "delete_user_mcp_connection"))?;

        Ok(res.rows_affected() > 0)
    }
}
