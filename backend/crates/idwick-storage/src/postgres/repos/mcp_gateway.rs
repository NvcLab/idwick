use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::domain::{McpAccessBundle, McpServer, UserMcpConnection};
use idwick_core::ids::{McpAccessBundleId, McpServerId, UserId};
use idwick_core::ports::{McpAccessBundleRepo, McpServerRepo, Paginated, UserMcpConnectionRepo};
use uuid::Uuid;

use crate::postgres::PostgresUnitOfWork;
use crate::postgres::rows::{
    McpAccessBundleRow, McpServerRow, UserMcpConnectionRow, map_sqlx_error,
};

#[async_trait]
impl McpServerRepo for PostgresUnitOfWork {
    async fn create_mcp_server(&mut self, server: &McpServer) -> Result<(), CoreError> {
        sqlx::query(
            r#"
            INSERT INTO mcp_gateway_servers (
                id, slug, name, upstream_url, auth_type, kek_version, encrypted_credentials,
                enabled, timeout_secs, allowed_roles, allowed_tools, denied_tools,
                created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
            "#,
        )
        .bind(server.id.as_uuid())
        .bind(&server.slug)
        .bind(&server.name)
        .bind(&server.upstream_url)
        .bind(server.auth_type.as_str())
        .bind(server.kek_version)
        .bind(&server.encrypted_credentials)
        .bind(server.enabled)
        .bind(server.timeout_secs)
        .bind(&server.allowed_roles)
        .bind(&server.allowed_tools)
        .bind(&server.denied_tools)
        .bind(server.created_at)
        .bind(server.updated_at)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "create_mcp_server"))?;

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
            WHERE id = $1
            "#,
        )
        .bind(id.as_uuid())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_mcp_server_by_id"))?;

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
            WHERE slug = $1
            "#,
        )
        .bind(slug)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_mcp_server_by_slug"))?;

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
        .map_err(|err| map_sqlx_error(&err, "list_mcp_servers"))?;

        rows.into_iter().map(McpServer::try_from).collect()
    }

    async fn update_mcp_server(&mut self, server: &McpServer) -> Result<bool, CoreError> {
        let res = sqlx::query(
            r#"
            UPDATE mcp_gateway_servers
            SET slug = $2,
                name = $3,
                upstream_url = $4,
                auth_type = $5,
                kek_version = $6,
                encrypted_credentials = $7,
                enabled = $8,
                timeout_secs = $9,
                allowed_roles = $10,
                allowed_tools = $11,
                denied_tools = $12,
                updated_at = $13
            WHERE id = $1
            "#,
        )
        .bind(server.id.as_uuid())
        .bind(&server.slug)
        .bind(&server.name)
        .bind(&server.upstream_url)
        .bind(server.auth_type.as_str())
        .bind(server.kek_version)
        .bind(&server.encrypted_credentials)
        .bind(server.enabled)
        .bind(server.timeout_secs)
        .bind(&server.allowed_roles)
        .bind(&server.allowed_tools)
        .bind(&server.denied_tools)
        .bind(server.updated_at)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "update_mcp_server"))?;

        Ok(res.rows_affected() > 0)
    }

    async fn delete_mcp_server(&mut self, id: McpServerId) -> Result<bool, CoreError> {
        let res = sqlx::query(
            r#"
            DELETE FROM mcp_gateway_servers
            WHERE id = $1
            "#,
        )
        .bind(id.as_uuid())
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "delete_mcp_server"))?;

        Ok(res.rows_affected() > 0)
    }
}

#[async_trait]
impl McpAccessBundleRepo for PostgresUnitOfWork {
    async fn create_mcp_access_bundle(
        &mut self,
        bundle: &McpAccessBundle,
    ) -> Result<(), CoreError> {
        let server_ids: Vec<Uuid> = bundle.server_ids.iter().map(|id| id.as_uuid()).collect();
        let allowed_user_ids: Vec<Uuid> = bundle
            .allowed_user_ids
            .iter()
            .map(|id| id.as_uuid())
            .collect();

        sqlx::query(
            r#"
            INSERT INTO mcp_access_bundles (
                id, slug, name, description, enabled, server_ids, allowed_roles,
                allowed_user_ids, allow_tools, deny_tools, step_up_tools,
                created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
            "#,
        )
        .bind(bundle.id.as_uuid())
        .bind(&bundle.slug)
        .bind(&bundle.name)
        .bind(&bundle.description)
        .bind(bundle.enabled)
        .bind(&server_ids)
        .bind(&bundle.allowed_roles)
        .bind(&allowed_user_ids)
        .bind(&bundle.allow_tools)
        .bind(&bundle.deny_tools)
        .bind(&bundle.step_up_tools)
        .bind(bundle.created_at)
        .bind(bundle.updated_at)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "create_mcp_access_bundle"))?;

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
            WHERE id = $1
            "#,
        )
        .bind(id.as_uuid())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_mcp_access_bundle_by_id"))?;

        Ok(row.map(McpAccessBundle::from))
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
            WHERE slug = $1
            "#,
        )
        .bind(slug)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_mcp_access_bundle_by_slug"))?;

        Ok(row.map(McpAccessBundle::from))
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
        .map_err(|err| map_sqlx_error(&err, "list_mcp_access_bundles"))?;

        Ok(rows.into_iter().map(McpAccessBundle::from).collect())
    }

    async fn update_mcp_access_bundle(
        &mut self,
        bundle: &McpAccessBundle,
    ) -> Result<bool, CoreError> {
        let server_ids: Vec<Uuid> = bundle.server_ids.iter().map(|id| id.as_uuid()).collect();
        let allowed_user_ids: Vec<Uuid> = bundle
            .allowed_user_ids
            .iter()
            .map(|id| id.as_uuid())
            .collect();

        let res = sqlx::query(
            r#"
            UPDATE mcp_access_bundles
            SET slug = $2,
                name = $3,
                description = $4,
                enabled = $5,
                server_ids = $6,
                allowed_roles = $7,
                allowed_user_ids = $8,
                allow_tools = $9,
                deny_tools = $10,
                step_up_tools = $11,
                updated_at = $12
            WHERE id = $1
            "#,
        )
        .bind(bundle.id.as_uuid())
        .bind(&bundle.slug)
        .bind(&bundle.name)
        .bind(&bundle.description)
        .bind(bundle.enabled)
        .bind(&server_ids)
        .bind(&bundle.allowed_roles)
        .bind(&allowed_user_ids)
        .bind(&bundle.allow_tools)
        .bind(&bundle.deny_tools)
        .bind(&bundle.step_up_tools)
        .bind(bundle.updated_at)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "update_mcp_access_bundle"))?;

        Ok(res.rows_affected() > 0)
    }

    async fn delete_mcp_access_bundle(&mut self, id: McpAccessBundleId) -> Result<bool, CoreError> {
        let res = sqlx::query(
            r#"
            DELETE FROM mcp_access_bundles
            WHERE id = $1
            "#,
        )
        .bind(id.as_uuid())
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "delete_mcp_access_bundle"))?;

        Ok(res.rows_affected() > 0)
    }
}

#[async_trait]
impl UserMcpConnectionRepo for PostgresUnitOfWork {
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
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            ON CONFLICT (user_id, mcp_server_id) DO UPDATE
            SET kek_version = EXCLUDED.kek_version,
                encrypted_credentials = EXCLUDED.encrypted_credentials,
                external_account_label = EXCLUDED.external_account_label,
                expires_at = EXCLUDED.expires_at,
                updated_at = EXCLUDED.updated_at
            "#,
        )
        .bind(conn.id.as_uuid())
        .bind(conn.user_id.as_uuid())
        .bind(conn.mcp_server_id.as_uuid())
        .bind(conn.kek_version)
        .bind(&conn.encrypted_credentials)
        .bind(&conn.external_account_label)
        .bind(conn.expires_at)
        .bind(conn.created_at)
        .bind(conn.updated_at)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "upsert_user_mcp_connection"))?;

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
            WHERE user_id = $1 AND mcp_server_id = $2
            "#,
        )
        .bind(user_id.as_uuid())
        .bind(mcp_server_id.as_uuid())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_user_mcp_connection"))?;

        Ok(row.map(UserMcpConnection::from))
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
            WHERE user_id = $1
            ORDER BY created_at ASC, id ASC
            "#,
        )
        .bind(user_id.as_uuid())
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_user_mcp_connections"))?;

        Ok(rows.into_iter().map(UserMcpConnection::from).collect())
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
        .map_err(|err| map_sqlx_error(&err, "count_all_user_mcp_connections"))?;

        let rows = sqlx::query_as::<_, UserMcpConnectionRow>(
            r#"
            SELECT id, user_id, mcp_server_id, kek_version, encrypted_credentials,
                   external_account_label, expires_at, created_at, updated_at
            FROM user_mcp_connections
            ORDER BY created_at ASC, id ASC
            LIMIT $1 OFFSET $2
            "#,
        )
        .bind(limit_i64)
        .bind(offset_i64)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_all_user_mcp_connections"))?;

        Ok(Paginated {
            items: rows.into_iter().map(UserMcpConnection::from).collect(),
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
            WHERE user_id = $1 AND mcp_server_id = $2
            "#,
        )
        .bind(user_id.as_uuid())
        .bind(mcp_server_id.as_uuid())
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "delete_user_mcp_connection"))?;

        Ok(res.rows_affected() > 0)
    }
}
