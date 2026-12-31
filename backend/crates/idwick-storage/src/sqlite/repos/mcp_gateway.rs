use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::domain::McpServer;
use idwick_core::ids::McpServerId;
use idwick_core::ports::McpServerRepo;

use crate::sqlite::SqliteUnitOfWork;
use crate::sqlite::rows::{McpServerRow, encode_json, map_sqlite_error, to_db_ts};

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
