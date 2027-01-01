//! Self-service Profile API for per-user delegated OAuth MCP connections
//! (`/api/v1/profile/mcp-connections`).
//!
//! Security invariants:
//! - Encrypted OAuth tokens (`access_token`, `refresh_token`, `client_secret`) are NEVER returned
//!   in any API response, error message, or audit log.
//! - Connections are strictly isolated by `(user_id, mcp_server_id)`.
//! - Any supplied `token_url` is validated against SSRF rules (`mcp_gateway.allow_private_upstreams`).

use std::collections::HashMap;

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use idwick_core::domain::{
    AuditLogEntry, McpAuthType, UserMcpConnection, UserMcpOAuthCredentials,
    validate_mcp_credential_secret, validate_mcp_external_account_label,
};
use idwick_core::ids::{AuditLogId, McpServerId, UserMcpConnectionId};
use idwick_core::secrets::SecretString;
use idwick_mcp_gateway::{
    McpCallerContext, McpGatewayError, encrypt_user_oauth_credentials,
    is_server_accessible_with_bundles, validate_upstream_url,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::http::extract_ip_and_ua;
use crate::http::problem::ApiProblem;
use crate::http::session::{AuthenticatedSession, reject_if_impersonated, verify_csrf};
use crate::routes::oidc::OptionalPeerIp;
use crate::state::AppState;

/// Sanitized status of an available MCP server and the current user's delegated OAuth connection.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProfileMcpConnectionDto {
    pub server_id: Uuid,
    pub slug: String,
    pub name: String,
    /// `"none" | "bearer_static" | "header_static" | "oauth_delegated"`.
    pub auth_type: String,
    /// `true` when this server accepts per-user delegated OAuth credentials.
    pub supports_user_connection: bool,
    /// `true` when the current user has stored delegated OAuth credentials for this server.
    pub connected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_account_label: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub expires_at: Option<OffsetDateTime>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub connected_at: Option<OffsetDateTime>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub updated_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProfileMcpConnectionsListResponse {
    pub items: Vec<ProfileMcpConnectionDto>,
}

/// Request payload to store or update the current user's delegated OAuth credentials for an MCP server.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct UpsertProfileMcpConnectionRequest {
    /// Upstream OAuth 2.0 access token (encrypted at rest; never returned).
    pub access_token: String,
    /// Optional upstream OAuth 2.0 refresh token (encrypted at rest; never returned).
    #[serde(default)]
    pub refresh_token: Option<String>,
    /// Optional upstream OAuth 2.0 token endpoint URL for transparent refresh (SSRF-validated).
    #[serde(default)]
    pub token_url: Option<String>,
    /// Optional OAuth client ID used during transparent refresh.
    #[serde(default)]
    pub client_id: Option<String>,
    /// Optional OAuth client secret used during transparent refresh (encrypted at rest; never returned).
    #[serde(default)]
    pub client_secret: Option<String>,
    /// Optional RFC 3339 expiry timestamp of `access_token`.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
    /// Optional human-readable label for the linked external account (e.g. `"alice@github"`).
    #[serde(default)]
    pub external_account_label: Option<String>,
}

impl std::fmt::Debug for UpsertProfileMcpConnectionRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpsertProfileMcpConnectionRequest")
            .field("access_token", &"[REDACTED]")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("token_url", &self.token_url)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("expires_at", &self.expires_at)
            .field("external_account_label", &self.external_account_label)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DeleteProfileMcpConnectionResponse {
    pub disconnected: bool,
}

fn map_url_error(err: McpGatewayError) -> ApiProblem {
    match err {
        McpGatewayError::InvalidUrl(msg) => ApiProblem::bad_request("invalid_token_url", msg),
        McpGatewayError::SsrfBlocked(msg) => ApiProblem::bad_request("ssrf_blocked", msg),
        other => ApiProblem::internal(other.to_string()),
    }
}

/// Lists enabled MCP servers available to the authenticated user and their delegated OAuth connection status.
#[utoipa::path(
    get,
    path = "/api/v1/profile/mcp-connections",
    tag = "Profile",
    security(("cookie_auth" = [])),
    responses(
        (status = 200, description = "Available MCP servers and user connection status", body = ProfileMcpConnectionsListResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn list_profile_mcp_connections(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
) -> Result<Json<ProfileMcpConnectionsListResponse>, ApiProblem> {
    let caller = McpCallerContext {
        user_id: auth.user.id,
        role: auth.user.role.as_str().to_owned(),
        scopes: vec![],
        acr: Some(auth.session.acr.clone()),
        raw_bearer_token: None,
    };

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let servers = tx
        .list_mcp_servers()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let bundles = tx
        .list_mcp_access_bundles()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let conns = tx
        .list_user_mcp_connections(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let conn_map: HashMap<McpServerId, UserMcpConnection> =
        conns.into_iter().map(|c| (c.mcp_server_id, c)).collect();

    let items = servers
        .into_iter()
        .filter(|s| is_server_accessible_with_bundles(s, &bundles, &caller))
        .map(|server| {
            let conn = conn_map.get(&server.id);
            ProfileMcpConnectionDto {
                server_id: server.id.as_uuid(),
                slug: server.slug,
                name: server.name,
                auth_type: server.auth_type.as_str().to_owned(),
                supports_user_connection: server.auth_type == McpAuthType::OauthDelegated,
                connected: conn.is_some(),
                external_account_label: conn.and_then(|c| c.external_account_label.clone()),
                expires_at: conn.and_then(|c| c.expires_at),
                connected_at: conn.map(|c| c.created_at),
                updated_at: conn.map(|c| c.updated_at),
            }
        })
        .collect();

    Ok(Json(ProfileMcpConnectionsListResponse { items }))
}

/// Stores or updates the authenticated user's delegated OAuth credentials for an `oauth_delegated` MCP server.
#[utoipa::path(
    put,
    path = "/api/v1/profile/mcp-connections/{server_id}",
    tag = "Profile",
    security(("cookie_auth" = []), ("csrf_token" = [])),
    params(("server_id" = Uuid, Path, description = "MCP server ID")),
    request_body = UpsertProfileMcpConnectionRequest,
    responses(
        (status = 200, description = "Delegated OAuth credentials stored", body = ProfileMcpConnectionDto),
        (status = 400, description = "Invalid input or server does not support delegated OAuth", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Forbidden or CSRF required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "MCP server not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn upsert_profile_mcp_connection(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    path: Result<Path<Uuid>, PathRejection>,
    payload: Result<Json<UpsertProfileMcpConnectionRequest>, JsonRejection>,
) -> Result<Json<ProfileMcpConnectionDto>, ApiProblem> {
    reject_if_impersonated(&auth.session)?;
    verify_csrf(&state, &headers)?;

    let Path(raw_server_id) =
        path.map_err(|_| ApiProblem::bad_request("invalid_id", "invalid MCP server ID"))?;
    let server_id = McpServerId::from_uuid(raw_server_id);

    let Json(req) =
        payload.map_err(|_| ApiProblem::bad_request("invalid_json", "invalid JSON payload"))?;

    let access_token = validate_mcp_credential_secret(&req.access_token, "access_token")
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let refresh_token = req
        .refresh_token
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|s| validate_mcp_credential_secret(s, "refresh_token"))
        .transpose()
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let client_id = req
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| validate_mcp_credential_secret(s, "client_id"))
        .transpose()
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let client_secret = req
        .client_secret
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|s| validate_mcp_credential_secret(s, "client_secret"))
        .transpose()
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let external_account_label =
        validate_mcp_external_account_label(req.external_account_label.as_deref())
            .map_err(|err| ApiProblem::from_core_error(&err))?;

    let runtime = state.runtime_config.load();
    let token_url = match req
        .token_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let parsed = validate_upstream_url(raw, runtime.mcp_gateway.allow_private_upstreams)
                .map_err(map_url_error)?;
            Some(parsed.to_string())
        }
        None => None,
    };

    let caller = McpCallerContext {
        user_id: auth.user.id,
        role: auth.user.role.as_str().to_owned(),
        scopes: vec![],
        acr: Some(auth.session.acr.clone()),
        raw_bearer_token: None,
    };

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let Some(server) = tx
        .find_mcp_server_by_id(server_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "mcp_server_not_found",
            "MCP server not found",
        ));
    };
    let bundles = tx
        .list_mcp_access_bundles()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if !is_server_accessible_with_bundles(&server, &bundles, &caller) {
        let _ = tx.rollback().await;
        return Err(ApiProblem::forbidden(
            "mcp_server_forbidden",
            "MCP server is disabled or not permitted for this user",
        ));
    }

    if server.auth_type != McpAuthType::OauthDelegated {
        let _ = tx.rollback().await;
        return Err(ApiProblem::bad_request(
            "mcp_server_not_oauth_delegated",
            "this MCP server does not use oauth_delegated authentication",
        ));
    }

    let oauth_creds = UserMcpOAuthCredentials {
        access_token: SecretString::from(access_token),
        refresh_token: refresh_token
            .as_ref()
            .map(|s| SecretString::from(s.clone())),
        token_url,
        client_id,
        client_secret: client_secret.map(SecretString::from),
        expires_at: req.expires_at,
    };

    let (kek_version, encrypted_credentials) =
        encrypt_user_oauth_credentials(state.key_manager.cipher(), &oauth_creds)
            .map_err(|err| ApiProblem::internal(err.to_string()))?;

    let now = state.clock.now();
    let conn = UserMcpConnection {
        id: UserMcpConnectionId::new_at(now),
        user_id: auth.user.id,
        mcp_server_id: server.id,
        kek_version,
        encrypted_credentials,
        external_account_label,
        expires_at: req.expires_at,
        created_at: now,
        updated_at: now,
    };

    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    tx.upsert_user_mcp_connection(&conn)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let stored = tx
        .find_user_mcp_connection(auth.user.id, server.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .unwrap_or(conn);

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(auth.user.id),
        event_type: "mcp.connection.connected".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "server_id": server.id.to_string(),
            "slug": server.slug,
            "has_refresh_token": refresh_token.is_some(),
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(ProfileMcpConnectionDto {
        server_id: server.id.as_uuid(),
        slug: server.slug,
        name: server.name,
        auth_type: server.auth_type.as_str().to_owned(),
        supports_user_connection: true,
        connected: true,
        external_account_label: stored.external_account_label,
        expires_at: stored.expires_at,
        connected_at: Some(stored.created_at),
        updated_at: Some(stored.updated_at),
    }))
}

/// Disconnects and immediately deletes the authenticated user's stored OAuth tokens for an MCP server.
#[utoipa::path(
    delete,
    path = "/api/v1/profile/mcp-connections/{server_id}",
    tag = "Profile",
    security(("cookie_auth" = []), ("csrf_token" = [])),
    params(("server_id" = Uuid, Path, description = "MCP server ID")),
    responses(
        (status = 200, description = "Delegated OAuth connection disconnected", body = DeleteProfileMcpConnectionResponse),
        (status = 400, description = "Invalid server ID", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Connection not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn delete_profile_mcp_connection(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Json<DeleteProfileMcpConnectionResponse>, ApiProblem> {
    reject_if_impersonated(&auth.session)?;
    verify_csrf(&state, &headers)?;

    let Path(raw_server_id) =
        path.map_err(|_| ApiProblem::bad_request("invalid_id", "invalid MCP server ID"))?;
    let server_id = McpServerId::from_uuid(raw_server_id);

    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let deleted = tx
        .delete_user_mcp_connection(auth.user.id, server_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    if !deleted {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "mcp_connection_not_found",
            "MCP connection not found",
        ));
    }

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(auth.user.id),
        event_type: "mcp.connection.disconnected".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "server_id": server_id.to_string(),
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(DeleteProfileMcpConnectionResponse {
        disconnected: true,
    }))
}
