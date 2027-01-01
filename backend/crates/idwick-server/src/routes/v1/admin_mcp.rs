//! RBAC-protected Admin API for Unified MCP Gateway upstream servers (`/api/v1/admin/mcp-servers`).
//!
//! Security invariants:
//! - Encrypted upstream credentials (`bearer_static` / `header_static`) are NEVER returned in any
//!   API response, error message, or audit log.
//! - All `upstream_url` values are validated against SSRF rules (`mcp_gateway.allow_private_upstreams`).

use std::str::FromStr;

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use idwick_core::domain::{
    AuditLogEntry, DEFAULT_MCP_SERVER_TIMEOUT_SECS, McpAuthType, McpServer, McpUpstreamCredentials,
    validate_mcp_credential_secret, validate_mcp_header_name, validate_mcp_server_name,
    validate_mcp_server_policy_list, validate_mcp_server_slug, validate_mcp_server_timeout_secs,
};
use idwick_core::ids::{AuditLogId, McpServerId};
use idwick_core::secrets::SecretString;
use idwick_mcp_gateway::{
    DEFAULT_TOOLS_CACHE_TTL_SECS, McpGatewayConfig, McpGatewayError, McpGatewayService,
    encrypt_credentials, validate_upstream_url,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::http::extract_ip_and_ua;
use crate::http::problem::ApiProblem;
use crate::http::session::{AdminSession, reject_if_impersonated, verify_csrf};
use crate::routes::oidc::OptionalPeerIp;
use crate::state::AppState;

/// Sanitized representation of a registered upstream MCP server (never exposes secrets).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminMcpServerDto {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub upstream_url: String,
    /// Upstream auth mode: `"none" | "bearer_static" | "header_static" | "oauth_delegated"`.
    pub auth_type: String,
    /// Whether encrypted credentials are stored in the AES-256-GCM vault.
    pub has_credentials: bool,
    pub enabled: bool,
    pub timeout_secs: i32,
    pub allowed_roles: Vec<String>,
    pub allowed_tools: Vec<String>,
    pub denied_tools: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl AdminMcpServerDto {
    fn from_domain(server: &McpServer) -> Self {
        Self {
            id: server.id.as_uuid(),
            slug: server.slug.clone(),
            name: server.name.clone(),
            upstream_url: server.upstream_url.clone(),
            auth_type: server.auth_type.as_str().to_owned(),
            has_credentials: server.encrypted_credentials.is_some(),
            enabled: server.enabled,
            timeout_secs: server.timeout_secs,
            allowed_roles: server.allowed_roles.clone(),
            allowed_tools: server.allowed_tools.clone(),
            denied_tools: server.denied_tools.clone(),
            created_at: server.created_at,
            updated_at: server.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminMcpServersListResponse {
    pub items: Vec<AdminMcpServerDto>,
}

#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateAdminMcpServerRequest {
    pub slug: String,
    pub name: String,
    pub upstream_url: String,
    /// `"none" | "bearer_static" | "header_static" | "oauth_delegated"` (default `"none"`).
    #[serde(default)]
    pub auth_type: Option<String>,
    /// Static Bearer token when `auth_type = "bearer_static"` (encrypted at rest; never returned).
    #[serde(default)]
    pub bearer_token: Option<String>,
    /// Custom HTTP header name when `auth_type = "header_static"`.
    #[serde(default)]
    pub header_name: Option<String>,
    /// Custom HTTP header value when `auth_type = "header_static"` (encrypted at rest; never returned).
    #[serde(default)]
    pub header_value: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub timeout_secs: Option<i32>,
    #[serde(default)]
    pub allowed_roles: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_tools: Option<Vec<String>>,
    #[serde(default)]
    pub denied_tools: Option<Vec<String>>,
}

impl std::fmt::Debug for CreateAdminMcpServerRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateAdminMcpServerRequest")
            .field("slug", &self.slug)
            .field("name", &self.name)
            .field("upstream_url", &self.upstream_url)
            .field("auth_type", &self.auth_type)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("header_name", &self.header_name)
            .field(
                "header_value",
                &self.header_value.as_ref().map(|_| "[REDACTED]"),
            )
            .field("enabled", &self.enabled)
            .field("timeout_secs", &self.timeout_secs)
            .field("allowed_roles", &self.allowed_roles)
            .field("allowed_tools", &self.allowed_tools)
            .field("denied_tools", &self.denied_tools)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct UpdateAdminMcpServerRequest {
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub upstream_url: Option<String>,
    #[serde(default)]
    pub auth_type: Option<String>,
    #[serde(default)]
    pub bearer_token: Option<String>,
    #[serde(default)]
    pub header_name: Option<String>,
    #[serde(default)]
    pub header_value: Option<String>,
    #[serde(default)]
    pub clear_credentials: bool,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub timeout_secs: Option<i32>,
    #[serde(default)]
    pub allowed_roles: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_tools: Option<Vec<String>>,
    #[serde(default)]
    pub denied_tools: Option<Vec<String>>,
}

impl std::fmt::Debug for UpdateAdminMcpServerRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateAdminMcpServerRequest")
            .field("slug", &self.slug)
            .field("name", &self.name)
            .field("upstream_url", &self.upstream_url)
            .field("auth_type", &self.auth_type)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("header_name", &self.header_name)
            .field(
                "header_value",
                &self.header_value.as_ref().map(|_| "[REDACTED]"),
            )
            .field("clear_credentials", &self.clear_credentials)
            .field("enabled", &self.enabled)
            .field("timeout_secs", &self.timeout_secs)
            .field("allowed_roles", &self.allowed_roles)
            .field("allowed_tools", &self.allowed_tools)
            .field("denied_tools", &self.denied_tools)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DeleteAdminMcpServerResponse {
    pub deleted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TestAdminMcpServerResponse {
    pub ok: bool,
    pub tool_count: usize,
    pub latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn map_gateway_url_error(err: McpGatewayError) -> ApiProblem {
    match err {
        McpGatewayError::InvalidUrl(msg) => ApiProblem::bad_request("invalid_upstream_url", msg),
        McpGatewayError::SsrfBlocked(msg) => ApiProblem::bad_request("ssrf_blocked", msg),
        other => ApiProblem::internal(other.to_string()),
    }
}

fn build_encrypted_credentials(
    state: &AppState,
    auth_type: McpAuthType,
    bearer_token: Option<&str>,
    header_name: Option<&str>,
    header_value: Option<&str>,
) -> Result<Option<(i16, Vec<u8>)>, ApiProblem> {
    match auth_type {
        McpAuthType::None | McpAuthType::OauthDelegated => Ok(None),
        McpAuthType::BearerStatic => {
            let Some(raw) = bearer_token.filter(|s| !s.is_empty()) else {
                return Ok(None);
            };
            let validated = validate_mcp_credential_secret(raw, "bearer_token")
                .map_err(|err| ApiProblem::from_core_error(&err))?;
            let creds = McpUpstreamCredentials::BearerStatic {
                token: SecretString::from(validated),
            };
            let encrypted = encrypt_credentials(state.key_manager.cipher(), &creds)
                .map_err(|err| ApiProblem::internal(err.to_string()))?;
            Ok(Some(encrypted))
        }
        McpAuthType::HeaderStatic => {
            let has_name = header_name.is_some_and(|s| !s.trim().is_empty());
            let has_val = header_value.is_some_and(|s| !s.is_empty());
            if !has_name && !has_val {
                return Ok(None);
            }
            let (Some(raw_name), Some(raw_val)) = (header_name, header_value) else {
                return Err(ApiProblem::bad_request(
                    "invalid_credentials",
                    "header_static requires both header_name and header_value",
                ));
            };
            let name = validate_mcp_header_name(raw_name)
                .map_err(|err| ApiProblem::from_core_error(&err))?;
            let val = validate_mcp_credential_secret(raw_val, "header_value")
                .map_err(|err| ApiProblem::from_core_error(&err))?;
            let creds = McpUpstreamCredentials::HeaderStatic {
                header_name: name,
                header_value: SecretString::from(val),
            };
            let encrypted = encrypt_credentials(state.key_manager.cipher(), &creds)
                .map_err(|err| ApiProblem::internal(err.to_string()))?;
            Ok(Some(encrypted))
        }
    }
}

/// Lists all registered Unified MCP Gateway upstream servers (admin only).
#[utoipa::path(
    get,
    path = "/api/v1/admin/mcp-servers",
    tag = "Admin",
    security(("cookie_auth" = [])),
    responses(
        (status = 200, description = "Registered MCP upstream servers", body = AdminMcpServersListResponse),
        (status = 401, description = "Unauthorized", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin role required", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn list_mcp_servers(
    State(state): State<AppState>,
    _admin: AdminSession,
) -> Result<Json<AdminMcpServersListResponse>, ApiProblem> {
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let servers = tx
        .list_mcp_servers()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(AdminMcpServersListResponse {
        items: servers.iter().map(AdminMcpServerDto::from_domain).collect(),
    }))
}

/// Fetches a single Unified MCP Gateway upstream server by ID (admin only).
#[utoipa::path(
    get,
    path = "/api/v1/admin/mcp-servers/{id}",
    tag = "Admin",
    security(("cookie_auth" = [])),
    params(("id" = Uuid, Path, description = "MCP server UUID")),
    responses(
        (status = 200, description = "MCP upstream server", body = AdminMcpServerDto),
        (status = 404, description = "MCP server not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn get_mcp_server(
    State(state): State<AppState>,
    _admin: AdminSession,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Json<AdminMcpServerDto>, ApiProblem> {
    let Path(raw_id) =
        path.map_err(|_| ApiProblem::bad_request("invalid_mcp_server_id", "invalid UUID"))?;
    let id = McpServerId::from_uuid(raw_id);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let server = tx
        .find_mcp_server_by_id(id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let Some(server) = server else {
        return Err(ApiProblem::not_found(
            "mcp_server_not_found",
            "MCP server not found",
        ));
    };

    Ok(Json(AdminMcpServerDto::from_domain(&server)))
}

/// Registers a new Unified MCP Gateway upstream server (admin only).
#[utoipa::path(
    post,
    path = "/api/v1/admin/mcp-servers",
    tag = "Admin",
    security(("cookie_auth" = []), ("csrf_token" = [])),
    request_body = CreateAdminMcpServerRequest,
    responses(
        (status = 201, description = "MCP upstream server registered", body = AdminMcpServerDto),
        (status = 400, description = "Invalid input or SSRF blocked", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "Duplicate slug", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn create_mcp_server(
    State(state): State<AppState>,
    admin: AdminSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    payload: Result<Json<CreateAdminMcpServerRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<AdminMcpServerDto>), ApiProblem> {
    reject_if_impersonated(&admin.session)?;
    verify_csrf(&state, &headers)?;

    let Json(req) = payload.map_err(|_| {
        ApiProblem::bad_request("invalid_json", "expected valid JSON MCP server payload")
    })?;

    let slug =
        validate_mcp_server_slug(&req.slug).map_err(|err| ApiProblem::from_core_error(&err))?;
    let name =
        validate_mcp_server_name(&req.name).map_err(|err| ApiProblem::from_core_error(&err))?;

    let runtime = state.runtime_config.load();
    let parsed_url = validate_upstream_url(
        &req.upstream_url,
        runtime.mcp_gateway.allow_private_upstreams,
    )
    .map_err(map_gateway_url_error)?;

    let auth_type = match req.auth_type.as_deref() {
        Some(raw) => McpAuthType::from_str(raw).map_err(|err| ApiProblem::from_core_error(&err))?,
        None => McpAuthType::None,
    };

    let timeout_secs = validate_mcp_server_timeout_secs(
        req.timeout_secs.unwrap_or(DEFAULT_MCP_SERVER_TIMEOUT_SECS),
    )
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    let allowed_roles = validate_mcp_server_policy_list(
        req.allowed_roles.as_deref().unwrap_or(&[]),
        "allowed_roles",
    )
    .map_err(|err| ApiProblem::from_core_error(&err))?;
    let allowed_tools = validate_mcp_server_policy_list(
        req.allowed_tools.as_deref().unwrap_or(&[]),
        "allowed_tools",
    )
    .map_err(|err| ApiProblem::from_core_error(&err))?;
    let denied_tools =
        validate_mcp_server_policy_list(req.denied_tools.as_deref().unwrap_or(&[]), "denied_tools")
            .map_err(|err| ApiProblem::from_core_error(&err))?;

    let encrypted = build_encrypted_credentials(
        &state,
        auth_type,
        req.bearer_token.as_deref(),
        req.header_name.as_deref(),
        req.header_value.as_deref(),
    )?;
    if auth_type.requires_credentials() && encrypted.is_none() {
        return Err(ApiProblem::bad_request(
            "missing_credentials",
            format!(
                "auth_type '{}' requires credentials on creation",
                auth_type.as_str()
            ),
        ));
    }
    let (kek_version, encrypted_credentials) = match encrypted {
        Some((kv, ct)) => (Some(kv), Some(ct)),
        None => (None, None),
    };

    let now = state.clock.now();
    let server = McpServer {
        id: McpServerId::new_at(now),
        slug,
        name,
        upstream_url: parsed_url.to_string(),
        auth_type,
        kek_version,
        encrypted_credentials,
        enabled: req.enabled.unwrap_or(true),
        timeout_secs,
        allowed_roles,
        allowed_tools,
        denied_tools,
        created_at: now,
        updated_at: now,
    };

    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.create_mcp_server(&server)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "admin.mcp_server.created".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "server_id": server.id.to_string(),
            "slug": &server.slug,
            "name": &server.name,
            "upstream_url": &server.upstream_url,
            "auth_type": server.auth_type.as_str(),
            "enabled": server.enabled,
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok((
        StatusCode::CREATED,
        Json(AdminMcpServerDto::from_domain(&server)),
    ))
}

/// Updates an existing Unified MCP Gateway upstream server (admin only).
#[utoipa::path(
    patch,
    path = "/api/v1/admin/mcp-servers/{id}",
    tag = "Admin",
    security(("cookie_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "MCP server UUID")),
    request_body = UpdateAdminMcpServerRequest,
    responses(
        (status = 200, description = "MCP upstream server updated", body = AdminMcpServerDto),
        (status = 400, description = "Invalid input or SSRF blocked", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "MCP server not found", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "Duplicate slug", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn update_mcp_server(
    State(state): State<AppState>,
    admin: AdminSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    path: Result<Path<Uuid>, PathRejection>,
    payload: Result<Json<UpdateAdminMcpServerRequest>, JsonRejection>,
) -> Result<Json<AdminMcpServerDto>, ApiProblem> {
    reject_if_impersonated(&admin.session)?;
    verify_csrf(&state, &headers)?;

    let Path(raw_id) =
        path.map_err(|_| ApiProblem::bad_request("invalid_mcp_server_id", "invalid UUID"))?;
    let id = McpServerId::from_uuid(raw_id);
    let Json(req) = payload.map_err(|_| {
        ApiProblem::bad_request(
            "invalid_json",
            "expected valid JSON MCP server update payload",
        )
    })?;

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let Some(existing) = tx
        .find_mcp_server_by_id(id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "mcp_server_not_found",
            "MCP server not found",
        ));
    };

    let slug = match req.slug.as_deref() {
        Some(raw) => {
            validate_mcp_server_slug(raw).map_err(|err| ApiProblem::from_core_error(&err))?
        }
        None => existing.slug.clone(),
    };
    let name = match req.name.as_deref() {
        Some(raw) => {
            validate_mcp_server_name(raw).map_err(|err| ApiProblem::from_core_error(&err))?
        }
        None => existing.name.clone(),
    };

    let runtime = state.runtime_config.load();
    let upstream_url = match req.upstream_url.as_deref() {
        Some(raw) => validate_upstream_url(raw, runtime.mcp_gateway.allow_private_upstreams)
            .map_err(map_gateway_url_error)?
            .to_string(),
        None => existing.upstream_url.clone(),
    };

    let auth_type = match req.auth_type.as_deref() {
        Some(raw) => McpAuthType::from_str(raw).map_err(|err| ApiProblem::from_core_error(&err))?,
        None => existing.auth_type,
    };

    let timeout_secs = match req.timeout_secs {
        Some(secs) => validate_mcp_server_timeout_secs(secs)
            .map_err(|err| ApiProblem::from_core_error(&err))?,
        None => existing.timeout_secs,
    };

    let allowed_roles = match req.allowed_roles.as_deref() {
        Some(items) => validate_mcp_server_policy_list(items, "allowed_roles")
            .map_err(|err| ApiProblem::from_core_error(&err))?,
        None => existing.allowed_roles.clone(),
    };
    let allowed_tools = match req.allowed_tools.as_deref() {
        Some(items) => validate_mcp_server_policy_list(items, "allowed_tools")
            .map_err(|err| ApiProblem::from_core_error(&err))?,
        None => existing.allowed_tools.clone(),
    };
    let denied_tools = match req.denied_tools.as_deref() {
        Some(items) => validate_mcp_server_policy_list(items, "denied_tools")
            .map_err(|err| ApiProblem::from_core_error(&err))?,
        None => existing.denied_tools.clone(),
    };

    let (kek_version, encrypted_credentials) =
        if !auth_type.requires_credentials() || req.clear_credentials {
            (None, None)
        } else if let Some((kv, ct)) = build_encrypted_credentials(
            &state,
            auth_type,
            req.bearer_token.as_deref(),
            req.header_name.as_deref(),
            req.header_value.as_deref(),
        )? {
            (Some(kv), Some(ct))
        } else if existing.auth_type == auth_type && existing.encrypted_credentials.is_some() {
            (existing.kek_version, existing.encrypted_credentials.clone())
        } else {
            let _ = tx.rollback().await;
            return Err(ApiProblem::bad_request(
                "missing_credentials",
                format!("auth_type '{}' requires credentials", auth_type.as_str()),
            ));
        };

    let now = state.clock.now();
    let updated = McpServer {
        id: existing.id,
        slug,
        name,
        upstream_url,
        auth_type,
        kek_version,
        encrypted_credentials,
        enabled: req.enabled.unwrap_or(existing.enabled),
        timeout_secs,
        allowed_roles,
        allowed_tools,
        denied_tools,
        created_at: existing.created_at,
        updated_at: now,
    };

    tx.update_mcp_server(&updated)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "admin.mcp_server.updated".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "server_id": updated.id.to_string(),
            "slug": &updated.slug,
            "name": &updated.name,
            "upstream_url": &updated.upstream_url,
            "auth_type": updated.auth_type.as_str(),
            "enabled": updated.enabled,
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(AdminMcpServerDto::from_domain(&updated)))
}

/// Deletes a registered Unified MCP Gateway upstream server (admin only).
#[utoipa::path(
    delete,
    path = "/api/v1/admin/mcp-servers/{id}",
    tag = "Admin",
    security(("cookie_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "MCP server UUID")),
    responses(
        (status = 200, description = "MCP upstream server deleted", body = DeleteAdminMcpServerResponse),
        (status = 404, description = "MCP server not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn delete_mcp_server(
    State(state): State<AppState>,
    admin: AdminSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Json<DeleteAdminMcpServerResponse>, ApiProblem> {
    reject_if_impersonated(&admin.session)?;
    verify_csrf(&state, &headers)?;

    let Path(raw_id) =
        path.map_err(|_| ApiProblem::bad_request("invalid_mcp_server_id", "invalid UUID"))?;
    let id = McpServerId::from_uuid(raw_id);
    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let Some(existing) = tx
        .find_mcp_server_by_id(id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "mcp_server_not_found",
            "MCP server not found",
        ));
    };

    tx.delete_mcp_server(id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "admin.mcp_server.deleted".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "server_id": existing.id.to_string(),
            "slug": &existing.slug,
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(DeleteAdminMcpServerResponse { deleted: true }))
}

/// Tests upstream connectivity and `tools/list` count for a registered MCP server (admin only).
#[utoipa::path(
    post,
    path = "/api/v1/admin/mcp-servers/{id}/test",
    tag = "Admin",
    security(("cookie_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "MCP server UUID")),
    responses(
        (status = 200, description = "Upstream connectivity test result", body = TestAdminMcpServerResponse),
        (status = 404, description = "MCP server not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn test_mcp_server(
    State(state): State<AppState>,
    admin: AdminSession,
    headers: HeaderMap,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Json<TestAdminMcpServerResponse>, ApiProblem> {
    reject_if_impersonated(&admin.session)?;
    verify_csrf(&state, &headers)?;

    let Path(raw_id) =
        path.map_err(|_| ApiProblem::bad_request("invalid_mcp_server_id", "invalid UUID"))?;
    let id = McpServerId::from_uuid(raw_id);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let server = tx
        .find_mcp_server_by_id(id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let Some(server) = server else {
        return Err(ApiProblem::not_found(
            "mcp_server_not_found",
            "MCP server not found",
        ));
    };

    let runtime = state.runtime_config.load();
    let gw_config = McpGatewayConfig {
        allow_private_upstreams: runtime.mcp_gateway.allow_private_upstreams,
        default_timeout_secs: runtime.mcp_gateway.default_timeout_secs,
        max_response_bytes: runtime.mcp_gateway.max_response_bytes,
        tools_cache_ttl_secs: DEFAULT_TOOLS_CACHE_TTL_SECS,
        tool_rate_limit_per_minute: runtime.mcp_gateway.tool_rate_limit_per_minute,
        user_rate_limit_per_minute: runtime.mcp_gateway.user_rate_limit_per_minute,
    };
    let gateway = McpGatewayService::new(
        state.storage.clone(),
        state.cache.clone(),
        state.key_manager.cipher_arc(),
        state.clock.clone(),
        gw_config,
    );
    let outcome = gateway.test_upstream(&server).await;

    Ok(Json(TestAdminMcpServerResponse {
        ok: outcome.ok,
        tool_count: outcome.tool_count,
        latency_ms: outcome.latency_ms,
        error: outcome.error,
    }))
}
