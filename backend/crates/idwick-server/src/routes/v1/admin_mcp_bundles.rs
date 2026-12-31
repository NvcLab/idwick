//! RBAC-protected Admin API for Unified MCP Gateway access bundles
//! (`/api/v1/admin/mcp-bundles`).

use std::collections::HashSet;

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use idwick_core::domain::{
    AuditLogEntry, MAX_MCP_SERVER_POLICY_ITEMS, McpAccessBundle, validate_mcp_bundle_description,
    validate_mcp_server_name, validate_mcp_server_policy_list, validate_mcp_server_slug,
};
use idwick_core::ids::{AuditLogId, McpAccessBundleId, McpServerId, UserId};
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

/// Admin representation of a Unified MCP Gateway access bundle.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminMcpBundleDto {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub enabled: bool,
    pub server_ids: Vec<Uuid>,
    pub allowed_roles: Vec<String>,
    pub allowed_user_ids: Vec<Uuid>,
    pub allow_tools: Vec<String>,
    pub deny_tools: Vec<String>,
    pub step_up_tools: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl AdminMcpBundleDto {
    fn from_domain(bundle: &McpAccessBundle) -> Self {
        Self {
            id: bundle.id.as_uuid(),
            slug: bundle.slug.clone(),
            name: bundle.name.clone(),
            description: bundle.description.clone(),
            enabled: bundle.enabled,
            server_ids: bundle.server_ids.iter().map(|id| id.as_uuid()).collect(),
            allowed_roles: bundle.allowed_roles.clone(),
            allowed_user_ids: bundle
                .allowed_user_ids
                .iter()
                .map(|id| id.as_uuid())
                .collect(),
            allow_tools: bundle.allow_tools.clone(),
            deny_tools: bundle.deny_tools.clone(),
            step_up_tools: bundle.step_up_tools.clone(),
            created_at: bundle.created_at,
            updated_at: bundle.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminMcpBundlesListResponse {
    pub items: Vec<AdminMcpBundleDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateAdminMcpBundleRequest {
    pub slug: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub server_ids: Option<Vec<Uuid>>,
    #[serde(default)]
    pub allowed_roles: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_user_ids: Option<Vec<Uuid>>,
    #[serde(default)]
    pub allow_tools: Option<Vec<String>>,
    #[serde(default)]
    pub deny_tools: Option<Vec<String>>,
    #[serde(default)]
    pub step_up_tools: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UpdateAdminMcpBundleRequest {
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub clear_description: bool,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub server_ids: Option<Vec<Uuid>>,
    #[serde(default)]
    pub allowed_roles: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_user_ids: Option<Vec<Uuid>>,
    #[serde(default)]
    pub allow_tools: Option<Vec<String>>,
    #[serde(default)]
    pub deny_tools: Option<Vec<String>>,
    #[serde(default)]
    pub step_up_tools: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DeleteAdminMcpBundleResponse {
    pub deleted: bool,
}

fn dedup_uuids(items: Vec<Uuid>, field: &str) -> Result<Vec<Uuid>, ApiProblem> {
    if items.len() > MAX_MCP_SERVER_POLICY_ITEMS {
        return Err(ApiProblem::bad_request(
            "invalid_input",
            format!("{field} must contain at most {MAX_MCP_SERVER_POLICY_ITEMS} entries"),
        ));
    }
    let mut seen = HashSet::with_capacity(items.len());
    let mut out = Vec::with_capacity(items.len());
    for id in items {
        if seen.insert(id) {
            out.push(id);
        }
    }
    Ok(out)
}

/// Lists all MCP access bundles.
#[utoipa::path(
    get,
    path = "/api/v1/admin/mcp-bundles",
    tag = "Admin",
    security(("cookie_auth" = [])),
    responses(
        (status = 200, description = "Registered MCP access bundles", body = AdminMcpBundlesListResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin role required", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn list_mcp_bundles(
    State(state): State<AppState>,
    _admin: AdminSession,
) -> Result<Json<AdminMcpBundlesListResponse>, ApiProblem> {
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let bundles = tx
        .list_mcp_access_bundles()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(AdminMcpBundlesListResponse {
        items: bundles.iter().map(AdminMcpBundleDto::from_domain).collect(),
    }))
}

/// Returns a single MCP access bundle by ID.
#[utoipa::path(
    get,
    path = "/api/v1/admin/mcp-bundles/{id}",
    tag = "Admin",
    security(("cookie_auth" = [])),
    params(("id" = Uuid, Path, description = "MCP access bundle ID")),
    responses(
        (status = 200, description = "MCP access bundle details", body = AdminMcpBundleDto),
        (status = 400, description = "Invalid bundle ID", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin role required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "MCP access bundle not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn get_mcp_bundle(
    State(state): State<AppState>,
    _admin: AdminSession,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Json<AdminMcpBundleDto>, ApiProblem> {
    let Path(raw_id) =
        path.map_err(|_| ApiProblem::bad_request("invalid_id", "invalid MCP bundle ID"))?;
    let id = McpAccessBundleId::from_uuid(raw_id);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let bundle = tx
        .find_mcp_access_bundle_by_id(id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let Some(bundle) = bundle else {
        return Err(ApiProblem::not_found(
            "mcp_bundle_not_found",
            "MCP access bundle not found",
        ));
    };

    Ok(Json(AdminMcpBundleDto::from_domain(&bundle)))
}

/// Creates a new MCP access bundle.
#[utoipa::path(
    post,
    path = "/api/v1/admin/mcp-bundles",
    tag = "Admin",
    security(("cookie_auth" = []), ("csrf_token" = [])),
    request_body = CreateAdminMcpBundleRequest,
    responses(
        (status = 201, description = "MCP access bundle created", body = AdminMcpBundleDto),
        (status = 400, description = "Invalid input", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin role or CSRF required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "Bundle slug already exists", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn create_mcp_bundle(
    State(state): State<AppState>,
    admin: AdminSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    payload: Result<Json<CreateAdminMcpBundleRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<AdminMcpBundleDto>), ApiProblem> {
    reject_if_impersonated(&admin.session)?;
    verify_csrf(&state, &headers)?;

    let Json(req) =
        payload.map_err(|_| ApiProblem::bad_request("invalid_json", "invalid JSON payload"))?;

    let slug =
        validate_mcp_server_slug(&req.slug).map_err(|err| ApiProblem::from_core_error(&err))?;
    let name =
        validate_mcp_server_name(&req.name).map_err(|err| ApiProblem::from_core_error(&err))?;
    let description = validate_mcp_bundle_description(req.description.as_deref())
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let server_ids = dedup_uuids(req.server_ids.unwrap_or_default(), "server_ids")?
        .into_iter()
        .map(McpServerId::from_uuid)
        .collect();
    let allowed_roles =
        validate_mcp_server_policy_list(&req.allowed_roles.unwrap_or_default(), "allowed_roles")
            .map_err(|err| ApiProblem::from_core_error(&err))?;
    let allowed_user_ids =
        dedup_uuids(req.allowed_user_ids.unwrap_or_default(), "allowed_user_ids")?
            .into_iter()
            .map(UserId::from_uuid)
            .collect();
    let allow_tools =
        validate_mcp_server_policy_list(&req.allow_tools.unwrap_or_default(), "allow_tools")
            .map_err(|err| ApiProblem::from_core_error(&err))?;
    let deny_tools =
        validate_mcp_server_policy_list(&req.deny_tools.unwrap_or_default(), "deny_tools")
            .map_err(|err| ApiProblem::from_core_error(&err))?;
    let step_up_tools =
        validate_mcp_server_policy_list(&req.step_up_tools.unwrap_or_default(), "step_up_tools")
            .map_err(|err| ApiProblem::from_core_error(&err))?;

    let now = state.clock.now();
    let bundle = McpAccessBundle {
        id: McpAccessBundleId::new_at(now),
        slug,
        name,
        description,
        enabled: req.enabled.unwrap_or(true),
        server_ids,
        allowed_roles,
        allowed_user_ids,
        allow_tools,
        deny_tools,
        step_up_tools,
        created_at: now,
        updated_at: now,
    };

    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.create_mcp_access_bundle(&bundle)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "admin.mcp_bundle.created".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "bundle_id": bundle.id.to_string(),
            "slug": bundle.slug,
            "enabled": bundle.enabled,
            "server_count": bundle.server_ids.len(),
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
        Json(AdminMcpBundleDto::from_domain(&bundle)),
    ))
}

/// Updates an existing MCP access bundle.
#[utoipa::path(
    patch,
    path = "/api/v1/admin/mcp-bundles/{id}",
    tag = "Admin",
    security(("cookie_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "MCP access bundle ID")),
    request_body = UpdateAdminMcpBundleRequest,
    responses(
        (status = 200, description = "MCP access bundle updated", body = AdminMcpBundleDto),
        (status = 400, description = "Invalid input", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin role or CSRF required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "MCP access bundle not found", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "Bundle slug conflict", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn update_mcp_bundle(
    State(state): State<AppState>,
    admin: AdminSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    path: Result<Path<Uuid>, PathRejection>,
    payload: Result<Json<UpdateAdminMcpBundleRequest>, JsonRejection>,
) -> Result<Json<AdminMcpBundleDto>, ApiProblem> {
    reject_if_impersonated(&admin.session)?;
    verify_csrf(&state, &headers)?;

    let Path(raw_id) =
        path.map_err(|_| ApiProblem::bad_request("invalid_id", "invalid MCP bundle ID"))?;
    let id = McpAccessBundleId::from_uuid(raw_id);

    let Json(req) =
        payload.map_err(|_| ApiProblem::bad_request("invalid_json", "invalid JSON payload"))?;

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let Some(existing) = tx
        .find_mcp_access_bundle_by_id(id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "mcp_bundle_not_found",
            "MCP access bundle not found",
        ));
    };

    let slug = match req.slug.as_deref() {
        Some(raw) => {
            validate_mcp_server_slug(raw).map_err(|err| ApiProblem::from_core_error(&err))?
        }
        None => existing.slug,
    };
    let name = match req.name.as_deref() {
        Some(raw) => {
            validate_mcp_server_name(raw).map_err(|err| ApiProblem::from_core_error(&err))?
        }
        None => existing.name,
    };
    let description = if req.clear_description {
        None
    } else if req.description.is_some() {
        validate_mcp_bundle_description(req.description.as_deref())
            .map_err(|err| ApiProblem::from_core_error(&err))?
    } else {
        existing.description
    };
    let server_ids = match req.server_ids {
        Some(ids) => dedup_uuids(ids, "server_ids")?
            .into_iter()
            .map(McpServerId::from_uuid)
            .collect(),
        None => existing.server_ids,
    };
    let allowed_roles = match req.allowed_roles {
        Some(items) => validate_mcp_server_policy_list(&items, "allowed_roles")
            .map_err(|err| ApiProblem::from_core_error(&err))?,
        None => existing.allowed_roles,
    };
    let allowed_user_ids = match req.allowed_user_ids {
        Some(ids) => dedup_uuids(ids, "allowed_user_ids")?
            .into_iter()
            .map(UserId::from_uuid)
            .collect(),
        None => existing.allowed_user_ids,
    };
    let allow_tools = match req.allow_tools {
        Some(items) => validate_mcp_server_policy_list(&items, "allow_tools")
            .map_err(|err| ApiProblem::from_core_error(&err))?,
        None => existing.allow_tools,
    };
    let deny_tools = match req.deny_tools {
        Some(items) => validate_mcp_server_policy_list(&items, "deny_tools")
            .map_err(|err| ApiProblem::from_core_error(&err))?,
        None => existing.deny_tools,
    };
    let step_up_tools = match req.step_up_tools {
        Some(items) => validate_mcp_server_policy_list(&items, "step_up_tools")
            .map_err(|err| ApiProblem::from_core_error(&err))?,
        None => existing.step_up_tools,
    };

    let now = state.clock.now();
    let updated = McpAccessBundle {
        id: existing.id,
        slug,
        name,
        description,
        enabled: req.enabled.unwrap_or(existing.enabled),
        server_ids,
        allowed_roles,
        allowed_user_ids,
        allow_tools,
        deny_tools,
        step_up_tools,
        created_at: existing.created_at,
        updated_at: now,
    };

    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let saved = tx
        .update_mcp_access_bundle(&updated)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    if !saved {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "mcp_bundle_not_found",
            "MCP access bundle not found",
        ));
    }
    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "admin.mcp_bundle.updated".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "bundle_id": updated.id.to_string(),
            "slug": updated.slug,
            "enabled": updated.enabled,
            "server_count": updated.server_ids.len(),
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(AdminMcpBundleDto::from_domain(&updated)))
}

/// Deletes an MCP access bundle.
#[utoipa::path(
    delete,
    path = "/api/v1/admin/mcp-bundles/{id}",
    tag = "Admin",
    security(("cookie_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "MCP access bundle ID")),
    responses(
        (status = 200, description = "MCP access bundle deleted", body = DeleteAdminMcpBundleResponse),
        (status = 400, description = "Invalid bundle ID", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin role or CSRF required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "MCP access bundle not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn delete_mcp_bundle(
    State(state): State<AppState>,
    admin: AdminSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Json<DeleteAdminMcpBundleResponse>, ApiProblem> {
    reject_if_impersonated(&admin.session)?;
    verify_csrf(&state, &headers)?;

    let Path(raw_id) =
        path.map_err(|_| ApiProblem::bad_request("invalid_id", "invalid MCP bundle ID"))?;
    let id = McpAccessBundleId::from_uuid(raw_id);

    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let Some(existing) = tx
        .find_mcp_access_bundle_by_id(id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "mcp_bundle_not_found",
            "MCP access bundle not found",
        ));
    };

    let deleted = tx
        .delete_mcp_access_bundle(id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    if !deleted {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "mcp_bundle_not_found",
            "MCP access bundle not found",
        ));
    }

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "admin.mcp_bundle.deleted".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "bundle_id": existing.id.to_string(),
            "slug": existing.slug,
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(DeleteAdminMcpBundleResponse { deleted: true }))
}
