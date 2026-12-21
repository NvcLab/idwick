use std::collections::HashMap;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::header::USER_AGENT;
use axum::http::{HeaderMap, StatusCode};
use idwick_core::CoreError;
use idwick_core::domain::{AuditLogEntry, ClientRoleAssignment, validate_client_role};
use idwick_core::ids::{AuditLogId, ClientId, UserId};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::http::client_ip::extract_client_ip;
use crate::http::problem::ApiProblem;
use crate::http::session::{AdminSession, verify_csrf};
use crate::outbox::enqueue_webhook_event;
use crate::routes::oidc::OptionalPeerIp;
use crate::routes::v1::dto::{
    AdminClientRolesResponse, AdminUserRolesResponse, ClientRoleAssignmentOverviewDto,
    GrantUserClientRoleRequest, RevokeUserClientRoleResponse, UserClientRoleDto,
};
use crate::state::AppState;

#[derive(Debug, Default, Deserialize)]
pub struct ListUserRolesQuery {
    pub client_id: Option<String>,
}

fn extract_ip_and_ua(
    state: &AppState,
    peer_ip: Option<std::net::IpAddr>,
    headers: &HeaderMap,
) -> (std::net::IpAddr, Option<String>) {
    let runtime = state.runtime_config.load();
    let client_ip = extract_client_ip(
        peer_ip,
        headers,
        &runtime.trusted_proxies,
        &runtime.client_ip_header,
    );
    let user_agent = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    (client_ip, user_agent)
}

/// Lists all per-client RBAC role assignments for a user (admin only).
#[utoipa::path(
    get,
    path = "/api/v1/admin/users/{id}/roles",
    tag = "Admin",
    security(("cookie_auth" = [])),
    params(
        ("id" = Uuid, Path, description = "Target user UUID"),
        ("client_id" = Option<String>, Query, description = "Optional OAuth client_id filter"),
    ),
    responses(
        (status = 200, description = "User's per-client role assignments", body = AdminUserRolesResponse),
        (status = 400, description = "Invalid client_id filter", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "User not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn list_user_roles(
    State(state): State<AppState>,
    _admin: AdminSession,
    Path(raw_user_id): Path<Uuid>,
    Query(query): Query<ListUserRolesQuery>,
) -> Result<Json<AdminUserRolesResponse>, ApiProblem> {
    let user_id = UserId::from_uuid(raw_user_id);
    let client_filter = match query
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(
            ClientId::new(raw)
                .map_err(|err| ApiProblem::bad_request("invalid_client_id", err.to_string()))?,
        ),
        None => None,
    };

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if tx
        .find_user_by_id(user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .is_none()
    {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found("user_not_found", "user not found"));
    }

    let roles = tx
        .list_user_client_roles(user_id, client_filter.as_ref())
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(AdminUserRolesResponse {
        user_id: raw_user_id,
        roles: roles.iter().map(UserClientRoleDto::from).collect(),
    }))
}

/// Grants a per-client RBAC role to a user transactionally with an audit log entry (admin only).
#[utoipa::path(
    post,
    path = "/api/v1/admin/users/{id}/roles",
    tag = "Admin",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Target user UUID")),
    request_body = GrantUserClientRoleRequest,
    responses(
        (status = 201, description = "Role granted", body = UserClientRoleDto),
        (status = 400, description = "Invalid client_id or role name", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges or CSRF check failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "User or OAuth client not found", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "Role already granted", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn grant_user_role(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    admin: AdminSession,
    Path(raw_user_id): Path<Uuid>,
    payload: Result<Json<GrantUserClientRoleRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<UserClientRoleDto>), ApiProblem> {
    verify_csrf(&state, &headers)?;
    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;

    let user_id = UserId::from_uuid(raw_user_id);
    let client_id = ClientId::new(&req.client_id)
        .map_err(|err| ApiProblem::bad_request("invalid_client_id", err.to_string()))?;
    let role = validate_client_role(&req.role).map_err(|err| ApiProblem::from_core_error(&err))?;

    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if tx
        .find_user_by_id(user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .is_none()
    {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found("user_not_found", "user not found"));
    }
    if tx
        .find_oauth_client(&client_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .is_none()
    {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "client_not_found",
            "OAuth client not found",
        ));
    }

    let assignment = ClientRoleAssignment {
        user_id,
        client_id: client_id.clone(),
        role: role.clone(),
        granted_by: Some(admin.user.id),
        created_at: now,
    };

    let saved = match tx.grant_user_client_role(&assignment).await {
        Ok(saved) => saved,
        Err(CoreError::Conflict(_)) => {
            let _ = tx.rollback().await;
            return Err(ApiProblem::conflict(
                "role_already_granted",
                format!(
                    "user already has role '{}' on client '{}'",
                    role,
                    client_id.as_str()
                ),
            ));
        }
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(ApiProblem::from_core_error(&err));
        }
    };

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "admin.user_client_role_granted".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "target_user_id": raw_user_id,
            "client_id": client_id.as_str(),
            "role": role,
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    enqueue_webhook_event(
        tx.as_mut(),
        "role.changed",
        json!({
            "user_id": raw_user_id,
            "client_id": client_id.as_str(),
            "role": role,
            "action": "granted",
            "actor_user_id": admin.user.id.as_uuid(),
        }),
        now,
    )
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok((StatusCode::CREATED, Json(UserClientRoleDto::from(&saved))))
}

/// Revokes a per-client RBAC role from a user transactionally with an audit log entry (admin only).
#[utoipa::path(
    delete,
    path = "/api/v1/admin/users/{id}/roles/{client_id}/{role}",
    tag = "Admin",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(
        ("id" = Uuid, Path, description = "Target user UUID"),
        ("client_id" = String, Path, description = "OAuth client identifier"),
        ("role" = String, Path, description = "Role name to revoke"),
    ),
    responses(
        (status = 200, description = "Role revoked", body = RevokeUserClientRoleResponse),
        (status = 400, description = "Invalid client_id or role name", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges or CSRF check failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Role assignment not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn revoke_user_role(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    admin: AdminSession,
    Path((raw_user_id, raw_client_id, raw_role)): Path<(Uuid, String, String)>,
) -> Result<Json<RevokeUserClientRoleResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;

    let user_id = UserId::from_uuid(raw_user_id);
    let client_id = ClientId::new(&raw_client_id)
        .map_err(|err| ApiProblem::bad_request("invalid_client_id", err.to_string()))?;
    let role = validate_client_role(&raw_role).map_err(|err| ApiProblem::from_core_error(&err))?;

    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let removed = tx
        .revoke_user_client_role(user_id, &client_id, &role)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if !removed {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "role_assignment_not_found",
            "role assignment not found",
        ));
    }

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "admin.user_client_role_revoked".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "target_user_id": raw_user_id,
            "client_id": client_id.as_str(),
            "role": role,
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    enqueue_webhook_event(
        tx.as_mut(),
        "role.changed",
        json!({
            "user_id": raw_user_id,
            "client_id": client_id.as_str(),
            "role": role,
            "action": "revoked",
            "actor_user_id": admin.user.id.as_uuid(),
        }),
        now,
    )
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(RevokeUserClientRoleResponse { revoked: true }))
}

/// Lists all per-client role assignments for an OAuth client with user summaries (admin only).
#[utoipa::path(
    get,
    path = "/api/v1/admin/clients/{client_id}/roles",
    tag = "Admin",
    security(("cookie_auth" = [])),
    params(("client_id" = String, Path, description = "OAuth client identifier")),
    responses(
        (status = 200, description = "Client role assignment overview", body = AdminClientRolesResponse),
        (status = 400, description = "Invalid client_id", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "OAuth client not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn list_client_roles(
    State(state): State<AppState>,
    _admin: AdminSession,
    Path(raw_client_id): Path<String>,
) -> Result<Json<AdminClientRolesResponse>, ApiProblem> {
    let client_id = ClientId::new(&raw_client_id)
        .map_err(|err| ApiProblem::bad_request("invalid_client_id", err.to_string()))?;

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if tx
        .find_oauth_client(&client_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .is_none()
    {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "client_not_found",
            "OAuth client not found",
        ));
    }

    let assignments = tx
        .list_client_role_assignments(&client_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let user_ids: Vec<UserId> = assignments.iter().map(|a| a.user_id).collect();
    let users = tx
        .find_users_by_ids(&user_ids)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let users_by_id: HashMap<UserId, _> = users.into_iter().map(|u| (u.id, u)).collect();
    let overview = assignments
        .into_iter()
        .map(|a| {
            let user = users_by_id.get(&a.user_id);
            ClientRoleAssignmentOverviewDto {
                user_id: a.user_id.as_uuid(),
                username: user.and_then(|u| u.username.clone()),
                display_name: user.and_then(|u| u.display_name.clone()),
                email: user.and_then(|u| u.email.clone()),
                role: a.role,
                granted_by: a.granted_by.map(|id| id.as_uuid()),
                created_at: a.created_at,
            }
        })
        .collect();

    Ok(Json(AdminClientRolesResponse {
        client_id: client_id.as_str().to_owned(),
        assignments: overview,
    }))
}
