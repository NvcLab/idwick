use std::str::FromStr;

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use idwick_core::domain::{
    AuditLogEntry, DEFAULT_OAUTH_GRANTS, GRANT_AUTHORIZATION_CODE, GRANT_CLIENT_CREDENTIALS,
    OAuthClient, SUPPORTED_OAUTH_GRANTS, SigningAlgorithm, UserAccountStatus, UserRole,
};
use idwick_core::events::DomainEvent;
use idwick_core::ids::{AuditLogId, ClientId, UserId};
use idwick_core::ports::{AuditLogFilter, UserListFilter};
use idwick_core::secrets::ExposeSecret;
use idwick_crypto::{generate_opaque_token, hash_client_secret};
use idwick_oidc::{
    enqueue_backchannel_logout_outbox_events, validate_oauth_redirect_uri_syntax,
    validate_redirect_uri_syntax,
};
use serde::Deserialize;
use serde_json::json;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use utoipa::IntoParams;
use uuid::Uuid;

use crate::http::extract_ip_and_ua;
use crate::http::problem::ApiProblem;
use crate::http::session::{AdminSession, verify_csrf};
use crate::outbox::{
    enqueue_audit_export_if_enabled, enqueue_webhook_event, validate_outbound_url,
};
use crate::routes::oidc::OptionalPeerIp;
use crate::routes::v1::dto::{
    AdminClientDto, AdminClientsListResponse, AdminRevokeUserSessionsResponse, AdminSessionDto,
    AdminUserDetailResponse, AdminUserSummaryDto, AdminUsersListResponse, AuditLogEntryDto,
    AuditLogsListResponse, CreateAdminClientRequest, CreateAdminClientResponse,
    DeleteAdminClientResponse, ProfileResponse, RotateClientSecretResponse,
    UpdateAdminClientRequest, UpdateUserRoleRequest, UpdateUserRoleResponse,
};
use crate::state::AppState;

const MAX_CLIENT_NAME_LEN: usize = 128;
const MAX_REDIRECT_URIS: usize = 50;
const MAX_ALLOWED_SCOPES: usize = 50;
const DEFAULT_USERS_LIMIT: u32 = 20;
const DEFAULT_AUDIT_LIMIT: u32 = 50;
const MAX_PAGE_LIMIT: u32 = 100;

fn validate_client_name(raw: &str) -> Result<String, ApiProblem> {
    let trimmed = raw.trim();
    if trimmed.len() > MAX_CLIENT_NAME_LEN {
        return Err(ApiProblem::bad_request(
            "invalid_client_name",
            format!("client name must not exceed {MAX_CLIENT_NAME_LEN} bytes"),
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ApiProblem::bad_request(
            "invalid_client_name",
            "client name must not contain control characters",
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_uri_list(
    uris: &[String],
    field_name: &str,
    require_non_empty: bool,
    allow_native_reverse_dns: bool,
) -> Result<Vec<String>, ApiProblem> {
    if require_non_empty && uris.is_empty() {
        return Err(ApiProblem::bad_request(
            "invalid_redirect_uri",
            format!("{field_name} must contain at least one URI"),
        ));
    }
    if uris.len() > MAX_REDIRECT_URIS {
        return Err(ApiProblem::bad_request(
            "invalid_redirect_uri",
            format!("{field_name} must not exceed {MAX_REDIRECT_URIS} entries"),
        ));
    }
    let mut validated = Vec::with_capacity(uris.len());
    for uri in uris {
        if uri.contains('*') {
            return Err(ApiProblem::bad_request(
                "invalid_redirect_uri",
                format!("{field_name} entry '{uri}' must not contain wildcards"),
            ));
        }
        let syntax_res = if allow_native_reverse_dns {
            validate_oauth_redirect_uri_syntax(uri)
        } else {
            validate_redirect_uri_syntax(uri)
        };
        syntax_res.map_err(|err| {
            ApiProblem::bad_request("invalid_redirect_uri", format!("{field_name}: {err}"))
        })?;
        if !validated.iter().any(|existing: &String| existing == uri) {
            validated.push(uri.clone());
        }
    }
    Ok(validated)
}

fn validate_optional_uri(
    uri: Option<&str>,
    field_name: &str,
) -> Result<Option<String>, ApiProblem> {
    let Some(raw) = uri else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.contains('*') {
        return Err(ApiProblem::bad_request(
            "invalid_redirect_uri",
            format!("{field_name} must not contain wildcards"),
        ));
    }
    validate_redirect_uri_syntax(trimmed).map_err(|err| {
        ApiProblem::bad_request("invalid_redirect_uri", format!("{field_name}: {err}"))
    })?;
    Ok(Some(trimmed.to_owned()))
}

fn validate_scopes(scopes: &[String], default_openid: bool) -> Result<Vec<String>, ApiProblem> {
    if scopes.len() > MAX_ALLOWED_SCOPES {
        return Err(ApiProblem::bad_request(
            "invalid_scopes",
            format!("allowed_scopes must not exceed {MAX_ALLOWED_SCOPES} entries"),
        ));
    }
    let mut out = Vec::with_capacity(scopes.len());
    for scope in scopes {
        let trimmed = scope.trim();
        if trimmed.is_empty()
            || trimmed.len() > 64
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
        {
            return Err(ApiProblem::bad_request(
                "invalid_scopes",
                format!("invalid scope token '{scope}'"),
            ));
        }
        if !out.iter().any(|existing: &String| existing == trimmed) {
            out.push(trimmed.to_owned());
        }
    }
    if default_openid && out.is_empty() {
        out.push("openid".to_owned());
    }
    Ok(out)
}

fn validate_grants(grants: &[String], is_public: bool) -> Result<Vec<String>, ApiProblem> {
    if grants.is_empty() {
        return Err(ApiProblem::bad_request(
            "invalid_grants",
            "allowed_grants must contain at least one grant type",
        ));
    }
    let mut out = Vec::with_capacity(grants.len());
    for grant in grants {
        let trimmed = grant.trim();
        if !SUPPORTED_OAUTH_GRANTS.contains(&trimmed) {
            return Err(ApiProblem::bad_request(
                "invalid_grants",
                format!("unsupported grant type '{grant}'"),
            ));
        }
        if !out.iter().any(|existing: &String| existing == trimmed) {
            out.push(trimmed.to_owned());
        }
    }
    if is_public && out.iter().any(|g| g == GRANT_CLIENT_CREDENTIALS) {
        return Err(ApiProblem::bad_request(
            "invalid_grants",
            "public clients cannot enable the client_credentials grant",
        ));
    }
    Ok(out)
}

fn validate_signing_algorithm(raw: &str) -> Result<SigningAlgorithm, ApiProblem> {
    SigningAlgorithm::from_str(raw)
        .map_err(|err| ApiProblem::bad_request("invalid_signing_algorithm", err.to_string()))
}

fn validate_page_limit(limit: Option<u32>, default: u32) -> Result<u32, ApiProblem> {
    let value = limit.unwrap_or(default);
    if value == 0 || value > MAX_PAGE_LIMIT {
        return Err(ApiProblem::bad_request(
            "invalid_pagination",
            format!("limit must be between 1 and {MAX_PAGE_LIMIT}"),
        ));
    }
    Ok(value)
}

fn validate_page_offset(offset: Option<u64>) -> Result<u64, ApiProblem> {
    let value = offset.unwrap_or(0);
    if i64::try_from(value).is_err() {
        return Err(ApiProblem::bad_request(
            "invalid_pagination",
            "offset is out of range",
        ));
    }
    Ok(value)
}

fn extract_uuid_path(path: Result<Path<Uuid>, PathRejection>) -> Result<UserId, ApiProblem> {
    let Path(raw_id) = path
        .map_err(|_| ApiProblem::bad_request("invalid_user_id", "user id must be a valid UUID"))?;
    Ok(UserId::from_uuid(raw_id))
}

// =============================================================================
// OIDC Clients CRUD + Secret Rotation
// =============================================================================

/// Lists all registered OAuth2/OIDC clients (admin only).
#[utoipa::path(
    get,
    path = "/api/v1/admin/clients",
    tag = "Admin",
    security(("cookie_auth" = [])),
    responses(
        (status = 200, description = "Registered OAuth2/OIDC clients", body = AdminClientsListResponse),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges required", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn list_clients(
    State(state): State<AppState>,
    _admin: AdminSession,
) -> Result<Json<AdminClientsListResponse>, ApiProblem> {
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let clients = tx
        .list_oauth_clients()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(AdminClientsListResponse {
        clients: clients.iter().map(AdminClientDto::from).collect(),
    }))
}

/// Fetches a single OAuth2/OIDC client by `client_id` (admin only).
#[utoipa::path(
    get,
    path = "/api/v1/admin/clients/{client_id}",
    tag = "Admin",
    security(("cookie_auth" = [])),
    params(("client_id" = String, Path, description = "OAuth2 client identifier")),
    responses(
        (status = 200, description = "OAuth2/OIDC client metadata", body = AdminClientDto),
        (status = 400, description = "Invalid client_id", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Client not found", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn get_client(
    State(state): State<AppState>,
    _admin: AdminSession,
    Path(raw_client_id): Path<String>,
) -> Result<Json<AdminClientDto>, ApiProblem> {
    let client_id = ClientId::new(&raw_client_id)
        .map_err(|err| ApiProblem::bad_request("invalid_client_id", err.to_string()))?;

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let client = tx
        .find_oauth_client(&client_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .ok_or_else(|| ApiProblem::not_found("client_not_found", "OAuth client not found"))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(AdminClientDto::from(&client)))
}

/// Creates a new OAuth2/OIDC client (admin only; returns confidential secret ONCE).
#[utoipa::path(
    post,
    path = "/api/v1/admin/clients",
    tag = "Admin",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = CreateAdminClientRequest,
    responses(
        (status = 201, description = "Created OAuth2/OIDC client", body = CreateAdminClientResponse),
        (status = 400, description = "Validation error", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges or CSRF check failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "Client ID already exists", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn create_client(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    admin: AdminSession,
    payload: Result<Json<CreateAdminClientRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<CreateAdminClientResponse>), ApiProblem> {
    verify_csrf(&state, &headers)?;
    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;

    let client_id = ClientId::new(&req.client_id)
        .map_err(|err| ApiProblem::bad_request("invalid_client_id", err.to_string()))?;
    let name = validate_client_name(&req.name)?;
    let allowed_grants = match req.allowed_grants.as_deref() {
        Some(grants) => validate_grants(grants, req.is_public)?,
        None => DEFAULT_OAUTH_GRANTS
            .iter()
            .map(|g| (*g).to_owned())
            .collect(),
    };
    let signing_algorithm = match req.signing_algorithm.as_deref() {
        Some(raw) => validate_signing_algorithm(raw)?,
        None => SigningAlgorithm::default(),
    };
    let has_auth_code = allowed_grants.iter().any(|g| g == GRANT_AUTHORIZATION_CODE);
    let redirect_uris =
        validate_uri_list(&req.redirect_uris, "redirect_uris", has_auth_code, true)?;
    let post_logout_redirect_uris = validate_uri_list(
        &req.post_logout_redirect_uris,
        "post_logout_redirect_uris",
        false,
        false,
    )?;
    let runtime = state.runtime_config.load();
    let backchannel_logout_uri = validate_optional_uri(
        req.backchannel_logout_uri.as_deref(),
        "backchannel_logout_uri",
    )?;
    if let Some(ref bcl_uri) = backchannel_logout_uri {
        validate_outbound_url(bcl_uri, runtime.outbound.allow_private_ips).map_err(|err| {
            ApiProblem::bad_request("invalid_backchannel_logout_uri", err.to_string())
        })?;
    }
    let allowed_scopes = validate_scopes(&req.allowed_scopes, has_auth_code)?;

    let (plaintext_secret, secret_hash) = if req.is_public {
        (None, None)
    } else {
        let raw_secret =
            generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
        let hash = hash_client_secret(&raw_secret);
        (Some(raw_secret), Some(hash))
    };

    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let custom_claims_config = req
        .custom_claims_config
        .map(idwick_core::domain::CustomClaimsConfig::from);
    if let Some(ref cfg) = custom_claims_config {
        idwick_core::domain::validate_custom_claims_config(cfg)
            .map_err(|err| ApiProblem::from_core_error(&err))?;
    }
    let default_max_age_secs =
        idwick_core::domain::validate_default_max_age_secs(req.default_max_age_secs)
            .map_err(|err| ApiProblem::from_core_error(&err))?;
    let default_acr_values =
        idwick_core::domain::validate_default_acr_values(&req.default_acr_values)
            .map_err(|err| ApiProblem::from_core_error(&err))?;
    let allowed_resources = idwick_core::domain::validate_allowed_resources(&req.allowed_resources)
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    if req.is_public && req.allow_pat_introspection {
        return Err(ApiProblem::bad_request(
            "invalid_client_config",
            "public clients cannot enable allow_pat_introspection",
        ));
    }

    let domain_client = OAuthClient {
        client_id: client_id.clone(),
        name,
        client_secret_hash: secret_hash,
        redirect_uris,
        post_logout_redirect_uris,
        allowed_scopes,
        allowed_grants,
        signing_algorithm,
        is_public: req.is_public,
        backchannel_logout_uri,
        backchannel_logout_session_required: req.backchannel_logout_session_required,
        custom_claims_config,
        default_max_age_secs,
        default_acr_values,
        require_pushed_authorization_requests: req.require_pushed_authorization_requests,
        allow_pat_introspection: req.allow_pat_introspection,
        allowed_resources,
        dynamically_registered: false,
        dcr_expires_at: None,
        created_at: now,
        updated_at: now,
    };

    let stored = match tx.create_oauth_client(&domain_client).await {
        Ok(client) => client,
        Err(idwick_core::CoreError::Conflict(_)) => {
            let _ = tx.rollback().await;
            return Err(ApiProblem::conflict(
                "client_already_exists",
                format!("OAuth client '{}' already exists", client_id.as_str()),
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
        event_type: "admin.client_created".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "client_id": stored.client_id.as_str(),
            "is_public": stored.is_public,
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let _ = state
        .events
        .publish(DomainEvent::ClientUpdated {
            client_id: stored.client_id.clone(),
            occurred_at: now,
        })
        .await;

    Ok((
        StatusCode::CREATED,
        Json(CreateAdminClientResponse {
            client: AdminClientDto::from(&stored),
            client_secret: plaintext_secret.map(|s| s.expose_secret().to_owned()),
        }),
    ))
}

/// Updates an existing OAuth2/OIDC client's metadata (admin only).
#[utoipa::path(
    patch,
    path = "/api/v1/admin/clients/{client_id}",
    tag = "Admin",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(("client_id" = String, Path, description = "OAuth2 client identifier")),
    request_body = UpdateAdminClientRequest,
    responses(
        (status = 200, description = "Updated OAuth2/OIDC client", body = AdminClientDto),
        (status = 400, description = "Validation error", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges or CSRF check failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Client not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn update_client(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    admin: AdminSession,
    Path(raw_client_id): Path<String>,
    payload: Result<Json<UpdateAdminClientRequest>, JsonRejection>,
) -> Result<Json<AdminClientDto>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;
    let client_id = ClientId::new(&raw_client_id)
        .map_err(|err| ApiProblem::bad_request("invalid_client_id", err.to_string()))?;

    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let mut client = tx
        .find_oauth_client_for_update(&client_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .ok_or_else(|| ApiProblem::not_found("client_not_found", "OAuth client not found"))?;

    if let Some(name) = req.name {
        client.name = validate_client_name(&name)?;
    }
    if let Some(grants) = req.allowed_grants {
        client.allowed_grants = validate_grants(&grants, client.is_public)?;
    }
    if let Some(alg) = req.signing_algorithm {
        client.signing_algorithm = validate_signing_algorithm(&alg)?;
    }
    let has_auth_code = client
        .allowed_grants
        .iter()
        .any(|g| g == GRANT_AUTHORIZATION_CODE);
    if let Some(redirect_uris) = req.redirect_uris {
        client.redirect_uris =
            validate_uri_list(&redirect_uris, "redirect_uris", has_auth_code, true)?;
    } else if has_auth_code && client.redirect_uris.is_empty() {
        return Err(ApiProblem::bad_request(
            "invalid_redirect_uri",
            "redirect_uris must contain at least one URI when authorization_code grant is enabled",
        ));
    }
    if let Some(post_logout) = req.post_logout_redirect_uris {
        client.post_logout_redirect_uris =
            validate_uri_list(&post_logout, "post_logout_redirect_uris", false, false)?;
    }
    if let Some(scopes) = req.allowed_scopes {
        client.allowed_scopes = validate_scopes(&scopes, has_auth_code)?;
    }
    let runtime = state.runtime_config.load();
    if let Some(bcl_opt) = req.backchannel_logout_uri {
        let validated = validate_optional_uri(bcl_opt.as_deref(), "backchannel_logout_uri")?;
        if let Some(ref bcl_uri) = validated {
            validate_outbound_url(bcl_uri, runtime.outbound.allow_private_ips).map_err(|err| {
                ApiProblem::bad_request("invalid_backchannel_logout_uri", err.to_string())
            })?;
        }
        client.backchannel_logout_uri = validated;
    }
    if let Some(bcl_session_req) = req.backchannel_logout_session_required {
        client.backchannel_logout_session_required = bcl_session_req;
    }
    if let Some(claims_opt) = req.custom_claims_config {
        let converted = claims_opt.map(idwick_core::domain::CustomClaimsConfig::from);
        if let Some(ref cfg) = converted {
            idwick_core::domain::validate_custom_claims_config(cfg)
                .map_err(|err| ApiProblem::from_core_error(&err))?;
        }
        client.custom_claims_config = converted;
    }
    if let Some(max_age_opt) = req.default_max_age_secs {
        client.default_max_age_secs =
            idwick_core::domain::validate_default_max_age_secs(max_age_opt)
                .map_err(|err| ApiProblem::from_core_error(&err))?;
    }
    if let Some(acr_values) = req.default_acr_values {
        client.default_acr_values = idwick_core::domain::validate_default_acr_values(&acr_values)
            .map_err(|err| ApiProblem::from_core_error(&err))?;
    }
    if let Some(req_par) = req.require_pushed_authorization_requests {
        client.require_pushed_authorization_requests = req_par;
    }
    if let Some(allow_pat) = req.allow_pat_introspection {
        if client.is_public && allow_pat {
            return Err(ApiProblem::bad_request(
                "invalid_client_config",
                "public clients cannot enable allow_pat_introspection",
            ));
        }
        client.allow_pat_introspection = allow_pat;
    }
    if let Some(resources) = req.allowed_resources {
        client.allowed_resources = idwick_core::domain::validate_allowed_resources(&resources)
            .map_err(|err| ApiProblem::from_core_error(&err))?;
    }
    client.updated_at = now;

    let stored = tx
        .update_oauth_client(&client)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    enqueue_webhook_event(
        tx.as_mut(),
        "client.updated",
        json!({
            "client_id": stored.client_id.as_str(),
            "action": "updated",
            "actor_user_id": admin.user.id.as_uuid(),
        }),
        now,
    )
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    let audit = AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "admin.client_updated".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "client_id": stored.client_id.as_str(),
        }),
        created_at: now,
    };
    tx.insert_audit_log(&audit)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    enqueue_audit_export_if_enabled(tx.as_mut(), &runtime.audit_export, &audit, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let _ = state
        .events
        .publish(DomainEvent::ClientUpdated {
            client_id: stored.client_id.clone(),
            occurred_at: now,
        })
        .await;

    Ok(Json(AdminClientDto::from(&stored)))
}

/// Rotates the client secret for a confidential OAuth2/OIDC client (returned ONCE).
#[utoipa::path(
    post,
    path = "/api/v1/admin/clients/{client_id}/rotate-secret",
    tag = "Admin",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(("client_id" = String, Path, description = "OAuth2 client identifier")),
    responses(
        (status = 200, description = "New plaintext client secret (returned once)", body = RotateClientSecretResponse),
        (status = 400, description = "Public clients do not have secrets", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges or CSRF check failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Client not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn rotate_client_secret(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    admin: AdminSession,
    Path(raw_client_id): Path<String>,
) -> Result<Json<RotateClientSecretResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    let client_id = ClientId::new(&raw_client_id)
        .map_err(|err| ApiProblem::bad_request("invalid_client_id", err.to_string()))?;

    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let mut client = tx
        .find_oauth_client_for_update(&client_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .ok_or_else(|| ApiProblem::not_found("client_not_found", "OAuth client not found"))?;

    if client.is_public {
        let _ = tx.rollback().await;
        return Err(ApiProblem::bad_request(
            "public_client_no_secret",
            "cannot rotate secret for a public OAuth client",
        ));
    }

    let new_secret = generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
    client.client_secret_hash = Some(hash_client_secret(&new_secret));
    client.updated_at = now;

    tx.update_oauth_client(&client)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "admin.client_secret_rotated".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "client_id": client.client_id.as_str(),
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let _ = state
        .events
        .publish(DomainEvent::ClientUpdated {
            client_id: client.client_id.clone(),
            occurred_at: now,
        })
        .await;

    Ok(Json(RotateClientSecretResponse {
        client_id: client.client_id.as_str().to_owned(),
        client_secret: new_secret.expose_secret().to_owned(),
        rotated_at: now,
    }))
}

/// Deletes an OAuth2/OIDC client by `client_id` (admin only).
#[utoipa::path(
    delete,
    path = "/api/v1/admin/clients/{client_id}",
    tag = "Admin",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(("client_id" = String, Path, description = "OAuth2 client identifier")),
    responses(
        (status = 200, description = "Client deleted", body = DeleteAdminClientResponse),
        (status = 400, description = "Invalid client_id", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges or CSRF check failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Client not found", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn delete_client(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    admin: AdminSession,
    Path(raw_client_id): Path<String>,
) -> Result<Json<DeleteAdminClientResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    let client_id = ClientId::new(&raw_client_id)
        .map_err(|err| ApiProblem::bad_request("invalid_client_id", err.to_string()))?;

    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let deleted = tx
        .delete_oauth_client(&client_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    if !deleted {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "client_not_found",
            "OAuth client not found",
        ));
    }

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "admin.client_deleted".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "client_id": client_id.as_str(),
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(DeleteAdminClientResponse {
        deleted: true,
        client_id: client_id.as_str().to_owned(),
    }))
}

// =============================================================================
// Users & Sessions Management
// =============================================================================

/// Query parameters for `GET /api/v1/admin/users`.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AdminUsersQuery {
    /// Optional case-insensitive search substring across username, email, and display_name.
    pub q: Option<String>,
    /// Optional role filter (`"user"` or `"admin"`).
    pub role: Option<String>,
    /// Optional account status filter (`"active"`, `"suspended"`, or `"banned"`).
    pub status: Option<String>,
    /// Page size (`1..=100`, default `20`).
    pub limit: Option<u32>,
    /// Zero-based pagination offset (default `0`).
    pub offset: Option<u64>,
}

/// Lists users with pagination and optional search/role filtering (admin only).
#[utoipa::path(
    get,
    path = "/api/v1/admin/users",
    tag = "Admin",
    security(("cookie_auth" = [])),
    params(AdminUsersQuery),
    responses(
        (status = 200, description = "Paginated list of users", body = AdminUsersListResponse),
        (status = 400, description = "Invalid query parameter", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges required", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn list_users(
    State(state): State<AppState>,
    _admin: AdminSession,
    query: Result<Query<AdminUsersQuery>, QueryRejection>,
) -> Result<Json<AdminUsersListResponse>, ApiProblem> {
    let Query(params) =
        query.map_err(|_| ApiProblem::bad_request("invalid_query", "invalid query parameters"))?;
    let limit = validate_page_limit(params.limit, DEFAULT_USERS_LIMIT)?;
    let offset = validate_page_offset(params.offset)?;
    let role = match params
        .role
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(
            UserRole::from_str(raw)
                .map_err(|err| ApiProblem::bad_request("invalid_role", err.to_string()))?,
        ),
        None => None,
    };

    let status = match params
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(
            UserAccountStatus::from_str(raw)
                .map_err(|err| ApiProblem::bad_request("invalid_status", err.to_string()))?,
        ),
        None => None,
    };

    let now = state.clock.now();
    let filter = UserListFilter {
        query: params.q,
        role,
        status,
        now: Some(now),
        limit,
        offset,
    };

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let page = tx
        .list_users(&filter)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(AdminUsersListResponse {
        users: page
            .items
            .iter()
            .map(|u| AdminUserSummaryDto::from_domain_at(u, now))
            .collect(),
        total: page.total,
        limit,
        offset,
    }))
}

/// Fetches detailed user profile, linked identities, and sessions (admin only).
#[utoipa::path(
    get,
    path = "/api/v1/admin/users/{id}",
    tag = "Admin",
    security(("cookie_auth" = [])),
    params(("id" = Uuid, Path, description = "User UUID")),
    responses(
        (status = 200, description = "User detail with identities and sessions", body = AdminUserDetailResponse),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "User not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn get_user_detail(
    State(state): State<AppState>,
    _admin: AdminSession,
    path: Result<Path<Uuid>, PathRejection>,
    headers: HeaderMap,
) -> Result<Json<AdminUserDetailResponse>, ApiProblem> {
    let locale = crate::geoip::extract_accept_language_tag(&headers);
    let user_id = extract_uuid_path(path)?;
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let user = tx
        .find_user_by_id(user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .ok_or_else(|| ApiProblem::not_found("user_not_found", "user not found"))?;
    let identities = tx
        .list_identities_for_user(user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let sessions = tx
        .list_sessions_for_user(user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let now = state.clock.now();
    let normalized = user.normalized_at(now);
    Ok(Json(AdminUserDetailResponse {
        user: ProfileResponse::from_domain(&normalized, &identities),
        sessions: sessions
            .iter()
            .map(|s| {
                let location = crate::geoip::lookup_ip_label(
                    state.geoip.as_ref(),
                    s.ip_address.as_deref(),
                    locale,
                );
                AdminSessionDto::from(s).with_location(location)
            })
            .collect(),
        status: normalized.status.as_str().to_owned(),
        suspended_until: normalized.suspended_until,
        suspended_reason: normalized.suspended_reason,
        suspended_reason_public: normalized.suspended_reason_public,
        suspended_by: normalized.suspended_by.map(|id| id.as_uuid()),
        suspended_at: normalized.suspended_at,
        deletion_requested_at: normalized.deletion_requested_at,
        scheduled_deletion_at: normalized.scheduled_deletion_at,
    }))
}

/// Updates a user's RBAC role with last-admin and self-demotion protection (admin only).
#[utoipa::path(
    patch,
    path = "/api/v1/admin/users/{id}/role",
    tag = "Admin",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(("id" = Uuid, Path, description = "User UUID")),
    request_body = UpdateUserRoleRequest,
    responses(
        (status = 200, description = "Updated user role", body = UpdateUserRoleResponse),
        (status = 400, description = "Invalid role", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges or CSRF check failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "User not found", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "Self-demotion or last-admin demotion forbidden", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn update_user_role(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    admin: AdminSession,
    path: Result<Path<Uuid>, PathRejection>,
    payload: Result<Json<UpdateUserRoleRequest>, JsonRejection>,
) -> Result<Json<UpdateUserRoleResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    let target_id = extract_uuid_path(path)?;
    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;
    let new_role = UserRole::from_str(req.role.trim())
        .map_err(|err| ApiProblem::bad_request("invalid_role", err.to_string()))?;

    if target_id == admin.user.id && new_role != UserRole::Admin {
        return Err(ApiProblem::conflict(
            "self_demotion_forbidden",
            "administrators cannot demote their own account via the API",
        ));
    }

    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.lock_admin_role_changes()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    // Re-verify actor still holds admin privileges inside the serialized transaction
    // to close any TOCTOU window where another admin concurrently demoted the caller.
    let actor_still_admin = tx
        .find_user_by_id(admin.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .is_some_and(|u| u.role == UserRole::Admin && u.is_active(now));
    if !actor_still_admin {
        let _ = tx.rollback().await;
        return Err(ApiProblem::forbidden(
            "admin_required",
            "administrator privileges are required for this endpoint",
        ));
    }

    let mut target = tx
        .find_user_by_id_for_update(target_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .ok_or_else(|| ApiProblem::not_found("user_not_found", "user not found"))?;

    let old_role = target.role;
    if old_role == UserRole::Admin && new_role != UserRole::Admin && target.is_active(now) {
        let admin_count = tx
            .count_active_admins(now)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        if admin_count <= 1 {
            let _ = tx.rollback().await;
            return Err(ApiProblem::conflict(
                "last_admin_protected",
                "cannot demote the last remaining administrator",
            ));
        }
    }

    target.role = new_role;
    target.updated_at = now;

    let updated = tx
        .update_user(&target)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "admin.user_role_updated".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "target_user_id": updated.id.as_uuid(),
            "old_role": old_role.as_str(),
            "new_role": new_role.as_str(),
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    enqueue_webhook_event(
        tx.as_mut(),
        "role.changed",
        json!({
            "user_id": updated.id.as_uuid(),
            "old_role": old_role.as_str(),
            "new_role": new_role.as_str(),
            "actor_user_id": admin.user.id.as_uuid(),
        }),
        now,
    )
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(UpdateUserRoleResponse {
        user: AdminUserSummaryDto::from_domain_at(&updated, now),
    }))
}

/// Force-revokes all active SSO sessions for a user (admin only).
#[utoipa::path(
    post,
    path = "/api/v1/admin/users/{id}/revoke-sessions",
    tag = "Admin",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(("id" = Uuid, Path, description = "User UUID")),
    responses(
        (status = 200, description = "User sessions revoked", body = AdminRevokeUserSessionsResponse),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges or CSRF check failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "User not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn revoke_user_sessions(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    admin: AdminSession,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Json<AdminRevokeUserSessionsResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    let target_id = extract_uuid_path(path)?;
    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if tx
        .find_user_by_id(target_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .is_none()
    {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found("user_not_found", "user not found"));
    }

    let revoked_count = tx
        .revoke_all_user_sessions(target_id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let revoked_refresh_tokens = tx
        .revoke_all_user_refresh_tokens(target_id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let revoked_client_sessions = tx
        .revoke_client_sessions_for_user(target_id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    enqueue_backchannel_logout_outbox_events(tx.as_mut(), &revoked_client_sessions, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    enqueue_webhook_event(
        tx.as_mut(),
        "session.revoked",
        json!({
            "user_id": target_id.as_uuid(),
            "revoked_count": revoked_count,
            "revoked_refresh_tokens": revoked_refresh_tokens,
            "actor_user_id": admin.user.id.as_uuid(),
            "source": "admin.revoke_sessions",
        }),
        now,
    )
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    let audit = AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "admin.user_sessions_revoked".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "target_user_id": target_id.as_uuid(),
            "revoked_count": revoked_count,
            "revoked_refresh_tokens": revoked_refresh_tokens,
        }),
        created_at: now,
    };
    tx.insert_audit_log(&audit)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let runtime = state.runtime_config.load();
    enqueue_audit_export_if_enabled(tx.as_mut(), &runtime.audit_export, &audit, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    state
        .publish_session_invalidation(
            idwick_core::events::SessionInvalidationEvent::UserSessionsRevoked {
                user_id: target_id,
                except_session_id: None,
                reason: idwick_core::events::SessionInvalidationReason::Revoked,
            },
        )
        .await;
    state.notify_outbox();

    Ok(Json(AdminRevokeUserSessionsResponse {
        user_id: target_id.as_uuid(),
        revoked_count,
    }))
}

// =============================================================================
// Audit Logs Viewer
// =============================================================================

/// Query parameters for `GET /api/v1/admin/audit-logs`.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AdminAuditLogsQuery {
    /// Filter by actor/subject user UUID.
    pub user_id: Option<Uuid>,
    /// Exact event type filter (e.g. `"admin.client_created"`).
    pub event_type: Option<String>,
    /// Inclusive lower bound timestamp (RFC 3339).
    pub from: Option<String>,
    /// Inclusive upper bound timestamp (RFC 3339).
    pub to: Option<String>,
    /// Page size (`1..=100`, default `50`).
    pub limit: Option<u32>,
    /// Zero-based pagination offset (default `0`).
    pub offset: Option<u64>,
}

fn parse_optional_rfc3339(
    raw: Option<&str>,
    field: &str,
) -> Result<Option<OffsetDateTime>, ApiProblem> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let parsed = OffsetDateTime::parse(val, &Rfc3339).map_err(|_| {
        ApiProblem::bad_request(
            "invalid_timestamp",
            format!("{field} must be a valid RFC 3339 timestamp"),
        )
    })?;
    Ok(Some(parsed))
}

/// Lists durable audit logs with pagination and filtering (admin only).
#[utoipa::path(
    get,
    path = "/api/v1/admin/audit-logs",
    tag = "Admin",
    security(("cookie_auth" = [])),
    params(AdminAuditLogsQuery),
    responses(
        (status = 200, description = "Paginated audit log entries", body = AuditLogsListResponse),
        (status = 400, description = "Invalid filter or pagination parameter", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges required", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn list_audit_logs(
    State(state): State<AppState>,
    _admin: AdminSession,
    query: Result<Query<AdminAuditLogsQuery>, QueryRejection>,
) -> Result<Json<AuditLogsListResponse>, ApiProblem> {
    let Query(params) =
        query.map_err(|_| ApiProblem::bad_request("invalid_query", "invalid query parameters"))?;
    let limit = validate_page_limit(params.limit, DEFAULT_AUDIT_LIMIT)?;
    let offset = validate_page_offset(params.offset)?;
    let from = parse_optional_rfc3339(params.from.as_deref(), "from")?;
    let to = parse_optional_rfc3339(params.to.as_deref(), "to")?;
    if let (Some(f), Some(t)) = (from, to)
        && f > t
    {
        return Err(ApiProblem::bad_request(
            "invalid_timestamp_range",
            "from timestamp must not be after to timestamp",
        ));
    }

    let filter = AuditLogFilter {
        user_id: params.user_id.map(UserId::from_uuid),
        event_type: params.event_type,
        from,
        to,
        limit,
        offset,
    };

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let page = tx
        .list_audit_logs(&filter)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(AuditLogsListResponse {
        entries: page.items.iter().map(AuditLogEntryDto::from).collect(),
        total: page.total,
        limit,
        offset,
    }))
}
