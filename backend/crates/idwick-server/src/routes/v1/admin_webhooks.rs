//! RBAC-protected Admin CRUD routes for HMAC-SHA256 webhook endpoints (`/api/v1/admin/webhooks`)
//! and transactional outbox inspection/retry (`/api/v1/admin/outbox`).
//!
//! Security invariants:
//! - Webhook URLs are validated by the SSRF guard (`validate_outbound_url`).
//! - Signing secrets are generated with a CSPRNG, wrapped in `SecretString`, encrypted at rest
//!   with `KeyCipher` (`AES-256-GCM` + `kek_version`), and returned in plaintext ONLY once on
//!   creation or rotation — never on GET/LIST/PATCH.
//! - All mutating routes require `AdminSession`, `verify_csrf`, and write synchronous `audit_logs`.

use std::str::FromStr;

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use idwick_core::domain::{
    AuditLogEntry, DEFAULT_OUTBOX_MAX_ATTEMPTS, OUTBOX_TOPIC_WEBHOOK, OutboxEvent, OutboxStatus,
    OutboxStatusCounts, SUPPORTED_WEBHOOK_EVENTS, WebhookEndpoint, validate_webhook_events,
};
use idwick_core::ids::{AuditLogId, OutboxEventId, WebhookEndpointId};
use idwick_core::ports::OutboxListFilter;
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::generate_opaque_token;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::http::extract_ip_and_ua;
use crate::http::problem::ApiProblem;
use crate::http::session::{AdminSession, verify_csrf};
use crate::outbox::{enqueue_audit_export_if_enabled, validate_outbound_url};
use crate::routes::oidc::OptionalPeerIp;
use crate::state::AppState;

/// Metadata for a registered webhook endpoint (never exposes `signing_secret`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminWebhookEndpointDto {
    pub id: Uuid,
    pub url: String,
    pub events: Vec<String>,
    pub kek_version: i16,
    pub enabled: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl From<&WebhookEndpoint> for AdminWebhookEndpointDto {
    fn from(ep: &WebhookEndpoint) -> Self {
        Self {
            id: ep.id.as_uuid(),
            url: ep.url.clone(),
            events: ep.events.clone(),
            kek_version: ep.kek_version,
            enabled: ep.enabled,
            created_at: ep.created_at,
            updated_at: ep.updated_at,
        }
    }
}

/// Response for `GET /api/v1/admin/webhooks`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminWebhooksListResponse {
    pub webhooks: Vec<AdminWebhookEndpointDto>,
    pub supported_events: Vec<String>,
}

/// Request body for `POST /api/v1/admin/webhooks`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateAdminWebhookRequest {
    pub url: String,
    pub events: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

const fn default_true() -> bool {
    true
}

/// Response for `POST /api/v1/admin/webhooks` (includes one-time plaintext `signing_secret`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateAdminWebhookResponse {
    pub webhook: AdminWebhookEndpointDto,
    /// One-time plaintext HMAC-SHA256 signing secret. Never returned again after creation.
    pub signing_secret: String,
}

/// Request body for `PATCH /api/v1/admin/webhooks/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UpdateAdminWebhookRequest {
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub events: Option<Vec<String>>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// Response for `POST /api/v1/admin/webhooks/{id}/rotate-secret`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RotateWebhookSecretResponse {
    pub webhook: AdminWebhookEndpointDto,
    /// One-time plaintext HMAC-SHA256 signing secret. Never returned again after rotation.
    pub signing_secret: String,
}

/// Response for `DELETE /api/v1/admin/webhooks/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DeleteAdminWebhookResponse {
    pub deleted: bool,
    pub id: Uuid,
}

/// Response for `POST /api/v1/admin/webhooks/{id}/test`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TestAdminWebhookResponse {
    pub enqueued: bool,
    pub outbox_event_id: Uuid,
}

/// Outbox event representation returned by `GET /api/v1/admin/outbox`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminOutboxEventDto {
    pub id: Uuid,
    pub topic: String,
    pub payload: Value,
    pub status: String,
    pub attempts: u32,
    pub max_attempts: u32,
    #[serde(with = "time::serde::rfc3339")]
    pub next_attempt_at: OffsetDateTime,
    pub last_error: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub delivered_at: Option<OffsetDateTime>,
}

impl From<&OutboxEvent> for AdminOutboxEventDto {
    fn from(ev: &OutboxEvent) -> Self {
        Self {
            id: ev.id.as_uuid(),
            topic: ev.topic.clone(),
            payload: ev.payload.clone(),
            status: ev.status.as_str().to_owned(),
            attempts: ev.attempts,
            max_attempts: ev.max_attempts,
            next_attempt_at: ev.next_attempt_at,
            last_error: ev.last_error.clone(),
            created_at: ev.created_at,
            delivered_at: ev.delivered_at,
        }
    }
}

/// Outbox status counts summary.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminOutboxCountsDto {
    pub pending: u64,
    pub processing: u64,
    pub delivered: u64,
    pub dead_letter: u64,
}

impl From<OutboxStatusCounts> for AdminOutboxCountsDto {
    fn from(c: OutboxStatusCounts) -> Self {
        Self {
            pending: c.pending,
            processing: c.processing,
            delivered: c.delivered,
            dead_letter: c.dead_letter,
        }
    }
}

/// Query parameters for `GET /api/v1/admin/outbox`.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AdminOutboxQuery {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub topic: Option<String>,
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub offset: Option<u64>,
}

/// Response for `GET /api/v1/admin/outbox`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminOutboxListResponse {
    pub events: Vec<AdminOutboxEventDto>,
    pub total: u64,
    pub counts: AdminOutboxCountsDto,
}

fn generate_webhook_signing_secret() -> Result<SecretString, ApiProblem> {
    let raw = generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
    Ok(SecretString::from(format!("whsec_{}", raw.expose_secret())))
}

/// Lists all configured webhook endpoints (metadata only, never exposes signing secrets).
#[utoipa::path(
    get,
    path = "/api/v1/admin/webhooks",
    tag = "Admin",
    security(("cookie_auth" = [])),
    responses(
        (status = 200, description = "Registered webhook endpoints", body = AdminWebhooksListResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges required", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn list_webhooks(
    State(state): State<AppState>,
    _admin: AdminSession,
) -> Result<Json<AdminWebhooksListResponse>, ApiProblem> {
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let endpoints = tx
        .list_webhook_endpoints()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(AdminWebhooksListResponse {
        webhooks: endpoints
            .iter()
            .map(AdminWebhookEndpointDto::from)
            .collect(),
        supported_events: SUPPORTED_WEBHOOK_EVENTS
            .iter()
            .map(|e| (*e).to_owned())
            .collect(),
    }))
}

/// Retrieves metadata for a single webhook endpoint (never exposes signing secret).
#[utoipa::path(
    get,
    path = "/api/v1/admin/webhooks/{id}",
    tag = "Admin",
    security(("cookie_auth" = [])),
    params(("id" = Uuid, Path, description = "Webhook endpoint UUID")),
    responses(
        (status = 200, description = "Webhook endpoint metadata", body = AdminWebhookEndpointDto),
        (status = 400, description = "Invalid webhook UUID", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Webhook endpoint not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn get_webhook(
    State(state): State<AppState>,
    _admin: AdminSession,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Json<AdminWebhookEndpointDto>, ApiProblem> {
    let Path(raw_id) =
        path.map_err(|_| ApiProblem::bad_request("invalid_webhook_id", "invalid webhook UUID"))?;
    let id = WebhookEndpointId::from_uuid(raw_id);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let Some(endpoint) = tx
        .find_webhook_endpoint(id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "webhook_not_found",
            "webhook endpoint not found",
        ));
    };
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(AdminWebhookEndpointDto::from(&endpoint)))
}

/// Registers a new HMAC-SHA256 webhook endpoint, encrypting its signing secret at rest with the
/// active KEK and returning the plaintext secret once.
#[utoipa::path(
    post,
    path = "/api/v1/admin/webhooks",
    tag = "Admin",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = CreateAdminWebhookRequest,
    responses(
        (status = 201, description = "Webhook endpoint created (one-time signing secret returned)", body = CreateAdminWebhookResponse),
        (status = 400, description = "Invalid URL, SSRF violation, or unsupported event", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges or valid CSRF token required", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn create_webhook(
    State(state): State<AppState>,
    admin: AdminSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    payload: Result<Json<CreateAdminWebhookRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<CreateAdminWebhookResponse>), ApiProblem> {
    verify_csrf(&state, &headers)?;
    let Json(req) = payload.map_err(|_| {
        ApiProblem::bad_request("invalid_json", "malformed webhook creation payload")
    })?;

    let runtime = state.runtime_config.load();
    let parsed_url = validate_outbound_url(&req.url, runtime.outbound.allow_private_ips)
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let events =
        validate_webhook_events(&req.events).map_err(|err| ApiProblem::from_core_error(&err))?;

    let signing_secret = generate_webhook_signing_secret()?;
    let (kek_version, signing_secret_encrypted) = state
        .key_manager
        .cipher()
        .encrypt(signing_secret.expose_secret().as_bytes())
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let endpoint = WebhookEndpoint {
        id: WebhookEndpointId::new_at(now),
        url: parsed_url.to_string(),
        events,
        signing_secret_encrypted,
        kek_version,
        enabled: req.enabled,
        created_at: now,
        updated_at: now,
    };

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let created = tx
        .create_webhook_endpoint(&endpoint)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let audit = AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "admin.webhook_created".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "webhook_id": created.id.as_uuid(),
            "events": created.events,
            "enabled": created.enabled,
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

    Ok((
        StatusCode::CREATED,
        Json(CreateAdminWebhookResponse {
            webhook: AdminWebhookEndpointDto::from(&created),
            signing_secret: signing_secret.expose_secret().to_owned(),
        }),
    ))
}

/// Updates a webhook endpoint's URL, subscribed events, or enabled flag.
#[utoipa::path(
    patch,
    path = "/api/v1/admin/webhooks/{id}",
    tag = "Admin",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Webhook endpoint UUID")),
    request_body = UpdateAdminWebhookRequest,
    responses(
        (status = 200, description = "Webhook endpoint updated", body = AdminWebhookEndpointDto),
        (status = 400, description = "Invalid input or SSRF violation", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges or valid CSRF token required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Webhook endpoint not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn update_webhook(
    State(state): State<AppState>,
    admin: AdminSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    path: Result<Path<Uuid>, PathRejection>,
    payload: Result<Json<UpdateAdminWebhookRequest>, JsonRejection>,
) -> Result<Json<AdminWebhookEndpointDto>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    let Path(raw_id) =
        path.map_err(|_| ApiProblem::bad_request("invalid_webhook_id", "invalid webhook UUID"))?;
    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "malformed webhook update payload"))?;

    let runtime = state.runtime_config.load();
    let id = WebhookEndpointId::from_uuid(raw_id);
    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let Some(mut existing) = tx
        .find_webhook_endpoint_for_update(id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "webhook_not_found",
            "webhook endpoint not found",
        ));
    };

    if let Some(ref raw_url) = req.url {
        let parsed = validate_outbound_url(raw_url, runtime.outbound.allow_private_ips)
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        existing.url = parsed.to_string();
    }
    if let Some(ref raw_events) = req.events {
        existing.events =
            validate_webhook_events(raw_events).map_err(|err| ApiProblem::from_core_error(&err))?;
    }
    if let Some(enabled) = req.enabled {
        existing.enabled = enabled;
    }
    existing.updated_at = now;

    let updated = tx
        .update_webhook_endpoint(&existing)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let audit = AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "admin.webhook_updated".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "webhook_id": updated.id.as_uuid(),
            "events": updated.events,
            "enabled": updated.enabled,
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

    Ok(Json(AdminWebhookEndpointDto::from(&updated)))
}

/// Rotates a webhook endpoint's HMAC-SHA256 signing secret and returns the new secret once.
#[utoipa::path(
    post,
    path = "/api/v1/admin/webhooks/{id}/rotate-secret",
    tag = "Admin",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Webhook endpoint UUID")),
    responses(
        (status = 200, description = "Webhook signing secret rotated", body = RotateWebhookSecretResponse),
        (status = 400, description = "Invalid webhook UUID", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges or valid CSRF token required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Webhook endpoint not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn rotate_webhook_secret(
    State(state): State<AppState>,
    admin: AdminSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Json<RotateWebhookSecretResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    let Path(raw_id) =
        path.map_err(|_| ApiProblem::bad_request("invalid_webhook_id", "invalid webhook UUID"))?;

    let id = WebhookEndpointId::from_uuid(raw_id);
    let now = state.clock.now();
    let runtime = state.runtime_config.load();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let new_secret = generate_webhook_signing_secret()?;
    let (kek_version, signing_secret_encrypted) = state
        .key_manager
        .cipher()
        .encrypt(new_secret.expose_secret().as_bytes())
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let Some(mut existing) = tx
        .find_webhook_endpoint_for_update(id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "webhook_not_found",
            "webhook endpoint not found",
        ));
    };

    existing.signing_secret_encrypted = signing_secret_encrypted;
    existing.kek_version = kek_version;
    existing.updated_at = now;

    let updated = tx
        .update_webhook_endpoint(&existing)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let audit = AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "admin.webhook_secret_rotated".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "webhook_id": updated.id.as_uuid(),
            "kek_version": updated.kek_version,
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

    Ok(Json(RotateWebhookSecretResponse {
        webhook: AdminWebhookEndpointDto::from(&updated),
        signing_secret: new_secret.expose_secret().to_owned(),
    }))
}

/// Deletes a webhook endpoint.
#[utoipa::path(
    delete,
    path = "/api/v1/admin/webhooks/{id}",
    tag = "Admin",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Webhook endpoint UUID")),
    responses(
        (status = 200, description = "Webhook endpoint deleted", body = DeleteAdminWebhookResponse),
        (status = 400, description = "Invalid webhook UUID", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges or valid CSRF token required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Webhook endpoint not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn delete_webhook(
    State(state): State<AppState>,
    admin: AdminSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Json<DeleteAdminWebhookResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    let Path(raw_id) =
        path.map_err(|_| ApiProblem::bad_request("invalid_webhook_id", "invalid webhook UUID"))?;

    let id = WebhookEndpointId::from_uuid(raw_id);
    let now = state.clock.now();
    let runtime = state.runtime_config.load();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let deleted = tx
        .delete_webhook_endpoint(id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    if !deleted {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "webhook_not_found",
            "webhook endpoint not found",
        ));
    }

    let audit = AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "admin.webhook_deleted".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({ "webhook_id": raw_id }),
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

    Ok(Json(DeleteAdminWebhookResponse {
        deleted: true,
        id: raw_id,
    }))
}

/// Enqueues a signed test delivery (`webhook.test`) for a registered webhook endpoint.
#[utoipa::path(
    post,
    path = "/api/v1/admin/webhooks/{id}/test",
    tag = "Admin",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Webhook endpoint UUID")),
    responses(
        (status = 202, description = "Test webhook delivery enqueued", body = TestAdminWebhookResponse),
        (status = 400, description = "Invalid webhook UUID or disabled endpoint", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges or valid CSRF token required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Webhook endpoint not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn test_webhook(
    State(state): State<AppState>,
    admin: AdminSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<(StatusCode, Json<TestAdminWebhookResponse>), ApiProblem> {
    verify_csrf(&state, &headers)?;
    let Path(raw_id) =
        path.map_err(|_| ApiProblem::bad_request("invalid_webhook_id", "invalid webhook UUID"))?;

    let id = WebhookEndpointId::from_uuid(raw_id);
    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let Some(endpoint) = tx
        .find_webhook_endpoint(id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "webhook_not_found",
            "webhook endpoint not found",
        ));
    };

    if !endpoint.enabled {
        let _ = tx.rollback().await;
        return Err(ApiProblem::bad_request(
            "webhook_disabled",
            "cannot send test delivery to a disabled webhook endpoint",
        ));
    }

    let event_id = OutboxEventId::new_at(now);
    let occurred_at = now
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    tx.enqueue_outbox_event(&OutboxEvent {
        id: event_id,
        topic: OUTBOX_TOPIC_WEBHOOK.to_owned(),
        payload: json!({
            "endpoint_id": endpoint.id.as_uuid(),
            "event": "webhook.test",
            "data": {
                "triggered_by": admin.user.id.as_uuid(),
                "message": "idwick test webhook delivery",
            },
            "occurred_at": occurred_at,
        }),
        status: OutboxStatus::Pending,
        attempts: 0,
        max_attempts: DEFAULT_OUTBOX_MAX_ATTEMPTS,
        next_attempt_at: now,
        last_error: None,
        created_at: now,
        delivered_at: None,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "admin.webhook_test_enqueued".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "webhook_id": endpoint.id.as_uuid(),
            "outbox_event_id": event_id.as_uuid(),
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    state.notify_outbox();

    Ok((
        StatusCode::ACCEPTED,
        Json(TestAdminWebhookResponse {
            enqueued: true,
            outbox_event_id: event_id.as_uuid(),
        }),
    ))
}

/// Lists transactional outbox events with status/topic filtering and aggregated status counts.
#[utoipa::path(
    get,
    path = "/api/v1/admin/outbox",
    tag = "Admin",
    security(("cookie_auth" = [])),
    params(AdminOutboxQuery),
    responses(
        (status = 200, description = "Paginated outbox events and status counts", body = AdminOutboxListResponse),
        (status = 400, description = "Invalid query parameter", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges required", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn list_outbox_events(
    State(state): State<AppState>,
    _admin: AdminSession,
    query: Result<Query<AdminOutboxQuery>, QueryRejection>,
) -> Result<Json<AdminOutboxListResponse>, ApiProblem> {
    let Query(params) =
        query.map_err(|_| ApiProblem::bad_request("invalid_query", "invalid outbox query"))?;
    let status = match params
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            Some(OutboxStatus::from_str(raw).map_err(|err| ApiProblem::from_core_error(&err))?)
        }
        None => None,
    };
    let topic = params
        .topic
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let filter = OutboxListFilter {
        status,
        topic,
        limit: params.limit.unwrap_or(50).clamp(1, 200),
        offset: params.offset.unwrap_or(0),
    };

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let page = tx
        .list_outbox_events(&filter)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let counts = tx
        .count_outbox_by_status()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(AdminOutboxListResponse {
        events: page.items.iter().map(AdminOutboxEventDto::from).collect(),
        total: page.total,
        counts: AdminOutboxCountsDto::from(counts),
    }))
}

/// Resets a dead-letter or pending outbox event for immediate retry.
#[utoipa::path(
    post,
    path = "/api/v1/admin/outbox/{id}/retry",
    tag = "Admin",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Outbox event UUID")),
    responses(
        (status = 200, description = "Outbox event re-queued for retry", body = AdminOutboxEventDto),
        (status = 400, description = "Invalid outbox UUID", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges or valid CSRF token required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Outbox event not found or already delivered", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "Outbox event is currently being processed by an active worker", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn retry_outbox_event(
    State(state): State<AppState>,
    admin: AdminSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Json<AdminOutboxEventDto>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    let Path(raw_id) =
        path.map_err(|_| ApiProblem::bad_request("invalid_outbox_id", "invalid outbox UUID"))?;

    let id = OutboxEventId::from_uuid(raw_id);
    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let Some(updated) = tx
        .retry_outbox_event(id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let existing = tx
            .find_outbox_event(id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let _ = tx.rollback().await;
        if let Some(ev) = existing
            && ev.status == OutboxStatus::Processing
        {
            return Err(ApiProblem::conflict(
                "outbox_event_processing",
                "outbox event is currently being processed by an active worker",
            ));
        }
        return Err(ApiProblem::not_found(
            "outbox_event_not_retryable",
            "outbox event not found or already delivered",
        ));
    };

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "admin.outbox_event_retried".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "outbox_event_id": updated.id.as_uuid(),
            "topic": updated.topic,
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    state.notify_outbox();

    Ok(Json(AdminOutboxEventDto::from(&updated)))
}
