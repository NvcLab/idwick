//! RBAC-protected Admin CRUD routes for the multi-bot encrypted Telegram registry
//! (`/api/v1/admin/telegram-bots`), with CSRF validation and transactional `audit_logs`.

use std::net::IpAddr;

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Path, State};
use axum::http::header::USER_AGENT;
use axum::http::{HeaderMap, StatusCode};
use idwick_core::TelegramBotId;
use idwick_core::domain::{
    AuditLogEntry, TelegramBot, validate_telegram_bot_token, validate_telegram_bot_username,
};
use idwick_core::ids::AuditLogId;
use serde_json::json;

use crate::http::client_ip::extract_client_ip;
use crate::http::problem::ApiProblem;
use crate::http::session::{AdminSession, verify_csrf};
use crate::routes::oidc::OptionalPeerIp;
use crate::routes::v1::dto::{
    AdminTelegramBotDto, AdminTelegramBotsListResponse, CreateAdminTelegramBotRequest,
    DeleteAdminTelegramBotResponse, UpdateAdminTelegramBotRequest,
};
use crate::state::AppState;

fn extract_ip_and_ua(
    state: &AppState,
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
) -> (IpAddr, Option<String>) {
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

/// Lists all registered Telegram bots (metadata only, never exposes tokens).
#[utoipa::path(
    get,
    path = "/api/v1/admin/telegram-bots",
    tag = "Admin",
    security(("cookie_auth" = [])),
    responses(
        (status = 200, description = "Registered Telegram bots", body = AdminTelegramBotsListResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn list_telegram_bots(
    State(state): State<AppState>,
    _admin: AdminSession,
) -> Result<Json<AdminTelegramBotsListResponse>, ApiProblem> {
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let bots = tx
        .list_telegram_bots()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(AdminTelegramBotsListResponse {
        bots: bots.iter().map(AdminTelegramBotDto::from).collect(),
    }))
}

/// Retrieves metadata for a single registered Telegram bot.
#[utoipa::path(
    get,
    path = "/api/v1/admin/telegram-bots/{bot_id}",
    tag = "Admin",
    security(("cookie_auth" = [])),
    params(("bot_id" = String, Path, description = "Registered Telegram bot ID")),
    responses(
        (status = 200, description = "Telegram bot metadata", body = AdminTelegramBotDto),
        (status = 400, description = "Invalid bot_id", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Telegram bot not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn get_telegram_bot(
    State(state): State<AppState>,
    _admin: AdminSession,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<AdminTelegramBotDto>, ApiProblem> {
    let Path(raw_id) =
        path.map_err(|_| ApiProblem::bad_request("invalid_bot_id", "malformed bot_id path"))?;
    let bot_id = TelegramBotId::new(raw_id).map_err(|err| ApiProblem::from_core_error(&err))?;

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let Some(bot) = tx
        .find_telegram_bot(&bot_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "telegram_bot_not_found",
            "telegram bot not found",
        ));
    };
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(AdminTelegramBotDto::from(&bot)))
}

/// Registers a new Telegram bot, encrypting its bot token at rest with the active KEK.
#[utoipa::path(
    post,
    path = "/api/v1/admin/telegram-bots",
    tag = "Admin",
    security(("cookie_auth" = []), ("csrf_token" = [])),
    request_body = CreateAdminTelegramBotRequest,
    responses(
        (status = 201, description = "Telegram bot registered", body = AdminTelegramBotDto),
        (status = 400, description = "Invalid bot_id, bot_username, or bot_token", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges or valid CSRF token required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "Telegram bot_id already exists", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn create_telegram_bot(
    State(state): State<AppState>,
    admin: AdminSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    payload: Result<Json<CreateAdminTelegramBotRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<AdminTelegramBotDto>), ApiProblem> {
    verify_csrf(&state, &headers)?;

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;

    let bot_id =
        TelegramBotId::new(req.bot_id.trim()).map_err(|err| ApiProblem::from_core_error(&err))?;
    let bot_username = validate_telegram_bot_username(&req.bot_username)
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let token_trimmed = validate_telegram_bot_token(&req.bot_token)
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let (kek_version, bot_token_encrypted) = state
        .key_manager
        .cipher()
        .encrypt(token_trimmed.as_bytes())
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let enabled = req.enabled.unwrap_or(true);

    let bot = TelegramBot {
        bot_id: bot_id.clone(),
        bot_username: bot_username.clone(),
        kek_version,
        bot_token_encrypted,
        enabled,
        created_at: now,
        updated_at: now,
    };

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let created = tx
        .create_telegram_bot(&bot)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "admin.telegram_bot.created".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "bot_id": created.bot_id.as_str(),
            "bot_username": created.bot_username,
            "enabled": created.enabled,
            "kek_version": created.kek_version,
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
        Json(AdminTelegramBotDto::from(&created)),
    ))
}

/// Updates a registered Telegram bot's username, enabled state, or rotates its encrypted token.
#[utoipa::path(
    patch,
    path = "/api/v1/admin/telegram-bots/{bot_id}",
    tag = "Admin",
    security(("cookie_auth" = []), ("csrf_token" = [])),
    params(("bot_id" = String, Path, description = "Registered Telegram bot ID")),
    request_body = UpdateAdminTelegramBotRequest,
    responses(
        (status = 200, description = "Telegram bot updated", body = AdminTelegramBotDto),
        (status = 400, description = "Invalid fields", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges or valid CSRF token required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Telegram bot not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn update_telegram_bot(
    State(state): State<AppState>,
    admin: AdminSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    payload: Result<Json<UpdateAdminTelegramBotRequest>, JsonRejection>,
) -> Result<Json<AdminTelegramBotDto>, ApiProblem> {
    verify_csrf(&state, &headers)?;

    let Path(raw_id) =
        path.map_err(|_| ApiProblem::bad_request("invalid_bot_id", "malformed bot_id path"))?;
    let bot_id = TelegramBotId::new(raw_id).map_err(|err| ApiProblem::from_core_error(&err))?;

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "request body must be valid JSON"))?;

    let new_username = match req.bot_username.as_deref() {
        Some(u) => Some(
            validate_telegram_bot_username(u).map_err(|err| ApiProblem::from_core_error(&err))?,
        ),
        None => None,
    };
    let new_encrypted_token = match req.bot_token.as_deref() {
        Some(raw) => {
            let trimmed = validate_telegram_bot_token(raw)
                .map_err(|err| ApiProblem::from_core_error(&err))?;
            Some(
                state
                    .key_manager
                    .cipher()
                    .encrypt(trimmed.as_bytes())
                    .map_err(|err| ApiProblem::from_core_error(&err))?,
            )
        }
        None => None,
    };

    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let Some(existing) = tx
        .find_telegram_bot_for_update(&bot_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "telegram_bot_not_found",
            "telegram bot not found",
        ));
    };

    let token_rotated = new_encrypted_token.is_some();
    let (kek_version, bot_token_encrypted) =
        new_encrypted_token.unwrap_or((existing.kek_version, existing.bot_token_encrypted));

    let next = TelegramBot {
        bot_id: existing.bot_id,
        bot_username: new_username.unwrap_or(existing.bot_username),
        kek_version,
        bot_token_encrypted,
        enabled: req.enabled.unwrap_or(existing.enabled),
        created_at: existing.created_at,
        updated_at: now,
    };

    let updated = tx
        .update_telegram_bot(&next)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "admin.telegram_bot.updated".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "bot_id": updated.bot_id.as_str(),
            "bot_username": updated.bot_username,
            "enabled": updated.enabled,
            "token_rotated": token_rotated,
            "kek_version": updated.kek_version,
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(AdminTelegramBotDto::from(&updated)))
}

/// Deletes a registered Telegram bot and records a transactional audit log entry.
#[utoipa::path(
    delete,
    path = "/api/v1/admin/telegram-bots/{bot_id}",
    tag = "Admin",
    security(("cookie_auth" = []), ("csrf_token" = [])),
    params(("bot_id" = String, Path, description = "Registered Telegram bot ID")),
    responses(
        (status = 200, description = "Telegram bot deleted", body = DeleteAdminTelegramBotResponse),
        (status = 400, description = "Invalid bot_id", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Admin privileges or valid CSRF token required", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Telegram bot not found", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn delete_telegram_bot(
    State(state): State<AppState>,
    admin: AdminSession,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<DeleteAdminTelegramBotResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;

    let Path(raw_id) =
        path.map_err(|_| ApiProblem::bad_request("invalid_bot_id", "malformed bot_id path"))?;
    let bot_id = TelegramBotId::new(raw_id).map_err(|err| ApiProblem::from_core_error(&err))?;

    let now = state.clock.now();
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let deleted = tx
        .delete_telegram_bot(&bot_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    if !deleted {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "telegram_bot_not_found",
            "telegram bot not found",
        ));
    }
    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(admin.user.id),
        event_type: "admin.telegram_bot.deleted".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({ "bot_id": bot_id.as_str() }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(DeleteAdminTelegramBotResponse {
        deleted: true,
        bot_id: bot_id.as_str().to_owned(),
    }))
}
