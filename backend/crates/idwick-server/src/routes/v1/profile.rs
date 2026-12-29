use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::header::{SET_COOKIE, USER_AGENT};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use idwick_core::CoreError;
use idwick_core::domain::{
    AuditLogEntry, CREDENTIAL_KIND_PASSWORD, MAX_LOCALE_LEN, MAX_ZONEINFO_LEN, validate_avatar_url,
    validate_display_name, validate_profile_username, validate_user_preferences,
};
use idwick_core::ids::{AuditLogId, IdentityId};
use serde_json::json;
use uuid::Uuid;

use crate::http::client_ip::extract_client_ip;
use crate::http::problem::ApiProblem;
use crate::http::session::{
    AllowPendingDeletionSession, AuthenticatedSession, validate_return_to, verify_csrf,
};
use crate::routes::oidc::OptionalPeerIp;
use crate::routes::v1::auth::{AuthTransactionMode, start_provider_auth_tx};
use crate::routes::v1::dto::{
    LinkIdentityStartRequest, LinkIdentityStartResponse, PatchProfileRequest, ProfileResponse,
    UnlinkIdentityResponse,
};
use crate::state::AppState;

/// Returns the authenticated user's profile and linked identities.
#[utoipa::path(
    get,
    path = "/api/v1/profile",
    tag = "Profile",
    security(("cookie_auth" = [])),
    responses(
        (status = 200, description = "Current user profile", body = ProfileResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn get_profile(
    State(state): State<AppState>,
    auth: AllowPendingDeletionSession,
) -> Result<Json<ProfileResponse>, ApiProblem> {
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let identities = tx
        .list_identities_for_user(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let credentials = tx
        .list_credentials_for_user(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let has_password = credentials
        .iter()
        .any(|c| c.kind == CREDENTIAL_KIND_PASSWORD);

    let impersonation = if let Some(actor_id) = auth.session.impersonated_by {
        let actor = tx
            .find_user_by_id(actor_id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        Some(crate::routes::v1::dto::ActiveImpersonationBannerDto {
            session_id: auth.session.id.as_uuid(),
            actor_user_id: actor_id.as_uuid(),
            actor_display_name: actor.as_ref().and_then(|u| u.display_name.clone()),
            actor_email: actor.as_ref().and_then(|u| u.email.clone()),
            reason: auth.session.impersonation_reason.clone(),
            expires_at: auth.session.expires_at,
        })
    } else {
        None
    };

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(
        ProfileResponse::from_domain(&auth.user, &identities)
            .with_has_password(has_password)
            .with_impersonation(impersonation),
    ))
}

fn validate_optional_bounded_text(
    field: &str,
    raw: &str,
    max_chars: usize,
) -> Result<String, ApiProblem> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApiProblem::bad_request(
            "validation_error",
            format!("{field} must not be blank (send null to clear)"),
        ));
    }
    if trimmed.chars().count() > max_chars {
        return Err(ApiProblem::bad_request(
            "validation_error",
            format!("{field} exceeds maximum length of {max_chars} characters"),
        ));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(ApiProblem::bad_request(
            "validation_error",
            format!("{field} must not contain control characters"),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Partially updates the authenticated user's profile fields and JSONB `preferences`.
#[utoipa::path(
    patch,
    path = "/api/v1/profile",
    tag = "Profile",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = PatchProfileRequest,
    responses(
        (status = 200, description = "Updated user profile", body = ProfileResponse),
        (status = 400, description = "Validation error", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "Username already taken", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn patch_profile(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    auth: AuthenticatedSession,
    headers: HeaderMap,
    payload: Result<Json<PatchProfileRequest>, JsonRejection>,
) -> Result<Json<ProfileResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    crate::http::session::reject_if_impersonated(&auth.session)?;

    let runtime = state.runtime_config.load();
    let client_ip = extract_client_ip(
        peer_ip,
        &headers,
        &runtime.trusted_proxies,
        &runtime.client_ip_header,
    );

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "malformed JSON request body"))?;

    // Validate all requested patch fields up front before opening the write transaction.
    let validated_username = match req.username {
        Some(Some(raw)) => {
            let trimmed = raw.trim();
            validate_profile_username(trimmed).map_err(|err| ApiProblem::from_core_error(&err))?;
            Some(Some(trimmed.to_owned()))
        }
        Some(None) => Some(None),
        None => None,
    };

    let validated_display_name = match req.display_name {
        Some(Some(raw)) => Some(Some(
            validate_display_name(&raw).map_err(|err| ApiProblem::from_core_error(&err))?,
        )),
        Some(None) => Some(None),
        None => None,
    };

    let validated_avatar_url = match req.avatar_url {
        Some(Some(raw)) => {
            let trimmed = raw.trim();
            validate_avatar_url(trimmed).map_err(|err| ApiProblem::from_core_error(&err))?;
            Some(Some(trimmed.to_owned()))
        }
        Some(None) => Some(None),
        None => None,
    };

    let validated_locale = match req.locale {
        Some(Some(raw)) => Some(Some(validate_optional_bounded_text(
            "locale",
            &raw,
            MAX_LOCALE_LEN,
        )?)),
        Some(None) => Some(None),
        None => None,
    };

    let validated_zoneinfo = match req.zoneinfo {
        Some(Some(raw)) => Some(Some(validate_optional_bounded_text(
            "zoneinfo",
            &raw,
            MAX_ZONEINFO_LEN,
        )?)),
        Some(None) => Some(None),
        None => None,
    };

    let validated_preferences = match req.preferences {
        Some(Some(preferences)) => {
            validate_user_preferences(&preferences)
                .map_err(|err| ApiProblem::from_core_error(&err))?;
            Some(preferences)
        }
        Some(None) => {
            return Err(ApiProblem::bad_request(
                "validation_error",
                "user preferences must be a JSON object",
            ));
        }
        None => None,
    };

    let mut changed_fields: Vec<&'static str> = Vec::new();
    if validated_username.is_some() {
        changed_fields.push("username");
    }
    if validated_display_name.is_some() {
        changed_fields.push("display_name");
    }
    if validated_avatar_url.is_some() {
        changed_fields.push("avatar_url");
    }
    if validated_locale.is_some() {
        changed_fields.push("locale");
    }
    if validated_zoneinfo.is_some() {
        changed_fields.push("zoneinfo");
    }
    if validated_preferences.is_some() {
        changed_fields.push("preferences");
    }

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    // Lock the user row inside the write transaction (SELECT ... FOR UPDATE) to prevent
    // lost updates during concurrent admin role changes or parallel profile patches.
    let Some(mut updated_user) = tx
        .find_user_by_id_for_update(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::unauthorized(
            "session_invalid",
            "session user no longer exists",
        ));
    };

    if changed_fields.is_empty() {
        let identities = tx
            .list_identities_for_user(updated_user.id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let credentials = tx
            .list_credentials_for_user(updated_user.id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let has_password = credentials
            .iter()
            .any(|c| c.kind == CREDENTIAL_KIND_PASSWORD);
        tx.commit()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        return Ok(Json(
            ProfileResponse::from_domain(&updated_user, &identities)
                .with_has_password(has_password),
        ));
    }

    if let Some(username) = validated_username {
        updated_user.username = username;
    }
    if let Some(display_name) = validated_display_name {
        updated_user.display_name = display_name;
    }
    if let Some(avatar_url) = validated_avatar_url {
        updated_user.avatar_url = avatar_url;
    }
    if let Some(locale) = validated_locale {
        updated_user.locale = locale;
    }
    if let Some(zoneinfo) = validated_zoneinfo {
        updated_user.zoneinfo = zoneinfo;
    }
    if let Some(preferences) = validated_preferences {
        updated_user.preferences = preferences;
    }

    let now = state.clock.now();
    updated_user.updated_at = now;

    let user_agent = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let saved = match tx.update_user(&updated_user).await {
        Ok(u) => u,
        Err(CoreError::Conflict(_)) => {
            let _ = tx.rollback().await;
            return Err(ApiProblem::conflict(
                "username_taken",
                "username is already taken",
            ));
        }
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(ApiProblem::from_core_error(&err));
        }
    };

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(saved.id),
        event_type: "profile.updated".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({ "fields": changed_fields }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    crate::outbox::enqueue_webhook_event(
        tx.as_mut(),
        "user.updated",
        json!({
            "user_id": saved.id.as_uuid(),
            "fields": changed_fields,
        }),
        now,
    )
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    let identities = tx
        .list_identities_for_user(saved.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let credentials = tx
        .list_credentials_for_user(saved.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let has_password = credentials
        .iter()
        .any(|c| c.kind == CREDENTIAL_KIND_PASSWORD);

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(
        ProfileResponse::from_domain(&saved, &identities).with_has_password(has_password),
    ))
}

/// Initiates an explicit OAuth2/OIDC account-linking flow bound to the caller's authenticated
/// `UserId` and active `SessionId`.
#[utoipa::path(
    post,
    path = "/api/v1/profile/identities/{provider}/link",
    tag = "Profile",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(
        ("provider" = String, Path, description = "Provider identifier to link (e.g. 'github', 'discord', 'apple', 'google')"),
    ),
    request_body(content = Option<LinkIdentityStartRequest>, description = "Optional relative return_to path (defaults to '/profile')"),
    responses(
        (status = 200, description = "Upstream authorization URL and transaction cookie issued", body = LinkIdentityStartResponse),
        (status = 400, description = "Invalid request body or return_to path", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Provider not enabled or not found", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn start_link_identity(
    State(state): State<AppState>,
    Path(provider_id): Path<String>,
    auth: AuthenticatedSession,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiProblem> {
    verify_csrf(&state, &headers)?;
    crate::http::session::reject_if_impersonated(&auth.session)?;
    {
        let mut tx = state
            .storage
            .begin()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        crate::http::session::require_fresh_step_up(&state, tx.as_mut(), &auth.session).await?;
        tx.commit()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
    }

    let req: LinkIdentityStartRequest = if body.is_empty() {
        LinkIdentityStartRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|_| ApiProblem::bad_request("invalid_json", "malformed JSON request body"))?
    };

    let return_to = match req.return_to.as_deref() {
        Some(raw) => Some(validate_return_to(raw)?),
        None => Some("/profile".to_owned()),
    };

    let (authorization_url, tx_cookie) = start_provider_auth_tx(
        &state,
        &provider_id,
        AuthTransactionMode::Link {
            user_id: auth.user.id,
            session_id: auth.session.id,
        },
        return_to,
        None,
    )
    .await?;

    let mut response = (
        StatusCode::OK,
        Json(LinkIdentityStartResponse { authorization_url }),
    )
        .into_response();
    response.headers_mut().append(SET_COOKIE, tx_cookie);

    Ok(response)
}

/// Unlinks an external identity owned by the authenticated user while preventing self-lockout
/// (rejects removing the last remaining login method with `409 Conflict`).
#[utoipa::path(
    delete,
    path = "/api/v1/profile/identities/{identity_id}",
    tag = "Profile",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(
        ("identity_id" = Uuid, Path, description = "UUID of the linked identity to remove"),
    ),
    responses(
        (status = 200, description = "Identity unlinked", body = UnlinkIdentityResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Identity not found for current user", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "Cannot unlink last remaining login method", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn unlink_identity(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    Path(identity_id): Path<Uuid>,
    auth: AuthenticatedSession,
    headers: HeaderMap,
) -> Result<Json<UnlinkIdentityResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    crate::http::session::reject_if_impersonated(&auth.session)?;

    let runtime = state.runtime_config.load();
    let client_ip = extract_client_ip(
        peer_ip,
        &headers,
        &runtime.trusted_proxies,
        &runtime.client_ip_header,
    );
    let user_agent = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let target_id = IdentityId::from_uuid(identity_id);
    let now = state.clock.now();

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    // Lock the user row to serialize concurrent unlink requests and enforce the last-method invariant.
    let Some(_) = tx
        .find_user_by_id_for_update(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::unauthorized(
            "session_invalid",
            "authenticated user no longer exists",
        ));
    };

    if let Err(problem) =
        crate::http::session::require_fresh_step_up(&state, tx.as_mut(), &auth.session).await
    {
        let _ = tx.rollback().await;
        return Err(problem);
    }

    let identities = tx
        .list_identities_for_user(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let Some(target) = identities.iter().find(|i| i.id == target_id) else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "identity_not_found",
            "linked identity not found",
        ));
    };

    let credentials = tx
        .list_credentials_for_user(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let has_primary_credential = credentials.iter().any(|c| {
        c.kind == idwick_core::domain::CREDENTIAL_KIND_PASSWORD
            || c.kind == idwick_core::domain::CREDENTIAL_KIND_PASSKEY
    });

    if identities.len() <= 1 && !has_primary_credential {
        let _ = tx.rollback().await;
        return Err(ApiProblem::conflict(
            "last_login_method",
            "cannot unlink your last remaining login method",
        ));
    }

    let provider_name = target.provider.clone();
    let deleted = tx
        .delete_identity(target_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    if !deleted {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "identity_not_found",
            "linked identity not found",
        ));
    }

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(auth.user.id),
        event_type: "identity.unlinked".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "identity_id": identity_id,
            "provider": provider_name,
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(UnlinkIdentityResponse {
        unlinked: true,
        identity_id,
    }))
}
