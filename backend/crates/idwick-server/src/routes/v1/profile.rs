use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::HeaderMap;
use axum::http::header::USER_AGENT;
use idwick_core::CoreError;
use idwick_core::domain::{
    AuditLogEntry, MAX_DISPLAY_NAME_LEN, MAX_LOCALE_LEN, MAX_ZONEINFO_LEN, validate_avatar_url,
    validate_profile_username, validate_user_preferences,
};
use idwick_core::ids::AuditLogId;
use serde_json::json;

use crate::http::client_ip::extract_client_ip;
use crate::http::problem::ApiProblem;
use crate::http::session::{AuthenticatedSession, verify_csrf};
use crate::routes::oidc::OptionalPeerIp;
use crate::routes::v1::dto::{PatchProfileRequest, ProfileResponse};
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
    auth: AuthenticatedSession,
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

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(ProfileResponse::from_domain(&auth.user, &identities)))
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

    let runtime = state.runtime_config.load();
    let client_ip = extract_client_ip(
        peer_ip,
        &headers,
        &runtime.trusted_proxies,
        &runtime.client_ip_header,
    );

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "malformed JSON request body"))?;

    let mut updated_user = auth.user.clone();
    let mut changed_fields: Vec<&'static str> = Vec::new();

    if let Some(username_patch) = req.username {
        match username_patch {
            Some(raw) => {
                let trimmed = raw.trim();
                validate_profile_username(trimmed)
                    .map_err(|err| ApiProblem::from_core_error(&err))?;
                updated_user.username = Some(trimmed.to_owned());
            }
            None => {
                updated_user.username = None;
            }
        }
        changed_fields.push("username");
    }

    if let Some(display_name_patch) = req.display_name {
        match display_name_patch {
            Some(raw) => {
                updated_user.display_name = Some(validate_optional_bounded_text(
                    "display_name",
                    &raw,
                    MAX_DISPLAY_NAME_LEN,
                )?);
            }
            None => {
                updated_user.display_name = None;
            }
        }
        changed_fields.push("display_name");
    }

    if let Some(avatar_patch) = req.avatar_url {
        match avatar_patch {
            Some(raw) => {
                let trimmed = raw.trim();
                validate_avatar_url(trimmed).map_err(|err| ApiProblem::from_core_error(&err))?;
                updated_user.avatar_url = Some(trimmed.to_owned());
            }
            None => {
                updated_user.avatar_url = None;
            }
        }
        changed_fields.push("avatar_url");
    }

    if let Some(locale_patch) = req.locale {
        match locale_patch {
            Some(raw) => {
                updated_user.locale = Some(validate_optional_bounded_text(
                    "locale",
                    &raw,
                    MAX_LOCALE_LEN,
                )?);
            }
            None => {
                updated_user.locale = None;
            }
        }
        changed_fields.push("locale");
    }

    if let Some(zoneinfo_patch) = req.zoneinfo {
        match zoneinfo_patch {
            Some(raw) => {
                updated_user.zoneinfo = Some(validate_optional_bounded_text(
                    "zoneinfo",
                    &raw,
                    MAX_ZONEINFO_LEN,
                )?);
            }
            None => {
                updated_user.zoneinfo = None;
            }
        }
        changed_fields.push("zoneinfo");
    }

    if let Some(preferences_patch) = req.preferences {
        let Some(preferences) = preferences_patch else {
            return Err(ApiProblem::bad_request(
                "validation_error",
                "user preferences must be a JSON object",
            ));
        };
        validate_user_preferences(&preferences).map_err(|err| ApiProblem::from_core_error(&err))?;
        updated_user.preferences = preferences;
        changed_fields.push("preferences");
    }

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if changed_fields.is_empty() {
        let identities = tx
            .list_identities_for_user(auth.user.id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        tx.commit()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        return Ok(Json(ProfileResponse::from_domain(&auth.user, &identities)));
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

    let identities = tx
        .list_identities_for_user(saved.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(ProfileResponse::from_domain(&saved, &identities)))
}
