//! WebAuthn / Passkey (FIDO2) HTTP routes:
//! - `GET /api/v1/profile/passkeys`
//! - `POST /api/v1/profile/passkeys/register/start`
//! - `POST /api/v1/profile/passkeys/register/finish`
//! - `PATCH /api/v1/profile/passkeys/{id}`
//! - `DELETE /api/v1/profile/passkeys/{id}`
//! - `POST /api/v1/auth/passkey/login/start`
//! - `POST /api/v1/auth/passkey/login/finish`

#[cfg(feature = "provider-webauthn")]
use std::sync::Arc;
#[cfg(feature = "provider-webauthn")]
use std::time::Duration;

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
#[cfg(feature = "provider-webauthn")]
use axum::http::StatusCode;
#[cfg(feature = "provider-webauthn")]
use axum::response::IntoResponse;
use axum::response::Response;
use idwick_core::domain::{AuditLogEntry, CREDENTIAL_KIND_PASSKEY, validate_passkey_label};
#[cfg(feature = "provider-webauthn")]
use idwick_core::domain::{Session, UserCredential};
#[cfg(feature = "provider-webauthn")]
use idwick_core::events::DomainEvent;
use idwick_core::ids::{AuditLogId, CredentialId};
#[cfg(feature = "provider-webauthn")]
use idwick_core::ids::{SessionId, UserId};
#[cfg(feature = "provider-webauthn")]
use idwick_core::secrets::{ExposeSecret, SecretBox, SecretString};
#[cfg(feature = "provider-webauthn")]
use idwick_crypto::{generate_opaque_token, sha256_hex};
#[cfg(feature = "provider-webauthn")]
use idwick_providers::{
    WebAuthnDiscoverableAuthentication, WebAuthnPasskeyAuthentication, WebAuthnPasskeyRegistration,
    WebAuthnProvider, WebAuthnPublicKeyCredential, WebAuthnRegisterPublicKeyCredential,
    decode_credential_id, deserialize_passkey, extract_passkey_metadata, serialize_passkey,
};
#[cfg(feature = "provider-webauthn")]
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::http::extract_ip_and_ua;
use crate::http::problem::ApiProblem;
use crate::http::session::{AuthenticatedSession, verify_csrf};
#[cfg(feature = "provider-webauthn")]
use crate::http::session::{
    build_session_json_response, build_sso_json_response, validate_return_to,
};
use crate::routes::oidc::OptionalPeerIp;
#[cfg(feature = "provider-webauthn")]
use crate::routes::v1::dto::ProfileResponse;
use crate::routes::v1::dto::{
    DeletePasskeyResponse, PasskeyAuthResponse, PasskeyDto, PasskeyLoginFinishRequest,
    PasskeyLoginStartRequest, PasskeyLoginStartResponse, PasskeyRegisterFinishRequest,
    PasskeyRegisterStartRequest, PasskeyRegisterStartResponse, PasskeysListResponse,
    UpdatePasskeyLabelRequest,
};
#[cfg(feature = "provider-webauthn")]
use crate::routes::v1::mfa::{MfaTriggerContext, maybe_start_mfa_challenge};
use crate::state::AppState;

#[cfg(feature = "provider-webauthn")]
const WEBAUTHN_REG_CACHE_PREFIX: &str = "webauthn:reg:";
#[cfg(feature = "provider-webauthn")]
const WEBAUTHN_AUTH_CACHE_PREFIX: &str = "webauthn:auth:";

#[cfg(feature = "provider-webauthn")]
#[derive(Serialize, Deserialize)]
struct StoredPasskeyRegistrationChallenge {
    user_id: Uuid,
    session_id: Uuid,
    label: Option<String>,
    state: WebAuthnPasskeyRegistration,
}

#[cfg(feature = "provider-webauthn")]
#[derive(Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
enum StoredPasskeyAuthChallenge {
    Discoverable {
        state: WebAuthnDiscoverableAuthentication,
        return_to: Option<String>,
    },
    UserIdentified {
        user_id: Uuid,
        state: WebAuthnPasskeyAuthentication,
        return_to: Option<String>,
    },
}

#[cfg(feature = "provider-webauthn")]
pub(crate) fn resolve_webauthn_provider(
    state: &AppState,
) -> Result<(Arc<WebAuthnProvider>, u64), ApiProblem> {
    let runtime = state.runtime_config.load();
    if !runtime.webauthn.enabled {
        return Err(ApiProblem::not_found(
            "webauthn_disabled",
            "passkey authentication is not enabled on this server",
        ));
    }
    let provider = runtime
        .webauthn
        .provider
        .as_ref()
        .map(Arc::clone)
        .ok_or_else(|| {
            ApiProblem::internal(
                "webauthn is enabled but relying party provider is not initialized",
            )
        })?;
    Ok((provider, runtime.webauthn.challenge_ttl_secs))
}

/// Lists all Passkeys registered to the authenticated user (never returns raw credential blobs).
#[utoipa::path(
    get,
    path = "/api/v1/profile/passkeys",
    tag = "Profile",
    security(("cookie_auth" = [])),
    responses(
        (status = 200, description = "Registered passkeys for the current user", body = PasskeysListResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn list_passkeys(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
) -> Result<Json<PasskeysListResponse>, ApiProblem> {
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let credentials = tx
        .list_credentials_for_user(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let passkeys = credentials
        .iter()
        .filter(|c| c.kind == CREDENTIAL_KIND_PASSKEY)
        .map(PasskeyDto::from)
        .collect();

    Ok(Json(PasskeysListResponse { passkeys }))
}

/// Starts Passkey registration for the authenticated user and stores a single-use challenge
/// bound to `(UserId, SessionId)` in `CacheStore`.
#[utoipa::path(
    post,
    path = "/api/v1/profile/passkeys/register/start",
    tag = "Profile",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body(content = Option<PasskeyRegisterStartRequest>, description = "Optional friendly label for the new passkey"),
    responses(
        (status = 200, description = "WebAuthn creation challenge options", body = PasskeyRegisterStartResponse),
        (status = 400, description = "Invalid request body or label", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Passkey authentication is disabled", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn register_passkey_start(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Result<Json<PasskeyRegisterStartResponse>, ApiProblem> {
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

    let body: PasskeyRegisterStartRequest = if raw_body.is_empty() {
        PasskeyRegisterStartRequest::default()
    } else {
        serde_json::from_slice(&raw_body)
            .map_err(|_| ApiProblem::bad_request("invalid_json", "malformed JSON request body"))?
    };

    let validated_label = match body.label.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            Some(validate_passkey_label(raw).map_err(|err| ApiProblem::from_core_error(&err))?)
        }
        _ => None,
    };

    #[cfg(not(feature = "provider-webauthn"))]
    {
        let _ = (auth, validated_label);
        Err(ApiProblem::not_found(
            "webauthn_disabled",
            "passkey authentication is not enabled on this server",
        ))
    }

    #[cfg(feature = "provider-webauthn")]
    {
        let (provider, challenge_ttl_secs) = resolve_webauthn_provider(&state)?;

        let mut tx = state
            .storage
            .begin()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let existing = tx
            .list_credentials_for_user(auth.user.id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        tx.commit()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        let exclude_ids: Vec<_> = existing
            .iter()
            .filter(|c| c.kind == CREDENTIAL_KIND_PASSKEY)
            .filter_map(|c| c.external_id.as_deref())
            .filter_map(|ext| decode_credential_id(ext).ok())
            .collect();
        let exclude = if exclude_ids.is_empty() {
            None
        } else {
            Some(exclude_ids)
        };

        let user_name = auth
            .user
            .username
            .as_deref()
            .or(auth.user.email.as_deref())
            .map(str::to_owned)
            .unwrap_or_else(|| auth.user.id.as_uuid().to_string());
        let user_display_name = auth.user.display_name.as_deref().unwrap_or(&user_name);

        let (ccr, reg_state) = provider
            .start_passkey_registration(auth.user.id, &user_name, user_display_name, exclude)
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        let options = serde_json::to_value(&ccr)
            .map_err(|_| ApiProblem::internal("failed to serialize WebAuthn creation options"))?;

        let challenge_id =
            generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
        let stored = StoredPasskeyRegistrationChallenge {
            user_id: auth.user.id.as_uuid(),
            session_id: auth.session.id.as_uuid(),
            label: validated_label,
            state: reg_state,
        };
        let serialized = serde_json::to_string(&stored)
            .map_err(|_| ApiProblem::internal("failed to serialize WebAuthn registration state"))?;

        let cache_key = format!(
            "{WEBAUTHN_REG_CACHE_PREFIX}{}",
            challenge_id.expose_secret()
        );
        state
            .cache
            .set_ex(
                &cache_key,
                &serialized,
                Duration::from_secs(challenge_ttl_secs),
            )
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        Ok(Json(PasskeyRegisterStartResponse {
            challenge_id: challenge_id.expose_secret().to_owned(),
            options,
            expires_in_secs: challenge_ttl_secs,
        }))
    }
}

/// Finishes Passkey registration by atomically consuming the challenge (`GETDEL`), verifying
/// attestation via `webauthn-rs`, and persisting the credential + audit log in one `UnitOfWork`.
#[utoipa::path(
    post,
    path = "/api/v1/profile/passkeys/register/finish",
    tag = "Profile",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = PasskeyRegisterFinishRequest,
    responses(
        (status = 201, description = "Passkey registered", body = PasskeyDto),
        (status = 400, description = "Invalid attestation payload or label", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated, challenge invalid/expired, or verification failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed or challenge belongs to another session/user", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Passkey authentication is disabled", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "Passkey credential is already registered", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn register_passkey_finish(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    auth: AuthenticatedSession,
    headers: HeaderMap,
    payload: Result<Json<PasskeyRegisterFinishRequest>, JsonRejection>,
) -> Result<Response, ApiProblem> {
    verify_csrf(&state, &headers)?;
    crate::http::session::reject_if_impersonated(&auth.session)?;

    let Json(body) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "malformed JSON request body"))?;

    let challenge_id = body.challenge_id.trim();
    if challenge_id.is_empty() || challenge_id.len() > 128 {
        return Err(ApiProblem::bad_request(
            "invalid_challenge_id",
            "challenge_id must be a non-empty string",
        ));
    }

    let finish_label = match body.label.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            Some(validate_passkey_label(raw).map_err(|err| ApiProblem::from_core_error(&err))?)
        }
        _ => None,
    };

    #[cfg(not(feature = "provider-webauthn"))]
    {
        let _ = (peer_ip, auth, finish_label, body.credential);
        Err(ApiProblem::not_found(
            "webauthn_disabled",
            "passkey authentication is not enabled on this server",
        ))
    }

    #[cfg(feature = "provider-webauthn")]
    {
        let (provider, _) = resolve_webauthn_provider(&state)?;
        let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

        let reg_cred: WebAuthnRegisterPublicKeyCredential = serde_json::from_value(body.credential)
            .map_err(|_| {
                ApiProblem::bad_request(
                    "invalid_webauthn_credential",
                    "invalid WebAuthn registration credential payload",
                )
            })?;

        // Atomic single-use challenge consumption via GETDEL prevents replay races.
        let cache_key = format!("{WEBAUTHN_REG_CACHE_PREFIX}{challenge_id}");
        let raw_stored = state
            .cache
            .get_del(&cache_key)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?
            .ok_or_else(|| {
                ApiProblem::unauthorized(
                    "webauthn_challenge_invalid",
                    "invalid, expired, or already used passkey registration challenge",
                )
            })?;

        let stored: StoredPasskeyRegistrationChallenge = serde_json::from_str(&raw_stored)
            .map_err(|_| ApiProblem::internal("corrupted WebAuthn registration challenge entry"))?;

        if stored.user_id != auth.user.id.as_uuid()
            || stored.session_id != auth.session.id.as_uuid()
        {
            return Err(ApiProblem::forbidden(
                "webauthn_challenge_mismatch",
                "registration challenge does not belong to the authenticated session",
            ));
        }

        let passkey = provider
            .finish_passkey_registration(&reg_cred, &stored.state)
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        let meta = extract_passkey_metadata(&passkey);
        let serialized_passkey =
            serialize_passkey(&passkey).map_err(|err| ApiProblem::from_core_error(&err))?;

        let final_label = finish_label.or(stored.label);
        let now = state.clock.now();
        let cred = UserCredential {
            id: CredentialId::new_at(now),
            user_id: auth.user.id,
            kind: CREDENTIAL_KIND_PASSKEY.to_owned(),
            external_id: Some(meta.external_id),
            label: final_label,
            transports: meta.transports,
            backup_eligible: Some(meta.backup_eligible),
            backup_state: Some(meta.backup_state),
            secret_data: SecretBox::new(serialized_passkey.into_boxed_slice()),
            created_at: now,
            last_used_at: None,
        };

        let mut tx = state
            .storage
            .begin()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        let existing_creds = tx
            .list_credentials_for_user(auth.user.id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let has_existing_passkey = existing_creds
            .iter()
            .any(|c| c.kind == CREDENTIAL_KIND_PASSKEY);

        // Always require a fresh AAL1 session before enrolling a passkey (prevents a stale
        // stolen session from planting a passwordless backdoor and minting fresh ACR_AAL2).
        if let Err(problem) =
            crate::http::session::require_fresh_step_up(&state, tx.as_mut(), &auth.session).await
        {
            let _ = tx.rollback().await;
            return Err(problem);
        }

        let created = match tx.create_credential(&cred).await {
            Ok(saved) => saved,
            Err(idwick_core::CoreError::Conflict(_)) => {
                let _ = tx.rollback().await;
                return Err(ApiProblem::conflict(
                    "passkey_already_registered",
                    "this passkey authenticator is already registered",
                ));
            }
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(ApiProblem::from_core_error(&err));
            }
        };

        tx.insert_audit_log(&AuditLogEntry {
            id: AuditLogId::new_at(now),
            user_id: Some(auth.user.id),
            event_type: "passkey.registered".to_owned(),
            ip_address: Some(client_ip.to_string()),
            user_agent,
            metadata: json!({
                "credential_id": created.id.as_uuid(),
                "label": created.label,
                "backup_eligible": created.backup_eligible,
                "backup_state": created.backup_state,
            }),
            created_at: now,
        })
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

        let rotated_token = if !has_existing_passkey {
            let raw_token =
                generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
            let rotated_hash = sha256_hex(raw_token.expose_secret());
            let mut elevated_amr = auth.session.amr.clone();
            for factor in ["hwk", "user"] {
                if !elevated_amr.iter().any(|m| m == factor) {
                    elevated_amr.push(factor.to_owned());
                }
            }
            tx.rotate_session_step_up(
                auth.session.id,
                &rotated_hash,
                now,
                now,
                idwick_core::domain::ACR_AAL2,
                &elevated_amr,
            )
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
            Some(raw_token)
        } else {
            None
        };

        tx.commit()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        if let Some(raw_token) = rotated_token {
            build_session_json_response(
                &state,
                StatusCode::CREATED,
                &raw_token,
                PasskeyDto::from(&created),
            )
        } else {
            Ok((StatusCode::CREATED, Json(PasskeyDto::from(&created))).into_response())
        }
    }
}

/// Renames a Passkey owned by the authenticated user.
#[utoipa::path(
    patch,
    path = "/api/v1/profile/passkeys/{id}",
    tag = "Profile",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(
        ("id" = Uuid, Path, description = "UUID of the passkey credential to rename"),
    ),
    request_body = UpdatePasskeyLabelRequest,
    responses(
        (status = 200, description = "Passkey renamed", body = PasskeyDto),
        (status = 400, description = "Invalid label", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Passkey not found for current user", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn rename_passkey(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    Path(credential_id): Path<Uuid>,
    auth: AuthenticatedSession,
    headers: HeaderMap,
    payload: Result<Json<UpdatePasskeyLabelRequest>, JsonRejection>,
) -> Result<Json<PasskeyDto>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    crate::http::session::reject_if_impersonated(&auth.session)?;

    let Json(body) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "malformed JSON request body"))?;
    let label =
        validate_passkey_label(&body.label).map_err(|err| ApiProblem::from_core_error(&err))?;

    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let target_id = CredentialId::from_uuid(credential_id);
    let now = state.clock.now();

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let existing = tx
        .find_credential_by_id_for_update(target_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let Some(cred) = existing else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "passkey_not_found",
            "passkey not found",
        ));
    };
    if cred.user_id != auth.user.id || cred.kind != CREDENTIAL_KIND_PASSKEY {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "passkey_not_found",
            "passkey not found",
        ));
    }

    let updated = tx
        .update_credential_label(target_id, Some(&label))
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .ok_or_else(|| ApiProblem::not_found("passkey_not_found", "passkey not found"))?;

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(auth.user.id),
        event_type: "passkey.renamed".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "credential_id": credential_id,
            "label": label,
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(PasskeyDto::from(&updated)))
}

/// Deletes a Passkey owned by the authenticated user while enforcing unified last-login-method
/// lockout protection (`409 Conflict` if no other credentials or external identities remain).
#[utoipa::path(
    delete,
    path = "/api/v1/profile/passkeys/{id}",
    tag = "Profile",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(
        ("id" = Uuid, Path, description = "UUID of the passkey credential to delete"),
    ),
    responses(
        (status = 200, description = "Passkey deleted", body = DeletePasskeyResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Passkey not found for current user", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "Cannot delete last remaining login method", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn delete_passkey(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    Path(credential_id): Path<Uuid>,
    auth: AuthenticatedSession,
    headers: HeaderMap,
) -> Result<Json<DeletePasskeyResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    crate::http::session::reject_if_impersonated(&auth.session)?;
    crate::http::session::require_fresh_step_up_read_only(&state, &auth.session).await?;

    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let target_id = CredentialId::from_uuid(credential_id);
    let now = state.clock.now();

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    // Lock the user row to serialize concurrent identity unlinks and passkey deletions.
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

    let credentials = tx
        .list_credentials_for_user(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let Some(target) = credentials
        .iter()
        .find(|c| c.id == target_id && c.kind == CREDENTIAL_KIND_PASSKEY)
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "passkey_not_found",
            "passkey not found",
        ));
    };

    let identities = tx
        .list_identities_for_user(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let primary_cred_count = credentials
        .iter()
        .filter(|c| {
            c.kind == idwick_core::domain::CREDENTIAL_KIND_PASSWORD
                || c.kind == CREDENTIAL_KIND_PASSKEY
        })
        .count();

    if identities.is_empty() && primary_cred_count <= 1 {
        let _ = tx.rollback().await;
        return Err(ApiProblem::conflict(
            "last_login_method",
            "cannot delete your last remaining login method",
        ));
    }

    let label_for_audit = target.label.clone();
    let deleted = tx
        .delete_credential(target_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    if !deleted {
        let _ = tx.rollback().await;
        return Err(ApiProblem::not_found(
            "passkey_not_found",
            "passkey not found",
        ));
    }

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(auth.user.id),
        event_type: "passkey.deleted".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({
            "credential_id": credential_id,
            "label": label_for_audit,
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok(Json(DeletePasskeyResponse {
        deleted: true,
        credential_id,
    }))
}

/// Starts passwordless discoverable (or username-hinted) Passkey sign-in and stores a single-use
/// challenge in `CacheStore` with TTL.
#[utoipa::path(
    post,
    path = "/api/v1/auth/passkey/login/start",
    tag = "Auth",
    request_body(content = Option<PasskeyLoginStartRequest>, description = "Optional username hint and OIDC return_to path"),
    responses(
        (status = 200, description = "WebAuthn authentication request options", body = PasskeyLoginStartResponse),
        (status = 400, description = "Invalid request body or return_to path", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Passkey authentication is disabled", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn login_passkey_start(
    State(state): State<AppState>,
    raw_body: Bytes,
) -> Result<Json<PasskeyLoginStartResponse>, ApiProblem> {
    let body: PasskeyLoginStartRequest = if raw_body.is_empty() {
        PasskeyLoginStartRequest::default()
    } else {
        serde_json::from_slice(&raw_body)
            .map_err(|_| ApiProblem::bad_request("invalid_json", "malformed JSON request body"))?
    };

    #[cfg(not(feature = "provider-webauthn"))]
    {
        let _ = (state, body);
        Err(ApiProblem::not_found(
            "webauthn_disabled",
            "passkey authentication is not enabled on this server",
        ))
    }

    #[cfg(feature = "provider-webauthn")]
    {
        let (provider, challenge_ttl_secs) = resolve_webauthn_provider(&state)?;

        let return_to = match body.return_to.as_deref() {
            Some(raw) => Some(validate_return_to(raw)?),
            None => None,
        };

        let username_hint = body
            .username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let (rcr, stored_challenge) = if let Some(username) = username_hint {
            let mut tx = state
                .storage
                .begin()
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;
            let maybe_user = tx
                .find_user_by_username(username)
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;
            let user_passkeys = if let Some(ref user) = maybe_user {
                let creds = tx
                    .list_credentials_for_user(user.id)
                    .await
                    .map_err(|err| ApiProblem::from_core_error(&err))?;
                let parsed: Vec<_> = creds
                    .iter()
                    .filter(|c| c.kind == CREDENTIAL_KIND_PASSKEY)
                    .filter_map(|c| deserialize_passkey(c.secret_data.expose_secret()).ok())
                    .collect();
                Some((user.id, parsed))
            } else {
                None
            };
            tx.commit()
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;

            if let Some((user_id, passkeys)) = user_passkeys
                && !passkeys.is_empty()
            {
                let (rcr, auth_state) = provider
                    .start_passkey_authentication(&passkeys)
                    .map_err(|err| ApiProblem::from_core_error(&err))?;
                (
                    rcr,
                    StoredPasskeyAuthChallenge::UserIdentified {
                        user_id: user_id.as_uuid(),
                        state: auth_state,
                        return_to,
                    },
                )
            } else {
                // Fall back to discoverable challenge to avoid leaking username existence.
                let (rcr, auth_state) = provider
                    .start_discoverable_authentication()
                    .map_err(|err| ApiProblem::from_core_error(&err))?;
                (
                    rcr,
                    StoredPasskeyAuthChallenge::Discoverable {
                        state: auth_state,
                        return_to,
                    },
                )
            }
        } else {
            let (rcr, auth_state) = provider
                .start_discoverable_authentication()
                .map_err(|err| ApiProblem::from_core_error(&err))?;
            (
                rcr,
                StoredPasskeyAuthChallenge::Discoverable {
                    state: auth_state,
                    return_to,
                },
            )
        };

        let options = serde_json::to_value(&rcr)
            .map_err(|_| ApiProblem::internal("failed to serialize WebAuthn request options"))?;

        let challenge_id =
            generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
        let serialized = serde_json::to_string(&stored_challenge).map_err(|_| {
            ApiProblem::internal("failed to serialize WebAuthn authentication state")
        })?;

        let cache_key = format!(
            "{WEBAUTHN_AUTH_CACHE_PREFIX}{}",
            challenge_id.expose_secret()
        );
        state
            .cache
            .set_ex(
                &cache_key,
                &serialized,
                Duration::from_secs(challenge_ttl_secs),
            )
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        Ok(Json(PasskeyLoginStartResponse {
            challenge_id: challenge_id.expose_secret().to_owned(),
            options,
            expires_in_secs: challenge_ttl_secs,
        }))
    }
}

/// Finishes passwordless Passkey sign-in by atomically consuming the challenge (`GETDEL`),
/// verifying the assertion via `webauthn-rs`, updating credential counter + `last_used_at`,
/// issuing an `HttpOnly; SameSite=Lax` (`Secure` on HTTPS) SSO session + CSRF cookie, and
/// recording an audit log inside one `UnitOfWork`.
#[utoipa::path(
    post,
    path = "/api/v1/auth/passkey/login/finish",
    tag = "Auth",
    request_body = PasskeyLoginFinishRequest,
    responses(
        (status = 200, description = "Passkey sign-in succeeded; SSO session and CSRF cookies set", body = PasskeyAuthResponse),
        (status = 400, description = "Invalid assertion payload or return_to path", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Challenge invalid/expired, assertion failed, or cloned authenticator detected", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Passkey authentication is disabled", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn login_passkey_finish(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    payload: Result<Json<PasskeyLoginFinishRequest>, JsonRejection>,
) -> Result<Response, ApiProblem> {
    let Json(body) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "malformed JSON request body"))?;

    let challenge_id = body.challenge_id.trim();
    if challenge_id.is_empty() || challenge_id.len() > 128 {
        return Err(ApiProblem::bad_request(
            "invalid_challenge_id",
            "challenge_id must be a non-empty string",
        ));
    }

    #[cfg(not(feature = "provider-webauthn"))]
    {
        let _ = (state, peer_ip, headers, body.credential, body.return_to);
        Err(ApiProblem::not_found(
            "webauthn_disabled",
            "passkey authentication is not enabled on this server",
        ))
    }

    #[cfg(feature = "provider-webauthn")]
    {
        let (provider, _) = resolve_webauthn_provider(&state)?;
        let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

        let override_return_to = match body.return_to.as_deref() {
            Some(raw) => Some(validate_return_to(raw)?),
            None => None,
        };

        let assertion: WebAuthnPublicKeyCredential = serde_json::from_value(body.credential)
            .map_err(|_| {
                ApiProblem::bad_request(
                    "invalid_webauthn_credential",
                    "invalid WebAuthn authentication assertion payload",
                )
            })?;

        // Atomic single-use challenge consumption via GETDEL prevents replay races.
        let cache_key = format!("{WEBAUTHN_AUTH_CACHE_PREFIX}{challenge_id}");
        let raw_stored = state
            .cache
            .get_del(&cache_key)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?
            .ok_or_else(|| {
                ApiProblem::unauthorized(
                    "webauthn_challenge_invalid",
                    "invalid, expired, or already used passkey authentication challenge",
                )
            })?;

        let stored: StoredPasskeyAuthChallenge =
            serde_json::from_str(&raw_stored).map_err(|_| {
                ApiProblem::internal("corrupted WebAuthn authentication challenge entry")
            })?;

        let now = state.clock.now();
        let runtime = state.runtime_config.load();
        let raw_session_token =
            generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
        let session_hash = sha256_hex(raw_session_token.expose_secret());

        let mut tx = state
            .storage
            .begin()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        let (locked_cred, auth_result, updated_passkey, redirect_to) = match stored {
            StoredPasskeyAuthChallenge::Discoverable {
                state: auth_state,
                return_to,
            } => {
                let (claimed_user_id, external_id) = provider
                    .identify_discoverable_authentication(&assertion)
                    .map_err(|err| ApiProblem::from_core_error(&err))?;

                let Some(found) = tx
                    .find_credential_by_external_id(CREDENTIAL_KIND_PASSKEY, &external_id)
                    .await
                    .map_err(|err| ApiProblem::from_core_error(&err))?
                else {
                    let _ = tx.rollback().await;
                    return Err(ApiProblem::unauthorized(
                        "webauthn_verification_failed",
                        "passkey verification failed",
                    ));
                };

                // Lock credential row before counter verification + update to serialize concurrent logins.
                let Some(locked) = tx
                    .find_credential_by_id_for_update(found.id)
                    .await
                    .map_err(|err| ApiProblem::from_core_error(&err))?
                else {
                    let _ = tx.rollback().await;
                    return Err(ApiProblem::unauthorized(
                        "webauthn_verification_failed",
                        "passkey verification failed",
                    ));
                };

                if locked.user_id != claimed_user_id || locked.kind != CREDENTIAL_KIND_PASSKEY {
                    let _ = tx.rollback().await;
                    return Err(ApiProblem::unauthorized(
                        "webauthn_verification_failed",
                        "passkey verification failed",
                    ));
                }

                let mut passkey = deserialize_passkey(locked.secret_data.expose_secret())
                    .map_err(|err| ApiProblem::from_core_error(&err))?;
                let result = match provider.finish_discoverable_authentication(
                    &assertion,
                    auth_state,
                    &mut passkey,
                ) {
                    Ok(res) => res,
                    Err(err) => {
                        let _ = tx.rollback().await;
                        return Err(ApiProblem::from_core_error(&err));
                    }
                };
                (locked, result, passkey, override_return_to.or(return_to))
            }
            StoredPasskeyAuthChallenge::UserIdentified {
                user_id,
                state: auth_state,
                return_to,
            } => {
                let external_id = idwick_providers::encode_credential_id(assertion.raw_id.as_ref());
                let Some(found) = tx
                    .find_credential_by_external_id(CREDENTIAL_KIND_PASSKEY, &external_id)
                    .await
                    .map_err(|err| ApiProblem::from_core_error(&err))?
                else {
                    let _ = tx.rollback().await;
                    return Err(ApiProblem::unauthorized(
                        "webauthn_verification_failed",
                        "passkey verification failed",
                    ));
                };

                let Some(locked) = tx
                    .find_credential_by_id_for_update(found.id)
                    .await
                    .map_err(|err| ApiProblem::from_core_error(&err))?
                else {
                    let _ = tx.rollback().await;
                    return Err(ApiProblem::unauthorized(
                        "webauthn_verification_failed",
                        "passkey verification failed",
                    ));
                };

                if locked.user_id != UserId::from_uuid(user_id)
                    || locked.kind != CREDENTIAL_KIND_PASSKEY
                {
                    let _ = tx.rollback().await;
                    return Err(ApiProblem::unauthorized(
                        "webauthn_verification_failed",
                        "passkey verification failed",
                    ));
                }

                let mut passkey = deserialize_passkey(locked.secret_data.expose_secret())
                    .map_err(|err| ApiProblem::from_core_error(&err))?;
                let result = match provider.finish_passkey_authentication(
                    &assertion,
                    &auth_state,
                    &mut passkey,
                ) {
                    Ok(res) => res,
                    Err(err) => {
                        let _ = tx.rollback().await;
                        return Err(ApiProblem::from_core_error(&err));
                    }
                };
                (locked, result, passkey, override_return_to.or(return_to))
            }
        };

        let updated_secret =
            serialize_passkey(&updated_passkey).map_err(|err| ApiProblem::from_core_error(&err))?;
        let updated = tx
            .update_credential_secret_and_last_used(
                locked_cred.id,
                &updated_secret,
                Some(auth_result.backup_eligible()),
                Some(auth_result.backup_state()),
                now,
            )
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        if !updated {
            let _ = tx.rollback().await;
            return Err(ApiProblem::unauthorized(
                "webauthn_verification_failed",
                "passkey verification failed",
            ));
        }

        let Some(user) = tx
            .find_user_by_id(locked_cred.user_id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?
        else {
            let _ = tx.rollback().await;
            return Err(ApiProblem::unauthorized(
                "webauthn_verification_failed",
                "passkey verification failed",
            ));
        };

        let user = match crate::http::problem::ensure_user_can_login_or_reset(
            tx.as_mut(),
            user,
            now,
        )
        .await
        {
            Ok(active_user) => active_user,
            Err(problem) => {
                let _ = tx.rollback().await;
                return Err(problem);
            }
        };

        let has_passkey_stepup = tx
            .get_mfa_settings(user.id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?
            .is_some_and(|s| {
                s.require_mfa_after_passkey && (s.totp_enabled || s.email_otp_enabled)
            });
        if has_passkey_stepup {
            tx.commit()
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;
            if let Some(pending) = maybe_start_mfa_challenge(
                &state,
                &user,
                "hwk",
                MfaTriggerContext::Passkey,
                redirect_to.clone(),
                Some(client_ip.to_string()),
                user_agent.clone(),
            )
            .await?
            {
                return Ok((
                    StatusCode::OK,
                    Json(PasskeyAuthResponse {
                        user: None,
                        session_id: None,
                        redirect_to,
                        mfa_required: true,
                        mfa_challenge: Some(pending.mfa_challenge),
                        mfa_methods: pending.mfa_methods,
                        mfa_expires_in_secs: Some(pending.expires_in_secs),
                    }),
                )
                    .into_response());
            }
            tx = state
                .storage
                .begin()
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;
        }

        let session = Session {
            id: SessionId::new_at(now),
            user_id: user.id,
            session_hash: SecretString::from(session_hash),
            user_agent: idwick_core::domain::sanitize_user_agent(user_agent.as_deref()),
            ip_address: Some(client_ip.to_string()),
            amr: vec!["hwk".to_owned(), "user".to_owned()],
            auth_time: now,
            acr: idwick_core::domain::ACR_AAL2.to_owned(),
            step_up_at: None,
            impersonated_by: None,
            impersonation_reason: None,
            last_seen_at: now,
            expires_at: now + runtime.session_ttl,
            revoked_at: None,
            created_at: now,
        };
        let created_session = tx
            .create_session(&session)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        let client_ip_str = client_ip.to_string();
        let alert_enqueued = crate::http::alerts::maybe_record_device_and_enqueue_login_alert(
            &state,
            tx.as_mut(),
            crate::http::alerts::LoginAlertContext {
                user_id: user.id,
                session_id: created_session.id,
                ip_address: Some(&client_ip_str),
                user_agent: user_agent.as_deref(),
                sign_in_method: "passkey",
                locale_hint: None,
                is_new_user: false,
                now,
            },
        )
        .await?;

        tx.insert_audit_log(&AuditLogEntry {
            id: AuditLogId::new_at(now),
            user_id: Some(user.id),
            event_type: "auth.login.succeeded".to_owned(),
            ip_address: Some(client_ip_str),
            user_agent,
            metadata: json!({
                "provider": "webauthn",
                "credential_id": locked_cred.id.as_uuid(),
                "session_id": created_session.id.as_uuid(),
            }),
            created_at: now,
        })
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

        let identities = tx
            .list_identities_for_user(user.id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        tx.commit()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        if alert_enqueued {
            state.notify_outbox();
        }

        let _ = state
            .events
            .publish(DomainEvent::LoginSucceeded {
                user_id: user.id,
                session_id: created_session.id,
                provider: "webauthn".to_owned(),
                occurred_at: now,
            })
            .await;

        build_sso_json_response(
            &state,
            &raw_session_token,
            PasskeyAuthResponse {
                user: Some(ProfileResponse::from_domain(&user, &identities)),
                session_id: Some(created_session.id.as_uuid()),
                redirect_to,
                mfa_required: false,
                mfa_challenge: None,
                mfa_methods: Vec::new(),
                mfa_expires_in_secs: None,
            },
        )
    }
}
