use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use idwick_core::domain::{AuditLogEntry, CREDENTIAL_KIND_PASSWORD, CREDENTIAL_KIND_TOTP};
use idwick_core::ids::AuditLogId;
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::{decrypt_totp_secret, hash_backup_code, verify_password, verify_totp_code_at};
use serde_json::json;

use crate::http::extract_ip_and_ua;
use crate::http::problem::ApiProblem;
use crate::http::session::{AuthenticatedSession, verify_csrf};
use crate::routes::oidc::OptionalPeerIp;
use crate::routes::v1::dto::{MfaRegenerateBackupCodesRequest, MfaRegenerateBackupCodesResponse};
use crate::state::AppState;

use super::helpers::{
    build_backup_code_records, effective_last_totp_step, record_last_totp_step_in_cache,
};

/// Regenerates all 10 single-use backup codes (requires fresh MFA or password verification).
#[utoipa::path(
    post,
    path = "/api/v1/profile/mfa/backup-codes/regenerate",
    tag = "MFA",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = MfaRegenerateBackupCodesRequest,
    responses(
        (status = 200, description = "New single-use backup codes returned once", body = MfaRegenerateBackupCodesResponse),
        (status = 400, description = "MFA not enabled", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated or invalid verification", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn regenerate_backup_codes(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    auth: AuthenticatedSession,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Result<Json<MfaRegenerateBackupCodesResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    crate::http::session::reject_if_impersonated(&auth.session)?;
    crate::http::session::require_fresh_step_up_read_only(&state, &auth.session).await?;
    let req: MfaRegenerateBackupCodesRequest = if raw_body.is_empty() {
        MfaRegenerateBackupCodesRequest::default()
    } else {
        serde_json::from_slice(&raw_body)
            .map_err(|_| ApiProblem::bad_request("invalid_json", "malformed JSON request body"))?
    };

    let now = state.clock.now();
    let unix_secs = u64::try_from(now.unix_timestamp()).unwrap_or(0);
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    let Some(mut settings) = tx
        .get_mfa_settings(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::bad_request(
            "mfa_not_enabled",
            "two-factor authentication must be enabled to regenerate backup codes",
        ));
    };
    if !settings.any_enabled() {
        let _ = tx.rollback().await;
        return Err(ApiProblem::bad_request(
            "mfa_not_enabled",
            "two-factor authentication must be enabled to regenerate backup codes",
        ));
    }

    let creds = tx
        .list_credentials_for_user(auth.user.id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let mut verified = false;
    let mut new_step: Option<i64> = None;

    if let Some(code) = req.code.as_deref().map(str::trim).filter(|s| !s.is_empty())
        && let Some(totp_cred) = creds.iter().find(|c| c.kind == CREDENTIAL_KIND_TOTP)
    {
        let secret = decrypt_totp_secret(
            state.key_manager.cipher(),
            totp_cred.secret_data.expose_secret(),
        )
        .map_err(|err| ApiProblem::from_core_error(&err))?;
        let last_step =
            effective_last_totp_step(&state, auth.user.id, settings.totp_last_step).await;
        if let Some(step) = verify_totp_code_at(&secret, code, unix_secs, last_step)
            .map_err(|err| ApiProblem::from_core_error(&err))?
            && super::helpers::claim_totp_step(&state, auth.user.id, step).await?
        {
            verified = true;
            new_step = Some(step);
        }
    }

    if !verified
        && let Some(backup) = req
            .backup_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        let hash = hash_backup_code(backup);
        if tx
            .consume_backup_code(auth.user.id, &hash, now)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?
        {
            verified = true;
        }
    }

    if !verified
        && let Some(password) = req.password.as_deref().filter(|s| !s.is_empty())
        && let Some(pw_cred) = creds.iter().find(|c| c.kind == CREDENTIAL_KIND_PASSWORD)
        && let Ok(hash_str) = std::str::from_utf8(pw_cred.secret_data.expose_secret())
    {
        let ok = verify_password(
            SecretString::from(password.to_owned()),
            SecretString::from(hash_str.to_owned()),
        )
        .await
        .unwrap_or(false);
        if ok {
            verified = true;
        }
    }

    if !verified {
        let _ = tx.rollback().await;
        return Err(ApiProblem::unauthorized(
            "mfa_verification_failed",
            "valid TOTP code, backup code, or current password is required to regenerate backup codes",
        ));
    }

    if let Some(step) = new_step {
        settings.totp_last_step = Some(step);
        settings.updated_at = now;
        tx.upsert_mfa_settings(&settings)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
    }

    let (plaintext_codes, records) = build_backup_code_records(auth.user.id, now)?;
    tx.replace_backup_codes(auth.user.id, &records)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(auth.user.id),
        event_type: "mfa.backup_codes.regenerated".to_owned(),
        ip_address: Some(client_ip.to_string()),
        user_agent,
        metadata: json!({ "count": plaintext_codes.len() }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if let Some(step) = new_step {
        record_last_totp_step_in_cache(&state, auth.user.id, step).await;
    }

    let remaining = u64::try_from(plaintext_codes.len()).unwrap_or(0);
    Ok(Json(MfaRegenerateBackupCodesResponse {
        backup_codes: plaintext_codes,
        backup_codes_remaining: remaining,
    }))
}
