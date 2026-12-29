use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::http::header::USER_AGENT;
use idwick_core::secrets::SecretString;
use idwick_oidc::{ConsentDecision, OidcError, RequestContext};
use serde::Deserialize;

use crate::http::client_ip::extract_client_ip;
use crate::http::problem::ApiProblem;
use crate::http::session::{AuthenticatedSession, reject_if_impersonated, verify_csrf};
use crate::routes::oidc::OptionalPeerIp;
use crate::routes::v1::dto::{
    DeviceDecisionRequest, DeviceDecisionResponse, DeviceVerificationInfoResponse,
};
use crate::state::AppState;

#[derive(Deserialize)]
pub struct DeviceVerificationQuery {
    pub user_code: Option<String>,
}

fn map_device_error(err: &OidcError) -> ApiProblem {
    match err {
        OidcError::InvalidRequest(msg) => ApiProblem::not_found("device_code_invalid", msg),
        OidcError::AccessDenied(msg) => ApiProblem::forbidden("access_denied", msg),
        OidcError::UnmetAuthenticationRequirements(msg) | OidcError::LoginRequired(msg) => {
            ApiProblem::forbidden("step_up_required", msg)
        }
        OidcError::ServerError(_) => ApiProblem::internal("failed to process device authorization"),
        other => ApiProblem::bad_request(other.error_code(), other.error_description()),
    }
}

/// Returns details of a pending RFC 8628 device authorization looked up by `user_code`.
#[utoipa::path(
    get,
    path = "/api/v1/oidc/device",
    tag = "Auth",
    security(("cookie_auth" = [])),
    params(
        ("user_code" = String, Query, description = "User code displayed on the requesting device")
    ),
    responses(
        (status = 200, description = "Pending device authorization details", body = DeviceVerificationInfoResponse),
        (status = 400, description = "Missing or malformed user_code query parameter", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Impersonated sessions cannot authorize devices", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Device user_code invalid, expired, or already resolved", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn get_device_verification(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
    query: Result<Query<DeviceVerificationQuery>, QueryRejection>,
) -> Result<Json<DeviceVerificationInfoResponse>, ApiProblem> {
    reject_if_impersonated(&auth.session)?;

    let Query(params) = query.map_err(|_| {
        ApiProblem::bad_request("invalid_user_code", "malformed device verification query")
    })?;
    let raw_code = params
        .user_code
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            ApiProblem::bad_request("invalid_user_code", "missing required user_code parameter")
        })?;

    let user_code = SecretString::from(raw_code);
    let info = state
        .oidc
        .get_device_authorization_by_user_code(&user_code)
        .await
        .map_err(|err| map_device_error(&err))?;

    Ok(Json(DeviceVerificationInfoResponse {
        client_id: info.client_id,
        client_name: info.client_name,
        scopes: info.scopes,
        user_code: info.user_code,
        expires_at: info.expires_at,
        user_email: auth.user.email,
        user_display_name: auth.user.display_name,
    }))
}

/// Approves or denies a pending RFC 8628 device authorization (CSRF-protected).
#[utoipa::path(
    post,
    path = "/api/v1/oidc/device",
    tag = "Auth",
    security(("cookie_auth" = [], "csrf_token" = [])),
    request_body = DeviceDecisionRequest,
    responses(
        (status = 200, description = "Device authorization resolved", body = DeviceDecisionResponse),
        (status = 400, description = "Invalid request body, user_code, or decision", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed or access denied by policy", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Device user_code invalid, expired, or already resolved", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn submit_device_decision(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    auth: AuthenticatedSession,
    headers: HeaderMap,
    payload: Result<Json<DeviceDecisionRequest>, JsonRejection>,
) -> Result<Json<DeviceDecisionResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    reject_if_impersonated(&auth.session)?;

    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "malformed JSON request body"))?;

    if req.user_code.trim().is_empty() {
        return Err(ApiProblem::bad_request(
            "invalid_user_code",
            "user_code is required",
        ));
    }

    let (decision, status) = match req.decision.trim().to_ascii_lowercase().as_str() {
        "approve" => (ConsentDecision::Approve, "approved"),
        "deny" => (ConsentDecision::Deny, "denied"),
        _ => {
            return Err(ApiProblem::bad_request(
                "invalid_decision",
                "decision must be 'approve' or 'deny'",
            ));
        }
    };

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
    let ctx = RequestContext {
        ip_address: Some(client_ip.to_string()),
        user_agent,
    };

    let user_code = SecretString::from(req.user_code);
    state
        .oidc
        .resolve_device_authorization(
            &user_code,
            auth.user.id,
            auth.session.created_at,
            auth.session.amr.clone(),
            Some(auth.session.acr.as_str()),
            auth.session.step_up_at,
            decision,
            &ctx,
        )
        .await
        .map_err(|err| map_device_error(&err))?;

    Ok(Json(DeviceDecisionResponse {
        status: status.to_owned(),
    }))
}
