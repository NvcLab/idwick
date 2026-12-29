use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::http::header::USER_AGENT;
use idwick_core::secrets::SecretString;
use idwick_oidc::{ConsentDecision, OidcError, RequestContext};

use crate::http::client_ip::extract_client_ip;
use crate::http::problem::ApiProblem;
use crate::http::session::{AuthenticatedSession, reject_if_impersonated, verify_csrf};
use crate::routes::oidc::OptionalPeerIp;
use crate::routes::v1::dto::{
    ConsentChallengeResponse, ConsentDecisionRequest, ConsentDecisionResponse,
};
use crate::state::AppState;

fn map_consent_error(err: &OidcError) -> ApiProblem {
    match err {
        OidcError::InvalidRequest(msg) => ApiProblem::not_found("consent_challenge_invalid", msg),
        OidcError::AccessDenied(msg) => ApiProblem::forbidden("access_denied", msg),
        OidcError::ServerError(_) => ApiProblem::internal("failed to process consent challenge"),
        other => ApiProblem::bad_request(other.error_code(), other.error_description()),
    }
}

/// Returns details of an active OIDC consent challenge bound to the authenticated user.
#[utoipa::path(
    get,
    path = "/api/v1/oidc/consent/{challenge}",
    tag = "Auth",
    security(("cookie_auth" = [])),
    params(
        ("challenge" = String, Path, description = "Opaque single-use consent challenge token")
    ),
    responses(
        (status = 200, description = "Pending OIDC consent details", body = ConsentChallengeResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Consent challenge invalid, expired, or not owned by current user", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn get_consent(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
    challenge: Result<Path<String>, PathRejection>,
) -> Result<Json<ConsentChallengeResponse>, ApiProblem> {
    reject_if_impersonated(&auth.session)?;
    let Path(raw_challenge) = challenge.map_err(|_| {
        ApiProblem::bad_request("invalid_challenge", "malformed consent challenge path")
    })?;
    let token = SecretString::from(raw_challenge);
    let info = state
        .oidc
        .get_consent_challenge(&token, auth.user.id)
        .await
        .map_err(|err| map_consent_error(&err))?;

    Ok(Json(ConsentChallengeResponse {
        client_id: info.client_id,
        client_name: info.client_name,
        redirect_uri: info.redirect_uri,
        scopes: info.scopes,
        user_email: auth.user.email,
        user_display_name: auth.user.display_name,
    }))
}

/// Approves or denies a pending OIDC consent challenge (single-use `GETDEL`, CSRF-protected).
#[utoipa::path(
    post,
    path = "/api/v1/oidc/consent/{challenge}",
    tag = "Auth",
    security(("cookie_auth" = [], "csrf_token" = [])),
    params(
        ("challenge" = String, Path, description = "Opaque single-use consent challenge token")
    ),
    request_body = ConsentDecisionRequest,
    responses(
        (status = 200, description = "Consent resolved; follow redirect_to", body = ConsentDecisionResponse),
        (status = 400, description = "Invalid decision value", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Consent challenge invalid, expired, or already used", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn submit_consent(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    auth: AuthenticatedSession,
    headers: HeaderMap,
    challenge: Result<Path<String>, PathRejection>,
    payload: Result<Json<ConsentDecisionRequest>, JsonRejection>,
) -> Result<Json<ConsentDecisionResponse>, ApiProblem> {
    verify_csrf(&state, &headers)?;
    reject_if_impersonated(&auth.session)?;

    let Path(raw_challenge) = challenge.map_err(|_| {
        ApiProblem::bad_request("invalid_challenge", "malformed consent challenge path")
    })?;
    let Json(req) = payload
        .map_err(|_| ApiProblem::bad_request("invalid_json", "malformed JSON request body"))?;

    let decision = match req.decision.trim().to_ascii_lowercase().as_str() {
        "approve" => ConsentDecision::Approve,
        "deny" => ConsentDecision::Deny,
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

    let token = SecretString::from(raw_challenge);
    let redirect_to = state
        .oidc
        .resolve_consent_challenge(
            &runtime.oidc,
            &token,
            auth.user.id,
            auth.session.id,
            decision,
            &ctx,
        )
        .await
        .map_err(|err| map_consent_error(&err))?;

    Ok(Json(ConsentDecisionResponse { redirect_to }))
}
