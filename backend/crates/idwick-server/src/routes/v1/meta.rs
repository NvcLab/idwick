use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;

use idwick_core::domain::available_pat_scopes;

use crate::http::problem::ApiProblem;
use crate::http::registration::resolve_effective_registration_policy;
use crate::routes::v1::cached_public_json_response;
use crate::routes::v1::dto::CapabilitiesResponse;
use crate::routes::v1::email::resolve_email_capabilities;
use crate::state::AppState;

/// Returns public runtime capabilities and active feature flags in a single lightweight call
/// (no authentication required, zero secrets).
#[utoipa::path(
    get,
    path = "/api/v1/meta/capabilities",
    tag = "Meta",
    responses(
        (status = 200, description = "Public runtime capabilities and active feature flags", body = CapabilitiesResponse),
        (status = 304, description = "Not Modified (ETag matched)"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn get_capabilities(
    State(state): State<AppState>,
    request_headers: HeaderMap,
) -> Response {
    let runtime = state.runtime_config.load();
    let email_caps = resolve_email_capabilities(&state).await;
    let effective_policy = resolve_effective_registration_policy(&state).await.ok();

    let registration_mode = effective_policy
        .as_ref()
        .map(|p| p.registration_mode)
        .unwrap_or(runtime.registration.mode);
    let pat_enabled = effective_policy
        .as_ref()
        .map(|p| p.pat_enabled)
        .unwrap_or(runtime.pat.enabled);
    let pat_allow_non_expiring = effective_policy
        .as_ref()
        .map(|p| p.pat_allow_non_expiring)
        .unwrap_or(runtime.pat.allow_non_expiring);
    let pat_max_ttl_days = effective_policy
        .as_ref()
        .map(|p| p.pat_max_ttl_days)
        .unwrap_or(runtime.pat.max_ttl_days);
    let available_scopes = match effective_policy.as_ref() {
        Some(policy) => available_pat_scopes(&policy.pat_custom_scopes),
        None => available_pat_scopes(&runtime.pat.custom_scopes),
    };
    let mcp_dcr_mode = effective_policy
        .as_ref()
        .map(|p| p.mcp_dcr_mode)
        .unwrap_or(runtime.mcp.dcr_mode);
    let mcp_protected_resource_metadata_enabled = effective_policy
        .as_ref()
        .map(|p| p.mcp_protected_resource_metadata_enabled)
        .unwrap_or(runtime.mcp.protected_resource_metadata_enabled);

    let payload = CapabilitiesResponse {
        par_enabled: true,
        require_pushed_authorization_requests: runtime.oidc.require_pushed_authorization_requests,
        pat_enabled,
        pat_allow_non_expiring,
        pat_max_ttl_days,
        available_scopes,
        mcp_dcr_mode: mcp_dcr_mode.as_str().to_owned(),
        mcp_protected_resource_metadata_enabled,
        mcp_gateway_enabled: runtime.mcp_gateway.enabled,
        geoip_enabled: state.geoip.metadata().is_some(),
        passkeys_enabled: runtime.webauthn.enabled,
        totp_enabled: true,
        email_verification_enabled: email_caps.verification_enabled,
        registration_mode: registration_mode.as_str().to_owned(),
    };

    cached_public_json_response(&request_headers, &payload)
}
