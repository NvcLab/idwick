use axum::Json;
use axum::extract::State;

use crate::http::problem::ApiProblem;
use crate::routes::v1::dto::UiConfigResponse;
use crate::state::AppState;

/// Returns public UI branding and OIDC discovery metadata (no authentication required, zero secrets).
#[utoipa::path(
    get,
    path = "/api/v1/ui/config",
    tag = "UI",
    responses(
        (status = 200, description = "Public branding and UI runtime configuration", body = UiConfigResponse),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn get_ui_config(State(state): State<AppState>) -> Json<UiConfigResponse> {
    let runtime = state.runtime_config.load();
    Json(UiConfigResponse {
        brand_name: runtime.branding.name.clone(),
        logo_url: runtime.branding.logo_url.clone(),
        primary_color: runtime.branding.primary_color.clone(),
        default_theme: runtime.branding.default_theme.clone(),
        issuer: runtime.oidc.issuer.clone(),
        oidc_discovery_url: runtime.oidc.endpoint("/.well-known/openid-configuration"),
        csrf_cookie_name: runtime.csrf_cookie_name.clone(),
    })
}
