use axum::Json;
use axum::http::header::CACHE_CONTROL;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use utoipa::openapi::security::{ApiKey, ApiKeyValue, SecurityScheme};
use utoipa::{Modify, OpenApi};

use crate::http::problem::ApiProblem;
use crate::routes::v1::{auth, dto, profile, sessions};

struct SecurityAddon;

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "cookie_auth",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::new("idwick_session"))),
        );
        components.add_security_scheme(
            "csrf_token",
            SecurityScheme::ApiKey(ApiKey::Header(ApiKeyValue::new("X-CSRF-Token"))),
        );
    }
}

/// OpenAPI 3.1 contract covering all headless `/api/v1/*` endpoints.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "idwick Headless API",
        version = "0.2.0",
        description = "Headless REST API for authentication, user profile, and SSO session management.",
        license(name = "MPL-2.0", identifier = "MPL-2.0")
    ),
    modifiers(&SecurityAddon),
    paths(
        auth::list_providers,
        auth::login_start,
        auth::login_callback,
        auth::logout,
        profile::get_profile,
        profile::patch_profile,
        sessions::list_sessions,
        sessions::revoke_session,
        sessions::revoke_other_sessions,
    ),
    components(
        schemas(
            ApiProblem,
            dto::ProviderInfoDto,
            dto::ProvidersListResponse,
            dto::LinkedIdentityDto,
            dto::ProfileResponse,
            dto::PatchProfileRequest,
            dto::AuthCallbackResponse,
            dto::LogoutResponse,
            dto::SessionDto,
            dto::SessionsListResponse,
            dto::RevokeSessionResponse,
            dto::RevokeOtherSessionsResponse,
        )
    ),
    tags(
        (name = "Auth", description = "Interactive provider login, callback, discovery, and logout"),
        (name = "Profile", description = "Authenticated user profile and preferences management"),
        (name = "Sessions", description = "Active SSO session listing and revocation")
    )
)]
pub struct ApiDoc;

/// `GET /openapi.json` — serves the OpenAPI 3.1 schema document.
pub async fn openapi_json() -> Response {
    let mut response = (StatusCode::OK, Json(ApiDoc::openapi())).into_response();
    response.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    response
}
