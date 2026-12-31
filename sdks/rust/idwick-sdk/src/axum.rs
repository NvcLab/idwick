//! Optional Axum extractor and middleware integration (enabled via the `axum` Cargo feature).

use axum::Json;
use axum::extract::{FromRef, FromRequestParts, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use http::request::Parts;
use http::{HeaderMap, HeaderValue, StatusCode};
use serde_json::json;

use crate::client::IdwickClient;
use crate::error::IdwickError;
use crate::mcp::{WwwAuthenticateParams, build_www_authenticate_header};
use crate::models::IdwickClaims;

/// HTTP rejection returned when Bearer JWT extraction or verification fails.
#[derive(Debug)]
pub struct IdwickAuthRejection {
    status: StatusCode,
    error: &'static str,
    message: &'static str,
    www_authenticate: Option<String>,
}

impl IdwickAuthRejection {
    fn missing_token(resource_metadata_url: Option<&str>) -> Self {
        let header = build_www_authenticate_header(&WwwAuthenticateParams {
            resource_metadata_url,
            ..Default::default()
        })
        .unwrap_or_else(|_| "Bearer".to_owned());
        Self {
            status: StatusCode::UNAUTHORIZED,
            error: "missing_token",
            message: "Missing or malformed Authorization Bearer token",
            www_authenticate: Some(header),
        }
    }

    fn invalid_token(resource_metadata_url: Option<&str>) -> Self {
        let header = build_www_authenticate_header(&WwwAuthenticateParams {
            resource_metadata_url,
            error: Some("invalid_token"),
            ..Default::default()
        })
        .unwrap_or_else(|_| "Bearer error=\"invalid_token\"".to_owned());
        Self {
            status: StatusCode::UNAUTHORIZED,
            error: "invalid_token",
            message: "Invalid or expired access token",
            www_authenticate: Some(header),
        }
    }

    fn jwks_unavailable() -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            error: "jwks_unavailable",
            message: "Identity provider JWKS temporarily unavailable",
            www_authenticate: None,
        }
    }

    /// Returns the HTTP status code of this rejection.
    #[must_use]
    pub const fn status(&self) -> StatusCode {
        self.status
    }
}

impl IntoResponse for IdwickAuthRejection {
    fn into_response(self) -> Response {
        let mut response = (
            self.status,
            Json(json!({
                "error": self.error,
                "message": self.message,
            })),
        )
            .into_response();

        if let Some(challenge) = self.www_authenticate
            && let Ok(val) = HeaderValue::from_str(&challenge)
        {
            response.headers_mut().insert(WWW_AUTHENTICATE, val);
        }

        response
    }
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let mut auth_headers = headers.get_all(AUTHORIZATION).iter();
    let raw = auth_headers.next()?.to_str().ok()?;
    if auth_headers.next().is_some() {
        return None;
    }
    let (scheme, token) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed)
}

async fn verify_headers(
    client: &IdwickClient,
    headers: &HeaderMap,
) -> Result<IdwickClaims, IdwickAuthRejection> {
    let meta_url = client.resource_metadata_url();
    let token = extract_bearer_token(headers)
        .ok_or_else(|| IdwickAuthRejection::missing_token(meta_url))?;

    client
        .verify_access_token(token)
        .await
        .map_err(|err| match err {
            IdwickError::JwksFetch(_) => IdwickAuthRejection::jwks_unavailable(),
            _ => IdwickAuthRejection::invalid_token(meta_url),
        })
}

/// Extracts and verifies [`IdwickClaims`] from the `Authorization: Bearer <token>` header.
///
/// Works directly with any Axum router state `S` where `IdwickClient: FromRef<S>` (including
/// using `IdwickClient` directly as router state). If [`require_auth`] middleware already
/// verified the request and inserted `IdwickClaims` into request extensions, those claims are
/// reused without re-verifying.
impl<S> FromRequestParts<S> for IdwickClaims
where
    S: Send + Sync,
    IdwickClient: FromRef<S>,
{
    type Rejection = IdwickAuthRejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        if let Some(existing) = parts.extensions.get::<IdwickClaims>() {
            return Ok(existing.clone());
        }

        let client = IdwickClient::from_ref(state);
        verify_headers(&client, &parts.headers).await
    }
}

/// Axum middleware that verifies the Bearer access token on every matching route and inserts
/// [`IdwickClaims`] into `request.extensions()`.
///
/// Use with `axum::middleware::from_fn_with_state(state.clone(), idwick_sdk::axum::require_auth)`.
pub async fn require_auth<S>(
    State(state): State<S>,
    mut request: Request,
    next: Next,
) -> Result<Response, IdwickAuthRejection>
where
    S: Send + Sync,
    IdwickClient: FromRef<S>,
{
    let client = IdwickClient::from_ref(&state);
    let claims = verify_headers(&client, request.headers()).await?;
    request.extensions_mut().insert(claims);
    Ok(next.run(request).await)
}
