use axum::body::Body;
use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, ETAG, IF_NONE_MATCH};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::state::AppState;

const JWKS_CACHE_CONTROL: &str = "public, max-age=3600";

/// Serves the public RFC 7517 JSON Web Key Set (`active` and non-expired `verify_only` keys)
/// from the in-process `KeyManager` cache with `Cache-Control` and `ETag` (`304 Not Modified`).
pub async fn jwks(State(state): State<AppState>, request_headers: HeaderMap) -> Response {
    let cached = match state.key_manager.jwks().await {
        Ok(jwks) => jwks,
        Err(err) => {
            tracing::error!(error = %err, "failed to load JWKS");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };

    let Ok(etag_header) = HeaderValue::from_str(&cached.etag) else {
        tracing::error!("computed JWKS ETag is not a valid HTTP header value");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };

    let cache_control = HeaderValue::from_static(JWKS_CACHE_CONTROL);

    if request_headers
        .get_all(IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|raw| if_none_match_matches(raw, &cached.etag))
    {
        let mut response = Response::new(Body::empty());
        *response.status_mut() = StatusCode::NOT_MODIFIED;
        response.headers_mut().insert(ETAG, etag_header);
        response.headers_mut().insert(CACHE_CONTROL, cache_control);
        return response;
    }

    let mut response = Response::new(Body::from(cached.serialized_json.to_vec()));
    *response.status_mut() = StatusCode::OK;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response.headers_mut().insert(CACHE_CONTROL, cache_control);
    response.headers_mut().insert(ETAG, etag_header);
    response
}

/// Evaluates HTTP `If-None-Match` using RFC 9110 §13.1.2 weak comparison semantics.
pub(crate) fn if_none_match_matches(header_value: &str, current_etag: &str) -> bool {
    let current_opaque = strip_weak_prefix(current_etag.trim());
    header_value.split(',').map(str::trim).any(|candidate| {
        if candidate == "*" {
            return true;
        }
        strip_weak_prefix(candidate) == current_opaque
    })
}

fn strip_weak_prefix(etag: &str) -> &str {
    // RFC 9110 §8.8.3: weak indicator `W/` is case-sensitive.
    etag.strip_prefix("W/").unwrap_or(etag)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn if_none_match_handles_exact_weak_list_and_wildcard() {
        assert!(if_none_match_matches("\"abc123\"", "\"abc123\""));
        assert!(if_none_match_matches("W/\"abc123\"", "\"abc123\""));
        assert!(if_none_match_matches("\"other\", \"abc123\"", "\"abc123\""));
        assert!(if_none_match_matches("*", "\"abc123\""));
        assert!(!if_none_match_matches("\"different\"", "\"abc123\""));
    }
}
