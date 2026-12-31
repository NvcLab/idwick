use std::net::{IpAddr, SocketAddr};

use axum::Json;
use axum::body::Body;
use axum::extract::rejection::{FormRejection, QueryRejection};
use axum::extract::{ConnectInfo, Form, FromRequestParts, OriginalUri, Query, State};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, ETAG, IF_NONE_MATCH, LOCATION, PRAGMA, RETRY_AFTER,
    SET_COOKIE, USER_AGENT, WWW_AUTHENTICATE,
};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use idwick_core::secrets::SecretString;
use idwick_crypto::sha256_hex;
use idwick_oidc::{
    AuthorizationCodeGrantRequest, AuthorizeOutcome, AuthorizeRequest, ClientAuth,
    ClientCredentialsGrantRequest, DeviceAuthorizationRequest, DeviceCodeGrantRequest,
    IntrospectCaller, IntrospectRequest, LogoutRequest, OidcError, ParRequest,
    RefreshTokenGrantRequest, RequestContext, RevokeRequest,
};
use serde::{Deserialize, Serialize};
use url::form_urlencoded;

use crate::http::client_ip::extract_client_ip;
use crate::http::rate_limit::RateLimitBucket;
use crate::http::session::{clear_csrf_cookie, clear_session_cookie, extract_cookie};
use crate::observability::{OidcAuthorizeOutcome, OidcGrantType, OidcTokenOutcome};
use crate::routes::jwks::if_none_match_matches;
use crate::state::AppState;

const DISCOVERY_CACHE_CONTROL: &str = "public, max-age=3600";

/// Extractor for optional peer socket IP (`ConnectInfo<SocketAddr>` in production, `None` in bare `oneshot` tests).
pub struct OptionalPeerIp(pub Option<IpAddr>);

impl<S: Send + Sync> FromRequestParts<S> for OptionalPeerIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0.ip());
        Ok(Self(ip))
    }
}

/// Strict OAuth2 error response body (`{"error", "error_description"}`) on `/oauth/*`.
#[derive(Debug, Serialize)]
struct OAuth2ErrorBody<'a> {
    error: &'a str,
    error_description: &'a str,
}

fn oauth2_error_response(status: StatusCode, error: &str, description: &str) -> Response {
    let mut response = (
        status,
        Json(OAuth2ErrorBody {
            error,
            error_description: description,
        }),
    )
        .into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

fn map_oidc_error(err: &OidcError) -> Response {
    if let OidcError::ServerError(msg) = err {
        tracing::error!(error = %msg, "OIDC internal server error");
    }

    let status = match err {
        OidcError::InvalidClient(_) | OidcError::InvalidToken(_) | OidcError::LoginRequired(_) => {
            StatusCode::UNAUTHORIZED
        }
        OidcError::AccessDenied(_)
        | OidcError::ConsentRequired(_)
        | OidcError::UnmetAuthenticationRequirements(_) => StatusCode::FORBIDDEN,
        OidcError::ServerError(_) => StatusCode::INTERNAL_SERVER_ERROR,
        OidcError::InvalidRequest(_)
        | OidcError::UnauthorizedClient(_)
        | OidcError::UnsupportedResponseType(_)
        | OidcError::InvalidScope(_)
        | OidcError::InvalidTarget(_)
        | OidcError::InvalidGrant(_)
        | OidcError::UnsupportedGrantType(_)
        | OidcError::AuthorizationPending(_)
        | OidcError::SlowDown(_)
        | OidcError::ExpiredToken(_) => StatusCode::BAD_REQUEST,
    };

    let detail = crate::http::problem::format_oidc_error_detail(err);
    let mut response = oauth2_error_response(status, err.error_code(), &detail);
    if matches!(err, OidcError::InvalidToken(_)) {
        response.headers_mut().insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer error=\"invalid_token\""),
        );
    } else if matches!(err, OidcError::InvalidClient(_)) {
        response.headers_mut().insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"idwick\""),
        );
    }
    response
}

fn extract_request_context(
    state: &AppState,
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
) -> (IpAddr, RequestContext) {
    let runtime = state.runtime_config.load();
    let client_ip = extract_client_ip(
        peer_ip,
        headers,
        &runtime.trusted_proxies,
        &runtime.client_ip_header,
    );
    let user_agent = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    (
        client_ip,
        RequestContext {
            ip_address: Some(client_ip.to_string()),
            user_agent,
        },
    )
}

async fn enforce_rate_limit(
    state: &AppState,
    bucket: RateLimitBucket,
    client_ip: IpAddr,
) -> Result<(), Response> {
    let runtime = state.runtime_config.load();
    let outcome = state
        .rate_limiter
        .check(
            state.cache.as_ref(),
            state.clock.as_ref(),
            &runtime.rate_limit,
            bucket,
            client_ip,
        )
        .await;

    if !outcome.allowed {
        let mut resp = oauth2_error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable",
            "rate limit exceeded",
        );
        if let Ok(retry) = HeaderValue::from_str(&outcome.reset_after_secs.to_string()) {
            resp.headers_mut().insert(RETRY_AFTER, retry);
        }
        return Err(resp);
    }
    Ok(())
}

/// Decodes a single `application/x-www-form-urlencoded` component (RFC 6749 §2.3.1)
/// WITHOUT splitting on `=` or `&` (preserving Base64-padded secrets like `abc123==`).
fn decode_form_component(raw: &str) -> Result<String, OidcError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let Some(hi) = hex_val(bytes[i + 1]) else {
                    return Err(OidcError::InvalidClient(
                        "malformed percent-encoding in Basic credentials".into(),
                    ));
                };
                let Some(lo) = hex_val(bytes[i + 2]) else {
                    return Err(OidcError::InvalidClient(
                        "malformed percent-encoding in Basic credentials".into(),
                    ));
                };
                out.push((hi << 4) | lo);
                i += 3;
            }
            b'%' => {
                return Err(OidcError::InvalidClient(
                    "truncated percent-encoding in Basic credentials".into(),
                ));
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out)
        .map_err(|_| OidcError::InvalidClient("Basic credentials contain invalid UTF-8".into()))
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn extract_client_auth(
    headers: &HeaderMap,
    form_client_id: Option<&str>,
    form_client_secret: Option<&str>,
) -> Result<ClientAuth, OidcError> {
    let mut auth_headers = headers.get_all(AUTHORIZATION).iter();
    let basic_auth = match auth_headers.next() {
        Some(first) => {
            if auth_headers.next().is_some() {
                return Err(OidcError::InvalidRequest(
                    "multiple Authorization headers provided".into(),
                ));
            }
            let raw = first.to_str().map_err(|_| {
                OidcError::InvalidClient("Authorization header is not valid UTF-8".into())
            })?;
            if raw.len() >= 6 && raw[..6].eq_ignore_ascii_case("basic ") {
                let b64 = raw[6..].trim();
                let decoded = BASE64_STANDARD.decode(b64).map_err(|_| {
                    OidcError::InvalidClient("malformed Basic authorization header".into())
                })?;
                let text = String::from_utf8(decoded).map_err(|_| {
                    OidcError::InvalidClient("Basic authorization header is not UTF-8".into())
                })?;
                let (raw_id, raw_secret) = text.split_once(':').ok_or_else(|| {
                    OidcError::InvalidClient("malformed Basic credentials".into())
                })?;
                Some((
                    decode_form_component(raw_id)?,
                    SecretString::from(decode_form_component(raw_secret)?),
                ))
            } else {
                None
            }
        }
        None => None,
    };

    match (basic_auth, form_client_id, form_client_secret) {
        (Some(_), _, Some(_)) => Err(OidcError::InvalidRequest(
            "multiple client authentication methods provided".into(),
        )),
        (Some((basic_id, _basic_secret)), Some(form_id), None) if form_id != basic_id => Err(
            OidcError::InvalidRequest("client_id mismatch between header and body".into()),
        ),
        (Some((basic_id, basic_secret)), _, None) => Ok(ClientAuth {
            client_id: basic_id,
            client_secret: Some(basic_secret),
        }),
        (None, Some(client_id), secret) => Ok(ClientAuth {
            client_id: client_id.to_owned(),
            client_secret: secret
                .filter(|s| !s.is_empty())
                .map(|s| SecretString::from(s.to_owned())),
        }),
        (None, None, _) => Err(OidcError::InvalidClient(
            "missing client_id authentication".into(),
        )),
    }
}

fn extract_bearer_token(headers: &HeaderMap) -> Result<SecretString, OidcError> {
    let mut auth_headers = headers.get_all(AUTHORIZATION).iter();
    let first = auth_headers
        .next()
        .ok_or_else(|| OidcError::InvalidToken("missing Authorization header".into()))?;
    if auth_headers.next().is_some() {
        return Err(OidcError::InvalidToken(
            "multiple Authorization headers provided".into(),
        ));
    }
    let raw = first
        .to_str()
        .map_err(|_| OidcError::InvalidToken("Authorization header is not valid UTF-8".into()))?;
    if raw.len() < 7 || !raw[..7].eq_ignore_ascii_case("bearer ") {
        return Err(OidcError::InvalidToken(
            "Authorization header must use Bearer scheme".into(),
        ));
    }
    let token = raw[7..].trim();
    if token.is_empty() {
        return Err(OidcError::InvalidToken("empty Bearer token".into()));
    }
    Ok(SecretString::from(token.to_owned()))
}

async fn discovery_response(state: &AppState, request_headers: &HeaderMap) -> Response {
    let runtime = state.runtime_config.load();
    let dcr_enabled =
        match crate::http::registration::resolve_effective_registration_policy(state).await {
            Ok(policy) => policy.mcp_dcr_mode.is_enabled(),
            Err(_) => runtime.mcp.dcr_mode.is_enabled(),
        };
    let doc = state.oidc.discovery_with_dcr(&runtime.oidc, dcr_enabled);
    let serialized = match serde_json::to_string(&doc) {
        Ok(json) => json,
        Err(err) => {
            tracing::error!(error = %err, "failed to serialize OIDC discovery document");
            return oauth2_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "failed to serialize discovery metadata",
            );
        }
    };

    let etag = format!("\"{}\"", sha256_hex(&serialized));
    let Ok(etag_header) = HeaderValue::from_str(&etag) else {
        tracing::error!("computed discovery ETag is not a valid HTTP header value");
        return oauth2_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "failed to compute discovery etag",
        );
    };
    let cache_control = HeaderValue::from_static(DISCOVERY_CACHE_CONTROL);

    if request_headers
        .get_all(IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|raw| if_none_match_matches(raw, &etag))
    {
        let mut response = Response::new(Body::empty());
        *response.status_mut() = StatusCode::NOT_MODIFIED;
        response.headers_mut().insert(ETAG, etag_header);
        response.headers_mut().insert(CACHE_CONTROL, cache_control);
        return response;
    }

    let mut response = Response::new(Body::from(serialized));
    *response.status_mut() = StatusCode::OK;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response.headers_mut().insert(CACHE_CONTROL, cache_control);
    response.headers_mut().insert(ETAG, etag_header);
    response
}

/// `GET /.well-known/openid-configuration` (OIDC Discovery 1.0)
pub async fn discovery(State(state): State<AppState>, headers: HeaderMap) -> Response {
    discovery_response(&state, &headers).await
}

/// `GET /.well-known/oauth-authorization-server` (RFC 8414 OAuth 2.0 Authorization Server Metadata)
pub async fn oauth_authorization_server_metadata(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    discovery_response(&state, &headers).await
}

/// RFC 9728 OAuth 2.0 Protected Resource Metadata document.
#[derive(Debug, Clone, Serialize)]
pub struct ProtectedResourceMetadataDocument {
    pub resource: String,
    pub authorization_servers: Vec<String>,
    pub bearer_methods_supported: Vec<String>,
    pub scopes_supported: Vec<String>,
    pub jwks_uri: String,
}

/// `GET /.well-known/oauth-protected-resource` (RFC 9728 Protected Resource Metadata)
pub async fn oauth_protected_resource_metadata(State(state): State<AppState>) -> Response {
    let runtime = state.runtime_config.load();
    let enabled =
        match crate::http::registration::resolve_effective_registration_policy(&state).await {
            Ok(policy) => policy.mcp_protected_resource_metadata_enabled,
            Err(_) => runtime.mcp.protected_resource_metadata_enabled,
        };
    if !enabled {
        return oauth2_error_response(
            StatusCode::NOT_FOUND,
            "not_found",
            "protected resource metadata is disabled",
        );
    }

    let doc = ProtectedResourceMetadataDocument {
        resource: runtime.oidc.issuer.clone(),
        authorization_servers: vec![runtime.oidc.issuer.clone()],
        bearer_methods_supported: vec!["header".to_owned()],
        scopes_supported: vec![
            "openid".to_owned(),
            "profile".to_owned(),
            "email".to_owned(),
            "roles".to_owned(),
            "offline_access".to_owned(),
        ],
        jwks_uri: runtime.oidc.endpoint("/.well-known/jwks.json"),
    };

    let mut response = (StatusCode::OK, Json(doc)).into_response();
    response.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static(DISCOVERY_CACHE_CONTROL),
    );
    response
}

#[derive(Deserialize)]
pub struct ParForm {
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    #[serde(default)]
    pub response_type: String,
    #[serde(default)]
    pub redirect_uri: String,
    #[serde(default)]
    pub scope: String,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub prompt: Option<String>,
    pub max_age: Option<String>,
    pub acr_values: Option<String>,
    pub resource: Option<String>,
    pub request_uri: Option<String>,
}

/// `POST /oauth/par` (RFC 9126 Pushed Authorization Requests)
pub async fn pushed_authorization_request(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    form: Result<Form<ParForm>, FormRejection>,
) -> Response {
    let (client_ip, _ctx) = extract_request_context(&state, peer_ip, &headers);
    if let Err(resp) = enforce_rate_limit(&state, RateLimitBucket::Auth, client_ip).await {
        return resp;
    }

    let Form(payload) = match form {
        Ok(f) => f,
        Err(_) => {
            return oauth2_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "expected application/x-www-form-urlencoded pushed authorization request body",
            );
        }
    };

    let client_auth = match extract_client_auth(
        &headers,
        payload.client_id.as_deref(),
        payload.client_secret.as_deref(),
    ) {
        Ok(auth) => auth,
        Err(err) => return map_oidc_error(&err),
    };

    let (max_age, max_age_malformed) = match payload.max_age.as_deref().map(str::trim) {
        None | Some("") => (None, false),
        Some(raw) => match raw.parse::<u64>() {
            Ok(secs) => (Some(secs), false),
            Err(_) => (None, true),
        },
    };

    let runtime = state.runtime_config.load();
    match state
        .oidc
        .push_authorization_request(
            &runtime.oidc,
            &client_auth,
            ParRequest {
                response_type: payload.response_type,
                redirect_uri: payload.redirect_uri,
                scope: payload.scope,
                state: payload.state,
                nonce: payload.nonce,
                code_challenge: payload.code_challenge,
                code_challenge_method: payload.code_challenge_method,
                prompt: payload.prompt,
                max_age,
                max_age_malformed,
                acr_values: payload.acr_values,
                resource: payload.resource,
                request_uri: payload.request_uri,
            },
        )
        .await
    {
        Ok(resp) => {
            let mut response = (StatusCode::CREATED, Json(resp)).into_response();
            response
                .headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
                .headers_mut()
                .insert(PRAGMA, HeaderValue::from_static("no-cache"));
            response
        }
        Err(err) => map_oidc_error(&err),
    }
}

#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    pub response_type: Option<String>,
    #[serde(default)]
    pub client_id: String,
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub prompt: Option<String>,
    pub max_age: Option<String>,
    pub acr_values: Option<String>,
    pub request_uri: Option<String>,
    pub resource: Option<String>,
}

/// `GET /oauth/authorize`
pub async fn authorize(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    OriginalUri(original_uri): OriginalUri,
    headers: HeaderMap,
    query: Result<Query<AuthorizeQuery>, QueryRejection>,
) -> Response {
    let (client_ip, ctx) = extract_request_context(&state, peer_ip, &headers);
    if let Err(resp) = enforce_rate_limit(&state, RateLimitBucket::Auth, client_ip).await {
        return resp;
    }

    let Query(params) = match query {
        Ok(q) => q,
        Err(_) => {
            state
                .metrics
                .record_oidc_authorize(OidcAuthorizeOutcome::Error);
            return oauth2_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "malformed authorization query parameters",
            );
        }
    };

    let runtime = state.runtime_config.load();
    let session_cookie = extract_cookie(&headers, &runtime.session_cookie_name);

    let (max_age, max_age_malformed) = match params.max_age.as_deref().map(str::trim) {
        None | Some("") => (None, false),
        Some(raw) => match raw.parse::<u64>() {
            Ok(secs) => (Some(secs), false),
            Err(_) => (None, true),
        },
    };

    let has_extra_par_params = params.request_uri.is_some()
        && (params.response_type.is_some()
            || params.redirect_uri.is_some()
            || params.scope.is_some()
            || params.state.is_some()
            || params.nonce.is_some()
            || params.code_challenge.is_some()
            || params.code_challenge_method.is_some()
            || params.prompt.is_some()
            || params.max_age.is_some()
            || params.acr_values.is_some()
            || params.resource.is_some());

    let req = AuthorizeRequest {
        response_type: params.response_type.unwrap_or_default(),
        client_id: params.client_id,
        redirect_uri: params.redirect_uri.unwrap_or_default(),
        scope: params.scope.unwrap_or_default(),
        state: params.state,
        nonce: params.nonce,
        code_challenge: params.code_challenge,
        code_challenge_method: params.code_challenge_method,
        prompt: params.prompt,
        max_age,
        max_age_malformed,
        acr_values: params.acr_values,
        resource: params.resource,
        request_uri: params.request_uri,
        has_extra_par_params,
        require_consent: runtime.serve_ui,
    };

    match state
        .oidc
        .authorize(&runtime.oidc, req, session_cookie.as_ref(), &ctx)
        .await
    {
        Ok(AuthorizeOutcome::Redirect(target)) => {
            state
                .metrics
                .record_oidc_authorize(OidcAuthorizeOutcome::CodeIssued);
            redirect_response(&target)
        }
        Ok(AuthorizeOutcome::LoginRequired) => {
            state
                .metrics
                .record_oidc_authorize(OidcAuthorizeOutcome::LoginRequired);
            let login_base = runtime.login_url.as_deref().or(if runtime.serve_ui {
                Some("/login")
            } else {
                None
            });

            if let Some(base) = login_base {
                let sanitized_return = strip_prompt_login_from_uri(&original_uri.to_string());
                let encoded_return: String = form_urlencoded::Serializer::new(String::new())
                    .append_pair("return_to", &sanitized_return)
                    .finish();
                let sep = if base.contains('?') { '&' } else { '?' };
                redirect_response(&format!("{base}{sep}{encoded_return}"))
            } else {
                oauth2_error_response(
                    StatusCode::UNAUTHORIZED,
                    "login_required",
                    "authentication required",
                )
            }
        }
        Ok(AuthorizeOutcome::StepUpRequired {
            required_acr,
            max_age,
        }) => {
            state
                .metrics
                .record_oidc_authorize(OidcAuthorizeOutcome::StepUpRequired);
            let sanitized_return = strip_prompt_login_from_uri(&original_uri.to_string());
            let safe_return = crate::http::session::validate_return_to(&sanitized_return)
                .unwrap_or_else(|_| "/profile".to_owned());
            let mut serializer = form_urlencoded::Serializer::new(String::new());
            serializer.append_pair("return_to", &safe_return);
            if let Some(ref acr) = required_acr {
                serializer.append_pair("required_acr", acr);
            }
            if let Some(secs) = max_age {
                serializer.append_pair("max_age", &secs.to_string());
            }
            let encoded = serializer.finish();
            redirect_response(&format!("/step-up?{encoded}"))
        }
        Ok(AuthorizeOutcome::ConsentRequired { challenge_token }) => {
            state
                .metrics
                .record_oidc_authorize(OidcAuthorizeOutcome::ConsentRequired);
            let encoded: String = form_urlencoded::Serializer::new(String::new())
                .append_pair("challenge", &challenge_token)
                .finish();
            redirect_response(&format!("/consent?{encoded}"))
        }
        Err(err) => {
            state
                .metrics
                .record_oidc_authorize(OidcAuthorizeOutcome::Error);
            map_oidc_error(&err)
        }
    }
}

#[derive(Deserialize)]
pub struct DeviceAuthorizationForm {
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub scope: Option<String>,
}

/// `POST /oauth/device_authorization` (RFC 8628 §3.1-3.2)
pub async fn device_authorization(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    form: Result<Form<DeviceAuthorizationForm>, FormRejection>,
) -> Response {
    let (client_ip, ctx) = extract_request_context(&state, peer_ip, &headers);
    if let Err(resp) = enforce_rate_limit(&state, RateLimitBucket::Auth, client_ip).await {
        return resp;
    }

    let Form(payload) = match form {
        Ok(f) => f,
        Err(_) => {
            return oauth2_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "expected application/x-www-form-urlencoded device authorization request body",
            );
        }
    };

    let client_auth = match extract_client_auth(
        &headers,
        payload.client_id.as_deref(),
        payload.client_secret.as_deref(),
    ) {
        Ok(auth) => auth,
        Err(err) => return map_oidc_error(&err),
    };

    let runtime = state.runtime_config.load();
    match state
        .oidc
        .request_device_authorization(
            &runtime.oidc,
            &client_auth,
            DeviceAuthorizationRequest {
                scope: payload.scope,
            },
            &ctx,
        )
        .await
    {
        Ok(resp) => {
            let mut response = (StatusCode::OK, Json(resp)).into_response();
            response
                .headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
                .headers_mut()
                .insert(PRAGMA, HeaderValue::from_static("no-cache"));
            response
        }
        Err(err) => map_oidc_error(&err),
    }
}

#[derive(Deserialize)]
pub struct TokenForm {
    pub grant_type: Option<String>,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub code_verifier: Option<String>,
    pub refresh_token: Option<String>,
    pub device_code: Option<String>,
    pub scope: Option<String>,
    pub resource: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

/// `POST /oauth/token`
pub async fn token(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    form: Result<Form<TokenForm>, FormRejection>,
) -> Response {
    let (client_ip, ctx) = extract_request_context(&state, peer_ip, &headers);
    if let Err(resp) = enforce_rate_limit(&state, RateLimitBucket::Token, client_ip).await {
        return resp;
    }

    let Form(payload) = match form {
        Ok(f) => f,
        Err(_) => {
            return oauth2_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "expected application/x-www-form-urlencoded token request body",
            );
        }
    };

    let client_auth = match extract_client_auth(
        &headers,
        payload.client_id.as_deref(),
        payload.client_secret.as_deref(),
    ) {
        Ok(auth) => auth,
        Err(err) => return map_oidc_error(&err),
    };

    let runtime = state.runtime_config.load();
    let grant_type = payload.grant_type.as_deref().unwrap_or("");
    let grant_label = match grant_type {
        "authorization_code" => OidcGrantType::AuthorizationCode,
        "refresh_token" => OidcGrantType::RefreshToken,
        "client_credentials" => OidcGrantType::ClientCredentials,
        "urn:ietf:params:oauth:grant-type:device_code" => OidcGrantType::DeviceCode,
        _ => OidcGrantType::Other,
    };

    let result = match grant_type {
        "authorization_code" => {
            let Some(code) = payload.code.filter(|s| !s.is_empty()) else {
                state
                    .metrics
                    .record_oidc_token(grant_label, OidcTokenOutcome::Error);
                return oauth2_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "missing required parameter 'code'",
                );
            };
            let Some(redirect_uri) = payload.redirect_uri.filter(|s| !s.is_empty()) else {
                state
                    .metrics
                    .record_oidc_token(grant_label, OidcTokenOutcome::Error);
                return oauth2_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "missing required parameter 'redirect_uri'",
                );
            };
            let Some(code_verifier) = payload.code_verifier.filter(|s| !s.is_empty()) else {
                state
                    .metrics
                    .record_oidc_token(grant_label, OidcTokenOutcome::Error);
                return oauth2_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "missing required PKCE parameter 'code_verifier'",
                );
            };
            state
                .oidc
                .exchange_authorization_code(
                    &runtime.oidc,
                    AuthorizationCodeGrantRequest {
                        code: SecretString::from(code),
                        redirect_uri,
                        code_verifier: SecretString::from(code_verifier),
                        resource: payload.resource,
                    },
                    &client_auth,
                    &ctx,
                )
                .await
        }
        "refresh_token" => {
            let Some(refresh_token) = payload.refresh_token.filter(|s| !s.is_empty()) else {
                state
                    .metrics
                    .record_oidc_token(grant_label, OidcTokenOutcome::Error);
                return oauth2_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "missing required parameter 'refresh_token'",
                );
            };
            state
                .oidc
                .refresh_access_token(
                    &runtime.oidc,
                    RefreshTokenGrantRequest {
                        refresh_token: SecretString::from(refresh_token),
                        scope: payload.scope,
                        resource: payload.resource,
                    },
                    &client_auth,
                    &ctx,
                )
                .await
        }
        "client_credentials" => {
            state
                .oidc
                .issue_client_credentials(
                    &runtime.oidc,
                    &client_auth,
                    ClientCredentialsGrantRequest {
                        scope: payload.scope,
                        resource: payload.resource,
                    },
                    &ctx,
                )
                .await
        }
        "urn:ietf:params:oauth:grant-type:device_code" => {
            let Some(device_code) = payload.device_code.filter(|s| !s.is_empty()) else {
                state
                    .metrics
                    .record_oidc_token(grant_label, OidcTokenOutcome::Error);
                return oauth2_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "missing required parameter 'device_code'",
                );
            };
            state
                .oidc
                .exchange_device_code(
                    &runtime.oidc,
                    &client_auth,
                    DeviceCodeGrantRequest {
                        device_code: SecretString::from(device_code),
                    },
                    &ctx,
                )
                .await
        }
        _ => Err(OidcError::UnsupportedGrantType(
            "supported grant_types are authorization_code, refresh_token, client_credentials, and urn:ietf:params:oauth:grant-type:device_code"
                .into(),
        )),
    };

    match result {
        Ok(token_resp) => {
            state
                .metrics
                .record_oidc_token(grant_label, OidcTokenOutcome::Ok);
            let mut response = (StatusCode::OK, Json(token_resp)).into_response();
            response
                .headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
                .headers_mut()
                .insert(PRAGMA, HeaderValue::from_static("no-cache"));
            response
        }
        Err(err) => {
            let outcome = match &err {
                OidcError::InvalidClient(_) => OidcTokenOutcome::InvalidClient,
                OidcError::InvalidGrant(msg) if msg.to_ascii_lowercase().contains("reuse") => {
                    OidcTokenOutcome::ReuseDetected
                }
                OidcError::InvalidGrant(_) => OidcTokenOutcome::InvalidGrant,
                _ => OidcTokenOutcome::Error,
            };
            state.metrics.record_oidc_token(grant_label, outcome);
            if matches!(err, OidcError::AccessDenied(_)) {
                // RFC 6749 §5.2 / RFC 8628 §3.5: token endpoint error responses (including
                // `access_denied`) MUST use HTTP 400 Bad Request.
                oauth2_error_response(
                    StatusCode::BAD_REQUEST,
                    err.error_code(),
                    err.error_description(),
                )
            } else {
                map_oidc_error(&err)
            }
        }
    }
}

/// `GET` / `POST /oauth/userinfo`
pub async fn userinfo(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
) -> Response {
    let (client_ip, _) = extract_request_context(&state, peer_ip, &headers);
    if let Err(resp) = enforce_rate_limit(&state, RateLimitBucket::Auth, client_ip).await {
        return resp;
    }

    let bearer = match extract_bearer_token(&headers) {
        Ok(tok) => tok,
        Err(err) => return map_oidc_error(&err),
    };

    let runtime = state.runtime_config.load();
    match state.oidc.userinfo(&runtime.oidc, &bearer).await {
        Ok(info) => {
            let mut response = (StatusCode::OK, Json(info)).into_response();
            response
                .headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
                .headers_mut()
                .insert(PRAGMA, HeaderValue::from_static("no-cache"));
            response
        }
        Err(err) => map_oidc_error(&err),
    }
}

#[derive(Deserialize)]
pub struct RevokeForm {
    pub token: Option<String>,
    pub token_type_hint: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

/// `POST /oauth/revoke` (RFC 7009)
pub async fn revoke(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    form: Result<Form<RevokeForm>, FormRejection>,
) -> Response {
    let (client_ip, ctx) = extract_request_context(&state, peer_ip, &headers);
    if let Err(resp) = enforce_rate_limit(&state, RateLimitBucket::Token, client_ip).await {
        return resp;
    }

    let Form(payload) = match form {
        Ok(f) => f,
        Err(_) => {
            return oauth2_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "expected application/x-www-form-urlencoded revoke request body",
            );
        }
    };

    let client_auth = match extract_client_auth(
        &headers,
        payload.client_id.as_deref(),
        payload.client_secret.as_deref(),
    ) {
        Ok(auth) => auth,
        Err(err) => return map_oidc_error(&err),
    };

    let Some(token) = payload.token.filter(|s| !s.is_empty()) else {
        return oauth2_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "missing required parameter 'token'",
        );
    };

    match state
        .oidc
        .revoke_token(
            RevokeRequest {
                token: SecretString::from(token),
                token_type_hint: payload.token_type_hint,
            },
            &client_auth,
            &ctx,
        )
        .await
    {
        Ok(()) => {
            let mut response = StatusCode::OK.into_response();
            response
                .headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
                .headers_mut()
                .insert(PRAGMA, HeaderValue::from_static("no-cache"));
            response
        }
        Err(err) => map_oidc_error(&err),
    }
}

#[derive(Deserialize)]
pub struct IntrospectForm {
    pub token: Option<String>,
    pub token_type_hint: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

/// `POST /oauth/introspect` (RFC 7662)
///
/// Accepts either `Authorization: Bearer <INTERNAL_API_KEY>` (fail-closed when unset)
/// or an authenticated confidential OAuth client (`client_secret_basic` / `client_secret_post`).
pub async fn introspect(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    form: Result<Form<IntrospectForm>, FormRejection>,
) -> Response {
    let (client_ip, ctx) = extract_request_context(&state, peer_ip, &headers);
    if let Err(resp) = enforce_rate_limit(&state, RateLimitBucket::Token, client_ip).await {
        return resp;
    }

    let Form(payload) = match form {
        Ok(f) => f,
        Err(_) => {
            return oauth2_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "expected application/x-www-form-urlencoded introspect request body",
            );
        }
    };

    let mut auth_headers = headers.get_all(AUTHORIZATION).iter();
    let is_bearer = match auth_headers.next() {
        Some(first) => {
            if auth_headers.next().is_some() {
                return map_oidc_error(&OidcError::InvalidRequest(
                    "multiple Authorization headers provided".into(),
                ));
            }
            match first.to_str() {
                Ok(raw) => raw.len() >= 7 && raw[..7].eq_ignore_ascii_case("bearer "),
                Err(_) => {
                    return map_oidc_error(&OidcError::InvalidClient(
                        "Authorization header is not valid UTF-8".into(),
                    ));
                }
            }
        }
        None => false,
    };

    let client_auth_opt = if is_bearer {
        if payload.client_id.is_some() || payload.client_secret.is_some() {
            return map_oidc_error(&OidcError::InvalidRequest(
                "multiple client authentication methods provided".into(),
            ));
        }
        if crate::routes::internal::verify_internal_api_key(&state, &headers).is_err() {
            return map_oidc_error(&OidcError::InvalidClient(
                "client authentication failed".into(),
            ));
        }
        None
    } else {
        match extract_client_auth(
            &headers,
            payload.client_id.as_deref(),
            payload.client_secret.as_deref(),
        ) {
            Ok(auth) => Some(auth),
            Err(err) => return map_oidc_error(&err),
        }
    };

    let Some(token) = payload.token.filter(|s| !s.is_empty()) else {
        return oauth2_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "missing required parameter 'token'",
        );
    };

    let caller = match client_auth_opt.as_ref() {
        Some(auth) => IntrospectCaller::Client(auth),
        None => IntrospectCaller::InternalService,
    };

    let runtime = state.runtime_config.load();
    let pat_enabled = if token
        .trim()
        .starts_with(idwick_core::domain::PAT_TOKEN_PREFIX)
    {
        match crate::http::registration::resolve_effective_registration_policy(&state).await {
            Ok(policy) => policy.pat_enabled,
            Err(_) => runtime.pat.enabled,
        }
    } else {
        true
    };
    match state
        .oidc
        .introspect_token_with_context(
            &runtime.oidc,
            caller,
            IntrospectRequest {
                token: SecretString::from(token),
                token_type_hint: payload.token_type_hint,
            },
            &ctx,
            pat_enabled,
        )
        .await
    {
        Ok(resp) => {
            let mut response = (StatusCode::OK, Json(resp)).into_response();
            response
                .headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
                .headers_mut()
                .insert(PRAGMA, HeaderValue::from_static("no-cache"));
            response
        }
        Err(err) => map_oidc_error(&err),
    }
}

#[derive(Deserialize)]
pub struct LogoutParams {
    pub id_token_hint: Option<String>,
    pub client_id: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
    pub state: Option<String>,
}

/// `GET /oauth/logout` (OIDC RP-Initiated Logout 1.0 §2)
pub async fn logout_get(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    query: Result<Query<LogoutParams>, QueryRejection>,
) -> Response {
    let Query(params) = match query {
        Ok(q) => q,
        Err(_) => {
            return oauth2_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "malformed logout query parameters",
            );
        }
    };
    handle_logout(state, peer_ip, headers, params).await
}

/// `POST /oauth/logout` (OIDC RP-Initiated Logout 1.0 §2, `application/x-www-form-urlencoded`)
pub async fn logout_post(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    form: Result<Form<LogoutParams>, FormRejection>,
) -> Response {
    let Form(params) = match form {
        Ok(f) => f,
        Err(_) => {
            return oauth2_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "expected application/x-www-form-urlencoded logout request body",
            );
        }
    };
    handle_logout(state, peer_ip, headers, params).await
}

async fn handle_logout(
    state: AppState,
    peer_ip: Option<IpAddr>,
    headers: HeaderMap,
    params: LogoutParams,
) -> Response {
    let (client_ip, ctx) = extract_request_context(&state, peer_ip, &headers);
    if let Err(resp) = enforce_rate_limit(&state, RateLimitBucket::Auth, client_ip).await {
        return resp;
    }

    let runtime = state.runtime_config.load();
    let session_cookie = extract_cookie(&headers, &runtime.session_cookie_name);

    match state
        .oidc
        .logout(
            &runtime.oidc,
            LogoutRequest {
                id_token_hint: params.id_token_hint.map(SecretString::from),
                client_id: params.client_id,
                post_logout_redirect_uri: params.post_logout_redirect_uri,
                state: params.state,
            },
            session_cookie.as_ref(),
            &ctx,
        )
        .await
    {
        Ok(outcome) => {
            if let Some(session_id) = outcome.revoked_session_id {
                state
                    .publish_session_invalidation(
                        idwick_core::events::SessionInvalidationEvent::SessionRevoked {
                            session_id,
                            reason: idwick_core::events::SessionInvalidationReason::Revoked,
                        },
                    )
                    .await;
            }
            if outcome.enqueued_outbox_events > 0 {
                state.notify_outbox();
            }

            let mut response = if let Some(ref target) = outcome.redirect_url {
                redirect_response(target)
            } else {
                let mut resp = (
                    StatusCode::OK,
                    Json(serde_json::json!({ "logged_out": true })),
                )
                    .into_response();
                resp.headers_mut()
                    .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                resp.headers_mut()
                    .insert(PRAGMA, HeaderValue::from_static("no-cache"));
                resp
            };

            if outcome.clear_session_cookie {
                if let Ok(val) =
                    clear_session_cookie(&runtime.session_cookie_name, &runtime.oidc.issuer)
                {
                    response.headers_mut().append(SET_COOKIE, val);
                }
                if let Ok(val) = clear_csrf_cookie(&runtime.csrf_cookie_name, &runtime.oidc.issuer)
                {
                    response.headers_mut().append(SET_COOKIE, val);
                }
                if let Ok(val) = clear_session_cookie(
                    crate::http::session::IMPERSONATOR_SESSION_COOKIE_NAME,
                    &runtime.oidc.issuer,
                ) {
                    response.headers_mut().append(SET_COOKIE, val);
                }
            }
            response
        }
        Err(err) => map_oidc_error(&err),
    }
}

fn strip_prompt_login_from_uri(uri: &str) -> String {
    let Some((path, query)) = uri.split_once('?') else {
        return uri.to_owned();
    };
    let has_prompt_login = form_urlencoded::parse(query.as_bytes()).any(|(key, value)| {
        key == "prompt" && value.split_whitespace().any(|token| token == "login")
    });
    if !has_prompt_login {
        return uri.to_owned();
    }
    let mut serializer = form_urlencoded::Serializer::new(String::new());
    let mut has_params = false;
    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        if key == "prompt" {
            let remaining: Vec<&str> = value
                .split_whitespace()
                .filter(|token| *token != "login")
                .collect();
            if !remaining.is_empty() {
                serializer.append_pair(&key, &remaining.join(" "));
                has_params = true;
            }
        } else {
            serializer.append_pair(&key, &value);
            has_params = true;
        }
    }
    let rebuilt_query = serializer.finish();
    if has_params {
        format!("{path}?{rebuilt_query}")
    } else {
        path.to_owned()
    }
}

fn redirect_response(location: &str) -> Response {
    let Ok(header_val) = HeaderValue::from_str(location) else {
        return oauth2_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "invalid redirect location",
        );
    };
    let mut response = StatusCode::FOUND.into_response();
    response.headers_mut().insert(LOCATION, header_val);
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    response
}
