use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use axum::Json;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::header::{ACCEPT, CACHE_CONTROL, LOCATION, PRAGMA, SET_COOKIE, USER_AGENT};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use idwick_core::CoreError;
use idwick_core::domain::{AuditLogEntry, Session, User, UserIdentity, UserRole};
use idwick_core::events::DomainEvent;
use idwick_core::ids::{AuditLogId, IdentityId, SessionId, UserId};
use idwick_core::ports::{ExternalIdentity, ProviderAuthCompleteRequest, ProviderAuthStartRequest};
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::{
    compute_pkce_s256_challenge, constant_time_eq, generate_opaque_token, sha256_hex,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::IntoParams;

use crate::http::client_ip::extract_client_ip;
use crate::http::problem::ApiProblem;
use crate::http::session::{
    AUTH_TX_COOKIE_NAME, AuthenticatedSession, build_auth_tx_cookie, build_csrf_cookie,
    build_session_cookie, clear_auth_tx_cookie, clear_csrf_cookie, clear_session_cookie,
    extract_cookie, validate_return_to, verify_csrf,
};
use crate::routes::oidc::OptionalPeerIp;
use crate::routes::v1::dto::{
    AuthCallbackResponse, LogoutResponse, ProfileResponse, ProviderInfoDto, ProvidersListResponse,
};
use crate::state::AppState;

const AUTH_TX_CACHE_PREFIX: &str = "auth:tx:";
const AUTH_TX_TTL_SECS: u64 = 600;

fn serialize_secret<S: serde::Serializer>(
    secret: &SecretString,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(secret.expose_secret())
}

#[derive(Serialize, Deserialize)]
struct AuthTransactionState {
    provider: String,
    #[serde(serialize_with = "serialize_secret")]
    nonce: SecretString,
    #[serde(serialize_with = "serialize_secret")]
    code_verifier: SecretString,
    tx_binding_hash: String,
    return_to: Option<String>,
}

impl fmt::Debug for AuthTransactionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthTransactionState")
            .field("provider", &self.provider)
            .field("nonce", &"[REDACTED]")
            .field("code_verifier", &"[REDACTED]")
            .field("tx_binding_hash", &"[REDACTED]")
            .field("return_to", &self.return_to)
            .finish()
    }
}

/// Query parameters for `GET /api/v1/auth/{provider}/login`.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct LoginStartQuery {
    /// Optional relative path (e.g. `/oauth/authorize?...`) to redirect to after login completes.
    pub return_to: Option<String>,
}

/// Query parameters for `GET /api/v1/auth/{provider}/callback`.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct LoginCallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

fn extract_ip_and_ua(
    state: &AppState,
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
) -> (IpAddr, Option<String>) {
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
    (client_ip, user_agent)
}

fn wants_json(headers: &HeaderMap) -> bool {
    headers
        .get(ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|accept| accept.contains("application/json"))
}

fn redirect_with_no_store(location: &str) -> Result<Response, ApiProblem> {
    let loc_val = HeaderValue::from_str(location)
        .map_err(|_| ApiProblem::internal("invalid redirect location"))?;
    let mut response = StatusCode::FOUND.into_response();
    response.headers_mut().insert(LOCATION, loc_val);
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    Ok(response)
}

/// Lists all enabled identity providers configured on this idwick instance.
#[utoipa::path(
    get,
    path = "/api/v1/auth/providers",
    tag = "Auth",
    responses(
        (status = 200, description = "Enabled identity providers", body = ProvidersListResponse),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn list_providers(State(state): State<AppState>) -> Json<ProvidersListResponse> {
    let providers = state
        .providers
        .list()
        .into_iter()
        .map(|p| ProviderInfoDto::from_provider(p.id(), p.display_name(), p.kind()))
        .collect();
    Json(ProvidersListResponse { providers })
}

/// Initiates an interactive OAuth2/OIDC login flow with the selected provider.
#[utoipa::path(
    get,
    path = "/api/v1/auth/{provider}/login",
    tag = "Auth",
    params(
        ("provider" = String, Path, description = "Provider identifier (e.g. 'google')"),
        LoginStartQuery,
    ),
    responses(
        (status = 302, description = "Redirect to upstream identity provider authorization endpoint"),
        (status = 400, description = "Invalid request or return_to parameter", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Provider not enabled or not found", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn login_start(
    State(state): State<AppState>,
    Path(provider_id): Path<String>,
    query: Result<Query<LoginStartQuery>, QueryRejection>,
) -> Result<Response, ApiProblem> {
    let Query(query) = query.map_err(|_| {
        ApiProblem::bad_request("invalid_query", "malformed login query parameters")
    })?;

    let provider = state.providers.get(&provider_id).ok_or_else(|| {
        ApiProblem::not_found(
            "provider_not_found",
            format!("identity provider '{provider_id}' is not enabled"),
        )
    })?;

    let return_to = match query.return_to.as_deref() {
        Some(raw) => Some(validate_return_to(raw)?),
        None => None,
    };

    let state_token = generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
    let nonce_token = generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
    let code_verifier =
        generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
    let tx_binding = generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;

    let code_challenge = compute_pkce_s256_challenge(code_verifier.expose_secret());
    let tx_binding_hash = sha256_hex(tx_binding.expose_secret());

    let runtime = state.runtime_config.load();
    let callback_uri = runtime
        .oidc
        .endpoint(&format!("/api/v1/auth/{}/callback", provider.id()));

    let start_res = provider
        .start_auth(&ProviderAuthStartRequest {
            redirect_uri: callback_uri,
            state: state_token.expose_secret().to_owned(),
            nonce: nonce_token.expose_secret().to_owned(),
            code_challenge,
        })
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let tx_state = AuthTransactionState {
        provider: provider.id().to_owned(),
        nonce: nonce_token,
        code_verifier,
        tx_binding_hash,
        return_to,
    };
    let serialized = serde_json::to_string(&tx_state)
        .map_err(|_| ApiProblem::internal("failed to serialize auth transaction state"))?;

    let cache_key = format!("{AUTH_TX_CACHE_PREFIX}{}", state_token.expose_secret());
    state
        .cache
        .set_ex(
            &cache_key,
            &serialized,
            Duration::from_secs(AUTH_TX_TTL_SECS),
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let mut response = redirect_with_no_store(&start_res.authorization_url)?;
    let tx_cookie = build_auth_tx_cookie(
        &tx_binding,
        i64::try_from(AUTH_TX_TTL_SECS).unwrap_or(600),
        &runtime.oidc.issuer,
    )?;
    response.headers_mut().append(SET_COOKIE, tx_cookie);

    Ok(response)
}

/// Completes an interactive OAuth2/OIDC provider callback, resolves or JIT-creates the user
/// strictly by `(provider, provider_user_id)`, and issues an SSO session cookie.
#[utoipa::path(
    get,
    path = "/api/v1/auth/{provider}/callback",
    tag = "Auth",
    params(
        ("provider" = String, Path, description = "Provider identifier (e.g. 'google')"),
        LoginCallbackQuery,
    ),
    responses(
        (status = 302, description = "Session established; redirects to return_to or '/'"),
        (status = 200, description = "Session established (JSON response when Accept: application/json and no return_to)", body = AuthCallbackResponse),
        (status = 400, description = "Missing or malformed callback parameters", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Invalid state, nonce, Login-CSRF cookie, or upstream ID token", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Provider policy denied login (e.g. hosted_domain mismatch)", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Provider not enabled or not found", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "Concurrent identity provisioning conflict", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn login_callback(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    Path(provider_id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<LoginCallbackQuery>, QueryRejection>,
) -> Result<Response, ApiProblem> {
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    let Query(query) = query.map_err(|_| {
        ApiProblem::bad_request("invalid_callback", "malformed callback query parameters")
    })?;

    let provider = state.providers.get(&provider_id).ok_or_else(|| {
        ApiProblem::not_found(
            "provider_not_found",
            format!("identity provider '{provider_id}' is not enabled"),
        )
    })?;

    if let Some(upstream_err) = query.error.as_deref() {
        tracing::info!(provider = %provider.id(), upstream_error = %upstream_err, "upstream provider returned error");
        return Err(ApiProblem::unauthorized(
            "upstream_auth_denied",
            "upstream identity provider denied or cancelled authentication",
        ));
    }

    let raw_state = query
        .state
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiProblem::bad_request("invalid_callback", "missing required 'state' parameter")
        })?;
    let raw_code = query
        .code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiProblem::bad_request("invalid_callback", "missing required 'code' parameter")
        })?;

    // Atomically consume the auth transaction via GETDEL (single-use; prevents state replay).
    let cache_key = format!("{AUTH_TX_CACHE_PREFIX}{raw_state}");
    let raw_tx = state
        .cache
        .get_del(&cache_key)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
        .ok_or_else(|| {
            ApiProblem::unauthorized(
                "invalid_auth_state",
                "authentication state is invalid, expired, or already used",
            )
        })?;

    let tx_state: AuthTransactionState = serde_json::from_str(&raw_tx)
        .map_err(|_| ApiProblem::internal("corrupted auth transaction state"))?;

    if tx_state.provider != provider.id() {
        return Err(ApiProblem::unauthorized(
            "invalid_auth_state",
            "authentication state does not match provider",
        ));
    }

    // Verify Login-CSRF browser binding cookie in constant time.
    let binding_cookie = extract_cookie(&headers, AUTH_TX_COOKIE_NAME).ok_or_else(|| {
        ApiProblem::unauthorized(
            "login_csrf_invalid",
            "missing authentication transaction cookie",
        )
    })?;
    let actual_binding_hash = sha256_hex(binding_cookie.expose_secret());
    if !constant_time_eq(
        actual_binding_hash.as_bytes(),
        tx_state.tx_binding_hash.as_bytes(),
    ) {
        return Err(ApiProblem::unauthorized(
            "login_csrf_invalid",
            "authentication transaction cookie mismatch",
        ));
    }

    let runtime = state.runtime_config.load();
    let callback_uri = runtime
        .oidc
        .endpoint(&format!("/api/v1/auth/{}/callback", provider.id()));

    let external_identity = provider
        .complete_auth(&ProviderAuthCompleteRequest {
            code: SecretString::from(raw_code.to_owned()),
            redirect_uri: callback_uri,
            code_verifier: tx_state.code_verifier,
            expected_nonce: tx_state.nonce.expose_secret().to_owned(),
        })
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let (user, identities, session, raw_session_token, created) = resolve_or_create_user_session(
        &state,
        &external_identity,
        runtime.session_ttl,
        Some(client_ip.to_string()),
        user_agent,
    )
    .await?;

    let csrf_token = generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
    let max_age = runtime.session_ttl.whole_seconds().max(1);

    let session_cookie = build_session_cookie(
        &runtime.session_cookie_name,
        &raw_session_token,
        max_age,
        &runtime.oidc.issuer,
    )?;
    let csrf_cookie = build_csrf_cookie(
        &runtime.csrf_cookie_name,
        &csrf_token,
        max_age,
        &runtime.oidc.issuer,
    )?;
    let cleared_tx_cookie = clear_auth_tx_cookie(&runtime.oidc.issuer)?;

    let mut response = if let Some(target) = tx_state.return_to.as_deref() {
        redirect_with_no_store(target)?
    } else if wants_json(&headers) {
        let mut resp = (
            StatusCode::OK,
            Json(AuthCallbackResponse {
                user: ProfileResponse::from_domain(&user, &identities),
                session_id: session.id.as_uuid(),
                created,
            }),
        )
            .into_response();
        resp.headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        resp.headers_mut()
            .insert(PRAGMA, HeaderValue::from_static("no-cache"));
        resp
    } else {
        redirect_with_no_store("/")?
    };

    response.headers_mut().append(SET_COOKIE, session_cookie);
    response.headers_mut().append(SET_COOKIE, csrf_cookie);
    response.headers_mut().append(SET_COOKIE, cleared_tx_cookie);

    Ok(response)
}

pub(crate) async fn resolve_or_create_user_session(
    state: &AppState,
    ext: &ExternalIdentity,
    session_ttl: time::Duration,
    ip_address: Option<String>,
    user_agent: Option<String>,
) -> Result<(User, Vec<UserIdentity>, Session, SecretString, bool), ApiProblem> {
    let raw_session_token =
        generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
    let session_hash = SecretString::from(sha256_hex(raw_session_token.expose_secret()));

    // Allow a single retry on concurrent JIT creation conflict for the same (provider, provider_user_id).
    for attempt in 0..2 {
        let now = state.clock.now();
        let mut tx = state
            .storage
            .begin()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        let existing = tx
            .find_identity_by_provider(&ext.provider, &ext.provider_user_id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        let (user, created) = if let Some(identity) = existing {
            let user = tx
                .find_user_by_id(identity.user_id)
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?
                .ok_or_else(|| ApiProblem::internal("linked identity references missing user"))?;
            (user, false)
        } else {
            let new_user = User {
                id: UserId::new_at(now),
                username: None,
                display_name: ext.display_name.clone(),
                avatar_url: ext.avatar_url.clone(),
                email: ext.email.clone(),
                email_verified_at: ext.email_verified.then_some(now),
                role: UserRole::User,
                locale: ext.locale.clone(),
                zoneinfo: None,
                preferences: json!({}),
                created_at: now,
                updated_at: now,
            };
            let created_user = tx
                .create_user(&new_user)
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;

            let new_identity = UserIdentity {
                id: IdentityId::new_at(now),
                user_id: created_user.id,
                provider: ext.provider.clone(),
                provider_user_id: ext.provider_user_id.clone(),
                metadata: ext.metadata.clone(),
                linked_at: now,
            };

            match tx.create_identity(&new_identity).await {
                Ok(_) => {
                    tx.insert_audit_log(&AuditLogEntry {
                        id: AuditLogId::new_at(now),
                        user_id: Some(created_user.id),
                        event_type: "user.created".to_owned(),
                        ip_address: ip_address.clone(),
                        user_agent: user_agent.clone(),
                        metadata: json!({ "provider": ext.provider }),
                        created_at: now,
                    })
                    .await
                    .map_err(|err| ApiProblem::from_core_error(&err))?;
                    (created_user, true)
                }
                Err(CoreError::Conflict(_)) if attempt == 0 => {
                    let _ = tx.rollback().await;
                    continue;
                }
                Err(err) => {
                    let _ = tx.rollback().await;
                    return Err(ApiProblem::from_core_error(&err));
                }
            }
        };

        let session = Session {
            id: SessionId::new_at(now),
            user_id: user.id,
            session_hash: session_hash.clone(),
            user_agent: user_agent.clone(),
            ip_address: ip_address.clone(),
            expires_at: now + session_ttl,
            revoked_at: None,
            created_at: now,
        };
        let created_session = tx
            .create_session(&session)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        tx.insert_audit_log(&AuditLogEntry {
            id: AuditLogId::new_at(now),
            user_id: Some(user.id),
            event_type: "auth.login.succeeded".to_owned(),
            ip_address: ip_address.clone(),
            user_agent: user_agent.clone(),
            metadata: json!({
                "provider": ext.provider,
                "session_id": created_session.id.as_uuid(),
                "jit_created": created,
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

        if created {
            let _ = state
                .events
                .publish(DomainEvent::UserCreated {
                    user_id: user.id,
                    occurred_at: now,
                })
                .await;
        }
        let _ = state
            .events
            .publish(DomainEvent::LoginSucceeded {
                user_id: user.id,
                session_id: created_session.id,
                provider: ext.provider.clone(),
                occurred_at: now,
            })
            .await;

        return Ok((
            user,
            identities,
            created_session,
            raw_session_token,
            created,
        ));
    }

    Err(ApiProblem::conflict(
        "identity_conflict",
        "concurrent identity provisioning conflict",
    ))
}

/// Revokes the active SSO session and clears session and CSRF cookies.
#[utoipa::path(
    post,
    path = "/api/v1/auth/logout",
    tag = "Auth",
    security(("cookie_auth" = [], "csrf_token" = [])),
    responses(
        (status = 200, description = "Session revoked and cookies cleared", body = LogoutResponse),
        (status = 401, description = "Not authenticated", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "CSRF verification failed", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn logout(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    auth: AuthenticatedSession,
    headers: HeaderMap,
) -> Result<Response, ApiProblem> {
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);
    verify_csrf(&state, &headers)?;

    let now = state.clock.now();
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let revoked = tx
        .revoke_session(auth.session.id, now)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if revoked {
        tx.insert_audit_log(&AuditLogEntry {
            id: AuditLogId::new_at(now),
            user_id: Some(auth.user.id),
            event_type: "session.revoked".to_owned(),
            ip_address: Some(client_ip.to_string()),
            user_agent,
            metadata: json!({
                "session_id": auth.session.id.as_uuid(),
                "reason": "logout",
            }),
            created_at: now,
        })
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
    }

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    if revoked {
        let _ = state
            .events
            .publish(DomainEvent::SessionRevoked {
                session_id: auth.session.id,
                user_id: auth.user.id,
                occurred_at: now,
            })
            .await;
    }

    let runtime = state.runtime_config.load();
    let clear_sess = clear_session_cookie(&runtime.session_cookie_name, &runtime.oidc.issuer)?;
    let clear_csrf = clear_csrf_cookie(&runtime.csrf_cookie_name, &runtime.oidc.issuer)?;

    let mut response = (StatusCode::OK, Json(LogoutResponse { logged_out: true })).into_response();
    response.headers_mut().append(SET_COOKIE, clear_sess);
    response.headers_mut().append(SET_COOKIE, clear_csrf);
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    Ok(response)
}
