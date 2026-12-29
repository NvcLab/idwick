use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use axum::Json;
use axum::extract::rejection::{FormRejection, QueryRejection};
use axum::extract::{Form, Path, Query, State};
use axum::http::header::{ACCEPT, CACHE_CONTROL, LOCATION, PRAGMA, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use idwick_core::CoreError;
use idwick_core::domain::{
    AuditLogEntry, Session, User, UserAccountStatus, UserIdentity, UserRole,
};
use idwick_core::events::DomainEvent;
use idwick_core::ids::{AuditLogId, IdentityId, SessionId, UserId};
use idwick_core::ports::{ExternalIdentity, ProviderAuthCompleteRequest, ProviderAuthStartRequest};
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::{
    compute_pkce_s256_challenge, constant_time_eq, generate_opaque_token, sha256_hex,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::{IntoParams, ToSchema};

use crate::http::extract_ip_and_ua;
use crate::http::problem::{ApiProblem, ensure_user_can_login_or_reset};
use crate::http::registration::{
    InviteCodeInput, ensure_existing_user_allowed_in_tx, finalize_new_user_registration,
    hash_optional_invite_code, is_registration_redirect_error, prepare_new_user_registration,
};
use crate::http::session::{
    AUTH_TX_COOKIE_NAME, AllowPendingDeletionSession, build_auth_tx_cookie_with_mode,
    build_csrf_cookie, build_session_cookie, clear_auth_tx_cookie_with_mode, clear_csrf_cookie,
    clear_session_cookie, extract_cookie, resolve_authenticated_session,
    resolve_session_allowing_pending_deletion, validate_return_to, verify_csrf,
};
use crate::outbox::{enqueue_audit_export_if_enabled, enqueue_webhook_event};
use crate::routes::oidc::OptionalPeerIp;
use crate::routes::v1::cached_public_json_response;
use crate::routes::v1::dto::{
    AuthCallbackResponse, LogoutResponse, ProfileResponse, ProviderInfoDto, ProvidersListResponse,
};
use crate::routes::v1::mfa::{MfaTriggerContext, PendingMfaChallenge, maybe_start_mfa_challenge};
use crate::state::AppState;

const AUTH_TX_CACHE_PREFIX: &str = "auth:tx:";
const AUTH_TX_TTL_SECS: u64 = 600;

fn serialize_secret<S: serde::Serializer>(
    secret: &SecretString,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(secret.expose_secret())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum AuthTransactionMode {
    #[default]
    Login,
    Link {
        user_id: UserId,
        session_id: SessionId,
    },
    StepUp {
        user_id: UserId,
        session_id: SessionId,
    },
}

#[derive(Serialize, Deserialize)]
struct AuthTransactionState {
    provider: String,
    #[serde(default)]
    mode: AuthTransactionMode,
    #[serde(serialize_with = "serialize_secret")]
    nonce: SecretString,
    #[serde(serialize_with = "serialize_secret")]
    code_verifier: SecretString,
    tx_binding_hash: String,
    return_to: Option<String>,
    #[serde(default)]
    invite_code_hash: Option<String>,
}

impl fmt::Debug for AuthTransactionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthTransactionState")
            .field("provider", &self.provider)
            .field("mode", &self.mode)
            .field("nonce", &"[REDACTED]")
            .field("code_verifier", &"[REDACTED]")
            .field("tx_binding_hash", &"[REDACTED]")
            .field("return_to", &self.return_to)
            .field(
                "invite_code_hash",
                &self.invite_code_hash.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Query parameters for `GET /api/v1/auth/{provider}/login`.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct LoginStartQuery {
    /// Optional relative path (e.g. `/oauth/authorize?...`) to redirect to after login completes.
    pub return_to: Option<String>,
    /// Optional registration invite code (hashed immediately and stored only in server-side cache).
    #[serde(default)]
    pub invite_code: Option<String>,
}

/// Query or `application/x-www-form-urlencoded` body parameters for `/api/v1/auth/{provider}/callback`.
#[derive(Debug, Deserialize, IntoParams, ToSchema)]
#[into_params(parameter_in = Query)]
pub struct LoginCallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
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
        (status = 304, description = "Not Modified (ETag matched)"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn list_providers(State(state): State<AppState>, request_headers: HeaderMap) -> Response {
    let providers = state
        .providers
        .list()
        .into_iter()
        .map(|p| ProviderInfoDto::from_provider(p.id(), p.display_name(), p.kind()))
        .collect();
    let passkeys_enabled = state.runtime_config.load().webauthn.enabled;
    let payload = ProvidersListResponse {
        providers,
        passkeys_enabled,
    };
    cached_public_json_response(&request_headers, &payload)
}

pub(crate) async fn start_provider_auth_tx(
    state: &AppState,
    provider_id: &str,
    mode: AuthTransactionMode,
    return_to: Option<String>,
    invite_code_hash: Option<String>,
) -> Result<(String, HeaderValue), ApiProblem> {
    let provider = state.providers.get(provider_id).ok_or_else(|| {
        ApiProblem::not_found(
            "provider_not_found",
            format!("identity provider '{provider_id}' is not enabled"),
        )
    })?;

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

    let prompt = match mode {
        AuthTransactionMode::StepUp { .. } => Some("login".to_owned()),
        AuthTransactionMode::Login | AuthTransactionMode::Link { .. } => None,
    };

    let start_res = provider
        .start_auth(&ProviderAuthStartRequest {
            redirect_uri: callback_uri,
            state: state_token.expose_secret().to_owned(),
            nonce: nonce_token.expose_secret().to_owned(),
            code_challenge,
            prompt,
        })
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let tx_state = AuthTransactionState {
        provider: provider.id().to_owned(),
        mode,
        nonce: nonce_token,
        code_verifier,
        tx_binding_hash,
        return_to,
        invite_code_hash,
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

    let tx_cookie = build_auth_tx_cookie_with_mode(
        &tx_binding,
        i64::try_from(AUTH_TX_TTL_SECS).unwrap_or(600),
        &runtime.oidc.issuer,
        provider.uses_form_post(),
    )?;

    Ok((start_res.authorization_url, tx_cookie))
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

    let return_to = match query.return_to.as_deref() {
        Some(raw) => Some(validate_return_to(raw)?),
        None => None,
    };
    let invite_code_hash = hash_optional_invite_code(query.invite_code.as_deref())?;

    let (authorization_url, tx_cookie) = start_provider_auth_tx(
        &state,
        &provider_id,
        AuthTransactionMode::Login,
        return_to,
        invite_code_hash,
    )
    .await?;

    let mut response = redirect_with_no_store(&authorization_url)?;
    response.headers_mut().append(SET_COOKIE, tx_cookie);

    Ok(response)
}

fn append_relative_query_param(base: &str, key: &str, val: &str) -> String {
    let sep = if base.contains('?') { '&' } else { '?' };
    let mut encoded = url::form_urlencoded::Serializer::new(String::new());
    encoded.append_pair(key, val);
    format!("{base}{sep}{}", encoded.finish())
}

/// Completes an interactive OAuth2/OIDC provider callback (`GET` query), resolving or JIT-creating
/// the user strictly by `(provider, provider_user_id)`, or linking an identity when initiated
/// from `POST /api/v1/profile/identities/{provider}/link`.
#[utoipa::path(
    get,
    path = "/api/v1/auth/{provider}/callback",
    tag = "Auth",
    params(
        ("provider" = String, Path, description = "Provider identifier (e.g. 'google')"),
        LoginCallbackQuery,
    ),
    responses(
        (status = 302, description = "Session established or identity linked; redirects to return_to, '/profile', or '/'"),
        (status = 200, description = "Session established or identity linked (JSON response when Accept: application/json)", body = AuthCallbackResponse),
        (status = 400, description = "Missing or malformed callback parameters", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Invalid state, nonce, Login/Link-CSRF cookie, session mismatch, or upstream ID token", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Provider policy denied login (e.g. hosted_domain mismatch)", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Provider not enabled or not found", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "Identity already linked to another user or concurrent conflict", body = ApiProblem, content_type = "application/problem+json"),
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
    let Query(params) = query.map_err(|_| {
        ApiProblem::bad_request("invalid_callback", "malformed callback query parameters")
    })?;
    complete_provider_callback(state, peer_ip, provider_id, headers, params, false).await
}

/// Completes a `response_mode=form_post` OAuth2/OIDC provider callback (`POST` form body, used by Sign in with Apple).
#[utoipa::path(
    post,
    path = "/api/v1/auth/{provider}/callback",
    tag = "Auth",
    params(
        ("provider" = String, Path, description = "Provider identifier (e.g. 'apple')"),
    ),
    request_body(content = LoginCallbackQuery, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 302, description = "Session established or identity linked; redirects to return_to, '/profile', or '/'"),
        (status = 200, description = "Session established or identity linked (JSON response when Accept: application/json)", body = AuthCallbackResponse),
        (status = 400, description = "Missing or malformed callback form parameters", body = ApiProblem, content_type = "application/problem+json"),
        (status = 401, description = "Invalid state, nonce, Login/Link-CSRF cookie, session mismatch, or upstream ID token", body = ApiProblem, content_type = "application/problem+json"),
        (status = 404, description = "Provider not enabled or not found", body = ApiProblem, content_type = "application/problem+json"),
        (status = 409, description = "Identity already linked to another user or concurrent conflict", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn login_callback_form_post(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    Path(provider_id): Path<String>,
    headers: HeaderMap,
    form: Result<Form<LoginCallbackQuery>, FormRejection>,
) -> Result<Response, ApiProblem> {
    let Form(params) = form.map_err(|_| {
        ApiProblem::bad_request("invalid_callback", "malformed callback form parameters")
    })?;
    complete_provider_callback(state, peer_ip, provider_id, headers, params, true).await
}

async fn complete_provider_callback(
    state: AppState,
    peer_ip: Option<IpAddr>,
    provider_id: String,
    headers: HeaderMap,
    query: LoginCallbackQuery,
    is_form_post: bool,
) -> Result<Response, ApiProblem> {
    let (client_ip, user_agent) = extract_ip_and_ua(&state, peer_ip, &headers);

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

    // Verify Login/Link-CSRF browser binding cookie in constant time.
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
    let cleared_tx_cookie =
        clear_auth_tx_cookie_with_mode(&runtime.oidc.issuer, provider.uses_form_post())?;

    // When initiated from POST /api/v1/profile/identities/{provider}/link, validate the bound
    // user + session BEFORE completing the upstream code exchange.
    if let AuthTransactionMode::Link {
        user_id,
        session_id,
    } = tx_state.mode
    {
        let has_session_cookie = extract_cookie(&headers, &runtime.session_cookie_name).is_some();
        if !is_form_post || has_session_cookie {
            let active = resolve_authenticated_session(&state, &headers)
                .await
                .map_err(|_| {
                    ApiProblem::unauthorized(
                        "link_session_mismatch",
                        "active authenticated session is required to complete account linking",
                    )
                })?;
            if active.user.id != user_id || active.session.id != session_id {
                return Err(ApiProblem::unauthorized(
                    "link_session_mismatch",
                    "authenticated session does not match the session that initiated linking",
                ));
            }
        }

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

        let link_result = complete_identity_link(
            &state,
            user_id,
            session_id,
            &external_identity,
            Some(client_ip.to_string()),
            user_agent,
        )
        .await;

        let return_base = tx_state.return_to.as_deref().unwrap_or("/profile");
        return match link_result {
            Ok((user, identities)) => {
                let mut response = if wants_json(&headers) {
                    let mut resp = (
                        StatusCode::OK,
                        Json(ProfileResponse::from_domain(&user, &identities)),
                    )
                        .into_response();
                    resp.headers_mut()
                        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                    resp.headers_mut()
                        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
                    resp
                } else {
                    let target = append_relative_query_param(return_base, "linked", provider.id());
                    redirect_with_no_store(&target)?
                };
                response.headers_mut().append(SET_COOKIE, cleared_tx_cookie);
                Ok(response)
            }
            Err(problem) if !wants_json(&headers) => {
                let target = append_relative_query_param(return_base, "link_error", &problem.code);
                let mut response = redirect_with_no_store(&target)?;
                response.headers_mut().append(SET_COOKIE, cleared_tx_cookie);
                Ok(response)
            }
            Err(problem) => Err(problem),
        };
    }

    // When initiated from POST /api/v1/auth/step-up/reauth/{provider}, strictly assert that
    // the re-authenticated upstream (provider, provider_user_id) belongs to the EXACT SAME
    // signed-in user before rotating session_hash and updating auth_time/step_up_at.
    if let AuthTransactionMode::StepUp {
        user_id,
        session_id,
    } = tx_state.mode
    {
        let has_session_cookie = extract_cookie(&headers, &runtime.session_cookie_name).is_some();
        let active = if !is_form_post || has_session_cookie {
            let active = resolve_session_allowing_pending_deletion(&state, &headers)
                .await
                .map_err(|_| {
                    ApiProblem::unauthorized(
                        "step_up_session_mismatch",
                        "active authenticated session is required to complete step-up re-authentication",
                    )
                })?;
            if active.user.id != user_id || active.session.id != session_id {
                return Err(ApiProblem::unauthorized(
                    "step_up_session_mismatch",
                    "authenticated session does not match the session that initiated step-up",
                ));
            }
            if active.session.is_impersonated() {
                return Err(ApiProblem::forbidden(
                    "impersonation_forbidden",
                    "step-up authentication is not permitted during an impersonation session",
                ));
            }
            Some(active)
        } else {
            None
        };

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

        let now = state.clock.now();
        let return_base = tx_state.return_to.as_deref().unwrap_or("/profile");
        let mut tx = state
            .storage
            .begin()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        let linked_identity = tx
            .find_identity_by_provider(
                &external_identity.provider,
                &external_identity.provider_user_id,
            )
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        let identity_matches = linked_identity
            .as_ref()
            .is_some_and(|ident| ident.user_id == user_id);

        if !identity_matches {
            tx.insert_audit_log(&AuditLogEntry {
                id: AuditLogId::new_at(now),
                user_id: Some(user_id),
                event_type: "auth.step_up_failed".to_owned(),
                ip_address: Some(client_ip.to_string()),
                user_agent,
                metadata: json!({
                    "method": "oauth_reauth",
                    "provider": external_identity.provider,
                    "reason": "identity_mismatch",
                }),
                created_at: now,
            })
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
            tx.commit()
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?;

            if wants_json(&headers) {
                return Err(ApiProblem::forbidden(
                    "step_up_identity_mismatch",
                    "re-authenticated provider account does not match your signed-in account",
                ));
            }
            let mut target =
                append_relative_query_param("/step-up", "error", "step_up_identity_mismatch");
            target = append_relative_query_param(&target, "return_to", return_base);
            let mut response = redirect_with_no_store(&target)?;
            response.headers_mut().append(SET_COOKIE, cleared_tx_cookie);
            return Ok(response);
        }

        let current_session = match active {
            Some(a) => a.session,
            None => tx
                .find_session_by_id(session_id)
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?
                .ok_or_else(|| {
                    ApiProblem::unauthorized("session_invalid", "session is invalid or expired")
                })?,
        };
        if current_session.is_impersonated() {
            let _ = tx.rollback().await;
            return Err(ApiProblem::forbidden(
                "impersonation_forbidden",
                "step-up authentication is not permitted during an impersonation session",
            ));
        }

        let raw_rotated_token =
            generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
        let rotated_hash = sha256_hex(raw_rotated_token.expose_secret());
        let mut new_amr = current_session.amr.clone();
        if !new_amr.iter().any(|m| m == "fed") {
            new_amr.push("fed".to_owned());
        }

        let rotated = tx
            .rotate_session_step_up(
                session_id,
                &rotated_hash,
                now,
                now,
                idwick_core::domain::ACR_AAL1,
                &new_amr,
            )
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let Some(rotated) = rotated else {
            let _ = tx.rollback().await;
            return Err(ApiProblem::unauthorized(
                "session_invalid",
                "session is invalid or expired",
            ));
        };

        tx.insert_audit_log(&AuditLogEntry {
            id: AuditLogId::new_at(now),
            user_id: Some(user_id),
            event_type: "auth.step_up_succeeded".to_owned(),
            ip_address: Some(client_ip.to_string()),
            user_agent,
            metadata: json!({
                "method": "oauth_reauth",
                "provider": external_identity.provider,
                "acr": rotated.acr,
                "session_id": rotated.id.as_uuid(),
            }),
            created_at: now,
        })
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

        tx.commit()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        let max_age = runtime.session_ttl.whole_seconds().max(1);
        let csrf_token =
            generate_opaque_token(32).map_err(|err| ApiProblem::from_core_error(&err))?;
        let session_cookie = build_session_cookie(
            &runtime.session_cookie_name,
            &raw_rotated_token,
            max_age,
            &runtime.oidc.issuer,
        )?;
        let csrf_cookie = build_csrf_cookie(
            &runtime.csrf_cookie_name,
            &csrf_token,
            max_age,
            &runtime.oidc.issuer,
        )?;

        let mut response = if wants_json(&headers) {
            let body = crate::routes::v1::step_up::StepUpVerifyResponse {
                acr: rotated.acr,
                auth_time: rotated.auth_time,
                step_up_at: rotated.step_up_at.unwrap_or(now),
                amr: rotated.amr,
            };
            let mut resp = (StatusCode::OK, Json(body)).into_response();
            resp.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp.headers_mut()
                .insert(PRAGMA, HeaderValue::from_static("no-cache"));
            resp
        } else {
            redirect_with_no_store(return_base)?
        };
        response.headers_mut().append(SET_COOKIE, session_cookie);
        response.headers_mut().append(SET_COOKIE, csrf_cookie);
        response.headers_mut().append(SET_COOKIE, cleared_tx_cookie);
        return Ok(response);
    }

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

    let resolved = match resolve_or_create_user_session(
        &state,
        &external_identity,
        runtime.session_ttl,
        tx_state.return_to.clone(),
        Some(client_ip.to_string()),
        user_agent,
        tx_state.invite_code_hash.as_deref(),
    )
    .await
    {
        Ok(res) => res,
        Err(problem)
            if !wants_json(&headers)
                && (matches!(
                    problem.code.as_ref(),
                    "account_suspended" | "account_banned"
                ) || is_registration_redirect_error(problem.code.as_ref())) =>
        {
            let mut target = append_relative_query_param("/login", "error", &problem.code);
            if let Some(ref until) = problem.suspended_until
                && let Ok(formatted) = until.format(&time::format_description::well_known::Rfc3339)
            {
                target = append_relative_query_param(&target, "until", &formatted);
            }
            if let Some(ref reason) = problem.suspended_reason {
                target = append_relative_query_param(&target, "reason", reason);
            }
            let mut response = redirect_with_no_store(&target)?;
            response.headers_mut().append(SET_COOKIE, cleared_tx_cookie);
            return Ok(response);
        }
        Err(problem) => return Err(problem),
    };

    let (user, identities, session, raw_session_token, created) = match resolved {
        ResolvedUserSession::Authenticated {
            user,
            identities,
            session,
            raw_session_token,
            created,
        } => (user, identities, session, raw_session_token, created),
        ResolvedUserSession::MfaRequired { pending, created } => {
            let mut response = if wants_json(&headers) && tx_state.return_to.is_none() {
                let mut resp = (
                    StatusCode::OK,
                    Json(AuthCallbackResponse {
                        user: None,
                        session_id: None,
                        created,
                        mfa_required: true,
                        mfa_challenge: Some(pending.mfa_challenge),
                        mfa_methods: pending.mfa_methods,
                        mfa_expires_in_secs: Some(pending.expires_in_secs),
                    }),
                )
                    .into_response();
                resp.headers_mut()
                    .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                resp.headers_mut()
                    .insert(PRAGMA, HeaderValue::from_static("no-cache"));
                resp
            } else {
                let mut target =
                    append_relative_query_param("/login", "mfa_challenge", &pending.mfa_challenge);
                if let Some(ref ret) = tx_state.return_to {
                    target = append_relative_query_param(&target, "return_to", ret);
                }
                redirect_with_no_store(&target)?
            };
            response.headers_mut().append(SET_COOKIE, cleared_tx_cookie);
            return Ok(response);
        }
    };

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

    let mut response = if let Some(target) = tx_state.return_to.as_deref() {
        redirect_with_no_store(target)?
    } else if wants_json(&headers) {
        let mut resp = (
            StatusCode::OK,
            Json(AuthCallbackResponse {
                user: Some(ProfileResponse::from_domain(&user, &identities)),
                session_id: Some(session.id.as_uuid()),
                created,
                mfa_required: false,
                mfa_challenge: None,
                mfa_methods: Vec::new(),
                mfa_expires_in_secs: None,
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

async fn complete_identity_link(
    state: &AppState,
    user_id: UserId,
    session_id: SessionId,
    ext: &ExternalIdentity,
    ip_address: Option<String>,
    user_agent: Option<String>,
) -> Result<(User, Vec<UserIdentity>), ApiProblem> {
    let now = state.clock.now();
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    let Some(session) = tx
        .find_session_by_id(session_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::unauthorized(
            "link_session_mismatch",
            "initiating session is no longer valid",
        ));
    };
    if session.user_id != user_id || session.revoked_at.is_some() || session.expires_at <= now {
        let _ = tx.rollback().await;
        return Err(ApiProblem::unauthorized(
            "link_session_mismatch",
            "initiating session is expired or revoked",
        ));
    }

    let Some(user) = tx
        .find_user_by_id_for_update(user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    else {
        let _ = tx.rollback().await;
        return Err(ApiProblem::unauthorized(
            "session_invalid",
            "authenticated user no longer exists",
        ));
    };

    if let Some(existing) = tx
        .find_identity_by_provider(&ext.provider, &ext.provider_user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?
    {
        let _ = tx.rollback().await;
        if existing.user_id != user_id {
            return Err(ApiProblem::conflict(
                "identity_already_linked",
                "this external account is already linked to another user",
            ));
        }
        return Err(ApiProblem::conflict(
            "identity_already_linked_to_self",
            "this external account is already linked to your profile",
        ));
    }

    let new_identity = UserIdentity {
        id: IdentityId::new_at(now),
        user_id,
        provider: ext.provider.clone(),
        provider_user_id: ext.provider_user_id.clone(),
        metadata: ext.metadata.clone(),
        linked_at: now,
    };

    match tx.create_identity(&new_identity).await {
        Ok(_) => {}
        Err(CoreError::Conflict(_)) => {
            let _ = tx.rollback().await;
            return Err(ApiProblem::conflict(
                "identity_already_linked",
                "this external account is already linked to another user",
            ));
        }
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(ApiProblem::from_core_error(&err));
        }
    }

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(user_id),
        event_type: "identity.linked".to_owned(),
        ip_address,
        user_agent,
        metadata: json!({
            "provider": ext.provider,
            "identity_id": new_identity.id.as_uuid(),
        }),
        created_at: now,
    })
    .await
    .map_err(|err| ApiProblem::from_core_error(&err))?;

    let identities = tx
        .list_identities_for_user(user_id)
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    tx.commit()
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

    Ok((user, identities))
}

/// Outcome of resolving an external identity login (either full session or pending 2FA step-up).
#[allow(clippy::large_enum_variant)]
pub(crate) enum ResolvedUserSession {
    Authenticated {
        user: User,
        identities: Vec<UserIdentity>,
        session: Session,
        raw_session_token: SecretString,
        created: bool,
    },
    MfaRequired {
        pending: PendingMfaChallenge,
        created: bool,
    },
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn resolve_or_create_user_session(
    state: &AppState,
    ext: &ExternalIdentity,
    session_ttl: time::Duration,
    return_to: Option<String>,
    ip_address: Option<String>,
    user_agent: Option<String>,
    invite_code_hash: Option<&str>,
) -> Result<ResolvedUserSession, ApiProblem> {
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
            let user = match ensure_user_can_login_or_reset(tx.as_mut(), user, now).await {
                Ok(active_user) => active_user,
                Err(problem) => {
                    let _ = tx.rollback().await;
                    return Err(problem);
                }
            };
            if let Err(problem) =
                ensure_existing_user_allowed_in_tx(state, tx.as_mut(), user.email.as_deref()).await
            {
                let _ = tx.rollback().await;
                return Err(problem);
            }
            (user, false)
        } else {
            let invite_input = invite_code_hash
                .map(InviteCodeInput::Hash)
                .unwrap_or(InviteCodeInput::None);
            let prepared = match prepare_new_user_registration(
                state,
                tx.as_mut(),
                ext.email.as_deref(),
                invite_input,
                now,
            )
            .await
            {
                Ok(p) => p,
                Err(problem) => {
                    let _ = tx.rollback().await;
                    return Err(problem);
                }
            };

            let new_user = User {
                id: UserId::new_at(now),
                username: None,
                display_name: ext.display_name.clone(),
                avatar_url: ext.avatar_url.clone(),
                email: ext.email.clone(),
                email_verified_at: ext.email_verified.then_some(now),
                role: UserRole::User,
                status: UserAccountStatus::Active,
                suspended_until: None,
                suspended_reason: None,
                suspended_reason_public: false,
                suspended_by: None,
                suspended_at: None,
                deletion_requested_at: None,
                scheduled_deletion_at: None,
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
                    if let Err(problem) = finalize_new_user_registration(
                        tx.as_mut(),
                        &prepared,
                        created_user.id,
                        ip_address.clone(),
                        user_agent.clone(),
                        now,
                    )
                    .await
                    {
                        let _ = tx.rollback().await;
                        return Err(problem);
                    }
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

        if !created {
            let has_mfa = tx
                .get_mfa_settings(user.id)
                .await
                .map_err(|err| ApiProblem::from_core_error(&err))?
                .is_some_and(|s| s.any_enabled());
            if has_mfa {
                tx.commit()
                    .await
                    .map_err(|err| ApiProblem::from_core_error(&err))?;
                if let Some(pending) = maybe_start_mfa_challenge(
                    state,
                    &user,
                    "fed",
                    MfaTriggerContext::Standard,
                    return_to.clone(),
                    ip_address.clone(),
                    user_agent.clone(),
                )
                .await?
                {
                    return Ok(ResolvedUserSession::MfaRequired { pending, created });
                }
                tx = state
                    .storage
                    .begin()
                    .await
                    .map_err(|err| ApiProblem::from_core_error(&err))?;
            }
        }

        let session = Session {
            id: SessionId::new_at(now),
            user_id: user.id,
            session_hash: session_hash.clone(),
            user_agent: idwick_core::domain::sanitize_user_agent(user_agent.as_deref()),
            ip_address: ip_address.clone(),
            amr: vec!["fed".to_owned()],
            auth_time: now,
            acr: idwick_core::domain::ACR_AAL1.to_owned(),
            step_up_at: None,
            impersonated_by: None,
            impersonation_reason: None,
            last_seen_at: now,
            expires_at: now + session_ttl,
            revoked_at: None,
            created_at: now,
        };
        let created_session = tx
            .create_session(&session)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        let alert_enqueued = crate::http::alerts::maybe_record_device_and_enqueue_login_alert(
            state,
            tx.as_mut(),
            crate::http::alerts::LoginAlertContext {
                user_id: user.id,
                session_id: created_session.id,
                ip_address: ip_address.as_deref(),
                user_agent: user_agent.as_deref(),
                sign_in_method: &ext.provider,
                locale_hint: None,
                is_new_user: created,
                now,
            },
        )
        .await?;

        let audit = AuditLogEntry {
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
        };
        tx.insert_audit_log(&audit)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let runtime_cfg = state.runtime_config.load();
        enqueue_audit_export_if_enabled(tx.as_mut(), &runtime_cfg.audit_export, &audit, now)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        if created {
            enqueue_webhook_event(
                tx.as_mut(),
                "user.created",
                json!({
                    "user_id": user.id.as_uuid(),
                    "provider": ext.provider,
                }),
                now,
            )
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        }
        enqueue_webhook_event(
            tx.as_mut(),
            "login.succeeded",
            json!({
                "user_id": user.id.as_uuid(),
                "session_id": created_session.id.as_uuid(),
                "provider": ext.provider,
            }),
            now,
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;

        let identities = tx
            .list_identities_for_user(user.id)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        tx.commit()
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;

        if alert_enqueued {
            state.notify_outbox();
        }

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

        return Ok(ResolvedUserSession::Authenticated {
            user,
            identities,
            session: created_session,
            raw_session_token,
            created,
        });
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
    auth: AllowPendingDeletionSession,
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
        let revoked_client_sessions = tx
            .revoke_client_sessions_for_sso_session(auth.session.id, now)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        idwick_oidc::enqueue_backchannel_logout_outbox_events(
            tx.as_mut(),
            &revoked_client_sessions,
            now,
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
        enqueue_webhook_event(
            tx.as_mut(),
            "session.revoked",
            json!({
                "session_id": auth.session.id.as_uuid(),
                "user_id": auth.user.id.as_uuid(),
                "source": "auth.logout",
            }),
            now,
        )
        .await
        .map_err(|err| ApiProblem::from_core_error(&err))?;
        let audit = AuditLogEntry {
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
        };
        tx.insert_audit_log(&audit)
            .await
            .map_err(|err| ApiProblem::from_core_error(&err))?;
        let runtime = state.runtime_config.load();
        enqueue_audit_export_if_enabled(tx.as_mut(), &runtime.audit_export, &audit, now)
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
        state
            .publish_session_invalidation(
                idwick_core::events::SessionInvalidationEvent::SessionRevoked {
                    session_id: auth.session.id,
                    reason: idwick_core::events::SessionInvalidationReason::Revoked,
                },
            )
            .await;
        state.notify_outbox();
    }

    let runtime = state.runtime_config.load();
    let clear_sess = clear_session_cookie(&runtime.session_cookie_name, &runtime.oidc.issuer)?;
    let clear_csrf = clear_csrf_cookie(&runtime.csrf_cookie_name, &runtime.oidc.issuer)?;
    let clear_imp = clear_session_cookie(
        crate::http::session::IMPERSONATOR_SESSION_COOKIE_NAME,
        &runtime.oidc.issuer,
    )?;

    let mut response = (StatusCode::OK, Json(LogoutResponse { logged_out: true })).into_response();
    response.headers_mut().append(SET_COOKIE, clear_sess);
    response.headers_mut().append(SET_COOKIE, clear_csrf);
    response.headers_mut().append(SET_COOKIE, clear_imp);
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    Ok(response)
}
