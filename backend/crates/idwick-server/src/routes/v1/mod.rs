pub mod admin;
pub mod admin_dcr;
pub mod admin_email;
pub mod admin_governance;
pub mod admin_invites;
pub mod admin_mcp;
pub mod admin_mcp_bundles;
pub mod admin_moderation;
pub mod admin_presets;
pub mod admin_roles;
pub mod admin_telegram;
pub mod admin_webhooks;
pub mod alerts;
pub mod auth;
pub mod consent;
pub mod device;
pub mod dto;
pub mod email;
pub mod forward;
pub mod impersonation;
pub mod meta;
pub mod mfa;
pub mod password;
pub mod pat;
pub mod privacy;
pub mod profile;
pub mod profile_mcp;
pub mod session_events;
pub mod sessions;
pub mod step_up;
pub mod telegram;
pub mod ui_config;
pub mod webauthn;
pub mod workspace;

use std::net::SocketAddr;

use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, ETAG, IF_NONE_MATCH, PRAGMA};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use idwick_crypto::sha256_hex;
use serde::Serialize;

use crate::http::client_ip::extract_client_ip;
use crate::http::problem::ApiProblem;
use crate::http::rate_limit::RateLimitBucket;
use crate::routes::jwks::if_none_match_matches;
use crate::state::AppState;

/// Cache policy for strictly public, non-user-specific bootstrap endpoints
/// (`GET /api/v1/ui/config`, `GET /api/v1/meta/capabilities`, and `GET /api/v1/auth/providers`).
pub(crate) const PUBLIC_BOOTSTRAP_CACHE_CONTROL: &str =
    "public, max-age=60, stale-while-revalidate=300";

/// Serializes a public, secret-free JSON payload with a deterministic SHA-256 strong `ETag`,
/// conditional `If-None-Match` (`304 Not Modified`) handling, and `PUBLIC_BOOTSTRAP_CACHE_CONTROL`.
///
/// SECURITY: Must ONLY be used by public, non-user-specific endpoints (`/api/v1/ui/config`,
/// `/api/v1/meta/capabilities`, and `/api/v1/auth/providers`). Never use for authenticated or
/// user-specific responses.
pub(crate) fn cached_public_json_response<T: Serialize>(
    request_headers: &HeaderMap,
    payload: &T,
) -> Response {
    let serialized = match serde_json::to_string(payload) {
        Ok(json) => json,
        Err(err) => {
            tracing::error!(error = %err, "failed to serialize public bootstrap response");
            return ApiProblem::internal("failed to serialize response").into_response();
        }
    };

    let etag = format!("\"{}\"", sha256_hex(&serialized));
    let Ok(etag_header) = HeaderValue::from_str(&etag) else {
        tracing::error!("computed public bootstrap ETag is not a valid HTTP header value");
        return ApiProblem::internal("failed to compute response etag").into_response();
    };
    let cache_control = HeaderValue::from_static(PUBLIC_BOOTSTRAP_CACHE_CONTROL);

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
    response.headers_mut().insert(ETAG, etag_header);
    response.headers_mut().insert(CACHE_CONTROL, cache_control);
    response
}

fn extract_v1_client_ip(state: &AppState, req: &Request) -> std::net::IpAddr {
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    let runtime = state.runtime_config.load();
    extract_client_ip(
        peer_ip,
        req.headers(),
        &runtime.trusted_proxies,
        &runtime.client_ip_header,
    )
}

async fn enforce_v1_rate_limit(state: &AppState, client_ip: std::net::IpAddr) -> Option<Response> {
    let runtime = state.runtime_config.load();
    let outcome = state
        .rate_limiter
        .check(
            state.cache.as_ref(),
            state.clock.as_ref(),
            &runtime.rate_limit,
            RateLimitBucket::Auth,
            client_ip,
        )
        .await;
    if !outcome.allowed {
        return Some(ApiProblem::too_many_requests(outcome.reset_after_secs).into_response());
    }
    None
}

/// Enforces `RateLimitBucket::Auth` for strictly public, cacheable bootstrap endpoints
/// (`/api/v1/ui/config` and `/api/v1/auth/providers`) while preserving their `ETag` and
/// `Cache-Control: public, ...` headers on `200`/`304` responses. Non-success responses
/// are stamped `no-store`.
async fn v1_public_bootstrap_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let client_ip = extract_v1_client_ip(&state, &req);
    if let Some(rejected) = enforce_v1_rate_limit(&state, client_ip).await {
        return rejected;
    }

    let mut response = next.run(req).await;
    if response.status() != StatusCode::OK && response.status() != StatusCode::NOT_MODIFIED {
        response
            .headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
            .headers_mut()
            .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    }
    response
}

/// Enforces `RateLimitBucket::Auth` BEFORE any handler extractors (including `AuthenticatedSession`)
/// touch PostgreSQL, and stamps `Cache-Control: no-store` / `Pragma: no-cache` on all `/api/v1/*` responses.
async fn v1_guard_middleware(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let client_ip = extract_v1_client_ip(&state, &req);
    if let Some(rejected) = enforce_v1_rate_limit(&state, client_ip).await {
        return rejected;
    }

    let mut response = next.run(req).await;
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

/// Assembles all headless `/api/v1/*` routes with pre-auth rate limiting and no-store cache headers
/// (except the two strictly public, secret-free bootstrap endpoints which emit strong ETags and
/// `Cache-Control: public, max-age=60, stale-while-revalidate=300`).
pub fn router(state: AppState) -> Router<AppState> {
    let public_bootstrap = Router::new()
        .route("/api/v1/ui/config", get(ui_config::get_ui_config))
        .route("/api/v1/meta/capabilities", get(meta::get_capabilities))
        .route("/api/v1/auth/providers", get(auth::list_providers))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            v1_public_bootstrap_middleware,
        ));

    let guarded = Router::new()
        .route(
            "/api/v1/oidc/consent/{challenge}",
            get(consent::get_consent).post(consent::submit_consent),
        )
        .route(
            "/api/v1/oidc/device",
            get(device::get_device_verification).post(device::submit_device_decision),
        )
        .route(
            "/api/v1/auth/telegram/widget",
            post(telegram::telegram_widget_login),
        )
        .route(
            "/api/v1/auth/telegram/otp/start",
            post(telegram::telegram_otp_start),
        )
        .route(
            "/api/v1/auth/telegram/otp/verify",
            post(telegram::telegram_otp_verify),
        )
        .route(
            "/api/v1/auth/passkey/login/start",
            post(webauthn::login_passkey_start),
        )
        .route(
            "/api/v1/auth/passkey/login/finish",
            post(webauthn::login_passkey_finish),
        )
        .route(
            "/api/v1/auth/email/magic-link/start",
            post(email::email_magic_link_start),
        )
        .route(
            "/api/v1/auth/email/magic-link/verify",
            post(email::email_magic_link_verify),
        )
        .route("/api/v1/auth/email/otp/start", post(email::email_otp_start))
        .route(
            "/api/v1/auth/email/otp/verify",
            post(email::email_otp_verify),
        )
        .route(
            "/api/v1/email/verify/confirm",
            post(email::email_verify_confirm),
        )
        .route(
            "/api/v1/auth/anti-abuse/pow/challenge",
            post(password::create_pow_challenge),
        )
        .route(
            "/api/v1/auth/invite/validate",
            post(admin_invites::validate_invite),
        )
        .route(
            "/api/v1/auth/password/register",
            post(password::password_register),
        )
        .route(
            "/api/v1/auth/password/login",
            post(password::password_login),
        )
        .route(
            "/api/v1/auth/password/reset/start",
            post(password::password_reset_start),
        )
        .route(
            "/api/v1/auth/password/reset/finish",
            post(password::password_reset_finish),
        )
        .route(
            "/api/v1/auth/mfa/challenge/info",
            post(mfa::mfa_challenge_info),
        )
        .route("/api/v1/auth/mfa/email/send", post(mfa::mfa_email_send))
        .route(
            "/api/v1/auth/mfa/webauthn/start",
            post(mfa::mfa_webauthn_start),
        )
        .route("/api/v1/auth/mfa/verify", post(mfa::mfa_verify))
        .route("/api/v1/auth/{provider}/login", get(auth::login_start))
        .route(
            "/api/v1/auth/{provider}/callback",
            get(auth::login_callback).post(auth::login_callback_form_post),
        )
        .route("/api/v1/auth/logout", post(auth::logout))
        .route(
            "/api/v1/auth/session/events",
            get(session_events::stream_session_events),
        )
        .route(
            "/api/v1/auth/sessions/revoke-by-token",
            post(alerts::revoke_session_by_token),
        )
        .route(
            "/api/v1/auth/step-up/methods",
            get(step_up::get_step_up_methods),
        )
        .route(
            "/api/v1/auth/step-up/passkey/start",
            post(step_up::step_up_passkey_start),
        )
        .route(
            "/api/v1/auth/step-up/email-otp/start",
            post(step_up::step_up_email_otp_start),
        )
        .route("/api/v1/auth/step-up/verify", post(step_up::step_up_verify))
        .route(
            "/api/v1/auth/step-up/reauth/{provider}",
            post(step_up::step_up_reauth_start),
        )
        .route(
            "/api/v1/auth/impersonation/stop",
            post(impersonation::stop_impersonation),
        )
        .route("/api/v1/auth/forward", get(forward::forward_auth))
        .route(
            "/api/v1/workspace/summary",
            get(workspace::get_workspace_summary),
        )
        .route(
            "/api/v1/profile",
            get(profile::get_profile).patch(profile::patch_profile),
        )
        .route(
            "/api/v1/profile/email/verify/start",
            post(email::profile_email_verify_start),
        )
        .route(
            "/api/v1/profile/identities/email/start",
            post(email::profile_email_identity_link_start),
        )
        .route(
            "/api/v1/profile/identities/email/confirm",
            post(email::profile_email_identity_link_confirm),
        )
        .route(
            "/api/v1/profile/password",
            post(password::set_or_change_password).delete(password::delete_password),
        )
        .route(
            "/api/v1/profile/identities/{provider}/link",
            post(profile::start_link_identity),
        )
        .route(
            "/api/v1/profile/identities/{identity_id}",
            delete(profile::unlink_identity),
        )
        .route("/api/v1/profile/passkeys", get(webauthn::list_passkeys))
        .route(
            "/api/v1/profile/passkeys/register/start",
            post(webauthn::register_passkey_start),
        )
        .route(
            "/api/v1/profile/passkeys/register/finish",
            post(webauthn::register_passkey_finish),
        )
        .route(
            "/api/v1/profile/passkeys/{id}",
            patch(webauthn::rename_passkey).delete(webauthn::delete_passkey),
        )
        .route("/api/v1/profile/mfa", get(mfa::get_mfa_status))
        .route(
            "/api/v1/profile/mfa/preferences",
            patch(mfa::update_mfa_preferences),
        )
        .route(
            "/api/v1/profile/mfa/totp/enroll/start",
            post(mfa::totp_enroll_start),
        )
        .route(
            "/api/v1/profile/mfa/totp/enroll/confirm",
            post(mfa::totp_enroll_confirm),
        )
        .route("/api/v1/profile/mfa/totp", delete(mfa::disable_totp))
        .route(
            "/api/v1/profile/mfa/backup-codes/regenerate",
            post(mfa::regenerate_backup_codes),
        )
        .route(
            "/api/v1/profile/impersonation",
            get(impersonation::get_profile_impersonation_status),
        )
        .route(
            "/api/v1/profile/impersonation/requests/{request_id}/approve",
            post(impersonation::approve_impersonation_request),
        )
        .route(
            "/api/v1/profile/impersonation/requests/{request_id}/deny",
            post(impersonation::deny_impersonation_request),
        )
        .route(
            "/api/v1/profile/impersonation/support-code",
            post(impersonation::generate_user_support_code)
                .delete(impersonation::revoke_user_support_code),
        )
        .route(
            "/api/v1/profile/impersonation/sessions/{session_id}/terminate",
            post(impersonation::terminate_impersonation_session),
        )
        .route(
            "/api/v1/profile/activity",
            get(alerts::get_profile_activity),
        )
        .route(
            "/api/v1/profile/alerts",
            get(alerts::get_profile_alerts).patch(alerts::patch_profile_alerts),
        )
        .route(
            "/api/v1/profile/mcp-connections",
            get(profile_mcp::list_profile_mcp_connections),
        )
        .route(
            "/api/v1/profile/mcp-connections/{server_id}",
            axum::routing::put(profile_mcp::upsert_profile_mcp_connection)
                .delete(profile_mcp::delete_profile_mcp_connection),
        )
        .route("/api/v1/profile/export", get(privacy::export_profile_data))
        .route("/api/v1/profile/delete", post(privacy::delete_account))
        .route(
            "/api/v1/profile/delete/cancel",
            post(privacy::cancel_account_deletion),
        )
        .route(
            "/api/v1/sessions",
            get(sessions::list_sessions).delete(sessions::revoke_other_sessions),
        )
        .route(
            "/api/v1/sessions/others",
            delete(sessions::revoke_other_sessions_alias),
        )
        .route("/api/v1/sessions/{id}", delete(sessions::revoke_session))
        // Admin Management API (enforces AdminSession + CSRF on mutations)
        .route(
            "/api/v1/admin/clients",
            get(admin::list_clients).post(admin::create_client),
        )
        .route(
            "/api/v1/admin/clients/presets",
            get(admin_presets::list_client_presets),
        )
        .route(
            "/api/v1/admin/clients/presets/{preset_id}/render",
            post(admin_presets::render_client_preset),
        )
        .route(
            "/api/v1/admin/clients/{client_id}",
            get(admin::get_client)
                .patch(admin::update_client)
                .delete(admin::delete_client),
        )
        .route(
            "/api/v1/admin/clients/{client_id}/rotate-secret",
            post(admin::rotate_client_secret),
        )
        .route(
            "/api/v1/admin/clients/{client_id}/roles",
            get(admin_roles::list_client_roles),
        )
        .route(
            "/api/v1/admin/dcr/tokens",
            get(admin_dcr::list_dcr_tokens).post(admin_dcr::create_dcr_token),
        )
        .route(
            "/api/v1/admin/dcr/tokens/{token_id}",
            delete(admin_dcr::revoke_dcr_token),
        )
        .route(
            "/api/v1/admin/mcp-servers",
            get(admin_mcp::list_mcp_servers).post(admin_mcp::create_mcp_server),
        )
        .route(
            "/api/v1/admin/mcp-servers/{id}",
            get(admin_mcp::get_mcp_server)
                .patch(admin_mcp::update_mcp_server)
                .delete(admin_mcp::delete_mcp_server),
        )
        .route(
            "/api/v1/admin/mcp-servers/{id}/test",
            post(admin_mcp::test_mcp_server),
        )
        .route(
            "/api/v1/admin/mcp-bundles",
            get(admin_mcp_bundles::list_mcp_bundles).post(admin_mcp_bundles::create_mcp_bundle),
        )
        .route(
            "/api/v1/admin/mcp-bundles/{id}",
            get(admin_mcp_bundles::get_mcp_bundle)
                .patch(admin_mcp_bundles::update_mcp_bundle)
                .delete(admin_mcp_bundles::delete_mcp_bundle),
        )
        .route(
            "/api/v1/admin/telegram-bots",
            get(admin_telegram::list_telegram_bots).post(admin_telegram::create_telegram_bot),
        )
        .route(
            "/api/v1/admin/telegram-bots/{bot_id}",
            get(admin_telegram::get_telegram_bot)
                .patch(admin_telegram::update_telegram_bot)
                .delete(admin_telegram::delete_telegram_bot),
        )
        .route(
            "/api/v1/admin/email/smtp",
            get(admin_email::get_admin_email_smtp)
                .put(admin_email::upsert_admin_email_smtp)
                .delete(admin_email::delete_admin_email_smtp),
        )
        .route(
            "/api/v1/admin/email/smtp/test",
            post(admin_email::test_admin_email_smtp),
        )
        .route(
            "/api/v1/admin/settings/governance",
            get(admin_governance::get_admin_governance_settings)
                .put(admin_governance::upsert_admin_governance_settings)
                .delete(admin_governance::delete_admin_governance_settings),
        )
        .route(
            "/api/v1/admin/invites",
            get(admin_invites::list_admin_invites).post(admin_invites::create_admin_invite),
        )
        .route(
            "/api/v1/admin/invites/{id}",
            delete(admin_invites::revoke_admin_invite),
        )
        .route("/api/v1/admin/users", get(admin::list_users))
        .route("/api/v1/admin/users/{id}", get(admin::get_user_detail))
        .route(
            "/api/v1/admin/users/{id}/role",
            patch(admin::update_user_role),
        )
        .route(
            "/api/v1/admin/users/{id}/revoke-sessions",
            post(admin::revoke_user_sessions),
        )
        .route(
            "/api/v1/admin/users/{id}/suspend",
            post(admin_moderation::suspend_user),
        )
        .route(
            "/api/v1/admin/users/{id}/unsuspend",
            post(admin_moderation::unsuspend_user),
        )
        .route(
            "/api/v1/admin/users/{id}/deletion/cancel",
            post(privacy::admin_cancel_user_deletion),
        )
        .route(
            "/api/v1/admin/users/{id}/deletion/execute",
            post(privacy::admin_execute_user_deletion),
        )
        .route(
            "/api/v1/profile/tokens",
            get(pat::list_profile_tokens).post(pat::create_profile_token),
        )
        .route(
            "/api/v1/profile/tokens/revoke-all",
            post(pat::revoke_all_profile_tokens),
        )
        .route(
            "/api/v1/profile/tokens/{id}",
            delete(pat::revoke_profile_token),
        )
        .route(
            "/api/v1/admin/users/{id}/tokens",
            get(pat::admin_list_user_tokens),
        )
        .route(
            "/api/v1/admin/users/{id}/tokens/{token_id}",
            delete(pat::admin_revoke_user_token),
        )
        .route(
            "/api/v1/admin/users/{id}/roles",
            get(admin_roles::list_user_roles).post(admin_roles::grant_user_role),
        )
        .route(
            "/api/v1/admin/users/{id}/roles/{client_id}/{role}",
            delete(admin_roles::revoke_user_role),
        )
        .route(
            "/api/v1/admin/impersonation/requests",
            post(impersonation::create_impersonation_request),
        )
        .route(
            "/api/v1/admin/impersonation/requests/{request_id}",
            get(impersonation::get_impersonation_request_status),
        )
        .route(
            "/api/v1/admin/impersonation/requests/{request_id}/start",
            post(impersonation::start_approved_impersonation),
        )
        .route(
            "/api/v1/admin/impersonation/redeem-code",
            post(impersonation::redeem_support_code),
        )
        .route(
            "/api/v1/admin/impersonation/start",
            post(impersonation::start_direct_impersonation),
        )
        .route(
            "/api/v1/admin/webhooks",
            get(admin_webhooks::list_webhooks).post(admin_webhooks::create_webhook),
        )
        .route(
            "/api/v1/admin/webhooks/{id}",
            get(admin_webhooks::get_webhook)
                .patch(admin_webhooks::update_webhook)
                .delete(admin_webhooks::delete_webhook),
        )
        .route(
            "/api/v1/admin/webhooks/{id}/rotate-secret",
            post(admin_webhooks::rotate_webhook_secret),
        )
        .route(
            "/api/v1/admin/webhooks/{id}/test",
            post(admin_webhooks::test_webhook),
        )
        .route(
            "/api/v1/admin/outbox",
            get(admin_webhooks::list_outbox_events),
        )
        .route(
            "/api/v1/admin/outbox/{id}/retry",
            post(admin_webhooks::retry_outbox_event),
        )
        .route("/api/v1/admin/audit-logs", get(admin::list_audit_logs))
        .layer(middleware::from_fn_with_state(state, v1_guard_middleware));

    public_bootstrap.merge(guarded)
}
