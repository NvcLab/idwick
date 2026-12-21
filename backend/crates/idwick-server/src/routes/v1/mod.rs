pub mod admin;
pub mod admin_email;
pub mod admin_roles;
pub mod admin_telegram;
pub mod admin_webhooks;
pub mod auth;
pub mod consent;
pub mod device;
pub mod dto;
pub mod email;
pub mod forward;
pub mod impersonation;
pub mod mfa;
pub mod password;
pub mod profile;
pub mod sessions;
pub mod telegram;
pub mod ui_config;
pub mod webauthn;

use std::net::SocketAddr;

use axum::Router;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::HeaderValue;
use axum::http::header::{CACHE_CONTROL, PRAGMA};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};

use crate::http::client_ip::extract_client_ip;
use crate::http::problem::ApiProblem;
use crate::http::rate_limit::RateLimitBucket;
use crate::state::AppState;

/// Enforces `RateLimitBucket::Auth` BEFORE any handler extractors (including `AuthenticatedSession`)
/// touch PostgreSQL, and stamps `Cache-Control: no-store` / `Pragma: no-cache` on all `/api/v1/*` responses.
async fn v1_guard_middleware(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    let runtime = state.runtime_config.load();
    let client_ip = extract_client_ip(
        peer_ip,
        req.headers(),
        &runtime.trusted_proxies,
        &runtime.client_ip_header,
    );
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
        return ApiProblem::too_many_requests(outcome.reset_after_secs).into_response();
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

/// Assembles all headless `/api/v1/*` routes with pre-auth rate limiting and no-store cache headers.
pub fn router(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/api/v1/ui/config", get(ui_config::get_ui_config))
        .route(
            "/api/v1/oidc/consent/{challenge}",
            get(consent::get_consent).post(consent::submit_consent),
        )
        .route(
            "/api/v1/oidc/device",
            get(device::get_device_verification).post(device::submit_device_decision),
        )
        .route("/api/v1/auth/providers", get(auth::list_providers))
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
            "/api/v1/auth/impersonation/stop",
            post(impersonation::stop_impersonation),
        )
        .route("/api/v1/auth/forward", get(forward::forward_auth))
        .route(
            "/api/v1/profile",
            get(profile::get_profile).patch(profile::patch_profile),
        )
        .route(
            "/api/v1/profile/email/verify/start",
            post(email::profile_email_verify_start),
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
        .layer(middleware::from_fn_with_state(state, v1_guard_middleware))
}
