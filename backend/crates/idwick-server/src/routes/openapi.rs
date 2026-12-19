use axum::http::header::CACHE_CONTROL;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use utoipa::openapi::security::{ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi};

use crate::http::problem::ApiProblem;
use crate::routes::internal;
use crate::routes::v1::{
    admin, admin_email, admin_telegram, auth, consent, device, dto, email, forward, mfa, password,
    profile, sessions, telegram, ui_config, webauthn,
};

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
        components.add_security_scheme(
            "internal_bearer",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .description(Some(
                        "Pre-shared INTERNAL_API_KEY for /internal/* endpoints",
                    ))
                    .build(),
            ),
        );
    }
}

/// OpenAPI 3.1 contract covering all headless `/api/v1/*` endpoints.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "idwick Headless API",
        version = "0.3.0",
        description = "Headless REST API for authentication, user profile, and SSO session management.",
        license(name = "MPL-2.0", identifier = "MPL-2.0")
    ),
    modifiers(&SecurityAddon),
    paths(
        ui_config::get_ui_config,
        consent::get_consent,
        consent::submit_consent,
        device::get_device_verification,
        device::submit_device_decision,
        auth::list_providers,
        auth::login_start,
        auth::login_callback,
        auth::login_callback_form_post,
        auth::logout,
        telegram::telegram_widget_login,
        telegram::telegram_otp_start,
        telegram::telegram_otp_verify,
        webauthn::login_passkey_start,
        webauthn::login_passkey_finish,
        email::email_magic_link_start,
        email::email_magic_link_verify,
        email::email_otp_start,
        email::email_otp_verify,
        email::profile_email_verify_start,
        email::email_verify_confirm,
        password::create_pow_challenge,
        password::password_register,
        password::password_login,
        password::password_reset_start,
        password::password_reset_finish,
        password::set_or_change_password,
        password::delete_password,
        mfa::get_mfa_status,
        mfa::update_mfa_preferences,
        mfa::totp_enroll_start,
        mfa::totp_enroll_confirm,
        mfa::disable_totp,
        mfa::regenerate_backup_codes,
        mfa::mfa_challenge_info,
        mfa::mfa_email_send,
        mfa::mfa_webauthn_start,
        mfa::mfa_verify,
        forward::forward_auth,
        profile::get_profile,
        profile::patch_profile,
        profile::start_link_identity,
        profile::unlink_identity,
        webauthn::list_passkeys,
        webauthn::register_passkey_start,
        webauthn::register_passkey_finish,
        webauthn::rename_passkey,
        webauthn::delete_passkey,
        sessions::list_sessions,
        sessions::revoke_session,
        sessions::revoke_other_sessions,
        sessions::revoke_other_sessions_alias,
        admin::list_clients,
        admin::get_client,
        admin::create_client,
        admin::update_client,
        admin::rotate_client_secret,
        admin::delete_client,
        admin::list_users,
        admin::get_user_detail,
        admin::update_user_role,
        admin::revoke_user_sessions,
        admin::list_audit_logs,
        admin_telegram::list_telegram_bots,
        admin_telegram::get_telegram_bot,
        admin_telegram::create_telegram_bot,
        admin_telegram::update_telegram_bot,
        admin_telegram::delete_telegram_bot,
        admin_email::get_admin_email_smtp,
        admin_email::upsert_admin_email_smtp,
        admin_email::delete_admin_email_smtp,
        admin_email::test_admin_email_smtp,
        internal::batch_users,
        internal::telegram_miniapp_exchange,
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
            dto::LinkIdentityStartRequest,
            dto::LinkIdentityStartResponse,
            dto::UnlinkIdentityResponse,
            dto::DeviceTypeDto,
            dto::SessionDto,
            dto::SessionsListResponse,
            dto::RevokeSessionResponse,
            dto::RevokeOtherSessionsResponse,
            dto::AdminClientDto,
            dto::AdminClientsListResponse,
            dto::CreateAdminClientRequest,
            dto::CreateAdminClientResponse,
            dto::UpdateAdminClientRequest,
            dto::RotateClientSecretResponse,
            dto::DeleteAdminClientResponse,
            dto::AdminUserSummaryDto,
            dto::AdminUsersListResponse,
            dto::AdminSessionDto,
            dto::AdminUserDetailResponse,
            dto::UpdateUserRoleRequest,
            dto::UpdateUserRoleResponse,
            dto::AdminRevokeUserSessionsResponse,
            dto::AuditLogEntryDto,
            dto::AuditLogsListResponse,
            dto::InternalUsersBatchRequest,
            dto::InternalPublicUserDto,
            dto::InternalUsersBatchResponse,
            dto::LanguageOptionDto,
            dto::UiConfigResponse,
            dto::TelegramUiConfigDto,
            dto::InternalTelegramMiniAppRequest,
            dto::InternalTelegramMiniAppResponse,
            dto::TelegramLoginWidgetRequest,
            dto::TelegramAuthResponse,
            dto::TelegramOtpStartRequest,
            dto::TelegramOtpStartResponse,
            dto::TelegramOtpVerifyRequest,
            dto::AdminTelegramBotDto,
            dto::AdminTelegramBotsListResponse,
            dto::CreateAdminTelegramBotRequest,
            dto::UpdateAdminTelegramBotRequest,
            dto::DeleteAdminTelegramBotResponse,
            dto::ConsentChallengeResponse,
            dto::ConsentDecisionRequest,
            dto::ConsentDecisionResponse,
            dto::DeviceVerificationInfoResponse,
            dto::DeviceDecisionRequest,
            dto::DeviceDecisionResponse,
            dto::PasskeyDto,
            dto::PasskeysListResponse,
            dto::PasskeyRegisterStartRequest,
            dto::PasskeyRegisterStartResponse,
            dto::PasskeyRegisterFinishRequest,
            dto::UpdatePasskeyLabelRequest,
            dto::DeletePasskeyResponse,
            dto::PasskeyLoginStartRequest,
            dto::PasskeyLoginStartResponse,
            dto::PasskeyLoginFinishRequest,
            dto::PasskeyAuthResponse,
            dto::EmailAuthStartRequest,
            dto::EmailActionAcceptedResponse,
            dto::EmailMagicLinkVerifyRequest,
            dto::EmailOtpVerifyRequest,
            dto::EmailAuthResponse,
            dto::EmailVerifyStartRequest,
            dto::EmailVerifyConfirmRequest,
            dto::EmailVerifyConfirmResponse,
            dto::AdminEmailSmtpConfigResponse,
            dto::UpsertAdminEmailSmtpRequest,
            dto::DeleteAdminEmailSmtpResponse,
            dto::TestAdminEmailSmtpRequest,
            dto::TestAdminEmailSmtpResponse,
            dto::AntiAbuseUiConfigDto,
            dto::PowChallengeResponse,
            dto::AntiAbusePayloadDto,
            dto::PasswordRegisterRequest,
            dto::PasswordRegisterResponse,
            dto::PasswordLoginRequest,
            dto::PasswordLoginResponse,
            dto::PasswordResetStartRequest,
            dto::PasswordResetStartResponse,
            dto::PasswordResetFinishRequest,
            dto::PasswordResetFinishResponse,
            dto::ProfilePasswordRequest,
            dto::ProfilePasswordResponse,
            dto::ProfilePasswordDeleteRequest,
            dto::ProfilePasswordDeleteResponse,
            dto::MfaStatusResponse,
            dto::UpdateMfaPreferencesRequest,
            dto::UpdateMfaPreferencesResponse,
            dto::MfaTotpEnrollStartResponse,
            dto::MfaTotpEnrollConfirmRequest,
            dto::MfaTotpEnrollConfirmResponse,
            dto::MfaDisableTotpRequest,
            dto::MfaRegenerateBackupCodesRequest,
            dto::MfaRegenerateBackupCodesResponse,
            dto::MfaChallengeInfoRequest,
            dto::MfaChallengeInfoResponse,
            dto::MfaEmailSendRequest,
            dto::MfaEmailSendResponse,
            dto::MfaWebAuthnStartRequest,
            dto::MfaWebAuthnStartResponse,
            dto::MfaVerifyRequest,
            dto::MfaVerifyResponse,
        )
    ),
    tags(
        (name = "UI", description = "Public UI branding and runtime configuration"),
        (name = "Auth", description = "Interactive provider login, callback, discovery, consent, ForwardAuth, and logout"),
        (name = "MFA", description = "Two-factor authentication enrollment, preferences, backup codes, and sign-in step-up"),
        (name = "Profile", description = "Authenticated user profile and preferences management"),
        (name = "Sessions", description = "Active SSO session listing and revocation"),
        (name = "Admin", description = "RBAC-protected administrative management endpoints"),
        (name = "Internal", description = "Service-to-service internal APIs protected by INTERNAL_API_KEY")
    )
)]
pub struct ApiDoc;

/// `GET /openapi.json` — serves the OpenAPI 3.1 schema document (cached in-process).
pub async fn openapi_json() -> Response {
    static CACHED_OPENAPI_JSON: std::sync::OnceLock<String> = std::sync::OnceLock::new();

    let body = CACHED_OPENAPI_JSON
        .get_or_init(|| {
            serde_json::to_string(&ApiDoc::openapi()).unwrap_or_else(|_| "{}".to_owned())
        })
        .clone();
    let mut response = (StatusCode::OK, body).into_response();
    response.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    response
}
