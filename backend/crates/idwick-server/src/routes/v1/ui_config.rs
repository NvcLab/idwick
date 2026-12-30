use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;

use idwick_core::domain::RegistrationMode;

use crate::http::problem::ApiProblem;
use crate::http::registration::resolve_effective_registration_policy;
use crate::routes::v1::cached_public_json_response;
use crate::routes::v1::dto::{
    AntiAbuseUiConfigDto, LanguageOptionDto, TelegramUiConfigDto, UiConfigResponse,
};
use crate::routes::v1::email::resolve_email_capabilities;
use crate::routes::v1::telegram::resolve_enabled_telegram_bot;
use crate::state::AppState;

/// Classifies the deployment environment (`"production" | "staging" | "development"`)
/// from an optional explicit override and the configured OIDC issuer hostname.
#[must_use]
pub fn classify_environment_from_issuer(issuer: &str, override_env: Option<&str>) -> &'static str {
    if let Some(raw) = override_env {
        match raw.trim().to_ascii_lowercase().as_str() {
            "production" | "prod" => return "production",
            "staging" | "stage" | "stg" => return "staging",
            "development" | "dev" | "local" => return "development",
            _ => {}
        }
    }

    let host = url::Url::parse(issuer)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        .unwrap_or_default();

    if host.is_empty()
        || host == "localhost"
        || host == "0.0.0.0"
        || host == "::1"
        || host.starts_with("127.")
        || host.ends_with(".local")
        || host.ends_with(".localhost")
        || host.ends_with(".test")
        || host.starts_with("dev.")
        || host.starts_with("dev-")
        || host.contains(".dev.")
    {
        return "development";
    }

    if host.starts_with("staging.")
        || host.starts_with("staging-")
        || host.starts_with("stage.")
        || host.starts_with("stg.")
        || host.starts_with("stg-")
        || host.starts_with("preprod.")
        || host.starts_with("preview.")
        || host.starts_with("sandbox.")
        || host.starts_with("qa.")
        || host.contains(".staging.")
        || host.contains(".stg.")
    {
        return "staging";
    }

    "production"
}

/// Resolves the deployment environment (`"production" | "staging" | "development"`).
/// Honors explicit `IDWICK_ENVIRONMENT` if set to a valid value; otherwise derives
/// deterministically from the configured OIDC issuer hostname.
#[must_use]
pub fn resolve_deployment_environment(issuer: &str) -> &'static str {
    let override_env = std::env::var("IDWICK_ENVIRONMENT").ok();
    classify_environment_from_issuer(issuer, override_env.as_deref())
}

/// Returns public UI branding, OIDC discovery metadata, and public Telegram capabilities
/// (no authentication required, zero secrets).
#[utoipa::path(
    get,
    path = "/api/v1/ui/config",
    tag = "UI",
    responses(
        (status = 200, description = "Public branding and UI runtime configuration", body = UiConfigResponse),
        (status = 304, description = "Not Modified (ETag matched)"),
        (status = 429, description = "Rate limit exceeded", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn get_ui_config(State(state): State<AppState>, request_headers: HeaderMap) -> Response {
    let runtime = state.runtime_config.load();

    let telegram = if runtime.telegram.enabled {
        let default_bot = resolve_enabled_telegram_bot(&state, None).await.ok();
        let (widget_bot_id, widget_bot_username) = match default_bot {
            Some(bot) => (Some(bot.bot_id.as_str().to_owned()), Some(bot.bot_username)),
            None => (None, None),
        };
        Some(TelegramUiConfigDto {
            enabled: true,
            oidc_enabled: runtime.telegram.oidc_enabled,
            widget_bot_id,
            widget_bot_username: widget_bot_username.clone(),
            otp_enabled: runtime.telegram.otp_enabled && widget_bot_username.is_some(),
        })
    } else {
        None
    };

    let languages = runtime
        .branding
        .languages
        .iter()
        .map(|lang| LanguageOptionDto {
            code: lang.code.clone(),
            label: lang.label.clone(),
        })
        .collect();

    let email_caps = resolve_email_capabilities(&state).await;
    let effective_policy = resolve_effective_registration_policy(&state).await.ok();
    let registration_mode = effective_policy
        .as_ref()
        .map(|p| p.registration_mode)
        .unwrap_or(runtime.registration.mode);
    let data_export_enabled = effective_policy
        .as_ref()
        .map(|p| p.privacy_data_export_enabled)
        .unwrap_or(runtime.privacy.data_export_enabled);
    let account_deletion_mode = effective_policy
        .as_ref()
        .map(|p| p.privacy_account_deletion_mode)
        .unwrap_or(runtime.privacy.account_deletion_mode);
    let deletion_grace_period_days = effective_policy
        .as_ref()
        .map(|p| p.privacy_deletion_grace_period_days)
        .unwrap_or(runtime.privacy.deletion_grace_period_days);

    let payload = UiConfigResponse {
        brand_name: runtime.branding.name.clone(),
        logo_url: runtime.branding.logo_url.clone(),
        primary_color: runtime.branding.primary_color.clone(),
        default_theme: runtime.branding.default_theme.clone(),
        languages,
        environment: resolve_deployment_environment(&runtime.oidc.issuer).to_owned(),
        issuer: runtime.oidc.issuer.clone(),
        oidc_discovery_url: runtime.oidc.endpoint("/.well-known/openid-configuration"),
        csrf_cookie_name: runtime.csrf_cookie_name.clone(),
        passkeys_enabled: runtime.webauthn.enabled,
        email_magic_link_enabled: email_caps.magic_link_enabled,
        email_otp_enabled: email_caps.otp_enabled,
        email_verification_enabled: email_caps.verification_enabled,
        password_enabled: runtime.password.enabled,
        password_registration_enabled: runtime.password.enabled
            && runtime.password.registration_enabled,
        registration_mode: registration_mode.as_str().to_owned(),
        invite_required: registration_mode == RegistrationMode::InviteOnly,
        impersonation_mode: runtime.impersonation.mode.as_str().to_owned(),
        data_export_enabled,
        account_deletion_mode: account_deletion_mode.as_str().to_owned(),
        deletion_grace_period_days,
        anti_abuse: AntiAbuseUiConfigDto {
            provider: runtime.anti_abuse.provider.as_str().to_owned(),
            site_key: runtime.anti_abuse.site_key.clone(),
        },
        telegram,
    };

    cached_public_json_response(&request_headers, &payload)
}
