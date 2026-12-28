use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::ProfileResponse;

// =============================================================================
// Password Authentication & Anti-Abuse DTOs
// =============================================================================

/// Response body for `POST /api/v1/auth/anti-abuse/pow/challenge`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PowChallengeResponse {
    pub challenge: String,
    pub difficulty_bits: u8,
    pub expires_in_secs: u64,
}

/// Optional anti-abuse verification proof attached to public auth requests.
#[derive(Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct AntiAbusePayloadDto {
    /// CAPTCHA token returned by Cloudflare Turnstile or hCaptcha.
    #[serde(default)]
    pub token: Option<String>,
    /// Issued SHA-256 Proof-of-Work challenge.
    #[serde(default)]
    pub pow_challenge: Option<String>,
    /// Client-computed SHA-256 Proof-of-Work nonce.
    #[serde(default)]
    pub pow_nonce: Option<String>,
}

impl std::fmt::Debug for AntiAbusePayloadDto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AntiAbusePayloadDto")
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("pow_challenge", &self.pow_challenge)
            .field("pow_nonce", &self.pow_nonce)
            .finish()
    }
}

/// Request body for `POST /api/v1/auth/password/register`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct PasswordRegisterRequest {
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub return_to: Option<String>,
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default)]
    pub anti_abuse: Option<AntiAbusePayloadDto>,
    /// Optional registration invite code (required in `invite_only` mode; bypasses domain allowlist).
    #[serde(default)]
    pub invite_code: Option<String>,
}

impl std::fmt::Debug for PasswordRegisterRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordRegisterRequest")
            .field("email", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .field("display_name", &self.display_name)
            .field("return_to", &self.return_to)
            .field("locale", &self.locale)
            .field("anti_abuse", &self.anti_abuse)
            .field(
                "invite_code",
                &self.invite_code.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Response body for `POST /api/v1/auth/password/register`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PasswordRegisterResponse {
    /// `"authenticated"` when a session cookie was issued, or `"verification_required"` when
    /// email verification is required before signing in.
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<ProfileResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_to: Option<String>,
    pub email_verification_sent: bool,
}

/// Request body for `POST /api/v1/auth/password/login`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct PasswordLoginRequest {
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub return_to: Option<String>,
}

impl std::fmt::Debug for PasswordLoginRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordLoginRequest")
            .field("email", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .field("return_to", &self.return_to)
            .finish()
    }
}

/// Response body for `POST /api/v1/auth/password/login`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PasswordLoginResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<ProfileResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_to: Option<String>,
    #[serde(default)]
    pub mfa_required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mfa_challenge: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mfa_methods: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mfa_expires_in_secs: Option<u64>,
}

/// Request body for `POST /api/v1/auth/password/reset/start`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct PasswordResetStartRequest {
    pub email: String,
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default)]
    pub return_to: Option<String>,
    #[serde(default)]
    pub anti_abuse: Option<AntiAbusePayloadDto>,
}

impl std::fmt::Debug for PasswordResetStartRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordResetStartRequest")
            .field("email", &"[REDACTED]")
            .field("locale", &self.locale)
            .field("anti_abuse", &self.anti_abuse)
            .finish()
    }
}

/// Uniform anti-enumeration response body for `POST /api/v1/auth/password/reset/start`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PasswordResetStartResponse {
    pub status: String,
    pub expires_in_secs: u64,
}

/// Request body for `POST /api/v1/auth/password/reset/finish`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct PasswordResetFinishRequest {
    pub token: String,
    pub new_password: String,
}

impl std::fmt::Debug for PasswordResetFinishRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordResetFinishRequest")
            .field("token", &"[REDACTED]")
            .field("new_password", &"[REDACTED]")
            .finish()
    }
}

/// Response body for `POST /api/v1/auth/password/reset/finish`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PasswordResetFinishResponse {
    pub reset: bool,
}

/// Request body for `POST /api/v1/profile/password` (set or change password).
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct ProfilePasswordRequest {
    /// Required when the user already has a password credential set.
    #[serde(default)]
    pub current_password: Option<String>,
    pub new_password: String,
}

impl std::fmt::Debug for ProfilePasswordRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfilePasswordRequest")
            .field(
                "current_password",
                &self.current_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("new_password", &"[REDACTED]")
            .finish()
    }
}

/// Response body for `POST /api/v1/profile/password`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProfilePasswordResponse {
    pub has_password: bool,
    pub revoked_other_sessions: u64,
}

/// Request body for `DELETE /api/v1/profile/password`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct ProfilePasswordDeleteRequest {
    pub current_password: String,
}

impl std::fmt::Debug for ProfilePasswordDeleteRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfilePasswordDeleteRequest")
            .field("current_password", &"[REDACTED]")
            .finish()
    }
}

/// Response body for `DELETE /api/v1/profile/password`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProfilePasswordDeleteResponse {
    pub has_password: bool,
}

// =============================================================================
// Telegram Authentication & Admin Multi-Bot Registry DTOs
// =============================================================================

/// Request body for `POST /internal/auth/telegram-miniapp`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct InternalTelegramMiniAppRequest {
    /// Registered Telegram bot identifier matching the bot that issued `init_data`.
    pub bot_id: String,
    /// Raw URL-encoded `window.Telegram.WebApp.initData` query string.
    pub init_data: String,
    /// Optional registration invite code for new Telegram users.
    #[serde(default)]
    pub invite_code: Option<String>,
}

impl std::fmt::Debug for InternalTelegramMiniAppRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InternalTelegramMiniAppRequest")
            .field("bot_id", &self.bot_id)
            .field("init_data", &"[REDACTED]")
            .field(
                "invite_code",
                &self.invite_code.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Response body for `POST /internal/auth/telegram-miniapp`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct InternalTelegramMiniAppResponse {
    pub user: ProfileResponse,
    pub session_id: Uuid,
    pub session_token: String,
    #[serde(with = "time::serde::rfc3339")]
    pub session_expires_at: OffsetDateTime,
    pub created: bool,
}

impl std::fmt::Debug for InternalTelegramMiniAppResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InternalTelegramMiniAppResponse")
            .field("user", &self.user)
            .field("session_id", &self.session_id)
            .field("session_token", &"[REDACTED]")
            .field("session_expires_at", &self.session_expires_at)
            .field("created", &self.created)
            .finish()
    }
}

/// Request body for `POST /api/v1/auth/telegram/widget`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct TelegramLoginWidgetRequest {
    /// Optional registered bot ID (defaults to `providers.telegram.default_widget_bot_id` or first enabled bot).
    #[serde(default)]
    pub bot_id: Option<String>,
    pub id: i64,
    pub first_name: String,
    #[serde(default)]
    pub last_name: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub photo_url: Option<String>,
    pub auth_date: i64,
    pub hash: String,
    /// Optional relative path (e.g. `/oauth/authorize?...`) to continue after sign-in.
    #[serde(default)]
    pub return_to: Option<String>,
    /// Optional registration invite code for new Telegram users.
    #[serde(default)]
    pub invite_code: Option<String>,
}

impl std::fmt::Debug for TelegramLoginWidgetRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelegramLoginWidgetRequest")
            .field("bot_id", &self.bot_id)
            .field("id", &self.id)
            .field("first_name", &self.first_name)
            .field("last_name", &self.last_name)
            .field("username", &self.username)
            .field("photo_url", &self.photo_url)
            .field("auth_date", &self.auth_date)
            .field("hash", &"[REDACTED]")
            .field("return_to", &self.return_to)
            .field(
                "invite_code",
                &self.invite_code.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Response body for `POST /api/v1/auth/telegram/widget` and `POST /api/v1/auth/telegram/otp/verify`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TelegramAuthResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<ProfileResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<Uuid>,
    pub created: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_to: Option<String>,
    #[serde(default)]
    pub mfa_required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mfa_challenge: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mfa_methods: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mfa_expires_in_secs: Option<u64>,
}

/// Request body for `POST /api/v1/auth/telegram/otp/start`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct TelegramOtpStartRequest {
    /// Optional registered bot ID (defaults to `default_widget_bot_id` or first enabled bot).
    #[serde(default)]
    pub bot_id: Option<String>,
    /// Numeric Telegram user/chat ID (the user must have previously sent `/start` to the bot).
    #[serde(default)]
    pub telegram_user_id: Option<i64>,
    /// Optional Telegram `@username` (resolved against known/linked Telegram accounts when numeric ID is omitted).
    #[serde(default)]
    pub telegram_username: Option<String>,
    /// Optional registration invite code (only its SHA-256 hash is stored in the OTP challenge).
    #[serde(default)]
    pub invite_code: Option<String>,
}

impl std::fmt::Debug for TelegramOtpStartRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelegramOtpStartRequest")
            .field("bot_id", &self.bot_id)
            .field("telegram_user_id", &self.telegram_user_id)
            .field("telegram_username", &self.telegram_username)
            .field(
                "invite_code",
                &self.invite_code.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Response body for `POST /api/v1/auth/telegram/otp/start`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TelegramOtpStartResponse {
    pub challenge_id: String,
    pub expires_in_secs: u64,
}

/// Request body for `POST /api/v1/auth/telegram/otp/verify`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct TelegramOtpVerifyRequest {
    pub challenge_id: String,
    pub code: String,
    /// Optional relative path (e.g. `/oauth/authorize?...`) to continue after sign-in.
    #[serde(default)]
    pub return_to: Option<String>,
    /// Optional fallback registration invite code if not provided at OTP start.
    #[serde(default)]
    pub invite_code: Option<String>,
}

impl std::fmt::Debug for TelegramOtpVerifyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelegramOtpVerifyRequest")
            .field("challenge_id", &self.challenge_id)
            .field("code", &"[REDACTED]")
            .field("return_to", &self.return_to)
            .field(
                "invite_code",
                &self.invite_code.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Pending OIDC consent challenge details returned by `GET /api/v1/oidc/consent/{challenge}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ConsentChallengeResponse {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub user_email: Option<String>,
    pub user_display_name: Option<String>,
}

/// Request body for `POST /api/v1/oidc/consent/{challenge}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ConsentDecisionRequest {
    /// User decision: `"approve"` or `"deny"`.
    pub decision: String,
}

/// Response body for `POST /api/v1/oidc/consent/{challenge}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ConsentDecisionResponse {
    /// Validated OAuth2/OIDC `redirect_uri` carrying either `code` or `error=access_denied`.
    pub redirect_to: String,
}

/// Pending RFC 8628 device authorization details returned by `GET /api/v1/oidc/device`.
///
/// Custom `Debug` redacts `user_code` so codes never leak into logs.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct DeviceVerificationInfoResponse {
    pub client_id: String,
    pub client_name: String,
    pub scopes: Vec<String>,
    /// Canonical normalized `XXXX-XXXX` user code.
    pub user_code: String,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    pub user_email: Option<String>,
    pub user_display_name: Option<String>,
}

impl std::fmt::Debug for DeviceVerificationInfoResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceVerificationInfoResponse")
            .field("client_id", &self.client_id)
            .field("client_name", &self.client_name)
            .field("scopes", &self.scopes)
            .field("user_code", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field(
                "user_email",
                &self.user_email.as_ref().map(|_| "[REDACTED]"),
            )
            .field("user_display_name", &self.user_display_name)
            .finish()
    }
}

/// Request body for `POST /api/v1/oidc/device`.
///
/// Custom `Debug` redacts `user_code` so codes never leak into logs.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct DeviceDecisionRequest {
    /// User code displayed on the device (normalized server-side).
    pub user_code: String,
    /// User decision: `"approve"` or `"deny"`.
    pub decision: String,
}

impl std::fmt::Debug for DeviceDecisionRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceDecisionRequest")
            .field("user_code", &"[REDACTED]")
            .field("decision", &self.decision)
            .finish()
    }
}

/// Response body for `POST /api/v1/oidc/device`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DeviceDecisionResponse {
    /// Resolution status: `"approved"` or `"denied"`.
    pub status: String,
}
