use idwick_core::domain::UserCredential;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::ProfileResponse;

// =============================================================================
// WebAuthn / Passkey Management & Passwordless Sign-In DTOs
// =============================================================================

/// Non-secret metadata for a registered Passkey (never exposes raw credential blobs).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PasskeyDto {
    pub id: Uuid,
    pub label: Option<String>,
    pub transports: Vec<String>,
    pub backup_eligible: bool,
    pub backup_state: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used_at: Option<OffsetDateTime>,
}

impl From<&UserCredential> for PasskeyDto {
    fn from(cred: &UserCredential) -> Self {
        Self {
            id: cred.id.as_uuid(),
            label: cred.label.clone(),
            transports: cred.transports.clone(),
            backup_eligible: cred.backup_eligible.unwrap_or(false),
            backup_state: cred.backup_state.unwrap_or(false),
            created_at: cred.created_at,
            last_used_at: cred.last_used_at,
        }
    }
}

/// Response body for `GET /api/v1/profile/passkeys`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PasskeysListResponse {
    pub passkeys: Vec<PasskeyDto>,
}

/// Optional request body for `POST /api/v1/profile/passkeys/register/start`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct PasskeyRegisterStartRequest {
    /// Optional friendly label for this passkey (1..=64 printable characters).
    #[serde(default)]
    pub label: Option<String>,
}

/// Response body for `POST /api/v1/profile/passkeys/register/start`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct PasskeyRegisterStartResponse {
    pub challenge_id: String,
    /// WebAuthn `PublicKeyCredentialCreationOptions` envelope (`{ publicKey: ... }`) for `navigator.credentials.create()`.
    #[schema(value_type = Object)]
    pub options: Value,
    pub expires_in_secs: u64,
}

impl std::fmt::Debug for PasskeyRegisterStartResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasskeyRegisterStartResponse")
            .field("challenge_id", &self.challenge_id)
            .field("options", &"[REDACTED]")
            .field("expires_in_secs", &self.expires_in_secs)
            .finish()
    }
}

/// Request body for `POST /api/v1/profile/passkeys/register/finish`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct PasskeyRegisterFinishRequest {
    pub challenge_id: String,
    /// Optional friendly label overriding any label provided at `register/start` (1..=64 printable chars).
    #[serde(default)]
    pub label: Option<String>,
    /// WebAuthn `RegisterPublicKeyCredential` JSON payload returned by `navigator.credentials.create()`.
    #[schema(value_type = Object)]
    pub credential: Value,
}

impl std::fmt::Debug for PasskeyRegisterFinishRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasskeyRegisterFinishRequest")
            .field("challenge_id", &self.challenge_id)
            .field("label", &self.label)
            .field("credential", &"[REDACTED]")
            .finish()
    }
}

/// Request body for `PATCH /api/v1/profile/passkeys/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UpdatePasskeyLabelRequest {
    /// New friendly label for the passkey (1..=64 printable characters).
    pub label: String,
}

/// Response body for `DELETE /api/v1/profile/passkeys/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DeletePasskeyResponse {
    pub deleted: bool,
    pub credential_id: Uuid,
}

/// Optional request body for `POST /api/v1/auth/passkey/login/start`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct PasskeyLoginStartRequest {
    /// Optional username hint for non-discoverable passkey sign-in; omitted for discoverable / Conditional UI login.
    #[serde(default)]
    pub username: Option<String>,
    /// Optional relative path (e.g. `/oauth/authorize?...`) to continue after sign-in.
    #[serde(default)]
    pub return_to: Option<String>,
}

/// Response body for `POST /api/v1/auth/passkey/login/start`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct PasskeyLoginStartResponse {
    pub challenge_id: String,
    /// WebAuthn `PublicKeyCredentialRequestOptions` envelope (`{ publicKey: ... }`) for `navigator.credentials.get()`.
    #[schema(value_type = Object)]
    pub options: Value,
    pub expires_in_secs: u64,
}

impl std::fmt::Debug for PasskeyLoginStartResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasskeyLoginStartResponse")
            .field("challenge_id", &self.challenge_id)
            .field("options", &"[REDACTED]")
            .field("expires_in_secs", &self.expires_in_secs)
            .finish()
    }
}

/// Request body for `POST /api/v1/auth/passkey/login/finish`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct PasskeyLoginFinishRequest {
    pub challenge_id: String,
    /// WebAuthn `PublicKeyCredential` assertion JSON returned by `navigator.credentials.get()`.
    #[schema(value_type = Object)]
    pub credential: Value,
    /// Optional relative path (e.g. `/oauth/authorize?...`) overriding any `return_to` passed at `login/start`.
    #[serde(default)]
    pub return_to: Option<String>,
}

impl std::fmt::Debug for PasskeyLoginFinishRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasskeyLoginFinishRequest")
            .field("challenge_id", &self.challenge_id)
            .field("credential", &"[REDACTED]")
            .field("return_to", &self.return_to)
            .finish()
    }
}

/// Response body for `POST /api/v1/auth/passkey/login/finish`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PasskeyAuthResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<ProfileResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<Uuid>,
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

// =============================================================================
// Email Magic Link, Email OTP, Email Verification & Admin SMTP DTOs
// =============================================================================

/// Request body for `POST /api/v1/auth/email/magic-link/start` and `POST /api/v1/auth/email/otp/start`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct EmailAuthStartRequest {
    pub email: String,
    /// Optional relative path (e.g. `/oauth/authorize?...`) to continue after sign-in.
    #[serde(default)]
    pub return_to: Option<String>,
    /// Optional locale hint (`en`, `ru`) for the outgoing email template.
    #[serde(default)]
    pub locale: Option<String>,
    /// Optional registration invite code (only its SHA-256 hash is persisted in the challenge).
    #[serde(default)]
    pub invite_code: Option<String>,
}

impl std::fmt::Debug for EmailAuthStartRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailAuthStartRequest")
            .field("email", &"[REDACTED]")
            .field("return_to", &self.return_to)
            .field("locale", &self.locale)
            .field(
                "invite_code",
                &self.invite_code.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Uniform anti-enumeration `202 Accepted` response returned by email start endpoints.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct EmailActionAcceptedResponse {
    pub status: String,
    pub expires_in_secs: u64,
}

/// Request body for `POST /api/v1/auth/email/magic-link/verify`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct EmailMagicLinkVerifyRequest {
    pub token: String,
    /// Optional relative path (e.g. `/oauth/authorize?...`) overriding any stored `return_to`.
    #[serde(default)]
    pub return_to: Option<String>,
    /// Optional fallback registration invite code if not supplied at magic-link start.
    #[serde(default)]
    pub invite_code: Option<String>,
}

impl std::fmt::Debug for EmailMagicLinkVerifyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailMagicLinkVerifyRequest")
            .field("token", &"[REDACTED]")
            .field("return_to", &self.return_to)
            .field(
                "invite_code",
                &self.invite_code.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Request body for `POST /api/v1/auth/email/otp/verify`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct EmailOtpVerifyRequest {
    pub email: String,
    pub code: String,
    /// Optional relative path (e.g. `/oauth/authorize?...`) overriding any stored `return_to`.
    #[serde(default)]
    pub return_to: Option<String>,
    /// Optional fallback registration invite code if not supplied at OTP start.
    #[serde(default)]
    pub invite_code: Option<String>,
}

impl std::fmt::Debug for EmailOtpVerifyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailOtpVerifyRequest")
            .field("email", &self.email)
            .field("code", &"[REDACTED]")
            .field("return_to", &self.return_to)
            .field(
                "invite_code",
                &self.invite_code.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Response body for `POST /api/v1/auth/email/magic-link/verify` and `POST /api/v1/auth/email/otp/verify`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct EmailAuthResponse {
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

/// Request body for `POST /api/v1/profile/email/verify/start`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct EmailVerifyStartRequest {
    /// Optional email address to verify (defaults to the authenticated user's current `email`).
    #[serde(default)]
    pub email: Option<String>,
}

/// Request body for `POST /api/v1/email/verify/confirm`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct EmailVerifyConfirmRequest {
    pub token: String,
}

impl std::fmt::Debug for EmailVerifyConfirmRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailVerifyConfirmRequest")
            .field("token", &"[REDACTED]")
            .finish()
    }
}

/// Response body for `POST /api/v1/email/verify/confirm`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct EmailVerifyConfirmResponse {
    pub verified: bool,
    pub email: String,
}

/// Request body for `POST /api/v1/profile/identities/email/start`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StartEmailIdentityLinkRequest {
    /// Email address to link as an `"email"` login identity on the authenticated account.
    pub email: String,
    /// Optional BCP-47 locale hint for the OTP email template.
    #[serde(default)]
    pub locale: Option<String>,
}

/// Response body for `POST /api/v1/profile/identities/email/start`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StartEmailIdentityLinkResponse {
    /// Opaque challenge identifier to submit alongside the 6-digit OTP code.
    pub challenge_id: String,
    /// Challenge lifetime in seconds.
    pub expires_in_secs: u64,
}

/// Request body for `POST /api/v1/profile/identities/email/confirm`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct ConfirmEmailIdentityLinkRequest {
    pub challenge_id: String,
    pub code: String,
}

impl std::fmt::Debug for ConfirmEmailIdentityLinkRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfirmEmailIdentityLinkRequest")
            .field("challenge_id", &"[REDACTED]")
            .field("code", &"[REDACTED]")
            .finish()
    }
}
