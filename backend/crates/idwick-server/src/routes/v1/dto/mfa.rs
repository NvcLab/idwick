use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;
use uuid::Uuid;

use super::ProfileResponse;

// ---------------------------------------------------------------------------
// Multi-Factor Authentication (2FA) DTOs
// ---------------------------------------------------------------------------

/// Current user MFA (2FA) status returned by `GET /api/v1/profile/mfa`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MfaStatusResponse {
    pub enabled: bool,
    pub totp_enabled: bool,
    pub email_otp_enabled: bool,
    pub webauthn_enabled: bool,
    pub require_mfa_on_magic_link: bool,
    pub require_mfa_after_passkey: bool,
    pub backup_codes_remaining: u64,
    pub can_enable_email_otp: bool,
    pub can_enable_webauthn: bool,
    pub passkey_count: u64,
    pub has_verified_email: bool,
}

/// Request body for `PATCH /api/v1/profile/mfa/preferences`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct UpdateMfaPreferencesRequest {
    #[serde(default)]
    pub email_otp_enabled: Option<bool>,
    #[serde(default)]
    pub webauthn_enabled: Option<bool>,
    #[serde(default)]
    pub require_mfa_on_magic_link: Option<bool>,
    #[serde(default)]
    pub require_mfa_after_passkey: Option<bool>,
    /// Optional TOTP code, backup code, or password required when disabling the last active 2FA factor.
    #[serde(default)]
    pub verification_code: Option<String>,
}

impl std::fmt::Debug for UpdateMfaPreferencesRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateMfaPreferencesRequest")
            .field("email_otp_enabled", &self.email_otp_enabled)
            .field("webauthn_enabled", &self.webauthn_enabled)
            .field("require_mfa_on_magic_link", &self.require_mfa_on_magic_link)
            .field("require_mfa_after_passkey", &self.require_mfa_after_passkey)
            .field(
                "verification_code",
                &self.verification_code.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Response body for `PATCH /api/v1/profile/mfa/preferences`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct UpdateMfaPreferencesResponse {
    pub mfa: MfaStatusResponse,
    /// Returned only once if initial backup codes were generated when enabling the first 2FA factor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_codes: Option<Vec<String>>,
}

impl std::fmt::Debug for UpdateMfaPreferencesResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateMfaPreferencesResponse")
            .field("mfa", &self.mfa)
            .field(
                "backup_codes",
                &self.backup_codes.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Response body for `POST /api/v1/profile/mfa/totp/enroll/start`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct MfaTotpEnrollStartResponse {
    pub enrollment_token: String,
    pub secret: String,
    pub otpauth_uri: String,
    pub expires_in_secs: u64,
}

impl std::fmt::Debug for MfaTotpEnrollStartResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaTotpEnrollStartResponse")
            .field("enrollment_token", &"[REDACTED]")
            .field("secret", &"[REDACTED]")
            .field("otpauth_uri", &"[REDACTED]")
            .field("expires_in_secs", &self.expires_in_secs)
            .finish()
    }
}

/// Request body for `POST /api/v1/profile/mfa/totp/enroll/confirm`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct MfaTotpEnrollConfirmRequest {
    pub enrollment_token: String,
    pub code: String,
}

impl std::fmt::Debug for MfaTotpEnrollConfirmRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaTotpEnrollConfirmRequest")
            .field("enrollment_token", &"[REDACTED]")
            .field("code", &"[REDACTED]")
            .finish()
    }
}

/// Response body for `POST /api/v1/profile/mfa/totp/enroll/confirm`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct MfaTotpEnrollConfirmResponse {
    pub mfa: MfaStatusResponse,
    /// Single-use backup codes returned in plaintext exactly once upon enrollment.
    pub backup_codes: Vec<String>,
}

impl std::fmt::Debug for MfaTotpEnrollConfirmResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaTotpEnrollConfirmResponse")
            .field("mfa", &self.mfa)
            .field("backup_codes", &"[REDACTED]")
            .finish()
    }
}

/// Request body for `DELETE /api/v1/profile/mfa/totp`.
#[derive(Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct MfaDisableTotpRequest {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub backup_code: Option<String>,
}

impl std::fmt::Debug for MfaDisableTotpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaDisableTotpRequest")
            .field("code", &self.code.as_ref().map(|_| "[REDACTED]"))
            .field(
                "backup_code",
                &self.backup_code.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Request body for `POST /api/v1/profile/mfa/backup-codes/regenerate`.
#[derive(Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct MfaRegenerateBackupCodesRequest {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub backup_code: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
}

impl std::fmt::Debug for MfaRegenerateBackupCodesRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaRegenerateBackupCodesRequest")
            .field("code", &self.code.as_ref().map(|_| "[REDACTED]"))
            .field(
                "backup_code",
                &self.backup_code.as_ref().map(|_| "[REDACTED]"),
            )
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Response body for `POST /api/v1/profile/mfa/backup-codes/regenerate`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct MfaRegenerateBackupCodesResponse {
    pub backup_codes: Vec<String>,
    pub backup_codes_remaining: u64,
}

impl std::fmt::Debug for MfaRegenerateBackupCodesResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaRegenerateBackupCodesResponse")
            .field("backup_codes", &"[REDACTED]")
            .field("backup_codes_remaining", &self.backup_codes_remaining)
            .finish()
    }
}

/// Request body for `POST /api/v1/auth/mfa/challenge/info`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct MfaChallengeInfoRequest {
    pub mfa_challenge: String,
}

impl std::fmt::Debug for MfaChallengeInfoRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaChallengeInfoRequest")
            .field("mfa_challenge", &"[REDACTED]")
            .finish()
    }
}

/// Response body for `POST /api/v1/auth/mfa/challenge/info`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MfaChallengeInfoResponse {
    pub mfa_methods: Vec<String>,
    pub expires_in_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_to: Option<String>,
}

/// Request body for `POST /api/v1/auth/mfa/email/send`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct MfaEmailSendRequest {
    pub mfa_challenge: String,
    #[serde(default)]
    pub locale: Option<String>,
}

impl std::fmt::Debug for MfaEmailSendRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaEmailSendRequest")
            .field("mfa_challenge", &"[REDACTED]")
            .field("locale", &self.locale)
            .finish()
    }
}

/// Response body for `POST /api/v1/auth/mfa/email/send`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MfaEmailSendResponse {
    pub sent: bool,
    pub expires_in_secs: u64,
}

/// Request body for `POST /api/v1/auth/mfa/webauthn/start`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct MfaWebAuthnStartRequest {
    pub mfa_challenge: String,
}

impl std::fmt::Debug for MfaWebAuthnStartRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaWebAuthnStartRequest")
            .field("mfa_challenge", &"[REDACTED]")
            .finish()
    }
}

/// Response body for `POST /api/v1/auth/mfa/webauthn/start`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MfaWebAuthnStartResponse {
    pub options: Value,
    pub expires_in_secs: u64,
}

/// Request body for `POST /api/v1/auth/mfa/verify`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct MfaVerifyRequest {
    pub mfa_challenge: String,
    /// Second factor method: `"totp"`, `"email_otp"`, `"webauthn"`, or `"backup_code"`.
    pub method: String,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub credential: Option<Value>,
}

impl std::fmt::Debug for MfaVerifyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaVerifyRequest")
            .field("mfa_challenge", &"[REDACTED]")
            .field("method", &self.method)
            .field("code", &self.code.as_ref().map(|_| "[REDACTED]"))
            .field(
                "credential",
                &self.credential.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Response body for `POST /api/v1/auth/mfa/verify`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MfaVerifyResponse {
    pub user: ProfileResponse,
    pub session_id: Uuid,
    pub amr: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_to: Option<String>,
}
