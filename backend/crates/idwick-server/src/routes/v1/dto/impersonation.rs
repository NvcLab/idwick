use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

// =============================================================================
// Audited Admin Impersonation DTOs
// =============================================================================

/// Banner metadata embedded in `GET /api/v1/profile` when the current session is an impersonation session.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ActiveImpersonationBannerDto {
    pub session_id: Uuid,
    pub actor_user_id: Uuid,
    pub actor_display_name: Option<String>,
    pub actor_email: Option<String>,
    pub reason: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// Request body for `POST /api/v1/admin/impersonation/requests` (`admin_request` mode).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateImpersonationRequestBody {
    pub target_user_id: Uuid,
    pub reason: String,
    #[serde(default)]
    pub duration_minutes: Option<u32>,
}

/// Response body for `POST /api/v1/admin/impersonation/requests`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateImpersonationRequestResponse {
    pub request_id: String,
    pub verification_code: String,
    pub duration_minutes: u32,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// Response body for `GET /api/v1/admin/impersonation/requests/{request_id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ImpersonationRequestStatusResponse {
    pub request_id: String,
    /// One of `"pending"`, `"approved"`, `"denied"`, or `"expired"`.
    pub status: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub expires_at: Option<OffsetDateTime>,
}

/// Request body for `POST /api/v1/admin/impersonation/redeem-code` (`user_code` mode).
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct RedeemSupportCodeRequest {
    pub code: String,
    pub reason: String,
}

impl std::fmt::Debug for RedeemSupportCodeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedeemSupportCodeRequest")
            .field("code", &"[REDACTED]")
            .field("reason", &self.reason)
            .finish()
    }
}

/// Request body for `POST /api/v1/admin/impersonation/start` (`admin_only` mode).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DirectImpersonationStartRequest {
    pub target_user_id: Uuid,
    pub reason: String,
    #[serde(default)]
    pub duration_minutes: Option<u32>,
}

/// Response body when an impersonation session starts.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ImpersonationStartedResponse {
    pub session_id: Uuid,
    pub target_user_id: Uuid,
    pub actor_user_id: Uuid,
    pub reason: String,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// Response body for `POST /api/v1/auth/impersonation/stop`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ImpersonationStoppedResponse {
    pub stopped: bool,
    pub restored_admin_session: bool,
}

/// Pending admin impersonation request visible to the target user in `/profile`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PendingImpersonationRequestDto {
    pub request_id: String,
    pub actor_user_id: Uuid,
    pub actor_display_name: Option<String>,
    pub actor_email: Option<String>,
    pub reason: String,
    pub duration_minutes: u32,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// Metadata for an active unused user-generated support code (never exposes raw code after creation).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ActiveSupportCodeSummaryDto {
    pub duration_minutes: u32,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// Active impersonation session visible to the target user in `/profile` (with kill switch).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ActiveSupportSessionDto {
    pub session_id: Uuid,
    pub actor_user_id: Uuid,
    pub actor_display_name: Option<String>,
    pub actor_email: Option<String>,
    pub reason: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// Response body for `GET /api/v1/profile/impersonation`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProfileImpersonationStatusResponse {
    pub mode: String,
    pub pending_requests: Vec<PendingImpersonationRequestDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_support_code: Option<ActiveSupportCodeSummaryDto>,
    pub active_sessions: Vec<ActiveSupportSessionDto>,
}

/// Request body for `POST /api/v1/profile/impersonation/requests/{request_id}/approve`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct ApproveImpersonationRequestBody {
    pub verification_code: String,
}

impl std::fmt::Debug for ApproveImpersonationRequestBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApproveImpersonationRequestBody")
            .field("verification_code", &"[REDACTED]")
            .finish()
    }
}

/// Response body for approve/deny impersonation request endpoints.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ImpersonationDecisionResponse {
    pub status: String,
}

/// Request body for `POST /api/v1/profile/impersonation/support-code`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct GenerateSupportCodeRequest {
    #[serde(default)]
    pub duration_minutes: Option<u32>,
}

/// Response body for `POST /api/v1/profile/impersonation/support-code` (raw code returned ONCE).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GenerateSupportCodeResponse {
    pub code: String,
    pub duration_minutes: u32,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// Response body for `DELETE /api/v1/profile/impersonation/support-code` and session terminate kill switch.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ImpersonationRevokedResponse {
    pub revoked: bool,
}
