use idwick_core::domain::{Session, User, UserIdentity};
use idwick_core::ports::ProviderKind;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::{ActiveImpersonationBannerDto, deserialize_double_option};

/// Public discovery metadata for an enabled authentication provider.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProviderInfoDto {
    pub id: String,
    pub display_name: String,
    pub kind: String,
    pub login_url: String,
}

impl ProviderInfoDto {
    #[must_use]
    pub fn from_provider(id: &str, display_name: &str, kind: ProviderKind) -> Self {
        Self {
            id: id.to_owned(),
            display_name: display_name.to_owned(),
            kind: kind.as_str().to_owned(),
            login_url: format!("/api/v1/auth/{id}/login"),
        }
    }
}

/// Response body for `GET /api/v1/auth/providers`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProvidersListResponse {
    pub providers: Vec<ProviderInfoDto>,
    pub passkeys_enabled: bool,
}

/// Linked external identity summary exposed inside `ProfileResponse`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LinkedIdentityDto {
    pub id: Uuid,
    pub provider: String,
    pub provider_user_id: String,
    #[serde(with = "time::serde::rfc3339")]
    pub linked_at: OffsetDateTime,
}

impl From<&UserIdentity> for LinkedIdentityDto {
    fn from(identity: &UserIdentity) -> Self {
        Self {
            id: identity.id.as_uuid(),
            provider: identity.provider.clone(),
            provider_user_id: identity.provider_user_id.clone(),
            linked_at: identity.linked_at,
        }
    }
}

fn default_active_status() -> String {
    "active".to_owned()
}

/// Authenticated user profile DTO returned by `GET /api/v1/profile` and `PATCH /api/v1/profile`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProfileResponse {
    pub id: Uuid,
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub avatar_url: Option<String>,
    pub email: Option<String>,
    pub email_verified: bool,
    pub has_password: bool,
    pub role: String,
    #[serde(default = "default_active_status")]
    pub status: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub deletion_requested_at: Option<OffsetDateTime>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub scheduled_deletion_at: Option<OffsetDateTime>,
    pub locale: Option<String>,
    pub zoneinfo: Option<String>,
    pub preferences: Value,
    pub identities: Vec<LinkedIdentityDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub impersonation: Option<ActiveImpersonationBannerDto>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl ProfileResponse {
    #[must_use]
    pub fn from_domain(user: &User, identities: &[UserIdentity]) -> Self {
        Self {
            id: user.id.as_uuid(),
            username: user.username.clone(),
            display_name: user.display_name.clone(),
            avatar_url: user.avatar_url.clone(),
            email: user.email.clone(),
            email_verified: user.email_verified_at.is_some(),
            has_password: false,
            role: user.role.as_str().to_owned(),
            status: user.status.as_str().to_owned(),
            deletion_requested_at: user.deletion_requested_at,
            scheduled_deletion_at: user.scheduled_deletion_at,
            locale: user.locale.clone(),
            zoneinfo: user.zoneinfo.clone(),
            preferences: user.preferences.clone(),
            identities: identities.iter().map(LinkedIdentityDto::from).collect(),
            impersonation: None,
            created_at: user.created_at,
            updated_at: user.updated_at,
        }
    }

    #[must_use]
    pub const fn with_has_password(mut self, has_password: bool) -> Self {
        self.has_password = has_password;
        self
    }

    #[must_use]
    pub fn with_impersonation(
        mut self,
        impersonation: Option<ActiveImpersonationBannerDto>,
    ) -> Self {
        self.impersonation = impersonation;
        self
    }
}

/// Request body for `PATCH /api/v1/profile`.
///
/// Nullable string fields use tri-state semantics: omit to leave unchanged, pass `null` to clear,
/// or pass a string to update. `preferences` replaces the entire JSON object (`<= 4096` bytes).
#[derive(Debug, Clone, Default, Deserialize, Serialize, ToSchema)]
pub struct PatchProfileRequest {
    #[serde(default, deserialize_with = "deserialize_double_option")]
    #[schema(value_type = Option<String>, nullable = true)]
    pub username: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    #[schema(value_type = Option<String>, nullable = true)]
    pub display_name: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    #[schema(value_type = Option<String>, nullable = true)]
    pub avatar_url: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    #[schema(value_type = Option<String>, nullable = true)]
    pub locale: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    #[schema(value_type = Option<String>, nullable = true)]
    pub zoneinfo: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    #[schema(value_type = Option<Object>)]
    pub preferences: Option<Option<Value>>,
}

/// Response body returned by `GET /api/v1/auth/{provider}/callback` when `Accept: application/json`
/// is requested and no `return_to` redirect target was specified.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AuthCallbackResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<ProfileResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<Uuid>,
    pub created: bool,
    #[serde(default)]
    pub mfa_required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mfa_challenge: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mfa_methods: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mfa_expires_in_secs: Option<u64>,
}

/// Response body for `POST /api/v1/auth/logout`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LogoutResponse {
    pub logged_out: bool,
}

/// Optional request body for `POST /api/v1/profile/identities/{provider}/link`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct LinkIdentityStartRequest {
    /// Optional relative path (defaults to `/profile`) to redirect to after linking completes.
    pub return_to: Option<String>,
}

/// Response body for `POST /api/v1/profile/identities/{provider}/link`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LinkIdentityStartResponse {
    pub authorization_url: String,
}

/// Response body for `DELETE /api/v1/profile/identities/{identity_id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UnlinkIdentityResponse {
    pub unlinked: bool,
    pub identity_id: Uuid,
}

/// Coarse device category parsed locally from a session's `User-Agent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeviceTypeDto {
    Desktop,
    Mobile,
    Tablet,
    Bot,
    Unknown,
}

impl From<idwick_core::domain::DeviceType> for DeviceTypeDto {
    fn from(value: idwick_core::domain::DeviceType) -> Self {
        match value {
            idwick_core::domain::DeviceType::Desktop => Self::Desktop,
            idwick_core::domain::DeviceType::Mobile => Self::Mobile,
            idwick_core::domain::DeviceType::Tablet => Self::Tablet,
            idwick_core::domain::DeviceType::Bot => Self::Bot,
            idwick_core::domain::DeviceType::Unknown => Self::Unknown,
        }
    }
}

/// Active SSO session representation (never exposes `session_hash`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SessionDto {
    pub id: Uuid,
    pub user_agent: Option<String>,
    pub device_type: DeviceTypeDto,
    pub browser: Option<String>,
    pub os: Option<String>,
    pub ip_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    pub amr: Vec<String>,
    pub acr: String,
    #[serde(with = "time::serde::rfc3339")]
    pub auth_time: OffsetDateTime,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub step_up_at: Option<OffsetDateTime>,
    pub is_current: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

impl SessionDto {
    #[must_use]
    pub fn from_domain(session: &Session, is_current: bool) -> Self {
        let sanitized_ua = idwick_core::domain::sanitize_user_agent(session.user_agent.as_deref());
        let parsed = idwick_core::domain::parse_user_agent(sanitized_ua.as_deref());
        Self {
            id: session.id.as_uuid(),
            user_agent: sanitized_ua,
            device_type: DeviceTypeDto::from(parsed.device_type),
            browser: parsed.browser,
            os: parsed.os,
            ip_address: session.ip_address.clone(),
            location: None,
            amr: session.amr.clone(),
            acr: session.acr.clone(),
            auth_time: session.auth_time,
            step_up_at: session.step_up_at,
            is_current,
            created_at: session.created_at,
            last_seen_at: session.last_seen_at,
            expires_at: session.expires_at,
        }
    }

    #[must_use]
    pub fn with_location(mut self, location: Option<String>) -> Self {
        self.location = location;
        self
    }
}

/// Response body for `GET /api/v1/sessions`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SessionsListResponse {
    pub sessions: Vec<SessionDto>,
}

/// Response body for `DELETE /api/v1/sessions/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RevokeSessionResponse {
    pub revoked: bool,
    pub session_id: Uuid,
}

/// Response body for `DELETE /api/v1/sessions`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RevokeOtherSessionsResponse {
    pub revoked_count: u64,
}

// =============================================================================
// Internal Service API DTOs (`/internal/*`)
// =============================================================================

/// Request body for `POST /internal/users/batch`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct InternalUsersBatchRequest {
    /// List of user UUIDs to resolve (min 1, max 100).
    pub user_ids: Vec<Uuid>,
}

/// Minimal public profile fields returned by `POST /internal/users/batch`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct InternalPublicUserDto {
    pub id: Uuid,
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub avatar_url: Option<String>,
}

impl From<&User> for InternalPublicUserDto {
    fn from(user: &User) -> Self {
        Self {
            id: user.id.as_uuid(),
            username: user.username.clone(),
            display_name: user.display_name.clone(),
            avatar_url: user.avatar_url.clone(),
        }
    }
}

/// Response body for `POST /internal/users/batch`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct InternalUsersBatchResponse {
    pub users: Vec<InternalPublicUserDto>,
}

// =============================================================================
// UI Branding Config & OIDC Consent DTOs
// =============================================================================

/// Public Telegram authentication capabilities advertised via `GET /api/v1/ui/config`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TelegramUiConfigDto {
    pub enabled: bool,
    pub oidc_enabled: bool,
    pub widget_bot_id: Option<String>,
    pub widget_bot_username: Option<String>,
    pub otp_enabled: bool,
}

/// Supported UI language option returned by `GET /api/v1/ui/config`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LanguageOptionDto {
    pub code: String,
    pub label: String,
}

/// Public anti-abuse configuration advertised via `GET /api/v1/ui/config` (never includes secrets).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AntiAbuseUiConfigDto {
    /// Active provider: `"none"`, `"turnstile"`, `"hcaptcha"`, or `"pow"`.
    pub provider: String,
    /// Public site key for Turnstile / hCaptcha (never the secret key).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site_key: Option<String>,
}

/// Public branding and runtime metadata returned by `GET /api/v1/ui/config`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UiConfigResponse {
    pub brand_name: String,
    pub logo_url: Option<String>,
    pub primary_color: String,
    pub default_theme: String,
    pub languages: Vec<LanguageOptionDto>,
    /// Server-authoritative deployment environment: `"production" | "staging" | "development"`.
    #[serde(default = "default_ui_environment")]
    pub environment: String,
    pub issuer: String,
    pub oidc_discovery_url: String,
    pub csrf_cookie_name: String,
    pub passkeys_enabled: bool,
    pub email_magic_link_enabled: bool,
    pub email_otp_enabled: bool,
    pub email_verification_enabled: bool,
    pub password_enabled: bool,
    pub password_registration_enabled: bool,
    /// Active registration policy mode: `"open" | "invite_only" | "closed"`.
    pub registration_mode: String,
    /// Convenience flag (`true` when `registration_mode == "invite_only"`).
    pub invite_required: bool,
    /// Active admin impersonation mode: `"disabled" | "admin_request" | "user_code" | "admin_only"`.
    pub impersonation_mode: String,
    /// Whether signed-in users may download an allowlisted JSON personal data export.
    pub data_export_enabled: bool,
    /// Self-service account deletion mode: `"disabled" | "grace_period" | "immediate"`.
    pub account_deletion_mode: String,
    /// Grace period in days before scheduled account deletion executes (`1..=90`).
    pub deletion_grace_period_days: u32,
    pub anti_abuse: AntiAbuseUiConfigDto,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telegram: Option<TelegramUiConfigDto>,
}

fn default_ui_environment() -> String {
    "production".to_owned()
}

/// Public runtime capabilities and active feature flags returned by `GET /api/v1/meta/capabilities`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CapabilitiesResponse {
    /// Whether RFC 9126 Pushed Authorization Requests (`POST /oauth/par`) are enabled.
    pub par_enabled: bool,
    /// Whether PAR is globally required for all authorization requests.
    pub require_pushed_authorization_requests: bool,
    /// Whether user Personal Access Tokens (PATs) are enabled.
    pub pat_enabled: bool,
    /// Whether non-expiring Personal Access Tokens are permitted.
    pub pat_allow_non_expiring: bool,
    /// Maximum allowed Personal Access Token lifetime in days.
    pub pat_max_ttl_days: u32,
    /// Available API/PAT scopes (built-in scopes plus configured custom scopes).
    pub available_scopes: Vec<String>,
    /// Active MCP Dynamic Client Registration mode: `"disabled" | "initial_access_token" | "open"`.
    pub mcp_dcr_mode: String,
    /// Whether RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource`) is enabled.
    pub mcp_protected_resource_metadata_enabled: bool,
    /// Whether the optional Unified MCP Gateway (`POST /mcp`) is enabled.
    pub mcp_gateway_enabled: bool,
    /// Whether offline GeoIP enrichment is loaded and active.
    pub geoip_enabled: bool,
    /// Whether WebAuthn / Passkey authentication is enabled.
    pub passkeys_enabled: bool,
    /// Whether TOTP (authenticator app) 2FA is enabled.
    pub totp_enabled: bool,
    /// Whether email verification is enabled and backed by an active email sender.
    pub email_verification_enabled: bool,
    /// Effective registration governance mode: `"open" | "invite_only" | "closed"`.
    pub registration_mode: String,
}
