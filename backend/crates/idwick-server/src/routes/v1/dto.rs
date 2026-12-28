use idwick_core::domain::{
    AuditLogEntry, OAuthClient, Session, TelegramBot, User, UserCredential, UserIdentity,
};
use idwick_core::ports::ProviderKind;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

/// Serde helper for tri-state JSON patch fields:
/// - field omitted -> `None` (no change)
/// - field set to `null` -> `Some(None)` (clear value)
/// - field set to value -> `Some(Some(val))` (update value)
pub fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}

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
    pub amr: Vec<String>,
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
            amr: session.amr.clone(),
            is_current,
            created_at: session.created_at,
            last_seen_at: session.last_seen_at,
            expires_at: session.expires_at,
        }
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
// Admin API DTOs (`/api/v1/admin/*`)
// =============================================================================

/// OAuth2/OIDC client representation returned by Admin API endpoints (never exposes secret hash).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminClientDto {
    pub client_id: String,
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub allowed_scopes: Vec<String>,
    pub allowed_grants: Vec<String>,
    pub signing_algorithm: String,
    pub is_public: bool,
    pub has_secret: bool,
    pub backchannel_logout_uri: Option<String>,
    pub backchannel_logout_session_required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_claims_config: Option<CustomClaimsConfigDto>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl From<&OAuthClient> for AdminClientDto {
    fn from(client: &OAuthClient) -> Self {
        Self {
            client_id: client.client_id.as_str().to_owned(),
            name: client.name.clone(),
            redirect_uris: client.redirect_uris.clone(),
            post_logout_redirect_uris: client.post_logout_redirect_uris.clone(),
            allowed_scopes: client.allowed_scopes.clone(),
            allowed_grants: client.allowed_grants.clone(),
            signing_algorithm: client.signing_algorithm.as_str().to_owned(),
            is_public: client.is_public,
            has_secret: client.client_secret_hash.is_some(),
            backchannel_logout_uri: client.backchannel_logout_uri.clone(),
            backchannel_logout_session_required: client.backchannel_logout_session_required,
            custom_claims_config: client
                .custom_claims_config
                .as_ref()
                .map(CustomClaimsConfigDto::from),
            created_at: client.created_at,
            updated_at: client.updated_at,
        }
    }
}

/// Response body for `GET /api/v1/admin/clients`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminClientsListResponse {
    pub clients: Vec<AdminClientDto>,
}

/// Request body for `POST /api/v1/admin/clients`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateAdminClientRequest {
    pub client_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    #[serde(default)]
    pub allowed_scopes: Vec<String>,
    #[serde(default)]
    pub allowed_grants: Option<Vec<String>>,
    #[serde(default)]
    pub signing_algorithm: Option<String>,
    #[serde(default)]
    pub is_public: bool,
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
    #[serde(default)]
    pub backchannel_logout_session_required: bool,
    #[serde(default)]
    pub custom_claims_config: Option<CustomClaimsConfigDto>,
}

/// Response body for `POST /api/v1/admin/clients` (plaintext `client_secret` returned ONCE).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateAdminClientResponse {
    pub client: AdminClientDto,
    /// Plaintext client secret returned only on initial creation of confidential clients.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
}

/// Request body for `PATCH /api/v1/admin/clients/{client_id}`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct UpdateAdminClientRequest {
    pub name: Option<String>,
    pub redirect_uris: Option<Vec<String>>,
    pub post_logout_redirect_uris: Option<Vec<String>>,
    pub allowed_scopes: Option<Vec<String>>,
    pub allowed_grants: Option<Vec<String>>,
    pub signing_algorithm: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    #[schema(value_type = Option<String>, nullable = true)]
    pub backchannel_logout_uri: Option<Option<String>>,
    #[serde(default)]
    pub backchannel_logout_session_required: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    #[schema(value_type = Option<CustomClaimsConfigDto>, nullable = true)]
    pub custom_claims_config: Option<Option<CustomClaimsConfigDto>>,
}

/// Response body for `POST /api/v1/admin/clients/{client_id}/rotate-secret`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RotateClientSecretResponse {
    pub client_id: String,
    /// Newly generated plaintext client secret returned ONCE.
    pub client_secret: String,
    #[serde(with = "time::serde::rfc3339")]
    pub rotated_at: OffsetDateTime,
}

/// Response body for `DELETE /api/v1/admin/clients/{client_id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DeleteAdminClientResponse {
    pub deleted: bool,
    pub client_id: String,
}

/// Summary user DTO returned in paginated admin listings.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminUserSummaryDto {
    pub id: Uuid,
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub avatar_url: Option<String>,
    pub email: Option<String>,
    pub email_verified: bool,
    pub role: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl From<&User> for AdminUserSummaryDto {
    fn from(user: &User) -> Self {
        Self {
            id: user.id.as_uuid(),
            username: user.username.clone(),
            display_name: user.display_name.clone(),
            avatar_url: user.avatar_url.clone(),
            email: user.email.clone(),
            email_verified: user.email_verified_at.is_some(),
            role: user.role.as_str().to_owned(),
            created_at: user.created_at,
            updated_at: user.updated_at,
        }
    }
}

/// Response body for `GET /api/v1/admin/users`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminUsersListResponse {
    pub users: Vec<AdminUserSummaryDto>,
    pub total: u64,
    pub limit: u32,
    pub offset: u64,
}

/// Admin view of a user session (includes `revoked_at`, never exposes `session_hash`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminSessionDto {
    pub id: Uuid,
    pub user_agent: Option<String>,
    pub device_type: DeviceTypeDto,
    pub browser: Option<String>,
    pub os: Option<String>,
    pub ip_address: Option<String>,
    pub amr: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub revoked_at: Option<OffsetDateTime>,
}

impl From<&Session> for AdminSessionDto {
    fn from(session: &Session) -> Self {
        let sanitized_ua = idwick_core::domain::sanitize_user_agent(session.user_agent.as_deref());
        let parsed = idwick_core::domain::parse_user_agent(sanitized_ua.as_deref());
        Self {
            id: session.id.as_uuid(),
            user_agent: sanitized_ua,
            device_type: DeviceTypeDto::from(parsed.device_type),
            browser: parsed.browser,
            os: parsed.os,
            ip_address: session.ip_address.clone(),
            amr: session.amr.clone(),
            created_at: session.created_at,
            last_seen_at: session.last_seen_at,
            expires_at: session.expires_at,
            revoked_at: session.revoked_at,
        }
    }
}

/// Detailed user view returned by `GET /api/v1/admin/users/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminUserDetailResponse {
    pub user: ProfileResponse,
    pub sessions: Vec<AdminSessionDto>,
}

/// Request body for `PATCH /api/v1/admin/users/{id}/role`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UpdateUserRoleRequest {
    /// Target role: `"user"` or `"admin"`.
    pub role: String,
}

/// Response body for `PATCH /api/v1/admin/users/{id}/role`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UpdateUserRoleResponse {
    pub user: AdminUserSummaryDto,
}

/// Response body for `POST /api/v1/admin/users/{id}/revoke-sessions`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminRevokeUserSessionsResponse {
    pub user_id: Uuid,
    pub revoked_count: u64,
}

/// Audit log record DTO returned by `GET /api/v1/admin/audit-logs`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AuditLogEntryDto {
    pub id: Uuid,
    pub user_id: Option<Uuid>,
    pub event_type: String,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub metadata: Value,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

impl From<&AuditLogEntry> for AuditLogEntryDto {
    fn from(entry: &AuditLogEntry) -> Self {
        Self {
            id: entry.id.as_uuid(),
            user_id: entry.user_id.map(|id| id.as_uuid()),
            event_type: entry.event_type.clone(),
            ip_address: entry.ip_address.clone(),
            user_agent: entry.user_agent.clone(),
            metadata: entry.metadata.clone(),
            created_at: entry.created_at,
        }
    }
}

/// Response body for `GET /api/v1/admin/audit-logs`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AuditLogsListResponse {
    pub entries: Vec<AuditLogEntryDto>,
    pub total: u64,
    pub limit: u32,
    pub offset: u64,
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
    pub issuer: String,
    pub oidc_discovery_url: String,
    pub csrf_cookie_name: String,
    pub passkeys_enabled: bool,
    pub email_magic_link_enabled: bool,
    pub email_otp_enabled: bool,
    pub email_verification_enabled: bool,
    pub password_enabled: bool,
    pub password_registration_enabled: bool,
    /// Active admin impersonation mode: `"disabled" | "admin_request" | "user_code" | "admin_only"`.
    pub impersonation_mode: String,
    pub anti_abuse: AntiAbuseUiConfigDto,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telegram: Option<TelegramUiConfigDto>,
}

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
}

impl std::fmt::Debug for InternalTelegramMiniAppRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InternalTelegramMiniAppRequest")
            .field("bot_id", &self.bot_id)
            .field("init_data", &"[REDACTED]")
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
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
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
}

impl std::fmt::Debug for TelegramOtpVerifyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelegramOtpVerifyRequest")
            .field("challenge_id", &self.challenge_id)
            .field("code", &"[REDACTED]")
            .field("return_to", &self.return_to)
            .finish()
    }
}

/// Admin representation of a registered Telegram bot (never exposes bot tokens or ciphertext).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminTelegramBotDto {
    pub bot_id: String,
    pub bot_username: String,
    pub enabled: bool,
    pub kek_version: i16,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl From<&TelegramBot> for AdminTelegramBotDto {
    fn from(bot: &TelegramBot) -> Self {
        Self {
            bot_id: bot.bot_id.as_str().to_owned(),
            bot_username: bot.bot_username.clone(),
            enabled: bot.enabled,
            kek_version: bot.kek_version,
            created_at: bot.created_at,
            updated_at: bot.updated_at,
        }
    }
}

/// Response body for `GET /api/v1/admin/telegram-bots`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminTelegramBotsListResponse {
    pub bots: Vec<AdminTelegramBotDto>,
}

/// Request body for `POST /api/v1/admin/telegram-bots`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateAdminTelegramBotRequest {
    pub bot_id: String,
    pub bot_username: String,
    pub bot_token: String,
    #[serde(default)]
    pub enabled: Option<bool>,
}

impl std::fmt::Debug for CreateAdminTelegramBotRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateAdminTelegramBotRequest")
            .field("bot_id", &self.bot_id)
            .field("bot_username", &self.bot_username)
            .field("bot_token", &"[REDACTED]")
            .field("enabled", &self.enabled)
            .finish()
    }
}

/// Request body for `PATCH /api/v1/admin/telegram-bots/{bot_id}`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct UpdateAdminTelegramBotRequest {
    #[serde(default)]
    pub bot_username: Option<String>,
    #[serde(default)]
    pub bot_token: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

impl std::fmt::Debug for UpdateAdminTelegramBotRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateAdminTelegramBotRequest")
            .field("bot_username", &self.bot_username)
            .field("bot_token", &self.bot_token.as_ref().map(|_| "[REDACTED]"))
            .field("enabled", &self.enabled)
            .finish()
    }
}

/// Response body for `DELETE /api/v1/admin/telegram-bots/{bot_id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DeleteAdminTelegramBotResponse {
    pub deleted: bool,
    pub bot_id: String,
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
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct EmailAuthStartRequest {
    pub email: String,
    /// Optional relative path (e.g. `/oauth/authorize?...`) to continue after sign-in.
    #[serde(default)]
    pub return_to: Option<String>,
    /// Optional locale hint (`en`, `ru`) for the outgoing email template.
    #[serde(default)]
    pub locale: Option<String>,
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
}

impl std::fmt::Debug for EmailMagicLinkVerifyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailMagicLinkVerifyRequest")
            .field("token", &"[REDACTED]")
            .field("return_to", &self.return_to)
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
}

impl std::fmt::Debug for EmailOtpVerifyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailOtpVerifyRequest")
            .field("email", &self.email)
            .field("code", &"[REDACTED]")
            .field("return_to", &self.return_to)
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

/// Admin view of the effective SMTP configuration (`GET /api/v1/admin/email/smtp`).
/// Never exposes plaintext SMTP passwords.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminEmailSmtpConfigResponse {
    /// Effective configuration source: `"database"`, `"config"`, `"dev_log"`, or `"none"`.
    pub source: String,
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub has_password: bool,
    /// Transport security mode: `"starttls"`, `"smtps"`, or `"none"`.
    pub tls_mode: String,
    pub from_address: String,
    pub from_name: Option<String>,
    pub timeout_secs: u64,
    pub magic_link_enabled: bool,
    pub otp_enabled: bool,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub updated_at: Option<OffsetDateTime>,
}

/// Request body for `PUT /api/v1/admin/email/smtp`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct UpsertAdminEmailSmtpRequest {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub username: Option<String>,
    /// Optional SMTP password. Omit to keep the existing encrypted password; pass `""` with `clear_password: true` to clear.
    #[serde(default)]
    pub password: Option<String>,
    /// Set to `true` to remove the stored SMTP password (e.g. for unauthenticated local Mailpit).
    #[serde(default)]
    pub clear_password: bool,
    /// Transport security mode: `"starttls"`, `"smtps"`, or `"none"`.
    pub tls_mode: String,
    pub from_address: String,
    #[serde(default)]
    pub from_name: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub magic_link_enabled: Option<bool>,
    #[serde(default)]
    pub otp_enabled: Option<bool>,
}

impl std::fmt::Debug for UpsertAdminEmailSmtpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpsertAdminEmailSmtpRequest")
            .field("enabled", &self.enabled)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("clear_password", &self.clear_password)
            .field("tls_mode", &self.tls_mode)
            .field("from_address", &self.from_address)
            .field("from_name", &self.from_name)
            .field("timeout_secs", &self.timeout_secs)
            .field("magic_link_enabled", &self.magic_link_enabled)
            .field("otp_enabled", &self.otp_enabled)
            .finish()
    }
}

/// Response body for `DELETE /api/v1/admin/email/smtp`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DeleteAdminEmailSmtpResponse {
    pub deleted: bool,
}

/// Request body for `POST /api/v1/admin/email/smtp/test`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TestAdminEmailSmtpRequest {
    pub to: String,
    #[serde(default)]
    pub locale: Option<String>,
}

/// Response body for `POST /api/v1/admin/email/smtp/test`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TestAdminEmailSmtpResponse {
    pub sent: bool,
    pub to: String,
}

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

// =============================================================================
// Per-Client RBAC Roles & Custom Claims DTOs
// =============================================================================

/// OIDC surface targeted by a custom claim mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ClaimTargetDto {
    IdToken,
    AccessToken,
    Userinfo,
}

impl From<idwick_core::domain::ClaimTarget> for ClaimTargetDto {
    fn from(value: idwick_core::domain::ClaimTarget) -> Self {
        match value {
            idwick_core::domain::ClaimTarget::IdToken => Self::IdToken,
            idwick_core::domain::ClaimTarget::AccessToken => Self::AccessToken,
            idwick_core::domain::ClaimTarget::Userinfo => Self::Userinfo,
        }
    }
}

impl From<ClaimTargetDto> for idwick_core::domain::ClaimTarget {
    fn from(value: ClaimTargetDto) -> Self {
        match value {
            ClaimTargetDto::IdToken => Self::IdToken,
            ClaimTargetDto::AccessToken => Self::AccessToken,
            ClaimTargetDto::Userinfo => Self::Userinfo,
        }
    }
}

/// Safe allowlisted user attribute source for a custom claim mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CustomClaimSourceDto {
    Username,
    DisplayName,
    Email,
    EmailVerified,
    Locale,
    Zoneinfo,
    GlobalRole,
    Preference { key: String },
}

impl From<&idwick_core::domain::CustomClaimSource> for CustomClaimSourceDto {
    fn from(value: &idwick_core::domain::CustomClaimSource) -> Self {
        match value {
            idwick_core::domain::CustomClaimSource::Username => Self::Username,
            idwick_core::domain::CustomClaimSource::DisplayName => Self::DisplayName,
            idwick_core::domain::CustomClaimSource::Email => Self::Email,
            idwick_core::domain::CustomClaimSource::EmailVerified => Self::EmailVerified,
            idwick_core::domain::CustomClaimSource::Locale => Self::Locale,
            idwick_core::domain::CustomClaimSource::Zoneinfo => Self::Zoneinfo,
            idwick_core::domain::CustomClaimSource::GlobalRole => Self::GlobalRole,
            idwick_core::domain::CustomClaimSource::Preference { key } => {
                Self::Preference { key: key.clone() }
            }
        }
    }
}

impl From<CustomClaimSourceDto> for idwick_core::domain::CustomClaimSource {
    fn from(value: CustomClaimSourceDto) -> Self {
        match value {
            CustomClaimSourceDto::Username => Self::Username,
            CustomClaimSourceDto::DisplayName => Self::DisplayName,
            CustomClaimSourceDto::Email => Self::Email,
            CustomClaimSourceDto::EmailVerified => Self::EmailVerified,
            CustomClaimSourceDto::Locale => Self::Locale,
            CustomClaimSourceDto::Zoneinfo => Self::Zoneinfo,
            CustomClaimSourceDto::GlobalRole => Self::GlobalRole,
            CustomClaimSourceDto::Preference { key } => Self::Preference { key },
        }
    }
}

/// Single custom claim mapping rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CustomClaimMappingDto {
    pub claim: String,
    pub source: CustomClaimSourceDto,
    pub targets: Vec<ClaimTargetDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_scope: Option<String>,
}

/// Declarative per-client RBAC and custom claims configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CustomClaimsConfigDto {
    #[serde(default)]
    pub include_roles_without_scope: bool,
    #[serde(default = "default_dto_true")]
    pub include_global_role: bool,
    #[serde(default)]
    pub mappings: Vec<CustomClaimMappingDto>,
}

const fn default_dto_true() -> bool {
    true
}

impl From<&idwick_core::domain::CustomClaimsConfig> for CustomClaimsConfigDto {
    fn from(cfg: &idwick_core::domain::CustomClaimsConfig) -> Self {
        Self {
            include_roles_without_scope: cfg.include_roles_without_scope,
            include_global_role: cfg.include_global_role,
            mappings: cfg
                .mappings
                .iter()
                .map(|m| CustomClaimMappingDto {
                    claim: m.claim.clone(),
                    source: CustomClaimSourceDto::from(&m.source),
                    targets: m
                        .targets
                        .iter()
                        .copied()
                        .map(ClaimTargetDto::from)
                        .collect(),
                    required_scope: m.required_scope.clone(),
                })
                .collect(),
        }
    }
}

impl From<CustomClaimsConfigDto> for idwick_core::domain::CustomClaimsConfig {
    fn from(dto: CustomClaimsConfigDto) -> Self {
        Self {
            include_roles_without_scope: dto.include_roles_without_scope,
            include_global_role: dto.include_global_role,
            mappings: dto
                .mappings
                .into_iter()
                .map(|m| idwick_core::domain::CustomClaimMapping {
                    claim: m.claim,
                    source: idwick_core::domain::CustomClaimSource::from(m.source),
                    targets: m
                        .targets
                        .into_iter()
                        .map(idwick_core::domain::ClaimTarget::from)
                        .collect(),
                    required_scope: m.required_scope,
                })
                .collect(),
        }
    }
}

/// Per-client role assignment returned by Admin RBAC endpoints.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UserClientRoleDto {
    pub user_id: Uuid,
    pub client_id: String,
    pub role: String,
    pub granted_by: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

impl From<&idwick_core::domain::ClientRoleAssignment> for UserClientRoleDto {
    fn from(a: &idwick_core::domain::ClientRoleAssignment) -> Self {
        Self {
            user_id: a.user_id.as_uuid(),
            client_id: a.client_id.as_str().to_owned(),
            role: a.role.clone(),
            granted_by: a.granted_by.map(|id| id.as_uuid()),
            created_at: a.created_at,
        }
    }
}

/// Response body for `GET /api/v1/admin/users/{id}/roles`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminUserRolesResponse {
    pub user_id: Uuid,
    pub roles: Vec<UserClientRoleDto>,
}

/// Request body for `POST /api/v1/admin/users/{id}/roles`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GrantUserClientRoleRequest {
    pub client_id: String,
    pub role: String,
}

/// Response body for `DELETE /api/v1/admin/users/{id}/roles/{client_id}/{role}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RevokeUserClientRoleResponse {
    pub revoked: bool,
}

/// Enriched client role assignment row returned by `GET /api/v1/admin/clients/{client_id}/roles`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ClientRoleAssignmentOverviewDto {
    pub user_id: Uuid,
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub role: String,
    pub granted_by: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Response body for `GET /api/v1/admin/clients/{client_id}/roles`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminClientRolesResponse {
    pub client_id: String,
    pub assignments: Vec<ClientRoleAssignmentOverviewDto>,
}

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
