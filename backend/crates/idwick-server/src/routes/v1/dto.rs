use idwick_core::domain::{AuditLogEntry, OAuthClient, Session, User, UserIdentity};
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
    pub role: String,
    pub locale: Option<String>,
    pub zoneinfo: Option<String>,
    pub preferences: Value,
    pub identities: Vec<LinkedIdentityDto>,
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
            role: user.role.as_str().to_owned(),
            locale: user.locale.clone(),
            zoneinfo: user.zoneinfo.clone(),
            preferences: user.preferences.clone(),
            identities: identities.iter().map(LinkedIdentityDto::from).collect(),
            created_at: user.created_at,
            updated_at: user.updated_at,
        }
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
    pub user: ProfileResponse,
    pub session_id: Uuid,
    pub created: bool,
}

/// Response body for `POST /api/v1/auth/logout`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LogoutResponse {
    pub logged_out: bool,
}

/// Active SSO session representation (never exposes `session_hash`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SessionDto {
    pub id: Uuid,
    pub user_agent: Option<String>,
    pub ip_address: Option<String>,
    pub is_current: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

impl SessionDto {
    #[must_use]
    pub fn from_domain(session: &Session, is_current: bool) -> Self {
        Self {
            id: session.id.as_uuid(),
            user_agent: session.user_agent.clone(),
            ip_address: session.ip_address.clone(),
            is_current,
            created_at: session.created_at,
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
    pub is_public: bool,
    pub has_secret: bool,
    pub backchannel_logout_uri: Option<String>,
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
            is_public: client.is_public,
            has_secret: client.client_secret_hash.is_some(),
            backchannel_logout_uri: client.backchannel_logout_uri.clone(),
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
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    #[serde(default)]
    pub allowed_scopes: Vec<String>,
    #[serde(default)]
    pub is_public: bool,
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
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
    #[serde(default, deserialize_with = "deserialize_double_option")]
    #[schema(value_type = Option<String>, nullable = true)]
    pub backchannel_logout_uri: Option<Option<String>>,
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
    pub ip_address: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub revoked_at: Option<OffsetDateTime>,
}

impl From<&Session> for AdminSessionDto {
    fn from(session: &Session) -> Self {
        Self {
            id: session.id.as_uuid(),
            user_agent: session.user_agent.clone(),
            ip_address: session.ip_address.clone(),
            created_at: session.created_at,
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

/// Public branding and runtime metadata returned by `GET /api/v1/ui/config`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UiConfigResponse {
    pub brand_name: String,
    pub logo_url: Option<String>,
    pub primary_color: String,
    pub default_theme: String,
    pub issuer: String,
    pub oidc_discovery_url: String,
    pub csrf_cookie_name: String,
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
