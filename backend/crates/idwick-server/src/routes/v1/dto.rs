use idwick_core::domain::{Session, User, UserIdentity};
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
