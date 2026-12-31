use idwick_core::domain::{AuditLogEntry, OAuthClient, Session, TelegramBot, User};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::{DeviceTypeDto, ProfileResponse, deserialize_double_option};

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
    pub default_max_age_secs: Option<u64>,
    pub default_acr_values: Vec<String>,
    pub require_pushed_authorization_requests: bool,
    pub allow_pat_introspection: bool,
    #[serde(default)]
    pub allowed_resources: Vec<String>,
    #[serde(default)]
    pub dynamically_registered: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub dcr_expires_at: Option<OffsetDateTime>,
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
            default_max_age_secs: client.default_max_age_secs,
            default_acr_values: client.default_acr_values.clone(),
            require_pushed_authorization_requests: client.require_pushed_authorization_requests,
            allow_pat_introspection: client.allow_pat_introspection,
            allowed_resources: client.allowed_resources.clone(),
            dynamically_registered: client.dynamically_registered,
            dcr_expires_at: client.dcr_expires_at,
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
    #[serde(default)]
    pub default_max_age_secs: Option<u64>,
    #[serde(default)]
    pub default_acr_values: Vec<String>,
    #[serde(default)]
    pub require_pushed_authorization_requests: bool,
    #[serde(default)]
    pub allow_pat_introspection: bool,
    #[serde(default)]
    pub allowed_resources: Vec<String>,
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
    #[serde(default, deserialize_with = "deserialize_double_option")]
    #[schema(value_type = Option<u64>, nullable = true)]
    pub default_max_age_secs: Option<Option<u64>>,
    #[serde(default)]
    pub default_acr_values: Option<Vec<String>>,
    #[serde(default)]
    pub require_pushed_authorization_requests: Option<bool>,
    #[serde(default)]
    pub allow_pat_introspection: Option<bool>,
    #[serde(default)]
    pub allowed_resources: Option<Vec<String>>,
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

/// Summary user DTO returned in paginated admin listings and moderation responses.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminUserSummaryDto {
    pub id: Uuid,
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub avatar_url: Option<String>,
    pub email: Option<String>,
    pub email_verified: bool,
    pub role: String,
    pub status: String,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub suspended_until: Option<OffsetDateTime>,
    #[serde(default)]
    pub suspended_reason: Option<String>,
    #[serde(default)]
    pub suspended_reason_public: bool,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub suspended_at: Option<OffsetDateTime>,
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
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl AdminUserSummaryDto {
    /// Builds an admin user summary normalized against `now` (treating expired temporary suspensions as active).
    #[must_use]
    pub fn from_domain_at(user: &User, now: OffsetDateTime) -> Self {
        let normalized = user.normalized_at(now);
        Self::from(&normalized)
    }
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
            status: user.status.as_str().to_owned(),
            suspended_until: user.suspended_until,
            suspended_reason: user.suspended_reason.clone(),
            suspended_reason_public: user.suspended_reason_public,
            suspended_at: user.suspended_at,
            deletion_requested_at: user.deletion_requested_at,
            scheduled_deletion_at: user.scheduled_deletion_at,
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
            location: None,
            amr: session.amr.clone(),
            acr: session.acr.clone(),
            auth_time: session.auth_time,
            step_up_at: session.step_up_at,
            created_at: session.created_at,
            last_seen_at: session.last_seen_at,
            expires_at: session.expires_at,
            revoked_at: session.revoked_at,
        }
    }
}

impl AdminSessionDto {
    #[must_use]
    pub fn with_location(mut self, location: Option<String>) -> Self {
        self.location = location;
        self
    }
}

/// Detailed user view returned by `GET /api/v1/admin/users/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminUserDetailResponse {
    pub user: ProfileResponse,
    pub sessions: Vec<AdminSessionDto>,
    pub status: String,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub suspended_until: Option<OffsetDateTime>,
    #[serde(default)]
    pub suspended_reason: Option<String>,
    #[serde(default)]
    pub suspended_reason_public: bool,
    #[serde(default)]
    pub suspended_by: Option<Uuid>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub suspended_at: Option<OffsetDateTime>,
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
}

/// Request body for `POST /api/v1/admin/users/{id}/suspend`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct AdminSuspendUserRequest {
    /// When `true`, permanently bans the user (`status = "banned"`, no expiration).
    #[serde(default)]
    pub permanent: bool,
    /// Optional temporary suspension duration in seconds (cannot be combined with `permanent = true` or `expires_at`).
    #[serde(default)]
    pub duration_secs: Option<u64>,
    /// Optional RFC 3339 expiration timestamp for temporary suspension (cannot be combined with `permanent = true` or `duration_secs`).
    #[serde(default)]
    pub expires_at: Option<String>,
    /// Optional moderation reason (max 500 characters; admin/audit-only unless `show_reason_to_user` is `true`).
    #[serde(default)]
    pub reason: Option<String>,
    /// Whether `reason` may be disclosed to the blocked user on sign-in (defaults to `false`).
    #[serde(default)]
    pub show_reason_to_user: bool,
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
