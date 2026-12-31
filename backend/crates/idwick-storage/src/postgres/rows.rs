use std::str::FromStr;

use idwick_core::CoreError;
use idwick_core::domain::{
    AccountDeletionMode, AuditLogEntry, ClientRoleAssignment, CustomClaimsConfig,
    DcrInitialAccessToken, DcrMode, McpAccessBundle, McpAuthType, McpServer, OAuthClient,
    OidcClientSession, OutboxEvent, OutboxStatus, RefreshToken, RegistrationInvite,
    RegistrationInviteRedemption, RegistrationMode, Session, SigningAlgorithm, SigningKey,
    SigningKeyStatus, SmtpTlsMode, StoredEmailSmtpConfig, StoredGovernanceSettings, TelegramBot,
    User, UserAccountStatus, UserAlertPreferences, UserCredential, UserIdentity, UserKnownDevice,
    UserMcpConnection, UserMfaSettings, UserRole, WebhookEndpoint,
};
use idwick_core::ids::{
    AuditLogId, ClientId, ClientSessionId, CredentialId, DcrInitialAccessTokenId, IdentityId,
    InviteId, InviteRedemptionId, KeyId, KnownDeviceId, McpAccessBundleId, McpServerId,
    OutboxEventId, RefreshTokenId, SessionId, TelegramBotId, TokenFamilyId, UserId,
    UserMcpConnectionId, WebhookEndpointId,
};
use idwick_core::secrets::{SecretBox, SecretString};
use serde_json::Value;
use sqlx::FromRow;
use sqlx::types::Json;
use time::OffsetDateTime;
use uuid::Uuid;

/// Maps `sqlx::Error` into a sanitized `CoreError` without leaking SQL text or secret parameters.
///
/// Logs sanitized diagnostic categories (SQLSTATE or error variant) for unexpected storage errors.
pub(crate) fn map_sqlx_error(err: &sqlx::Error, context: &str) -> CoreError {
    if let sqlx::Error::Database(db_err) = err {
        let code = db_err.code();
        match code.as_deref() {
            Some("23505") => {
                tracing::warn!(
                    context = context,
                    constraint = db_err.constraint().unwrap_or("unique"),
                    "postgres unique constraint violated"
                );
                return CoreError::Conflict("resource already exists".into());
            }
            Some("23514") => {
                tracing::warn!(
                    context = context,
                    constraint = db_err.constraint().unwrap_or("check"),
                    "postgres check constraint violated"
                );
                return CoreError::InvalidInput("input violates data constraints".into());
            }
            Some("23503") => {
                tracing::warn!(
                    context = context,
                    constraint = db_err.constraint().unwrap_or("foreign_key"),
                    "postgres foreign key constraint violated"
                );
                return CoreError::InvalidInput("referenced resource does not exist".into());
            }
            Some("22001" | "22P02" | "22021" | "22003" | "22007") => {
                return CoreError::InvalidInput("invalid data format".into());
            }
            other => {
                tracing::error!(
                    context = context,
                    sqlstate = other.unwrap_or("unknown"),
                    constraint = db_err.constraint().unwrap_or(""),
                    "unexpected postgres database error"
                );
                return CoreError::Storage(format!("{context}: database operation failed"));
            }
        }
    }

    let category = match err {
        sqlx::Error::PoolTimedOut => "pool_timed_out",
        sqlx::Error::PoolClosed => "pool_closed",
        sqlx::Error::Io(_) => "io_error",
        sqlx::Error::Tls(_) => "tls_error",
        sqlx::Error::Protocol(_) => "protocol_error",
        sqlx::Error::Decode(_) | sqlx::Error::ColumnDecode { .. } => "decode_error",
        sqlx::Error::RowNotFound => "row_not_found",
        _ => "other",
    };
    tracing::error!(
        context = context,
        category = category,
        "unexpected sqlx driver error"
    );
    CoreError::Storage(format!("{context}: database operation failed"))
}

#[derive(FromRow)]
pub(crate) struct UserRow {
    pub id: Uuid,
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub avatar_url: Option<String>,
    pub email: Option<String>,
    pub email_verified_at: Option<OffsetDateTime>,
    pub role: String,
    pub status: String,
    pub suspended_until: Option<OffsetDateTime>,
    pub suspended_reason: Option<String>,
    pub suspended_reason_public: bool,
    pub suspended_by: Option<Uuid>,
    pub suspended_at: Option<OffsetDateTime>,
    pub deletion_requested_at: Option<OffsetDateTime>,
    pub scheduled_deletion_at: Option<OffsetDateTime>,
    pub locale: Option<String>,
    pub zoneinfo: Option<String>,
    pub preferences: Json<Value>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

impl TryFrom<UserRow> for User {
    type Error = CoreError;

    fn try_from(row: UserRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: UserId::from_uuid(row.id),
            username: row.username,
            display_name: row.display_name,
            avatar_url: row.avatar_url,
            email: row.email,
            email_verified_at: row.email_verified_at,
            role: UserRole::from_str(&row.role)?,
            status: UserAccountStatus::from_str(&row.status)?,
            suspended_until: row.suspended_until,
            suspended_reason: row.suspended_reason,
            suspended_reason_public: row.suspended_reason_public,
            suspended_by: row.suspended_by.map(UserId::from_uuid),
            suspended_at: row.suspended_at,
            deletion_requested_at: row.deletion_requested_at,
            scheduled_deletion_at: row.scheduled_deletion_at,
            locale: row.locale,
            zoneinfo: row.zoneinfo,
            preferences: row.preferences.0,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct UserIdentityRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub provider: String,
    pub provider_user_id: String,
    pub metadata: Json<Value>,
    pub linked_at: OffsetDateTime,
}

impl From<UserIdentityRow> for UserIdentity {
    fn from(row: UserIdentityRow) -> Self {
        Self {
            id: IdentityId::from_uuid(row.id),
            user_id: UserId::from_uuid(row.user_id),
            provider: row.provider,
            provider_user_id: row.provider_user_id,
            metadata: row.metadata.0,
            linked_at: row.linked_at,
        }
    }
}

#[derive(FromRow)]
pub(crate) struct UserCredentialRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub kind: String,
    pub external_id: Option<String>,
    pub label: Option<String>,
    pub transports: Vec<String>,
    pub backup_eligible: Option<bool>,
    pub backup_state: Option<bool>,
    pub secret_data: Vec<u8>,
    pub created_at: OffsetDateTime,
    pub last_used_at: Option<OffsetDateTime>,
}

impl From<UserCredentialRow> for UserCredential {
    fn from(row: UserCredentialRow) -> Self {
        Self {
            id: CredentialId::from_uuid(row.id),
            user_id: UserId::from_uuid(row.user_id),
            kind: row.kind,
            external_id: row.external_id,
            label: row.label,
            transports: row.transports,
            backup_eligible: row.backup_eligible,
            backup_state: row.backup_state,
            secret_data: SecretBox::new(row.secret_data.into_boxed_slice()),
            created_at: row.created_at,
            last_used_at: row.last_used_at,
        }
    }
}

#[derive(FromRow)]
pub(crate) struct OAuthClientRow {
    pub client_id: String,
    pub name: String,
    pub client_secret_hash: Option<String>,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub allowed_scopes: Vec<String>,
    pub allowed_grants: Vec<String>,
    pub signing_algorithm: String,
    pub is_public: bool,
    pub backchannel_logout_uri: Option<String>,
    pub backchannel_logout_session_required: bool,
    pub custom_claims_config: Option<Json<CustomClaimsConfig>>,
    pub default_max_age_secs: Option<i32>,
    pub default_acr_values: Vec<String>,
    pub require_pushed_authorization_requests: bool,
    pub allow_pat_introspection: bool,
    pub allowed_resources: Vec<String>,
    pub dynamically_registered: bool,
    pub dcr_expires_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

impl TryFrom<OAuthClientRow> for OAuthClient {
    type Error = CoreError;

    fn try_from(row: OAuthClientRow) -> Result<Self, Self::Error> {
        let default_max_age_secs = row
            .default_max_age_secs
            .map(|v| {
                u64::try_from(v).map_err(|_| {
                    CoreError::Storage("oauth_clients.default_max_age_secs is negative".into())
                })
            })
            .transpose()?;
        Ok(Self {
            client_id: ClientId::new(row.client_id)?,
            name: row.name,
            client_secret_hash: row.client_secret_hash.map(SecretString::from),
            redirect_uris: row.redirect_uris,
            post_logout_redirect_uris: row.post_logout_redirect_uris,
            allowed_scopes: row.allowed_scopes,
            allowed_grants: row.allowed_grants,
            signing_algorithm: row.signing_algorithm.parse::<SigningAlgorithm>()?,
            is_public: row.is_public,
            backchannel_logout_uri: row.backchannel_logout_uri,
            backchannel_logout_session_required: row.backchannel_logout_session_required,
            custom_claims_config: row.custom_claims_config.map(|j| j.0),
            default_max_age_secs,
            default_acr_values: row.default_acr_values,
            require_pushed_authorization_requests: row.require_pushed_authorization_requests,
            allow_pat_introspection: row.allow_pat_introspection,
            allowed_resources: row.allowed_resources,
            dynamically_registered: row.dynamically_registered,
            dcr_expires_at: row.dcr_expires_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct UserClientRoleRow {
    pub user_id: Uuid,
    pub client_id: String,
    pub role: String,
    pub granted_by: Option<Uuid>,
    pub created_at: OffsetDateTime,
}

impl TryFrom<UserClientRoleRow> for ClientRoleAssignment {
    type Error = CoreError;

    fn try_from(row: UserClientRoleRow) -> Result<Self, Self::Error> {
        Ok(Self {
            user_id: UserId::from_uuid(row.user_id),
            client_id: ClientId::new(row.client_id)?,
            role: row.role,
            granted_by: row.granted_by.map(UserId::from_uuid),
            created_at: row.created_at,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct SessionRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub session_hash: String,
    pub user_agent: Option<String>,
    pub ip_address: Option<String>,
    pub amr: Vec<String>,
    pub auth_time: OffsetDateTime,
    pub acr: String,
    pub step_up_at: Option<OffsetDateTime>,
    pub impersonated_by: Option<Uuid>,
    pub impersonation_reason: Option<String>,
    pub last_seen_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    pub revoked_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
}

impl From<SessionRow> for Session {
    fn from(row: SessionRow) -> Self {
        Self {
            id: SessionId::from_uuid(row.id),
            user_id: UserId::from_uuid(row.user_id),
            session_hash: SecretString::from(row.session_hash),
            user_agent: row.user_agent,
            ip_address: row.ip_address,
            amr: row.amr,
            auth_time: row.auth_time,
            acr: row.acr,
            step_up_at: row.step_up_at,
            impersonated_by: row.impersonated_by.map(UserId::from_uuid),
            impersonation_reason: row.impersonation_reason,
            last_seen_at: row.last_seen_at,
            expires_at: row.expires_at,
            revoked_at: row.revoked_at,
            created_at: row.created_at,
        }
    }
}

#[derive(FromRow)]
pub(crate) struct ActiveSessionWithUserRow {
    pub s_id: Uuid,
    pub s_user_id: Uuid,
    pub s_session_hash: String,
    pub s_user_agent: Option<String>,
    pub s_ip_address: Option<String>,
    pub s_amr: Vec<String>,
    pub s_auth_time: OffsetDateTime,
    pub s_acr: String,
    pub s_step_up_at: Option<OffsetDateTime>,
    pub s_impersonated_by: Option<Uuid>,
    pub s_impersonation_reason: Option<String>,
    pub s_last_seen_at: OffsetDateTime,
    pub s_expires_at: OffsetDateTime,
    pub s_revoked_at: Option<OffsetDateTime>,
    pub s_created_at: OffsetDateTime,
    pub u_id: Uuid,
    pub u_username: Option<String>,
    pub u_display_name: Option<String>,
    pub u_avatar_url: Option<String>,
    pub u_email: Option<String>,
    pub u_email_verified_at: Option<OffsetDateTime>,
    pub u_role: String,
    pub u_status: String,
    pub u_suspended_until: Option<OffsetDateTime>,
    pub u_suspended_reason: Option<String>,
    pub u_suspended_reason_public: bool,
    pub u_suspended_by: Option<Uuid>,
    pub u_suspended_at: Option<OffsetDateTime>,
    pub u_deletion_requested_at: Option<OffsetDateTime>,
    pub u_scheduled_deletion_at: Option<OffsetDateTime>,
    pub u_locale: Option<String>,
    pub u_zoneinfo: Option<String>,
    pub u_preferences: Json<Value>,
    pub u_created_at: OffsetDateTime,
    pub u_updated_at: OffsetDateTime,
}

impl TryFrom<ActiveSessionWithUserRow> for (Session, User) {
    type Error = CoreError;

    fn try_from(row: ActiveSessionWithUserRow) -> Result<Self, Self::Error> {
        let session = Session {
            id: SessionId::from_uuid(row.s_id),
            user_id: UserId::from_uuid(row.s_user_id),
            session_hash: SecretString::from(row.s_session_hash),
            user_agent: row.s_user_agent,
            ip_address: row.s_ip_address,
            amr: row.s_amr,
            auth_time: row.s_auth_time,
            acr: row.s_acr,
            step_up_at: row.s_step_up_at,
            impersonated_by: row.s_impersonated_by.map(UserId::from_uuid),
            impersonation_reason: row.s_impersonation_reason,
            last_seen_at: row.s_last_seen_at,
            expires_at: row.s_expires_at,
            revoked_at: row.s_revoked_at,
            created_at: row.s_created_at,
        };
        let user = User {
            id: UserId::from_uuid(row.u_id),
            username: row.u_username,
            display_name: row.u_display_name,
            avatar_url: row.u_avatar_url,
            email: row.u_email,
            email_verified_at: row.u_email_verified_at,
            role: UserRole::from_str(&row.u_role)?,
            status: UserAccountStatus::from_str(&row.u_status)?,
            suspended_until: row.u_suspended_until,
            suspended_reason: row.u_suspended_reason,
            suspended_reason_public: row.u_suspended_reason_public,
            suspended_by: row.u_suspended_by.map(UserId::from_uuid),
            suspended_at: row.u_suspended_at,
            deletion_requested_at: row.u_deletion_requested_at,
            scheduled_deletion_at: row.u_scheduled_deletion_at,
            locale: row.u_locale,
            zoneinfo: row.u_zoneinfo,
            preferences: row.u_preferences.0,
            created_at: row.u_created_at,
            updated_at: row.u_updated_at,
        };
        Ok((session, user))
    }
}

#[derive(FromRow)]
pub(crate) struct RefreshTokenRow {
    pub id: Uuid,
    pub family_id: Uuid,
    pub user_id: Uuid,
    pub client_id: String,
    pub token_hash: String,
    pub scopes: Vec<String>,
    pub resource: Option<String>,
    pub expires_at: OffsetDateTime,
    pub used_at: Option<OffsetDateTime>,
    pub revoked_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
}

impl TryFrom<RefreshTokenRow> for RefreshToken {
    type Error = CoreError;

    fn try_from(row: RefreshTokenRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: RefreshTokenId::from_uuid(row.id),
            family_id: TokenFamilyId::from_uuid(row.family_id),
            user_id: UserId::from_uuid(row.user_id),
            client_id: ClientId::new(row.client_id)?,
            token_hash: SecretString::from(row.token_hash),
            scopes: row.scopes,
            resource: row.resource,
            expires_at: row.expires_at,
            used_at: row.used_at,
            revoked_at: row.revoked_at,
            created_at: row.created_at,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct SigningKeyRow {
    pub kid: String,
    pub algorithm: String,
    pub kek_version: i16,
    pub public_jwk: Json<Value>,
    pub private_key_encrypted: Vec<u8>,
    pub status: String,
    pub created_at: OffsetDateTime,
    pub rotated_at: Option<OffsetDateTime>,
}

impl TryFrom<SigningKeyRow> for SigningKey {
    type Error = CoreError;

    fn try_from(row: SigningKeyRow) -> Result<Self, Self::Error> {
        Ok(Self {
            kid: KeyId::new(row.kid)?,
            algorithm: row.algorithm,
            kek_version: row.kek_version,
            public_jwk: row.public_jwk.0,
            private_key_encrypted: row.private_key_encrypted,
            status: SigningKeyStatus::from_str(&row.status)?,
            created_at: row.created_at,
            rotated_at: row.rotated_at,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct AuditLogRow {
    pub id: Uuid,
    pub user_id: Option<Uuid>,
    pub event_type: String,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub metadata: Json<Value>,
    pub created_at: OffsetDateTime,
}

impl From<AuditLogRow> for AuditLogEntry {
    fn from(row: AuditLogRow) -> Self {
        Self {
            id: AuditLogId::from_uuid(row.id),
            user_id: row.user_id.map(UserId::from_uuid),
            event_type: row.event_type,
            ip_address: row.ip_address,
            user_agent: row.user_agent,
            metadata: row.metadata.0,
            created_at: row.created_at,
        }
    }
}

#[derive(FromRow)]
pub(crate) struct TelegramBotRow {
    pub bot_id: String,
    pub bot_username: String,
    pub kek_version: i16,
    pub bot_token_encrypted: Vec<u8>,
    pub enabled: bool,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

impl TryFrom<TelegramBotRow> for TelegramBot {
    type Error = CoreError;

    fn try_from(row: TelegramBotRow) -> Result<Self, Self::Error> {
        Ok(Self {
            bot_id: TelegramBotId::new(row.bot_id)?,
            bot_username: row.bot_username,
            kek_version: row.kek_version,
            bot_token_encrypted: row.bot_token_encrypted,
            enabled: row.enabled,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct EmailSmtpConfigRow {
    pub enabled: bool,
    pub host: String,
    pub port: i32,
    pub username: Option<String>,
    pub kek_version: Option<i16>,
    pub password_encrypted: Option<Vec<u8>>,
    pub tls_mode: String,
    pub from_address: String,
    pub from_name: Option<String>,
    pub timeout_secs: i32,
    pub magic_link_enabled: bool,
    pub otp_enabled: bool,
    pub updated_at: OffsetDateTime,
}

impl TryFrom<EmailSmtpConfigRow> for StoredEmailSmtpConfig {
    type Error = CoreError;

    fn try_from(row: EmailSmtpConfigRow) -> Result<Self, Self::Error> {
        let port = u16::try_from(row.port)
            .map_err(|_| CoreError::Storage("invalid SMTP port stored in database".into()))?;
        let timeout_secs = u64::try_from(row.timeout_secs).map_err(|_| {
            CoreError::Storage("invalid SMTP timeout_secs stored in database".into())
        })?;
        Ok(Self {
            enabled: row.enabled,
            host: row.host,
            port,
            username: row.username,
            kek_version: row.kek_version,
            password_encrypted: row.password_encrypted,
            tls_mode: SmtpTlsMode::from_str(&row.tls_mode)?,
            from_address: row.from_address,
            from_name: row.from_name,
            timeout_secs,
            magic_link_enabled: row.magic_link_enabled,
            otp_enabled: row.otp_enabled,
            updated_at: row.updated_at,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct UserMfaSettingsRow {
    pub user_id: Uuid,
    pub totp_enabled: bool,
    pub email_otp_enabled: bool,
    pub webauthn_enabled: bool,
    pub require_mfa_on_magic_link: bool,
    pub require_mfa_after_passkey: bool,
    pub totp_last_step: Option<i64>,
    pub updated_at: OffsetDateTime,
}

impl From<UserMfaSettingsRow> for UserMfaSettings {
    fn from(row: UserMfaSettingsRow) -> Self {
        Self {
            user_id: UserId::from_uuid(row.user_id),
            totp_enabled: row.totp_enabled,
            email_otp_enabled: row.email_otp_enabled,
            webauthn_enabled: row.webauthn_enabled,
            require_mfa_on_magic_link: row.require_mfa_on_magic_link,
            require_mfa_after_passkey: row.require_mfa_after_passkey,
            totp_last_step: row.totp_last_step,
            updated_at: row.updated_at,
        }
    }
}

#[derive(FromRow)]
pub(crate) struct OidcClientSessionRow {
    pub sid: Uuid,
    pub session_id: Uuid,
    pub user_id: Uuid,
    pub client_id: String,
    pub created_at: OffsetDateTime,
    pub revoked_at: Option<OffsetDateTime>,
}

impl TryFrom<OidcClientSessionRow> for OidcClientSession {
    type Error = CoreError;

    fn try_from(row: OidcClientSessionRow) -> Result<Self, Self::Error> {
        Ok(Self {
            sid: ClientSessionId::from_uuid(row.sid),
            session_id: SessionId::from_uuid(row.session_id),
            user_id: UserId::from_uuid(row.user_id),
            client_id: ClientId::new(row.client_id)?,
            created_at: row.created_at,
            revoked_at: row.revoked_at,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct OutboxEventRow {
    pub id: Uuid,
    pub topic: String,
    pub payload: Json<Value>,
    pub status: String,
    pub attempts: i32,
    pub max_attempts: i32,
    pub next_attempt_at: OffsetDateTime,
    pub last_error: Option<String>,
    pub created_at: OffsetDateTime,
    pub delivered_at: Option<OffsetDateTime>,
}

impl TryFrom<OutboxEventRow> for OutboxEvent {
    type Error = CoreError;

    fn try_from(row: OutboxEventRow) -> Result<Self, Self::Error> {
        let attempts = u32::try_from(row.attempts)
            .map_err(|_| CoreError::Storage("negative outbox attempts in database".into()))?;
        let max_attempts = u32::try_from(row.max_attempts)
            .map_err(|_| CoreError::Storage("invalid outbox max_attempts in database".into()))?;
        Ok(Self {
            id: OutboxEventId::from_uuid(row.id),
            topic: row.topic,
            payload: row.payload.0,
            status: OutboxStatus::from_str(&row.status)?,
            attempts,
            max_attempts,
            next_attempt_at: row.next_attempt_at,
            last_error: row.last_error,
            created_at: row.created_at,
            delivered_at: row.delivered_at,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct WebhookEndpointRow {
    pub id: Uuid,
    pub url: String,
    pub events: Vec<String>,
    pub signing_secret_encrypted: Vec<u8>,
    pub kek_version: i16,
    pub enabled: bool,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

impl From<WebhookEndpointRow> for WebhookEndpoint {
    fn from(row: WebhookEndpointRow) -> Self {
        Self {
            id: WebhookEndpointId::from_uuid(row.id),
            url: row.url,
            events: row.events,
            signing_secret_encrypted: row.signing_secret_encrypted,
            kek_version: row.kek_version,
            enabled: row.enabled,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

#[derive(FromRow)]
pub(crate) struct GovernanceSettingsRow {
    pub registration_mode: String,
    pub allowed_email_domains: Vec<String>,
    pub allow_existing_users_outside_domains: bool,
    pub sensitive_action_max_age_secs: i32,
    pub security_alerts_enabled: bool,
    pub security_alerts_revoke_link_ttl_secs: i32,
    pub security_alerts_cooldown_secs: i32,
    pub privacy_data_export_enabled: bool,
    pub privacy_account_deletion_mode: String,
    pub privacy_deletion_grace_period_days: i32,
    pub pat_enabled: bool,
    pub pat_max_active_per_user: i32,
    pub pat_max_ttl_days: i32,
    pub pat_allow_non_expiring: bool,
    pub pat_custom_scopes: Vec<String>,
    pub mcp_dcr_mode: String,
    pub mcp_dcr_max_active_clients: i32,
    pub mcp_dcr_idle_ttl_days: i32,
    pub mcp_dcr_rate_limit_per_hour: i32,
    pub mcp_protected_resource_metadata_enabled: bool,
    pub updated_at: OffsetDateTime,
}

impl TryFrom<GovernanceSettingsRow> for StoredGovernanceSettings {
    type Error = CoreError;

    fn try_from(row: GovernanceSettingsRow) -> Result<Self, Self::Error> {
        let sensitive_action_max_age_secs = u64::try_from(row.sensitive_action_max_age_secs)
            .map_err(|_| {
                CoreError::Storage(
                    "governance_settings.sensitive_action_max_age_secs is negative".into(),
                )
            })?;
        let security_alerts_revoke_link_ttl_secs =
            u64::try_from(row.security_alerts_revoke_link_ttl_secs).map_err(|_| {
                CoreError::Storage(
                    "governance_settings.security_alerts_revoke_link_ttl_secs is negative".into(),
                )
            })?;
        let security_alerts_cooldown_secs = u64::try_from(row.security_alerts_cooldown_secs)
            .map_err(|_| {
                CoreError::Storage(
                    "governance_settings.security_alerts_cooldown_secs is negative".into(),
                )
            })?;
        let privacy_deletion_grace_period_days =
            u32::try_from(row.privacy_deletion_grace_period_days).map_err(|_| {
                CoreError::Storage(
                    "governance_settings.privacy_deletion_grace_period_days is negative".into(),
                )
            })?;
        let pat_max_active_per_user = u32::try_from(row.pat_max_active_per_user).map_err(|_| {
            CoreError::Storage("governance_settings.pat_max_active_per_user is negative".into())
        })?;
        let pat_max_ttl_days = u32::try_from(row.pat_max_ttl_days).map_err(|_| {
            CoreError::Storage("governance_settings.pat_max_ttl_days is negative".into())
        })?;
        let mcp_dcr_max_active_clients =
            u32::try_from(row.mcp_dcr_max_active_clients).map_err(|_| {
                CoreError::Storage(
                    "governance_settings.mcp_dcr_max_active_clients is negative".into(),
                )
            })?;
        let mcp_dcr_idle_ttl_days = u32::try_from(row.mcp_dcr_idle_ttl_days).map_err(|_| {
            CoreError::Storage("governance_settings.mcp_dcr_idle_ttl_days is negative".into())
        })?;
        let mcp_dcr_rate_limit_per_hour =
            u32::try_from(row.mcp_dcr_rate_limit_per_hour).map_err(|_| {
                CoreError::Storage(
                    "governance_settings.mcp_dcr_rate_limit_per_hour is negative".into(),
                )
            })?;
        Ok(Self {
            registration_mode: RegistrationMode::from_str(&row.registration_mode)?,
            allowed_email_domains: row.allowed_email_domains,
            allow_existing_users_outside_domains: row.allow_existing_users_outside_domains,
            sensitive_action_max_age_secs,
            security_alerts_enabled: row.security_alerts_enabled,
            security_alerts_revoke_link_ttl_secs,
            security_alerts_cooldown_secs,
            privacy_data_export_enabled: row.privacy_data_export_enabled,
            privacy_account_deletion_mode: AccountDeletionMode::from_str(
                &row.privacy_account_deletion_mode,
            )?,
            privacy_deletion_grace_period_days,
            pat_enabled: row.pat_enabled,
            pat_max_active_per_user,
            pat_max_ttl_days,
            pat_allow_non_expiring: row.pat_allow_non_expiring,
            pat_custom_scopes: row.pat_custom_scopes,
            mcp_dcr_mode: DcrMode::from_str(&row.mcp_dcr_mode)?,
            mcp_dcr_max_active_clients,
            mcp_dcr_idle_ttl_days,
            mcp_dcr_rate_limit_per_hour,
            mcp_protected_resource_metadata_enabled: row.mcp_protected_resource_metadata_enabled,
            updated_at: row.updated_at,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct DcrInitialAccessTokenRow {
    pub id: Uuid,
    pub name: String,
    pub token_prefix: String,
    pub token_hash: String,
    pub created_by: Option<Uuid>,
    pub max_uses: Option<i32>,
    pub uses_count: i32,
    pub expires_at: Option<OffsetDateTime>,
    pub revoked_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub last_used_at: Option<OffsetDateTime>,
}

impl From<DcrInitialAccessTokenRow> for DcrInitialAccessToken {
    fn from(row: DcrInitialAccessTokenRow) -> Self {
        Self {
            id: DcrInitialAccessTokenId::from_uuid(row.id),
            name: row.name,
            token_prefix: row.token_prefix,
            token_hash: SecretString::from(row.token_hash),
            created_by: row.created_by.map(UserId::from_uuid),
            max_uses: row.max_uses,
            uses_count: row.uses_count,
            expires_at: row.expires_at,
            revoked_at: row.revoked_at,
            created_at: row.created_at,
            last_used_at: row.last_used_at,
        }
    }
}

#[derive(FromRow)]
pub(crate) struct McpServerRow {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub upstream_url: String,
    pub auth_type: String,
    pub kek_version: Option<i16>,
    pub encrypted_credentials: Option<Vec<u8>>,
    pub enabled: bool,
    pub timeout_secs: i32,
    pub allowed_roles: Vec<String>,
    pub allowed_tools: Vec<String>,
    pub denied_tools: Vec<String>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

impl TryFrom<McpServerRow> for McpServer {
    type Error = CoreError;

    fn try_from(row: McpServerRow) -> Result<Self, Self::Error> {
        let auth_type = McpAuthType::from_str(&row.auth_type).map_err(|err| {
            CoreError::Storage(format!("invalid mcp_gateway_servers.auth_type: {err}"))
        })?;
        Ok(Self {
            id: McpServerId::from_uuid(row.id),
            slug: row.slug,
            name: row.name,
            upstream_url: row.upstream_url,
            auth_type,
            kek_version: row.kek_version,
            encrypted_credentials: row.encrypted_credentials,
            enabled: row.enabled,
            timeout_secs: row.timeout_secs,
            allowed_roles: row.allowed_roles,
            allowed_tools: row.allowed_tools,
            denied_tools: row.denied_tools,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct McpAccessBundleRow {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub description: Option<String>,
    pub enabled: bool,
    pub server_ids: Vec<Uuid>,
    pub allowed_roles: Vec<String>,
    pub allowed_user_ids: Vec<Uuid>,
    pub allow_tools: Vec<String>,
    pub deny_tools: Vec<String>,
    pub step_up_tools: Vec<String>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

impl From<McpAccessBundleRow> for McpAccessBundle {
    fn from(row: McpAccessBundleRow) -> Self {
        Self {
            id: McpAccessBundleId::from_uuid(row.id),
            slug: row.slug,
            name: row.name,
            description: row.description,
            enabled: row.enabled,
            server_ids: row
                .server_ids
                .into_iter()
                .map(McpServerId::from_uuid)
                .collect(),
            allowed_roles: row.allowed_roles,
            allowed_user_ids: row
                .allowed_user_ids
                .into_iter()
                .map(UserId::from_uuid)
                .collect(),
            allow_tools: row.allow_tools,
            deny_tools: row.deny_tools,
            step_up_tools: row.step_up_tools,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

#[derive(FromRow)]
pub(crate) struct UserMcpConnectionRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub mcp_server_id: Uuid,
    pub kek_version: i16,
    pub encrypted_credentials: Vec<u8>,
    pub external_account_label: Option<String>,
    pub expires_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

impl From<UserMcpConnectionRow> for UserMcpConnection {
    fn from(row: UserMcpConnectionRow) -> Self {
        Self {
            id: UserMcpConnectionId::from_uuid(row.id),
            user_id: UserId::from_uuid(row.user_id),
            mcp_server_id: McpServerId::from_uuid(row.mcp_server_id),
            kek_version: row.kek_version,
            encrypted_credentials: row.encrypted_credentials,
            external_account_label: row.external_account_label,
            expires_at: row.expires_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

#[derive(FromRow)]
pub(crate) struct PersonalAccessTokenRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub name: String,
    pub token_prefix: String,
    pub token_hash: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<OffsetDateTime>,
    pub last_used_at: Option<OffsetDateTime>,
    pub last_used_ip: Option<String>,
    pub created_at: OffsetDateTime,
    pub revoked_at: Option<OffsetDateTime>,
}

impl From<PersonalAccessTokenRow> for idwick_core::domain::PersonalAccessToken {
    fn from(row: PersonalAccessTokenRow) -> Self {
        Self {
            id: idwick_core::ids::PersonalAccessTokenId::from_uuid(row.id),
            user_id: UserId::from_uuid(row.user_id),
            name: row.name,
            token_prefix: row.token_prefix,
            token_hash: SecretString::from(row.token_hash),
            scopes: row.scopes,
            expires_at: row.expires_at,
            last_used_at: row.last_used_at,
            last_used_ip: row.last_used_ip,
            created_at: row.created_at,
            revoked_at: row.revoked_at,
        }
    }
}

#[derive(FromRow)]
pub(crate) struct UserKnownDeviceRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub device_fingerprint_hash: String,
    pub ip_prefix: String,
    pub device_summary: String,
    pub first_seen_at: OffsetDateTime,
    pub last_seen_at: OffsetDateTime,
}

impl From<UserKnownDeviceRow> for UserKnownDevice {
    fn from(row: UserKnownDeviceRow) -> Self {
        Self {
            id: KnownDeviceId::from_uuid(row.id),
            user_id: UserId::from_uuid(row.user_id),
            device_fingerprint_hash: row.device_fingerprint_hash,
            ip_prefix: row.ip_prefix,
            device_summary: row.device_summary,
            first_seen_at: row.first_seen_at,
            last_seen_at: row.last_seen_at,
        }
    }
}

#[derive(FromRow)]
pub(crate) struct UserKnownDeviceUpsertRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub device_fingerprint_hash: String,
    pub ip_prefix: String,
    pub device_summary: String,
    pub first_seen_at: OffsetDateTime,
    pub last_seen_at: OffsetDateTime,
    pub is_new: bool,
}

impl From<UserKnownDeviceUpsertRow> for UserKnownDevice {
    fn from(row: UserKnownDeviceUpsertRow) -> Self {
        Self {
            id: KnownDeviceId::from_uuid(row.id),
            user_id: UserId::from_uuid(row.user_id),
            device_fingerprint_hash: row.device_fingerprint_hash,
            ip_prefix: row.ip_prefix,
            device_summary: row.device_summary,
            first_seen_at: row.first_seen_at,
            last_seen_at: row.last_seen_at,
        }
    }
}

#[derive(FromRow)]
pub(crate) struct UserAlertPreferencesRow {
    pub user_id: Uuid,
    pub new_login_email: bool,
    pub new_login_telegram: bool,
    pub updated_at: OffsetDateTime,
}

impl From<UserAlertPreferencesRow> for UserAlertPreferences {
    fn from(row: UserAlertPreferencesRow) -> Self {
        Self {
            user_id: UserId::from_uuid(row.user_id),
            new_login_email: row.new_login_email,
            new_login_telegram: row.new_login_telegram,
            updated_at: row.updated_at,
        }
    }
}

#[derive(FromRow)]
pub(crate) struct RegistrationInviteRow {
    pub id: Uuid,
    pub code_hash: String,
    pub code_prefix: String,
    pub bound_email: Option<String>,
    pub max_uses: i32,
    pub uses_count: i32,
    pub note: Option<String>,
    pub created_by: Option<Uuid>,
    pub expires_at: Option<OffsetDateTime>,
    pub revoked_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
}

impl From<RegistrationInviteRow> for RegistrationInvite {
    fn from(row: RegistrationInviteRow) -> Self {
        Self {
            id: InviteId::from_uuid(row.id),
            code_hash: row.code_hash,
            code_prefix: row.code_prefix,
            bound_email: row.bound_email,
            max_uses: row.max_uses,
            uses_count: row.uses_count,
            note: row.note,
            created_by: row.created_by.map(UserId::from_uuid),
            expires_at: row.expires_at,
            revoked_at: row.revoked_at,
            created_at: row.created_at,
        }
    }
}

#[derive(FromRow)]
pub(crate) struct RegistrationInviteRedemptionRow {
    pub id: Uuid,
    pub invite_id: Uuid,
    pub user_id: Uuid,
    pub redeemed_at: OffsetDateTime,
}

impl From<RegistrationInviteRedemptionRow> for RegistrationInviteRedemption {
    fn from(row: RegistrationInviteRedemptionRow) -> Self {
        Self {
            id: InviteRedemptionId::from_uuid(row.id),
            invite_id: InviteId::from_uuid(row.invite_id),
            user_id: UserId::from_uuid(row.user_id),
            redeemed_at: row.redeemed_at,
        }
    }
}
