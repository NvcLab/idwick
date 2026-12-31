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
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use sqlx::FromRow;
use sqlx::error::ErrorKind;
use time::OffsetDateTime;
use uuid::Uuid;

/// Encodes `OffsetDateTime` as signed UTC Unix microseconds (matching PostgreSQL `TIMESTAMPTZ` precision).
pub(crate) fn to_db_ts(ts: OffsetDateTime) -> Result<i64, CoreError> {
    let micros = ts.unix_timestamp_nanos().div_euclid(1_000);
    i64::try_from(micros)
        .map_err(|_| CoreError::InvalidInput("timestamp out of supported range".into()))
}

pub(crate) fn to_db_ts_opt(ts: Option<OffsetDateTime>) -> Result<Option<i64>, CoreError> {
    ts.map(to_db_ts).transpose()
}

pub(crate) fn from_db_ts(micros: i64) -> Result<OffsetDateTime, CoreError> {
    let nanos = i128::from(micros).saturating_mul(1_000);
    OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .map_err(|_| CoreError::Storage("invalid microsecond timestamp stored in sqlite".into()))
}

pub(crate) fn from_db_ts_opt(micros: Option<i64>) -> Result<Option<OffsetDateTime>, CoreError> {
    micros.map(from_db_ts).transpose()
}

pub(crate) fn parse_uuid(raw: &str) -> Result<Uuid, CoreError> {
    Uuid::parse_str(raw).map_err(|_| CoreError::Storage("invalid UUID stored in sqlite".into()))
}

pub(crate) fn parse_uuid_opt(raw: Option<String>) -> Result<Option<Uuid>, CoreError> {
    raw.as_deref().map(parse_uuid).transpose()
}

pub(crate) fn encode_json<T: Serialize>(value: &T) -> Result<String, CoreError> {
    serde_json::to_string(value)
        .map_err(|_| CoreError::InvalidInput("failed to serialize JSON value".into()))
}

pub(crate) fn decode_json<T: DeserializeOwned>(raw: &str) -> Result<T, CoreError> {
    serde_json::from_str(raw)
        .map_err(|_| CoreError::Storage("invalid JSON value stored in sqlite".into()))
}

/// Maps `sqlx::Error` from SQLite into a sanitized `CoreError` without leaking SQL text or secret values.
pub(crate) fn map_sqlite_error(err: &sqlx::Error, context: &str) -> CoreError {
    if let sqlx::Error::Database(db_err) = err {
        match db_err.kind() {
            ErrorKind::UniqueViolation => {
                tracing::warn!(context = context, "sqlite unique constraint violated");
                return CoreError::Conflict("resource already exists".into());
            }
            ErrorKind::CheckViolation => {
                tracing::warn!(context = context, "sqlite check constraint violated");
                return CoreError::InvalidInput("input violates data constraints".into());
            }
            ErrorKind::ForeignKeyViolation => {
                tracing::warn!(context = context, "sqlite foreign key constraint violated");
                return CoreError::InvalidInput("referenced resource does not exist".into());
            }
            ErrorKind::NotNullViolation => {
                tracing::warn!(context = context, "sqlite not-null constraint violated");
                return CoreError::InvalidInput("required field is missing".into());
            }
            _ => {}
        }

        match db_err.code().as_deref() {
            Some("1555" | "2067") => {
                tracing::warn!(context = context, "sqlite unique constraint violated");
                return CoreError::Conflict("resource already exists".into());
            }
            Some("275" | "787" | "1299" | "1811" | "20") => {
                tracing::warn!(
                    context = context,
                    code = db_err.code().as_deref().unwrap_or("unknown"),
                    "sqlite constraint or type mismatch violated"
                );
                return CoreError::InvalidInput("input violates data constraints".into());
            }
            other => {
                tracing::error!(
                    context = context,
                    code = other.unwrap_or("unknown"),
                    "unexpected sqlite database error"
                );
                return CoreError::Storage(format!("{context}: database operation failed"));
            }
        }
    }

    let category = match err {
        sqlx::Error::PoolTimedOut => "pool_timed_out",
        sqlx::Error::PoolClosed => "pool_closed",
        sqlx::Error::Io(_) => "io_error",
        sqlx::Error::Protocol(_) => "protocol_error",
        sqlx::Error::Decode(_) | sqlx::Error::ColumnDecode { .. } => "decode_error",
        sqlx::Error::RowNotFound => "row_not_found",
        _ => "other",
    };
    tracing::error!(
        context = context,
        category = category,
        "unexpected sqlite driver error"
    );
    CoreError::Storage(format!("{context}: database operation failed"))
}

#[derive(FromRow)]
pub(crate) struct UserRow {
    pub id: String,
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub avatar_url: Option<String>,
    pub email: Option<String>,
    pub email_verified_at: Option<i64>,
    pub role: String,
    pub status: String,
    pub suspended_until: Option<i64>,
    pub suspended_reason: Option<String>,
    pub suspended_reason_public: bool,
    pub suspended_by: Option<String>,
    pub suspended_at: Option<i64>,
    pub deletion_requested_at: Option<i64>,
    pub scheduled_deletion_at: Option<i64>,
    pub locale: Option<String>,
    pub zoneinfo: Option<String>,
    pub preferences: String,
    pub created_at: i64,
    pub updated_at: i64,
}

impl TryFrom<UserRow> for User {
    type Error = CoreError;

    fn try_from(row: UserRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: UserId::from_uuid(parse_uuid(&row.id)?),
            username: row.username,
            display_name: row.display_name,
            avatar_url: row.avatar_url,
            email: row.email,
            email_verified_at: from_db_ts_opt(row.email_verified_at)?,
            role: UserRole::from_str(&row.role)?,
            status: UserAccountStatus::from_str(&row.status)?,
            suspended_until: from_db_ts_opt(row.suspended_until)?,
            suspended_reason: row.suspended_reason,
            suspended_reason_public: row.suspended_reason_public,
            suspended_by: parse_uuid_opt(row.suspended_by)?.map(UserId::from_uuid),
            suspended_at: from_db_ts_opt(row.suspended_at)?,
            deletion_requested_at: from_db_ts_opt(row.deletion_requested_at)?,
            scheduled_deletion_at: from_db_ts_opt(row.scheduled_deletion_at)?,
            locale: row.locale,
            zoneinfo: row.zoneinfo,
            preferences: decode_json(&row.preferences)?,
            created_at: from_db_ts(row.created_at)?,
            updated_at: from_db_ts(row.updated_at)?,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct UserIdentityRow {
    pub id: String,
    pub user_id: String,
    pub provider: String,
    pub provider_user_id: String,
    pub metadata: String,
    pub linked_at: i64,
}

impl TryFrom<UserIdentityRow> for UserIdentity {
    type Error = CoreError;

    fn try_from(row: UserIdentityRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: IdentityId::from_uuid(parse_uuid(&row.id)?),
            user_id: UserId::from_uuid(parse_uuid(&row.user_id)?),
            provider: row.provider,
            provider_user_id: row.provider_user_id,
            metadata: decode_json(&row.metadata)?,
            linked_at: from_db_ts(row.linked_at)?,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct UserCredentialRow {
    pub id: String,
    pub user_id: String,
    pub kind: String,
    pub external_id: Option<String>,
    pub label: Option<String>,
    pub transports: String,
    pub backup_eligible: Option<bool>,
    pub backup_state: Option<bool>,
    pub secret_data: Vec<u8>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

impl TryFrom<UserCredentialRow> for UserCredential {
    type Error = CoreError;

    fn try_from(row: UserCredentialRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: CredentialId::from_uuid(parse_uuid(&row.id)?),
            user_id: UserId::from_uuid(parse_uuid(&row.user_id)?),
            kind: row.kind,
            external_id: row.external_id,
            label: row.label,
            transports: decode_json(&row.transports)?,
            backup_eligible: row.backup_eligible,
            backup_state: row.backup_state,
            secret_data: SecretBox::new(row.secret_data.into_boxed_slice()),
            created_at: from_db_ts(row.created_at)?,
            last_used_at: from_db_ts_opt(row.last_used_at)?,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct OAuthClientRow {
    pub client_id: String,
    pub name: String,
    pub client_secret_hash: Option<String>,
    pub redirect_uris: String,
    pub post_logout_redirect_uris: String,
    pub allowed_scopes: String,
    pub allowed_grants: String,
    pub signing_algorithm: String,
    pub is_public: bool,
    pub backchannel_logout_uri: Option<String>,
    pub backchannel_logout_session_required: bool,
    pub custom_claims_config: Option<String>,
    pub default_max_age_secs: Option<i64>,
    pub default_acr_values: String,
    pub require_pushed_authorization_requests: bool,
    pub allow_pat_introspection: bool,
    pub allowed_resources: String,
    pub dynamically_registered: bool,
    pub dcr_expires_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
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
        let custom_claims_config = row
            .custom_claims_config
            .as_deref()
            .map(decode_json::<CustomClaimsConfig>)
            .transpose()?;
        Ok(Self {
            client_id: ClientId::new(row.client_id)?,
            name: row.name,
            client_secret_hash: row.client_secret_hash.map(SecretString::from),
            redirect_uris: decode_json(&row.redirect_uris)?,
            post_logout_redirect_uris: decode_json(&row.post_logout_redirect_uris)?,
            allowed_scopes: decode_json(&row.allowed_scopes)?,
            allowed_grants: decode_json(&row.allowed_grants)?,
            signing_algorithm: row.signing_algorithm.parse::<SigningAlgorithm>()?,
            is_public: row.is_public,
            backchannel_logout_uri: row.backchannel_logout_uri,
            backchannel_logout_session_required: row.backchannel_logout_session_required,
            custom_claims_config,
            default_max_age_secs,
            default_acr_values: decode_json(&row.default_acr_values)?,
            require_pushed_authorization_requests: row.require_pushed_authorization_requests,
            allow_pat_introspection: row.allow_pat_introspection,
            allowed_resources: decode_json(&row.allowed_resources)?,
            dynamically_registered: row.dynamically_registered,
            dcr_expires_at: from_db_ts_opt(row.dcr_expires_at)?,
            created_at: from_db_ts(row.created_at)?,
            updated_at: from_db_ts(row.updated_at)?,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct UserClientRoleRow {
    pub user_id: String,
    pub client_id: String,
    pub role: String,
    pub granted_by: Option<String>,
    pub created_at: i64,
}

impl TryFrom<UserClientRoleRow> for ClientRoleAssignment {
    type Error = CoreError;

    fn try_from(row: UserClientRoleRow) -> Result<Self, Self::Error> {
        Ok(Self {
            user_id: UserId::from_uuid(parse_uuid(&row.user_id)?),
            client_id: ClientId::new(row.client_id)?,
            role: row.role,
            granted_by: parse_uuid_opt(row.granted_by)?.map(UserId::from_uuid),
            created_at: from_db_ts(row.created_at)?,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct SessionRow {
    pub id: String,
    pub user_id: String,
    pub session_hash: String,
    pub user_agent: Option<String>,
    pub ip_address: Option<String>,
    pub amr: String,
    pub auth_time: i64,
    pub acr: String,
    pub step_up_at: Option<i64>,
    pub impersonated_by: Option<String>,
    pub impersonation_reason: Option<String>,
    pub last_seen_at: i64,
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
    pub created_at: i64,
}

impl TryFrom<SessionRow> for Session {
    type Error = CoreError;

    fn try_from(row: SessionRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: SessionId::from_uuid(parse_uuid(&row.id)?),
            user_id: UserId::from_uuid(parse_uuid(&row.user_id)?),
            session_hash: SecretString::from(row.session_hash),
            user_agent: row.user_agent,
            ip_address: row.ip_address,
            amr: decode_json(&row.amr)?,
            auth_time: from_db_ts(row.auth_time)?,
            acr: row.acr,
            step_up_at: from_db_ts_opt(row.step_up_at)?,
            impersonated_by: parse_uuid_opt(row.impersonated_by)?.map(UserId::from_uuid),
            impersonation_reason: row.impersonation_reason,
            last_seen_at: from_db_ts(row.last_seen_at)?,
            expires_at: from_db_ts(row.expires_at)?,
            revoked_at: from_db_ts_opt(row.revoked_at)?,
            created_at: from_db_ts(row.created_at)?,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct ActiveSessionWithUserRow {
    pub s_id: String,
    pub s_user_id: String,
    pub s_session_hash: String,
    pub s_user_agent: Option<String>,
    pub s_ip_address: Option<String>,
    pub s_amr: String,
    pub s_auth_time: i64,
    pub s_acr: String,
    pub s_step_up_at: Option<i64>,
    pub s_impersonated_by: Option<String>,
    pub s_impersonation_reason: Option<String>,
    pub s_last_seen_at: i64,
    pub s_expires_at: i64,
    pub s_revoked_at: Option<i64>,
    pub s_created_at: i64,
    pub u_id: String,
    pub u_username: Option<String>,
    pub u_display_name: Option<String>,
    pub u_avatar_url: Option<String>,
    pub u_email: Option<String>,
    pub u_email_verified_at: Option<i64>,
    pub u_role: String,
    pub u_status: String,
    pub u_suspended_until: Option<i64>,
    pub u_suspended_reason: Option<String>,
    pub u_suspended_reason_public: bool,
    pub u_suspended_by: Option<String>,
    pub u_suspended_at: Option<i64>,
    pub u_deletion_requested_at: Option<i64>,
    pub u_scheduled_deletion_at: Option<i64>,
    pub u_locale: Option<String>,
    pub u_zoneinfo: Option<String>,
    pub u_preferences: String,
    pub u_created_at: i64,
    pub u_updated_at: i64,
}

impl TryFrom<ActiveSessionWithUserRow> for (Session, User) {
    type Error = CoreError;

    fn try_from(row: ActiveSessionWithUserRow) -> Result<Self, Self::Error> {
        let session = Session {
            id: SessionId::from_uuid(parse_uuid(&row.s_id)?),
            user_id: UserId::from_uuid(parse_uuid(&row.s_user_id)?),
            session_hash: SecretString::from(row.s_session_hash),
            user_agent: row.s_user_agent,
            ip_address: row.s_ip_address,
            amr: decode_json(&row.s_amr)?,
            auth_time: from_db_ts(row.s_auth_time)?,
            acr: row.s_acr,
            step_up_at: from_db_ts_opt(row.s_step_up_at)?,
            impersonated_by: parse_uuid_opt(row.s_impersonated_by)?.map(UserId::from_uuid),
            impersonation_reason: row.s_impersonation_reason,
            last_seen_at: from_db_ts(row.s_last_seen_at)?,
            expires_at: from_db_ts(row.s_expires_at)?,
            revoked_at: from_db_ts_opt(row.s_revoked_at)?,
            created_at: from_db_ts(row.s_created_at)?,
        };
        let user = User {
            id: UserId::from_uuid(parse_uuid(&row.u_id)?),
            username: row.u_username,
            display_name: row.u_display_name,
            avatar_url: row.u_avatar_url,
            email: row.u_email,
            email_verified_at: from_db_ts_opt(row.u_email_verified_at)?,
            role: UserRole::from_str(&row.u_role)?,
            status: UserAccountStatus::from_str(&row.u_status)?,
            suspended_until: from_db_ts_opt(row.u_suspended_until)?,
            suspended_reason: row.u_suspended_reason,
            suspended_reason_public: row.u_suspended_reason_public,
            suspended_by: parse_uuid_opt(row.u_suspended_by)?.map(UserId::from_uuid),
            suspended_at: from_db_ts_opt(row.u_suspended_at)?,
            deletion_requested_at: from_db_ts_opt(row.u_deletion_requested_at)?,
            scheduled_deletion_at: from_db_ts_opt(row.u_scheduled_deletion_at)?,
            locale: row.u_locale,
            zoneinfo: row.u_zoneinfo,
            preferences: decode_json(&row.u_preferences)?,
            created_at: from_db_ts(row.u_created_at)?,
            updated_at: from_db_ts(row.u_updated_at)?,
        };
        Ok((session, user))
    }
}

#[derive(FromRow)]
pub(crate) struct RefreshTokenRow {
    pub id: String,
    pub family_id: String,
    pub user_id: String,
    pub client_id: String,
    pub token_hash: String,
    pub scopes: String,
    pub resource: Option<String>,
    pub expires_at: i64,
    pub used_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub created_at: i64,
}

impl TryFrom<RefreshTokenRow> for RefreshToken {
    type Error = CoreError;

    fn try_from(row: RefreshTokenRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: RefreshTokenId::from_uuid(parse_uuid(&row.id)?),
            family_id: TokenFamilyId::from_uuid(parse_uuid(&row.family_id)?),
            user_id: UserId::from_uuid(parse_uuid(&row.user_id)?),
            client_id: ClientId::new(row.client_id)?,
            token_hash: SecretString::from(row.token_hash),
            scopes: decode_json(&row.scopes)?,
            resource: row.resource,
            expires_at: from_db_ts(row.expires_at)?,
            used_at: from_db_ts_opt(row.used_at)?,
            revoked_at: from_db_ts_opt(row.revoked_at)?,
            created_at: from_db_ts(row.created_at)?,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct SigningKeyRow {
    pub kid: String,
    pub algorithm: String,
    pub kek_version: i64,
    pub public_jwk: String,
    pub private_key_encrypted: Vec<u8>,
    pub status: String,
    pub created_at: i64,
    pub rotated_at: Option<i64>,
}

impl TryFrom<SigningKeyRow> for SigningKey {
    type Error = CoreError;

    fn try_from(row: SigningKeyRow) -> Result<Self, Self::Error> {
        let kek_version = i16::try_from(row.kek_version)
            .map_err(|_| CoreError::Storage("invalid kek_version stored in sqlite".into()))?;
        Ok(Self {
            kid: KeyId::new(row.kid)?,
            algorithm: row.algorithm,
            kek_version,
            public_jwk: decode_json::<Value>(&row.public_jwk)?,
            private_key_encrypted: row.private_key_encrypted,
            status: SigningKeyStatus::from_str(&row.status)?,
            created_at: from_db_ts(row.created_at)?,
            rotated_at: from_db_ts_opt(row.rotated_at)?,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct AuditLogRow {
    pub id: String,
    pub user_id: Option<String>,
    pub event_type: String,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub metadata: String,
    pub created_at: i64,
}

impl TryFrom<AuditLogRow> for AuditLogEntry {
    type Error = CoreError;

    fn try_from(row: AuditLogRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: AuditLogId::from_uuid(parse_uuid(&row.id)?),
            user_id: parse_uuid_opt(row.user_id)?.map(UserId::from_uuid),
            event_type: row.event_type,
            ip_address: row.ip_address,
            user_agent: row.user_agent,
            metadata: decode_json(&row.metadata)?,
            created_at: from_db_ts(row.created_at)?,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct TelegramBotRow {
    pub bot_id: String,
    pub bot_username: String,
    pub kek_version: i64,
    pub bot_token_encrypted: Vec<u8>,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

impl TryFrom<TelegramBotRow> for TelegramBot {
    type Error = CoreError;

    fn try_from(row: TelegramBotRow) -> Result<Self, Self::Error> {
        let kek_version = i16::try_from(row.kek_version)
            .map_err(|_| CoreError::Storage("invalid telegram bot kek_version in sqlite".into()))?;
        Ok(Self {
            bot_id: TelegramBotId::new(row.bot_id)?,
            bot_username: row.bot_username,
            kek_version,
            bot_token_encrypted: row.bot_token_encrypted,
            enabled: row.enabled,
            created_at: from_db_ts(row.created_at)?,
            updated_at: from_db_ts(row.updated_at)?,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct EmailSmtpConfigRow {
    pub enabled: bool,
    pub host: String,
    pub port: i64,
    pub username: Option<String>,
    pub kek_version: Option<i64>,
    pub password_encrypted: Option<Vec<u8>>,
    pub tls_mode: String,
    pub from_address: String,
    pub from_name: Option<String>,
    pub timeout_secs: i64,
    pub magic_link_enabled: bool,
    pub otp_enabled: bool,
    pub updated_at: i64,
}

impl TryFrom<EmailSmtpConfigRow> for StoredEmailSmtpConfig {
    type Error = CoreError;

    fn try_from(row: EmailSmtpConfigRow) -> Result<Self, Self::Error> {
        let port = u16::try_from(row.port)
            .map_err(|_| CoreError::Storage("invalid SMTP port stored in sqlite".into()))?;
        let timeout_secs = u64::try_from(row.timeout_secs)
            .map_err(|_| CoreError::Storage("invalid SMTP timeout_secs stored in sqlite".into()))?;
        let kek_version = row
            .kek_version
            .map(|v| {
                i16::try_from(v)
                    .map_err(|_| CoreError::Storage("invalid SMTP kek_version in sqlite".into()))
            })
            .transpose()?;
        Ok(Self {
            enabled: row.enabled,
            host: row.host,
            port,
            username: row.username,
            kek_version,
            password_encrypted: row.password_encrypted,
            tls_mode: SmtpTlsMode::from_str(&row.tls_mode)?,
            from_address: row.from_address,
            from_name: row.from_name,
            timeout_secs,
            magic_link_enabled: row.magic_link_enabled,
            otp_enabled: row.otp_enabled,
            updated_at: from_db_ts(row.updated_at)?,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct UserMfaSettingsRow {
    pub user_id: String,
    pub totp_enabled: bool,
    pub email_otp_enabled: bool,
    pub webauthn_enabled: bool,
    pub require_mfa_on_magic_link: bool,
    pub require_mfa_after_passkey: bool,
    pub totp_last_step: Option<i64>,
    pub updated_at: i64,
}

impl TryFrom<UserMfaSettingsRow> for UserMfaSettings {
    type Error = CoreError;

    fn try_from(row: UserMfaSettingsRow) -> Result<Self, Self::Error> {
        Ok(Self {
            user_id: UserId::from_uuid(parse_uuid(&row.user_id)?),
            totp_enabled: row.totp_enabled,
            email_otp_enabled: row.email_otp_enabled,
            webauthn_enabled: row.webauthn_enabled,
            require_mfa_on_magic_link: row.require_mfa_on_magic_link,
            require_mfa_after_passkey: row.require_mfa_after_passkey,
            totp_last_step: row.totp_last_step,
            updated_at: from_db_ts(row.updated_at)?,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct OidcClientSessionRow {
    pub sid: String,
    pub session_id: String,
    pub user_id: String,
    pub client_id: String,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
}

impl TryFrom<OidcClientSessionRow> for OidcClientSession {
    type Error = CoreError;

    fn try_from(row: OidcClientSessionRow) -> Result<Self, Self::Error> {
        Ok(Self {
            sid: ClientSessionId::from_uuid(parse_uuid(&row.sid)?),
            session_id: SessionId::from_uuid(parse_uuid(&row.session_id)?),
            user_id: UserId::from_uuid(parse_uuid(&row.user_id)?),
            client_id: ClientId::new(row.client_id)?,
            created_at: from_db_ts(row.created_at)?,
            revoked_at: from_db_ts_opt(row.revoked_at)?,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct OutboxEventRow {
    pub id: String,
    pub topic: String,
    pub payload: String,
    pub status: String,
    pub attempts: i64,
    pub max_attempts: i64,
    pub next_attempt_at: i64,
    pub last_error: Option<String>,
    pub created_at: i64,
    pub delivered_at: Option<i64>,
}

impl TryFrom<OutboxEventRow> for OutboxEvent {
    type Error = CoreError;

    fn try_from(row: OutboxEventRow) -> Result<Self, Self::Error> {
        let attempts = u32::try_from(row.attempts)
            .map_err(|_| CoreError::Storage("negative outbox attempts in sqlite".into()))?;
        let max_attempts = u32::try_from(row.max_attempts)
            .map_err(|_| CoreError::Storage("invalid outbox max_attempts in sqlite".into()))?;
        Ok(Self {
            id: OutboxEventId::from_uuid(parse_uuid(&row.id)?),
            topic: row.topic,
            payload: decode_json(&row.payload)?,
            status: OutboxStatus::from_str(&row.status)?,
            attempts,
            max_attempts,
            next_attempt_at: from_db_ts(row.next_attempt_at)?,
            last_error: row.last_error,
            created_at: from_db_ts(row.created_at)?,
            delivered_at: from_db_ts_opt(row.delivered_at)?,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct WebhookEndpointRow {
    pub id: String,
    pub url: String,
    pub events: String,
    pub signing_secret_encrypted: Vec<u8>,
    pub kek_version: i64,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

impl TryFrom<WebhookEndpointRow> for WebhookEndpoint {
    type Error = CoreError;

    fn try_from(row: WebhookEndpointRow) -> Result<Self, Self::Error> {
        let kek_version = i16::try_from(row.kek_version)
            .map_err(|_| CoreError::Storage("invalid webhook kek_version in sqlite".into()))?;
        Ok(Self {
            id: WebhookEndpointId::from_uuid(parse_uuid(&row.id)?),
            url: row.url,
            events: decode_json(&row.events)?,
            signing_secret_encrypted: row.signing_secret_encrypted,
            kek_version,
            enabled: row.enabled,
            created_at: from_db_ts(row.created_at)?,
            updated_at: from_db_ts(row.updated_at)?,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct GovernanceSettingsRow {
    pub registration_mode: String,
    pub allowed_email_domains: String,
    pub allow_existing_users_outside_domains: bool,
    pub sensitive_action_max_age_secs: i64,
    pub security_alerts_enabled: bool,
    pub security_alerts_revoke_link_ttl_secs: i64,
    pub security_alerts_cooldown_secs: i64,
    pub privacy_data_export_enabled: bool,
    pub privacy_account_deletion_mode: String,
    pub privacy_deletion_grace_period_days: i64,
    pub pat_enabled: bool,
    pub pat_max_active_per_user: i64,
    pub pat_max_ttl_days: i64,
    pub pat_allow_non_expiring: bool,
    pub pat_custom_scopes: String,
    pub mcp_dcr_mode: String,
    pub mcp_dcr_max_active_clients: i64,
    pub mcp_dcr_idle_ttl_days: i64,
    pub mcp_dcr_rate_limit_per_hour: i64,
    pub mcp_protected_resource_metadata_enabled: bool,
    pub updated_at: i64,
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
            allowed_email_domains: decode_json(&row.allowed_email_domains)?,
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
            pat_custom_scopes: decode_json(&row.pat_custom_scopes)?,
            mcp_dcr_mode: DcrMode::from_str(&row.mcp_dcr_mode)?,
            mcp_dcr_max_active_clients,
            mcp_dcr_idle_ttl_days,
            mcp_dcr_rate_limit_per_hour,
            mcp_protected_resource_metadata_enabled: row.mcp_protected_resource_metadata_enabled,
            updated_at: from_db_ts(row.updated_at)?,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct DcrInitialAccessTokenRow {
    pub id: String,
    pub name: String,
    pub token_prefix: String,
    pub token_hash: String,
    pub created_by: Option<String>,
    pub max_uses: Option<i64>,
    pub uses_count: i64,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

impl TryFrom<DcrInitialAccessTokenRow> for DcrInitialAccessToken {
    type Error = CoreError;

    fn try_from(row: DcrInitialAccessTokenRow) -> Result<Self, Self::Error> {
        let max_uses = row
            .max_uses
            .map(|v| {
                i32::try_from(v).map_err(|_| {
                    CoreError::Storage("dcr_initial_access_tokens.max_uses out of range".into())
                })
            })
            .transpose()?;
        let uses_count = i32::try_from(row.uses_count).map_err(|_| {
            CoreError::Storage("dcr_initial_access_tokens.uses_count out of range".into())
        })?;
        Ok(Self {
            id: DcrInitialAccessTokenId::from_uuid(parse_uuid(&row.id)?),
            name: row.name,
            token_prefix: row.token_prefix,
            token_hash: SecretString::from(row.token_hash),
            created_by: parse_uuid_opt(row.created_by)?.map(UserId::from_uuid),
            max_uses,
            uses_count,
            expires_at: from_db_ts_opt(row.expires_at)?,
            revoked_at: from_db_ts_opt(row.revoked_at)?,
            created_at: from_db_ts(row.created_at)?,
            last_used_at: from_db_ts_opt(row.last_used_at)?,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct McpServerRow {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub upstream_url: String,
    pub auth_type: String,
    pub kek_version: Option<i64>,
    pub encrypted_credentials: Option<Vec<u8>>,
    pub enabled: i64,
    pub timeout_secs: i64,
    pub allowed_roles: String,
    pub allowed_tools: String,
    pub denied_tools: String,
    pub created_at: i64,
    pub updated_at: i64,
}

impl TryFrom<McpServerRow> for McpServer {
    type Error = CoreError;

    fn try_from(row: McpServerRow) -> Result<Self, Self::Error> {
        let auth_type = McpAuthType::from_str(&row.auth_type).map_err(|err| {
            CoreError::Storage(format!("invalid mcp_gateway_servers.auth_type: {err}"))
        })?;
        let kek_version = row
            .kek_version
            .map(|v| {
                i16::try_from(v).map_err(|_| {
                    CoreError::Storage("mcp_gateway_servers.kek_version out of range".into())
                })
            })
            .transpose()?;
        let timeout_secs = i32::try_from(row.timeout_secs).map_err(|_| {
            CoreError::Storage("mcp_gateway_servers.timeout_secs out of range".into())
        })?;
        Ok(Self {
            id: McpServerId::from_uuid(parse_uuid(&row.id)?),
            slug: row.slug,
            name: row.name,
            upstream_url: row.upstream_url,
            auth_type,
            kek_version,
            encrypted_credentials: row.encrypted_credentials,
            enabled: row.enabled != 0,
            timeout_secs,
            allowed_roles: decode_json(&row.allowed_roles)?,
            allowed_tools: decode_json(&row.allowed_tools)?,
            denied_tools: decode_json(&row.denied_tools)?,
            created_at: from_db_ts(row.created_at)?,
            updated_at: from_db_ts(row.updated_at)?,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct McpAccessBundleRow {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub description: Option<String>,
    pub enabled: i64,
    pub server_ids: String,
    pub allowed_roles: String,
    pub allowed_user_ids: String,
    pub allow_tools: String,
    pub deny_tools: String,
    pub step_up_tools: String,
    pub created_at: i64,
    pub updated_at: i64,
}

impl TryFrom<McpAccessBundleRow> for McpAccessBundle {
    type Error = CoreError;

    fn try_from(row: McpAccessBundleRow) -> Result<Self, Self::Error> {
        let server_id_strs: Vec<String> = decode_json(&row.server_ids)?;
        let server_ids = server_id_strs
            .into_iter()
            .map(|s| parse_uuid(&s).map(McpServerId::from_uuid))
            .collect::<Result<Vec<_>, _>>()?;
        let user_id_strs: Vec<String> = decode_json(&row.allowed_user_ids)?;
        let allowed_user_ids = user_id_strs
            .into_iter()
            .map(|s| parse_uuid(&s).map(UserId::from_uuid))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            id: McpAccessBundleId::from_uuid(parse_uuid(&row.id)?),
            slug: row.slug,
            name: row.name,
            description: row.description,
            enabled: row.enabled != 0,
            server_ids,
            allowed_roles: decode_json(&row.allowed_roles)?,
            allowed_user_ids,
            allow_tools: decode_json(&row.allow_tools)?,
            deny_tools: decode_json(&row.deny_tools)?,
            step_up_tools: decode_json(&row.step_up_tools)?,
            created_at: from_db_ts(row.created_at)?,
            updated_at: from_db_ts(row.updated_at)?,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct UserMcpConnectionRow {
    pub id: String,
    pub user_id: String,
    pub mcp_server_id: String,
    pub kek_version: i64,
    pub encrypted_credentials: Vec<u8>,
    pub external_account_label: Option<String>,
    pub expires_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl TryFrom<UserMcpConnectionRow> for UserMcpConnection {
    type Error = CoreError;

    fn try_from(row: UserMcpConnectionRow) -> Result<Self, Self::Error> {
        let kek_version = i16::try_from(row.kek_version).map_err(|_| {
            CoreError::Storage("user_mcp_connections.kek_version out of range".into())
        })?;
        Ok(Self {
            id: UserMcpConnectionId::from_uuid(parse_uuid(&row.id)?),
            user_id: UserId::from_uuid(parse_uuid(&row.user_id)?),
            mcp_server_id: McpServerId::from_uuid(parse_uuid(&row.mcp_server_id)?),
            kek_version,
            encrypted_credentials: row.encrypted_credentials,
            external_account_label: row.external_account_label,
            expires_at: from_db_ts_opt(row.expires_at)?,
            created_at: from_db_ts(row.created_at)?,
            updated_at: from_db_ts(row.updated_at)?,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct PersonalAccessTokenRow {
    pub id: String,
    pub user_id: String,
    pub name: String,
    pub token_prefix: String,
    pub token_hash: String,
    pub scopes: String,
    pub expires_at: Option<i64>,
    pub last_used_at: Option<i64>,
    pub last_used_ip: Option<String>,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
}

impl TryFrom<PersonalAccessTokenRow> for idwick_core::domain::PersonalAccessToken {
    type Error = CoreError;

    fn try_from(row: PersonalAccessTokenRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: idwick_core::ids::PersonalAccessTokenId::from_uuid(parse_uuid(&row.id)?),
            user_id: UserId::from_uuid(parse_uuid(&row.user_id)?),
            name: row.name,
            token_prefix: row.token_prefix,
            token_hash: SecretString::from(row.token_hash),
            scopes: decode_json(&row.scopes)?,
            expires_at: from_db_ts_opt(row.expires_at)?,
            last_used_at: from_db_ts_opt(row.last_used_at)?,
            last_used_ip: row.last_used_ip,
            created_at: from_db_ts(row.created_at)?,
            revoked_at: from_db_ts_opt(row.revoked_at)?,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct UserKnownDeviceRow {
    pub id: String,
    pub user_id: String,
    pub device_fingerprint_hash: String,
    pub ip_prefix: String,
    pub device_summary: String,
    pub first_seen_at: i64,
    pub last_seen_at: i64,
}

impl TryFrom<UserKnownDeviceRow> for UserKnownDevice {
    type Error = CoreError;

    fn try_from(row: UserKnownDeviceRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: KnownDeviceId::from_uuid(parse_uuid(&row.id)?),
            user_id: UserId::from_uuid(parse_uuid(&row.user_id)?),
            device_fingerprint_hash: row.device_fingerprint_hash,
            ip_prefix: row.ip_prefix,
            device_summary: row.device_summary,
            first_seen_at: from_db_ts(row.first_seen_at)?,
            last_seen_at: from_db_ts(row.last_seen_at)?,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct UserAlertPreferencesRow {
    pub user_id: String,
    pub new_login_email: bool,
    pub new_login_telegram: bool,
    pub updated_at: i64,
}

impl TryFrom<UserAlertPreferencesRow> for UserAlertPreferences {
    type Error = CoreError;

    fn try_from(row: UserAlertPreferencesRow) -> Result<Self, Self::Error> {
        Ok(Self {
            user_id: UserId::from_uuid(parse_uuid(&row.user_id)?),
            new_login_email: row.new_login_email,
            new_login_telegram: row.new_login_telegram,
            updated_at: from_db_ts(row.updated_at)?,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct RegistrationInviteRow {
    pub id: String,
    pub code_hash: String,
    pub code_prefix: String,
    pub bound_email: Option<String>,
    pub max_uses: i64,
    pub uses_count: i64,
    pub note: Option<String>,
    pub created_by: Option<String>,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub created_at: i64,
}

impl TryFrom<RegistrationInviteRow> for RegistrationInvite {
    type Error = CoreError;

    fn try_from(row: RegistrationInviteRow) -> Result<Self, Self::Error> {
        let max_uses = i32::try_from(row.max_uses)
            .map_err(|_| CoreError::Storage("invalid invite max_uses in sqlite".into()))?;
        let uses_count = i32::try_from(row.uses_count)
            .map_err(|_| CoreError::Storage("invalid invite uses_count in sqlite".into()))?;
        Ok(Self {
            id: InviteId::from_uuid(parse_uuid(&row.id)?),
            code_hash: row.code_hash,
            code_prefix: row.code_prefix,
            bound_email: row.bound_email,
            max_uses,
            uses_count,
            note: row.note,
            created_by: parse_uuid_opt(row.created_by)?.map(UserId::from_uuid),
            expires_at: from_db_ts_opt(row.expires_at)?,
            revoked_at: from_db_ts_opt(row.revoked_at)?,
            created_at: from_db_ts(row.created_at)?,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct RegistrationInviteRedemptionRow {
    pub id: String,
    pub invite_id: String,
    pub user_id: String,
    pub redeemed_at: i64,
}

impl TryFrom<RegistrationInviteRedemptionRow> for RegistrationInviteRedemption {
    type Error = CoreError;

    fn try_from(row: RegistrationInviteRedemptionRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: InviteRedemptionId::from_uuid(parse_uuid(&row.id)?),
            invite_id: InviteId::from_uuid(parse_uuid(&row.invite_id)?),
            user_id: UserId::from_uuid(parse_uuid(&row.user_id)?),
            redeemed_at: from_db_ts(row.redeemed_at)?,
        })
    }
}
