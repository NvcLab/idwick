use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;

use crate::CoreError;
use crate::ids::{
    AuditLogId, ClientId, CredentialId, IdentityId, KeyId, RefreshTokenId, SessionId,
    TokenFamilyId, UserId,
};
use crate::secrets::{ExposeSecret, SecretBox, SecretString};

/// Maximum serialized byte size of `users.preferences` JSONB payload.
pub const MAX_USER_PREFERENCES_BYTES: usize = 4096;

/// Validates that a user preferences JSON value stays within the 4 KiB storage bound.
///
/// Note: PostgreSQL's `jsonb::text` inserts formatting spaces after `:` and `,`, so
/// PostgreSQL's `CHECK (octet_length(preferences::text) <= 4096)` remains the final authority.
pub fn validate_user_preferences(preferences: &Value) -> Result<(), CoreError> {
    let serialized = serde_json::to_vec(preferences)
        .map_err(|err| CoreError::InvalidInput(format!("invalid preferences JSON: {err}")))?;
    if serialized.len() > MAX_USER_PREFERENCES_BYTES {
        return Err(CoreError::InvalidInput(format!(
            "user preferences exceed maximum allowed size of {MAX_USER_PREFERENCES_BYTES} bytes"
        )));
    }
    Ok(())
}

/// Role assigned to an idwick user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserRole {
    #[default]
    User,
    Admin,
}

impl UserRole {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Admin => "admin",
        }
    }
}

impl fmt::Display for UserRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for UserRole {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "user" => Ok(Self::User),
            "admin" => Ok(Self::Admin),
            _ => Err(CoreError::InvalidInput(format!("unknown user role: '{s}'"))),
        }
    }
}

/// Core user entity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: UserId,
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub avatar_url: Option<String>,
    pub email: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub email_verified_at: Option<OffsetDateTime>,
    pub role: UserRole,
    pub locale: Option<String>,
    pub zoneinfo: Option<String>,
    pub preferences: Value,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// External or local identity linked strictly by `(provider, provider_user_id)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserIdentity {
    pub id: IdentityId,
    pub user_id: UserId,
    pub provider: String,
    pub provider_user_id: String,
    pub metadata: Value,
    #[serde(with = "time::serde::rfc3339")]
    pub linked_at: OffsetDateTime,
}

/// Stored credential factor (Passkey, Password hash, TOTP secret, Backup codes).
pub struct UserCredential {
    pub id: CredentialId,
    pub user_id: UserId,
    pub kind: String,
    pub secret_data: SecretBox<[u8]>,
    pub created_at: OffsetDateTime,
    pub last_used_at: Option<OffsetDateTime>,
}

impl Clone for UserCredential {
    fn clone(&self) -> Self {
        Self {
            id: self.id,
            user_id: self.user_id,
            kind: self.kind.clone(),
            secret_data: SecretBox::new(
                self.secret_data.expose_secret().to_vec().into_boxed_slice(),
            ),
            created_at: self.created_at,
            last_used_at: self.last_used_at,
        }
    }
}

impl fmt::Debug for UserCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserCredential")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("kind", &self.kind)
            .field("secret_data", &"[REDACTED]")
            .field("created_at", &self.created_at)
            .field("last_used_at", &self.last_used_at)
            .finish()
    }
}

/// Registered OAuth2/OIDC client metadata.
#[derive(Debug, Clone)]
pub struct OAuthClient {
    pub client_id: ClientId,
    pub name: String,
    pub client_secret_hash: Option<SecretString>,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub allowed_scopes: Vec<String>,
    pub is_public: bool,
    pub backchannel_logout_uri: Option<String>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// Active user session record (session token is stored hashed).
#[derive(Debug, Clone)]
pub struct Session {
    pub id: SessionId,
    pub user_id: UserId,
    pub session_hash: SecretString,
    pub user_agent: Option<String>,
    pub ip_address: Option<String>,
    pub expires_at: OffsetDateTime,
    pub revoked_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
}

/// Rotating OAuth2 refresh token with family-wide reuse detection support.
#[derive(Debug, Clone)]
pub struct RefreshToken {
    pub id: RefreshTokenId,
    pub family_id: TokenFamilyId,
    pub user_id: UserId,
    pub client_id: ClientId,
    pub token_hash: SecretString,
    pub scopes: Vec<String>,
    pub expires_at: OffsetDateTime,
    pub used_at: Option<OffsetDateTime>,
    pub revoked_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
}

/// Lifecycle state of an asymmetric OIDC signing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SigningKeyStatus {
    Active,
    VerifyOnly,
    Retired,
}

impl SigningKeyStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::VerifyOnly => "verify_only",
            Self::Retired => "retired",
        }
    }
}

impl fmt::Display for SigningKeyStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SigningKeyStatus {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "active" => Ok(Self::Active),
            "verify_only" => Ok(Self::VerifyOnly),
            "retired" => Ok(Self::Retired),
            _ => Err(CoreError::InvalidInput(format!(
                "unknown signing key status: '{s}'"
            ))),
        }
    }
}

/// Asymmetric OIDC signing key persisted with KEK-encrypted private key material.
#[derive(Clone)]
pub struct SigningKey {
    pub kid: KeyId,
    pub algorithm: String,
    pub kek_version: i16,
    pub public_jwk: Value,
    pub private_key_encrypted: Vec<u8>,
    pub status: SigningKeyStatus,
    pub created_at: OffsetDateTime,
    pub rotated_at: Option<OffsetDateTime>,
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("kid", &self.kid)
            .field("algorithm", &self.algorithm)
            .field("kek_version", &self.kek_version)
            .field("public_jwk", &self.public_jwk)
            .field("private_key_encrypted", &"[REDACTED]")
            .field("status", &self.status)
            .field("created_at", &self.created_at)
            .field("rotated_at", &self.rotated_at)
            .finish()
    }
}

/// Synchronous, durable audit log record persisted inside the auth `UnitOfWork` transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub id: AuditLogId,
    pub user_id: Option<UserId>,
    pub event_type: String,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub metadata: Value,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Summary of rows pruned by a retention cleanup pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RetentionCleanupReport {
    pub expired_sessions: u64,
    pub expired_refresh_tokens: u64,
    pub expired_audit_logs: u64,
}
