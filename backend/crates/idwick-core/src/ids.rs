use std::fmt;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::{Timestamp, Uuid};

use crate::CoreError;

macro_rules! define_uuid_v7_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(Uuid);

        impl $name {
            #[must_use]
            pub fn new() -> Self {
                Self(Uuid::now_v7())
            }

            /// Generates a deterministic-timestamp UUIDv7 using an injected `Clock` instant.
            #[must_use]
            pub fn new_at(timestamp: OffsetDateTime) -> Self {
                let secs = u64::try_from(timestamp.unix_timestamp()).unwrap_or(0);
                let nanos = timestamp.nanosecond();
                let ts = Timestamp::from_unix(uuid::NoContext, secs, nanos);
                Self(Uuid::new_v7(ts))
            }

            #[must_use]
            pub const fn from_uuid(id: Uuid) -> Self {
                Self(id)
            }

            #[must_use]
            pub const fn as_uuid(&self) -> Uuid {
                self.0
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.0)
            }
        }
    };
}

define_uuid_v7_id!(
    /// Strongly typed user identifier backed by UUIDv7.
    UserId
);

define_uuid_v7_id!(
    /// Strongly typed external/local identity link identifier backed by UUIDv7.
    IdentityId
);

define_uuid_v7_id!(
    /// Strongly typed user credential identifier backed by UUIDv7.
    CredentialId
);

define_uuid_v7_id!(
    /// Strongly typed session identifier backed by UUIDv7.
    SessionId
);

define_uuid_v7_id!(
    /// Strongly typed refresh token identifier backed by UUIDv7.
    RefreshTokenId
);

define_uuid_v7_id!(
    /// Strongly typed refresh token rotation family identifier backed by UUIDv7.
    TokenFamilyId
);

define_uuid_v7_id!(
    /// Strongly typed audit log entry identifier backed by UUIDv7.
    AuditLogId
);

define_uuid_v7_id!(
    /// Strongly typed MFA backup code identifier backed by UUIDv7.
    MfaBackupCodeId
);

define_uuid_v7_id!(
    /// Strongly typed OIDC client session identifier (`sid`) backed by UUIDv7.
    ClientSessionId
);

define_uuid_v7_id!(
    /// Strongly typed transactional outbox event identifier backed by UUIDv7.
    OutboxEventId
);

define_uuid_v7_id!(
    /// Strongly typed webhook endpoint identifier backed by UUIDv7.
    WebhookEndpointId
);

define_uuid_v7_id!(
    /// Strongly typed registration invite identifier backed by UUIDv7.
    InviteId
);

define_uuid_v7_id!(
    /// Strongly typed registration invite redemption identifier backed by UUIDv7.
    InviteRedemptionId
);

define_uuid_v7_id!(
    /// Strongly typed user known device identifier backed by UUIDv7.
    KnownDeviceId
);

define_uuid_v7_id!(
    /// Strongly typed personal access token identifier backed by UUIDv7.
    PersonalAccessTokenId
);

define_uuid_v7_id!(
    /// Strongly typed RFC 7591 DCR Initial Access Token identifier backed by UUIDv7.
    DcrInitialAccessTokenId
);

define_uuid_v7_id!(
    /// Strongly typed Unified MCP Gateway upstream server identifier backed by UUIDv7.
    McpServerId
);

define_uuid_v7_id!(
    /// Strongly typed Unified MCP Gateway access bundle identifier backed by UUIDv7.
    McpAccessBundleId
);

define_uuid_v7_id!(
    /// Strongly typed per-user delegated MCP OAuth connection identifier backed by UUIDv7.
    UserMcpConnectionId
);

/// Maximum allowed byte length of a `ClientId`.
pub const MAX_CLIENT_ID_LEN: usize = 256;

/// Strongly typed OAuth2/OIDC client identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ClientId(String);

impl ClientId {
    /// Creates a validated non-empty `ClientId` (`<= 256` bytes) without surrounding whitespace
    /// or control characters.
    pub fn new(value: impl Into<String>) -> Result<Self, CoreError> {
        let value = value.into();
        if value.trim().is_empty()
            || value.len() > MAX_CLIENT_ID_LEN
            || value != value.trim()
            || value.chars().any(char::is_control)
        {
            return Err(CoreError::InvalidInput(
                "client_id must be 1..=256 bytes without surrounding whitespace or control characters"
                    .into(),
            ));
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Maximum allowed byte length of a `KeyId` (`kid`).
pub const MAX_KEY_ID_LEN: usize = 128;

/// Strongly typed signing key identifier (`kid`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct KeyId(String);

impl KeyId {
    /// Creates a validated `KeyId` (non-empty, `<= 128` bytes, printable ASCII without whitespace).
    pub fn new(value: impl Into<String>) -> Result<Self, CoreError> {
        let value = value.into();
        if value.is_empty() || value.len() > MAX_KEY_ID_LEN {
            return Err(CoreError::InvalidInput(format!(
                "kid must be between 1 and {MAX_KEY_ID_LEN} characters"
            )));
        }
        if !value.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(CoreError::InvalidInput(
                "kid must contain only printable ASCII characters without whitespace".into(),
            ));
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Maximum allowed byte length of a `TelegramBotId`.
pub const MAX_TELEGRAM_BOT_ID_LEN: usize = 64;

/// Strongly typed Telegram bot identifier (supports numeric Telegram bot IDs or logical slugs).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TelegramBotId(String);

impl TelegramBotId {
    /// Creates a validated `TelegramBotId` (`1..=64` ASCII `[A-Za-z0-9._-]`).
    pub fn new(value: impl Into<String>) -> Result<Self, CoreError> {
        let value = value.into();
        if value.is_empty() || value.len() > MAX_TELEGRAM_BOT_ID_LEN {
            return Err(CoreError::InvalidInput(format!(
                "bot_id must be between 1 and {MAX_TELEGRAM_BOT_ID_LEN} characters"
            )));
        }
        if matches!(value.as_str(), "." | "..") {
            return Err(CoreError::InvalidInput(
                "bot_id must not be '.' or '..'".into(),
            ));
        }
        if !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(CoreError::InvalidInput(
                "bot_id may only contain ASCII letters, digits, '.', '_', and '-'".into(),
            ));
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TelegramBotId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn uuidv7_ids_are_unique() {
        let u1 = UserId::new();
        let u2 = UserId::new();
        assert_ne!(u1, u2);
        assert_eq!(u1.as_uuid().get_version_num(), 7);

        let s1 = SessionId::new();
        let s2 = SessionId::new();
        assert_ne!(s1, s2);
        assert_eq!(s1.as_uuid().get_version_num(), 7);

        assert_eq!(IdentityId::new().as_uuid().get_version_num(), 7);
        assert_eq!(CredentialId::new().as_uuid().get_version_num(), 7);
        assert_eq!(RefreshTokenId::new().as_uuid().get_version_num(), 7);
        assert_eq!(TokenFamilyId::new().as_uuid().get_version_num(), 7);
        assert_eq!(AuditLogId::new().as_uuid().get_version_num(), 7);
    }

    #[test]
    fn empty_client_and_key_ids_are_rejected() {
        assert!(ClientId::new("   ").is_err());
        assert!(KeyId::new("").is_err());
        assert_eq!(ClientId::new("app-1").unwrap().as_str(), "app-1");
        assert_eq!(KeyId::new("kid-1").unwrap().as_str(), "kid-1");
    }
}
