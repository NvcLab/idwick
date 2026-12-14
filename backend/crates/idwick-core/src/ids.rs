use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::{Timestamp, Uuid};

use crate::CoreError;

/// Strongly typed user identifier backed by UUIDv7.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UserId(Uuid);

impl UserId {
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }

    /// Generates a deterministic-timestamp UUIDv7 using an injected `Clock` instant.
    #[must_use]
    pub fn new_at(timestamp: DateTime<Utc>) -> Self {
        let secs = u64::try_from(timestamp.timestamp()).unwrap_or(0);
        let nanos = timestamp.timestamp_subsec_nanos();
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

impl Default for UserId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Strongly typed session identifier backed by UUIDv7.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SessionId(Uuid);

impl SessionId {
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }

    /// Generates a deterministic-timestamp UUIDv7 using an injected `Clock` instant.
    #[must_use]
    pub fn new_at(timestamp: DateTime<Utc>) -> Self {
        let secs = u64::try_from(timestamp.timestamp()).unwrap_or(0);
        let nanos = timestamp.timestamp_subsec_nanos();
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

impl Default for SessionId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Strongly typed OAuth2/OIDC client identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ClientId(String);

impl ClientId {
    /// Creates a validated non-empty `ClientId`.
    pub fn new(value: impl Into<String>) -> Result<Self, CoreError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(CoreError::InvalidInput(
                "client_id must not be empty".into(),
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

/// Strongly typed signing key identifier (`kid`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct KeyId(String);

impl KeyId {
    /// Creates a validated non-empty `KeyId`.
    pub fn new(value: impl Into<String>) -> Result<Self, CoreError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(CoreError::InvalidInput("key_id must not be empty".into()));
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
    }

    #[test]
    fn empty_client_and_key_ids_are_rejected() {
        assert!(ClientId::new("   ").is_err());
        assert!(KeyId::new("").is_err());
        assert_eq!(ClientId::new("app-1").unwrap().as_str(), "app-1");
        assert_eq!(KeyId::new("kid-1").unwrap().as_str(), "kid-1");
    }
}
