use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::CoreError;
use crate::ids::{KnownDeviceId, UserId};

/// Default value for `security_alerts.enabled`.
pub const DEFAULT_SECURITY_ALERTS_ENABLED: bool = true;
/// Default lifetime of one-click session revoke links sent in login alerts (24 hours).
pub const DEFAULT_SECURITY_ALERTS_REVOKE_LINK_TTL_SECS: u64 = 86_400;
/// Minimum allowed revoke link TTL (5 minutes).
pub const MIN_SECURITY_ALERTS_REVOKE_LINK_TTL_SECS: u64 = 300;
/// Maximum allowed revoke link TTL (7 days).
pub const MAX_SECURITY_ALERTS_REVOKE_LINK_TTL_SECS: u64 = 604_800;
/// Default per-user cooldown between consecutive new-login alerts (5 minutes).
pub const DEFAULT_SECURITY_ALERTS_COOLDOWN_SECS: u64 = 300;
/// Maximum allowed per-user cooldown between new-login alerts (24 hours).
pub const MAX_SECURITY_ALERTS_COOLDOWN_SECS: u64 = 86_400;

/// Minimum character length of `user_known_devices.device_fingerprint_hash`.
pub const MIN_DEVICE_FINGERPRINT_HASH_LEN: usize = 16;
/// Maximum character length of `user_known_devices.device_fingerprint_hash`.
pub const MAX_DEVICE_FINGERPRINT_HASH_LEN: usize = 128;
/// Maximum character length of `user_known_devices.ip_prefix`.
pub const MAX_IP_PREFIX_LEN: usize = 64;
/// Maximum character length of `user_known_devices.device_summary`.
pub const MAX_DEVICE_SUMMARY_LEN: usize = 160;

/// Known `(device_fingerprint_hash, ip_prefix)` pair associated with a user (`user_known_devices`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserKnownDevice {
    pub id: KnownDeviceId,
    pub user_id: UserId,
    pub device_fingerprint_hash: String,
    pub ip_prefix: String,
    pub device_summary: String,
    pub first_seen_at: OffsetDateTime,
    pub last_seen_at: OffsetDateTime,
}

/// Per-user login alert channel preferences (`user_alert_preferences`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserAlertPreferences {
    pub user_id: UserId,
    pub new_login_email: bool,
    pub new_login_telegram: bool,
    pub updated_at: OffsetDateTime,
}

impl UserAlertPreferences {
    /// Returns the default alert preferences (both Email and Telegram enabled).
    #[must_use]
    pub const fn default_for_user(user_id: UserId, updated_at: OffsetDateTime) -> Self {
        Self {
            user_id,
            new_login_email: true,
            new_login_telegram: true,
            updated_at,
        }
    }
}

/// Validates `security_alerts_revoke_link_ttl_secs` (`300..=604800`).
pub fn validate_security_alerts_revoke_link_ttl_secs(secs: u64) -> Result<u64, CoreError> {
    if !(MIN_SECURITY_ALERTS_REVOKE_LINK_TTL_SECS..=MAX_SECURITY_ALERTS_REVOKE_LINK_TTL_SECS)
        .contains(&secs)
    {
        return Err(CoreError::InvalidInput(format!(
            "security_alerts_revoke_link_ttl_secs must be between {MIN_SECURITY_ALERTS_REVOKE_LINK_TTL_SECS} and {MAX_SECURITY_ALERTS_REVOKE_LINK_TTL_SECS}"
        )));
    }
    Ok(secs)
}

/// Validates `security_alerts_cooldown_secs` (`0..=86400`).
pub fn validate_security_alerts_cooldown_secs(secs: u64) -> Result<u64, CoreError> {
    if secs > MAX_SECURITY_ALERTS_COOLDOWN_SECS {
        return Err(CoreError::InvalidInput(format!(
            "security_alerts_cooldown_secs must be between 0 and {MAX_SECURITY_ALERTS_COOLDOWN_SECS}"
        )));
    }
    Ok(secs)
}

/// Validates `UserKnownDevice` string bounds matching PostgreSQL `CHECK` constraints.
pub fn validate_known_device_fields(
    device_fingerprint_hash: &str,
    ip_prefix: &str,
    device_summary: &str,
) -> Result<(), CoreError> {
    let fp_len = device_fingerprint_hash.chars().count();
    if !(MIN_DEVICE_FINGERPRINT_HASH_LEN..=MAX_DEVICE_FINGERPRINT_HASH_LEN).contains(&fp_len) {
        return Err(CoreError::InvalidInput(format!(
            "device_fingerprint_hash length must be between {MIN_DEVICE_FINGERPRINT_HASH_LEN} and {MAX_DEVICE_FINGERPRINT_HASH_LEN}"
        )));
    }
    let ip_len = ip_prefix.chars().count();
    if ip_len == 0 || ip_len > MAX_IP_PREFIX_LEN {
        return Err(CoreError::InvalidInput(format!(
            "ip_prefix length must be between 1 and {MAX_IP_PREFIX_LEN}"
        )));
    }
    let summary_len = device_summary.chars().count();
    if summary_len == 0 || summary_len > MAX_DEVICE_SUMMARY_LEN {
        return Err(CoreError::InvalidInput(format!(
            "device_summary length must be between 1 and {MAX_DEVICE_SUMMARY_LEN}"
        )));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn validates_security_alert_bounds() {
        assert_eq!(
            validate_security_alerts_revoke_link_ttl_secs(300).unwrap(),
            300
        );
        assert_eq!(
            validate_security_alerts_revoke_link_ttl_secs(86_400).unwrap(),
            86_400
        );
        assert_eq!(
            validate_security_alerts_revoke_link_ttl_secs(604_800).unwrap(),
            604_800
        );
        assert!(validate_security_alerts_revoke_link_ttl_secs(299).is_err());
        assert!(validate_security_alerts_revoke_link_ttl_secs(604_801).is_err());

        assert_eq!(validate_security_alerts_cooldown_secs(0).unwrap(), 0);
        assert_eq!(validate_security_alerts_cooldown_secs(300).unwrap(), 300);
        assert_eq!(
            validate_security_alerts_cooldown_secs(86_400).unwrap(),
            86_400
        );
        assert!(validate_security_alerts_cooldown_secs(86_401).is_err());
    }

    #[test]
    fn validates_known_device_fields() {
        assert!(
            validate_known_device_fields("0123456789abcdef", "198.51.100.0/24", "Chrome on macOS")
                .is_ok()
        );
        assert!(validate_known_device_fields("short", "198.51.100.0/24", "Chrome").is_err());
        assert!(validate_known_device_fields("0123456789abcdef", "", "Chrome").is_err());
        assert!(validate_known_device_fields("0123456789abcdef", "198.51.100.0/24", "").is_err());
    }
}
