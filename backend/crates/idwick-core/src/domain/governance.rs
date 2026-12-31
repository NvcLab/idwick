use std::collections::HashSet;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::CoreError;
use crate::domain::mcp::DcrMode;
use crate::ids::{InviteId, InviteRedemptionId, UserId};

/// Maximum number of domains allowed in `allowed_email_domains`.
pub const MAX_ALLOWED_EMAIL_DOMAINS: usize = 256;
/// Maximum byte length of a single normalized email domain (RFC 1035).
pub const MAX_EMAIL_DOMAIN_LEN: usize = 253;
/// Maximum character length of a registration invite admin note.
pub const MAX_INVITE_NOTE_LEN: usize = 255;
/// Maximum allowed `max_uses` for a single registration invite.
pub const MAX_INVITE_USES: i32 = 1000;
/// Minimum allowed character length of a raw registration invite code.
pub const MIN_INVITE_CODE_LEN: usize = 4;
/// Maximum allowed character length of a raw registration invite code.
pub const MAX_INVITE_CODE_LEN: usize = 256;
/// Minimum allowed character length of `registration_invites.code_prefix`.
pub const MIN_INVITE_PREFIX_LEN: usize = 4;
/// Maximum allowed character length of `registration_invites.code_prefix`.
pub const MAX_INVITE_PREFIX_LEN: usize = 16;

/// Default setting for GDPR personal data export (`GET /api/v1/profile/export`).
pub const DEFAULT_PRIVACY_DATA_EXPORT_ENABLED: bool = true;
/// Default grace period (in days) before a pending account deletion is executed.
pub const DEFAULT_PRIVACY_DELETION_GRACE_PERIOD_DAYS: u32 = 14;
/// Minimum allowed grace period (in days).
pub const MIN_PRIVACY_DELETION_GRACE_PERIOD_DAYS: u32 = 1;
/// Maximum allowed grace period (in days).
pub const MAX_PRIVACY_DELETION_GRACE_PERIOD_DAYS: u32 = 90;

/// Self-service account deletion policy mode (`privacy.account_deletion_mode`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountDeletionMode {
    /// Self-service account deletion is disabled (default).
    #[default]
    Disabled,
    /// Account enters `pending_deletion` for `deletion_grace_period_days` before cascading deletion.
    GracePeriod,
    /// Account is immediately deleted in a single transaction after step-up and confirmation.
    Immediate,
}

impl AccountDeletionMode {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::GracePeriod => "grace_period",
            Self::Immediate => "immediate",
        }
    }
}

impl fmt::Display for AccountDeletionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AccountDeletionMode {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "disabled" => Ok(Self::Disabled),
            "grace_period" => Ok(Self::GracePeriod),
            "immediate" => Ok(Self::Immediate),
            other => Err(CoreError::InvalidInput(format!(
                "invalid account_deletion_mode '{other}'; expected 'disabled', 'grace_period', or 'immediate'"
            ))),
        }
    }
}

/// Validates `privacy_deletion_grace_period_days` (`1..=90`).
pub fn validate_privacy_deletion_grace_period_days(days: u32) -> Result<u32, CoreError> {
    if !(MIN_PRIVACY_DELETION_GRACE_PERIOD_DAYS..=MAX_PRIVACY_DELETION_GRACE_PERIOD_DAYS)
        .contains(&days)
    {
        return Err(CoreError::InvalidInput(format!(
            "privacy_deletion_grace_period_days must be between {MIN_PRIVACY_DELETION_GRACE_PERIOD_DAYS} and {MAX_PRIVACY_DELETION_GRACE_PERIOD_DAYS}"
        )));
    }
    Ok(days)
}

/// Registration policy mode controlling whether new accounts may be created.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationMode {
    /// Anyone may register (subject to `allowed_email_domains` if configured).
    #[default]
    Open,
    /// New accounts require a valid registration invite code.
    InviteOnly,
    /// All new account registrations are blocked (existing users can still sign in).
    Closed,
}

impl RegistrationMode {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::InviteOnly => "invite_only",
            Self::Closed => "closed",
        }
    }
}

impl fmt::Display for RegistrationMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RegistrationMode {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "open" => Ok(Self::Open),
            "invite_only" => Ok(Self::InviteOnly),
            "closed" => Ok(Self::Closed),
            other => Err(CoreError::InvalidInput(format!(
                "invalid registration_mode '{other}'; expected 'open', 'invite_only', or 'closed'"
            ))),
        }
    }
}

/// Singleton runtime governance settings override persisted in PostgreSQL (`governance_settings`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredGovernanceSettings {
    pub registration_mode: RegistrationMode,
    pub allowed_email_domains: Vec<String>,
    pub allow_existing_users_outside_domains: bool,
    pub sensitive_action_max_age_secs: u64,
    pub security_alerts_enabled: bool,
    pub security_alerts_revoke_link_ttl_secs: u64,
    pub security_alerts_cooldown_secs: u64,
    pub privacy_data_export_enabled: bool,
    pub privacy_account_deletion_mode: AccountDeletionMode,
    pub privacy_deletion_grace_period_days: u32,
    pub pat_enabled: bool,
    pub pat_max_active_per_user: u32,
    pub pat_max_ttl_days: u32,
    pub pat_allow_non_expiring: bool,
    pub pat_custom_scopes: Vec<String>,
    pub mcp_dcr_mode: DcrMode,
    pub mcp_dcr_max_active_clients: u32,
    pub mcp_dcr_idle_ttl_days: u32,
    pub mcp_dcr_rate_limit_per_hour: u32,
    pub mcp_protected_resource_metadata_enabled: bool,
    pub updated_at: OffsetDateTime,
}

/// Derived lifecycle status of a `RegistrationInvite` at a given point in time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InviteStatus {
    Active,
    Used,
    Expired,
    Revoked,
}

impl InviteStatus {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Used => "used",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
        }
    }
}

impl fmt::Display for InviteStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for InviteStatus {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "active" => Ok(Self::Active),
            "used" => Ok(Self::Used),
            "expired" => Ok(Self::Expired),
            "revoked" => Ok(Self::Revoked),
            other => Err(CoreError::InvalidInput(format!(
                "invalid invite status '{other}'; expected 'active', 'used', 'expired', or 'revoked'"
            ))),
        }
    }
}

/// Persisted registration invite (`registration_invites`).
///
/// The raw invite code is NEVER stored — only its SHA-256 hex digest (`code_hash`) and a short
/// display prefix (`code_prefix`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrationInvite {
    pub id: InviteId,
    #[serde(skip_serializing, default)]
    pub code_hash: String,
    pub code_prefix: String,
    pub bound_email: Option<String>,
    pub max_uses: i32,
    pub uses_count: i32,
    pub note: Option<String>,
    pub created_by: Option<UserId>,
    pub expires_at: Option<OffsetDateTime>,
    pub revoked_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
}

impl RegistrationInvite {
    /// Computes the effective invite status at `now`.
    #[must_use]
    pub fn status_at(&self, now: OffsetDateTime) -> InviteStatus {
        if self.revoked_at.is_some() {
            InviteStatus::Revoked
        } else if self.uses_count >= self.max_uses {
            InviteStatus::Used
        } else if self.expires_at.is_some_and(|exp| exp <= now) {
            InviteStatus::Expired
        } else {
            InviteStatus::Active
        }
    }

    /// Returns `true` when this invite can still be redeemed at `now`.
    #[must_use]
    pub fn is_redeemable_at(&self, now: OffsetDateTime) -> bool {
        self.status_at(now) == InviteStatus::Active
    }
}

impl fmt::Debug for RegistrationInvite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistrationInvite")
            .field("id", &self.id)
            .field("code_hash", &"[REDACTED]")
            .field("code_prefix", &self.code_prefix)
            .field(
                "bound_email",
                &self.bound_email.as_ref().map(|_| "[REDACTED]"),
            )
            .field("max_uses", &self.max_uses)
            .field("uses_count", &self.uses_count)
            .field("note", &self.note)
            .field("created_by", &self.created_by)
            .field("expires_at", &self.expires_at)
            .field("revoked_at", &self.revoked_at)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// Audit record linking a redeemed `RegistrationInvite` to the created `User`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrationInviteRedemption {
    pub id: InviteRedemptionId,
    pub invite_id: InviteId,
    pub user_id: UserId,
    pub redeemed_at: OffsetDateTime,
}

/// Normalizes and strictly validates an exact DNS domain name for `allowed_email_domains`.
///
/// Rejects wildcards (`*`), leading/trailing dots, `@`, schemes, ports, spaces, and invalid labels.
pub fn normalize_email_domain(raw: &str) -> Result<String, CoreError> {
    let domain = raw.trim().to_ascii_lowercase();
    if domain.is_empty() || domain.len() > MAX_EMAIL_DOMAIN_LEN {
        return Err(CoreError::InvalidInput(format!(
            "email domain '{raw}' must be between 1 and {MAX_EMAIL_DOMAIN_LEN} characters"
        )));
    }
    if !domain.contains('.') || domain.starts_with('.') || domain.ends_with('.') {
        return Err(CoreError::InvalidInput(format!(
            "email domain '{raw}' must be a valid bare domain name (e.g. 'example.com')"
        )));
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(CoreError::InvalidInput(format!(
                "email domain '{raw}' contains an empty or overly long DNS label"
            )));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(CoreError::InvalidInput(format!(
                "email domain '{raw}' contains a label starting or ending with '-'"
            )));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(CoreError::InvalidInput(format!(
                "email domain '{raw}' may only contain ASCII letters, digits, hyphens, and dots"
            )));
        }
    }
    Ok(domain)
}

/// Validates, normalizes, and deduplicates a list of allowed email domains.
pub fn normalize_allowed_email_domains(domains: &[String]) -> Result<Vec<String>, CoreError> {
    if domains.len() > MAX_ALLOWED_EMAIL_DOMAINS {
        return Err(CoreError::InvalidInput(format!(
            "allowed_email_domains may contain at most {MAX_ALLOWED_EMAIL_DOMAINS} entries"
        )));
    }
    let mut seen = HashSet::with_capacity(domains.len());
    let mut normalized = Vec::with_capacity(domains.len());
    for raw in domains {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let domain = normalize_email_domain(trimmed)?;
        if seen.insert(domain.clone()) {
            normalized.push(domain);
        }
    }
    Ok(normalized)
}

/// Extracts the exact lowercase domain part after `@` from an email address.
#[must_use]
pub fn extract_email_domain(email: &str) -> Option<String> {
    let trimmed = email.trim();
    let (local, domain) = trimmed.split_once('@')?;
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return None;
    }
    Some(domain.to_ascii_lowercase())
}

/// Checks whether `email` matches `allowed_domains` using STRICT exact domain equality.
///
/// - When `allowed_domains` is empty, returns `true` (no domain restriction).
/// - When `allowed_domains` is non-empty, `email` must be `Some` and its exact domain after `@`
///   must equal an entry in `allowed_domains` (no suffix matching: `evil-example.com` and
///   `sub.example.com` do NOT match `example.com`).
#[must_use]
pub fn is_email_domain_allowed(email: Option<&str>, allowed_domains: &[String]) -> bool {
    if allowed_domains.is_empty() {
        return true;
    }
    let Some(email) = email else {
        return false;
    };
    let Some(domain) = extract_email_domain(email) else {
        return false;
    };
    allowed_domains
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&domain))
}

/// Normalizes a raw registration invite code by trimming outer whitespace and validating characters.
///
/// Returns `None` if the code is empty, contains whitespace/control characters, or is outside
/// `MIN_INVITE_CODE_LEN..=MAX_INVITE_CODE_LEN`.
#[must_use]
pub fn normalize_invite_code(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() < MIN_INVITE_CODE_LEN || trimmed.len() > MAX_INVITE_CODE_LEN {
        return None;
    }
    if !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Validates and normalizes an optional admin note on a registration invite.
pub fn validate_invite_note(raw: Option<&str>) -> Result<Option<String>, CoreError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_INVITE_NOTE_LEN {
        return Err(CoreError::InvalidInput(format!(
            "invite note must be at most {MAX_INVITE_NOTE_LEN} characters"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(CoreError::InvalidInput(
            "invite note must not contain control characters".into(),
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn registration_mode_roundtrip() {
        assert_eq!(RegistrationMode::default(), RegistrationMode::Open);
        assert_eq!(
            RegistrationMode::from_str("open").unwrap(),
            RegistrationMode::Open
        );
        assert_eq!(
            RegistrationMode::from_str("INVITE_ONLY").unwrap(),
            RegistrationMode::InviteOnly
        );
        assert_eq!(
            RegistrationMode::from_str("closed").unwrap(),
            RegistrationMode::Closed
        );
        assert!(RegistrationMode::from_str("invalid").is_err());
    }

    #[test]
    fn email_domain_normalization_and_exact_matching() {
        assert_eq!(
            normalize_email_domain("  Example.COM ").unwrap(),
            "example.com"
        );
        assert_eq!(
            normalize_email_domain("sub.corp-1.org").unwrap(),
            "sub.corp-1.org"
        );
        assert!(normalize_email_domain("*.example.com").is_err());
        assert!(normalize_email_domain("@example.com").is_err());
        assert!(normalize_email_domain("localhost").is_err());
        assert!(normalize_email_domain("https://example.com").is_err());
        assert!(normalize_email_domain("-bad.example.com").is_err());

        let allowed = normalize_allowed_email_domains(&[
            "Example.com".to_owned(),
            "example.com".to_owned(),
            "corp.io".to_owned(),
        ])
        .unwrap();
        assert_eq!(allowed, vec!["example.com", "corp.io"]);

        assert!(is_email_domain_allowed(Some("alice@Example.COM"), &allowed));
        assert!(is_email_domain_allowed(Some("bob@corp.io"), &allowed));
        assert!(!is_email_domain_allowed(
            Some("mallory@evil-example.com"),
            &allowed
        ));
        assert!(!is_email_domain_allowed(
            Some("mallory@sub.example.com"),
            &allowed
        ));
        assert!(!is_email_domain_allowed(None, &allowed));
        assert!(is_email_domain_allowed(None, &[]));
    }

    #[test]
    fn invite_code_normalization_and_debug_redaction() {
        assert_eq!(
            normalize_invite_code("  inv_abc12345  "),
            Some("inv_abc12345".to_owned())
        );
        assert_eq!(normalize_invite_code("ab"), None);
        assert_eq!(normalize_invite_code("inv abc"), None);
        assert_eq!(normalize_invite_code("inv\nabc"), None);

        let now = OffsetDateTime::UNIX_EPOCH;
        let invite = RegistrationInvite {
            id: InviteId::new_at(now),
            code_hash: "deadbeef".repeat(8),
            code_prefix: "inv_1234".to_owned(),
            bound_email: Some("secret@example.com".to_owned()),
            max_uses: 1,
            uses_count: 0,
            note: Some("VIP".to_owned()),
            created_by: None,
            expires_at: None,
            revoked_at: None,
            created_at: now,
        };
        let dbg = format!("{invite:?}");
        assert!(!dbg.contains("deadbeef"));
        assert!(!dbg.contains("secret@example.com"));
        assert!(dbg.contains("inv_1234"));
    }
}
