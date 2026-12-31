pub mod acr;
pub mod alerts;
pub mod governance;
pub mod mcp;
pub mod mcp_gateway;
pub mod pat;
pub mod user_agent;

pub use acr::{
    ACR_AAL1, ACR_AAL2, AuthAssuranceLevel, DEFAULT_SENSITIVE_ACTION_MAX_AGE_SECS,
    MAX_SENSITIVE_ACTION_MAX_AGE_SECS, SUPPORTED_ACR_VALUES, acr_for_amr, parse_requested_acr,
    validate_default_acr_values, validate_default_max_age_secs,
    validate_sensitive_action_max_age_secs,
};
pub use alerts::{
    DEFAULT_SECURITY_ALERTS_COOLDOWN_SECS, DEFAULT_SECURITY_ALERTS_ENABLED,
    DEFAULT_SECURITY_ALERTS_REVOKE_LINK_TTL_SECS, MAX_DEVICE_FINGERPRINT_HASH_LEN,
    MAX_DEVICE_SUMMARY_LEN, MAX_IP_PREFIX_LEN, MAX_SECURITY_ALERTS_COOLDOWN_SECS,
    MAX_SECURITY_ALERTS_REVOKE_LINK_TTL_SECS, MIN_DEVICE_FINGERPRINT_HASH_LEN,
    MIN_SECURITY_ALERTS_REVOKE_LINK_TTL_SECS, UserAlertPreferences, UserKnownDevice,
    validate_known_device_fields, validate_security_alerts_cooldown_secs,
    validate_security_alerts_revoke_link_ttl_secs,
};
pub use governance::{
    AccountDeletionMode, DEFAULT_PRIVACY_DATA_EXPORT_ENABLED,
    DEFAULT_PRIVACY_DELETION_GRACE_PERIOD_DAYS, InviteStatus, MAX_ALLOWED_EMAIL_DOMAINS,
    MAX_EMAIL_DOMAIN_LEN, MAX_INVITE_CODE_LEN, MAX_INVITE_NOTE_LEN, MAX_INVITE_PREFIX_LEN,
    MAX_INVITE_USES, MAX_PRIVACY_DELETION_GRACE_PERIOD_DAYS, MIN_INVITE_CODE_LEN,
    MIN_INVITE_PREFIX_LEN, MIN_PRIVACY_DELETION_GRACE_PERIOD_DAYS, RegistrationInvite,
    RegistrationInviteRedemption, RegistrationMode, StoredGovernanceSettings, extract_email_domain,
    is_email_domain_allowed, normalize_allowed_email_domains, normalize_email_domain,
    normalize_invite_code, validate_invite_note, validate_privacy_deletion_grace_period_days,
};
pub use mcp::{
    DCR_IAT_DISPLAY_PREFIX_LEN, DCR_IAT_TOKEN_PREFIX, DEFAULT_DCR_IDLE_TTL_DAYS,
    DEFAULT_DCR_MAX_ACTIVE_CLIENTS, DEFAULT_DCR_RATE_LIMIT_PER_HOUR,
    DEFAULT_MCP_PROTECTED_RESOURCE_METADATA_ENABLED, DcrInitialAccessToken, DcrMode,
    DcrTokenStatus, MAX_ALLOWED_RESOURCES, MAX_DCR_IDLE_TTL_DAYS, MAX_DCR_MAX_ACTIVE_CLIENTS,
    MAX_DCR_RATE_LIMIT_PER_HOUR, MAX_DCR_TOKEN_MAX_USES, MAX_DCR_TOKEN_NAME_LEN,
    MAX_RESOURCE_URI_LEN, MIN_DCR_IDLE_TTL_DAYS, MIN_DCR_MAX_ACTIVE_CLIENTS,
    MIN_DCR_RATE_LIMIT_PER_HOUR, is_loopback_url_host, validate_allowed_resources,
    validate_dcr_idle_ttl_days, validate_dcr_max_active_clients, validate_dcr_rate_limit_per_hour,
    validate_dcr_token_name, validate_resource_uri,
};
pub use mcp_gateway::{
    DEFAULT_MCP_GATEWAY_MAX_RESPONSE_BYTES, DEFAULT_MCP_GATEWAY_TOOL_RATE_LIMIT_PER_MINUTE,
    DEFAULT_MCP_GATEWAY_USER_RATE_LIMIT_PER_MINUTE, DEFAULT_MCP_SERVER_TIMEOUT_SECS,
    MAX_MCP_BUNDLE_DESCRIPTION_LEN, MAX_MCP_CREDENTIAL_HEADER_NAME_LEN,
    MAX_MCP_CREDENTIAL_SECRET_LEN, MAX_MCP_EXTERNAL_ACCOUNT_LABEL_LEN,
    MAX_MCP_GATEWAY_MAX_RESPONSE_BYTES, MAX_MCP_GATEWAY_RATE_LIMIT_PER_MINUTE,
    MAX_MCP_SERVER_NAME_LEN, MAX_MCP_SERVER_POLICY_ITEM_LEN, MAX_MCP_SERVER_POLICY_ITEMS,
    MAX_MCP_SERVER_SLUG_LEN, MAX_MCP_SERVER_TIMEOUT_SECS, MAX_MCP_SERVER_URL_LEN,
    MIN_MCP_GATEWAY_MAX_RESPONSE_BYTES, MIN_MCP_SERVER_TIMEOUT_SECS, McpAccessBundle, McpAuthType,
    McpServer, McpUpstreamCredentials, UserMcpConnection, UserMcpOAuthCredentials,
    validate_mcp_bundle_description, validate_mcp_credential_secret,
    validate_mcp_external_account_label, validate_mcp_header_name, validate_mcp_server_name,
    validate_mcp_server_policy_list, validate_mcp_server_slug, validate_mcp_server_timeout_secs,
};
pub use pat::{
    BUILTIN_PAT_SCOPES, DEFAULT_PAT_ALLOW_NON_EXPIRING, DEFAULT_PAT_ENABLED,
    DEFAULT_PAT_MAX_ACTIVE_PER_USER, DEFAULT_PAT_MAX_TTL_DAYS, MAX_PAT_CUSTOM_SCOPES,
    MAX_PAT_MAX_ACTIVE_PER_USER, MAX_PAT_MAX_TTL_DAYS, MAX_PAT_NAME_LEN, MAX_PAT_SCOPE_LEN,
    MAX_PAT_SCOPES_PER_TOKEN, MIN_PAT_MAX_ACTIVE_PER_USER, MIN_PAT_MAX_TTL_DAYS,
    PAT_DISPLAY_PREFIX_LEN, PAT_LAST_USED_THROTTLE_SECS, PAT_TOKEN_PREFIX, PersonalAccessToken,
    available_pat_scopes, format_pat_display_prefix, normalize_and_validate_pat_custom_scopes,
    validate_pat_max_active_per_user, validate_pat_max_ttl_days, validate_pat_name,
    validate_pat_scope_name, validate_requested_pat_scopes,
};
pub use user_agent::{
    DeviceType, MAX_USER_AGENT_LEN, ParsedUserAgent, parse_user_agent, sanitize_user_agent,
};

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;

use crate::CoreError;
use crate::ids::{
    AuditLogId, ClientId, ClientSessionId, CredentialId, IdentityId, KeyId, MfaBackupCodeId,
    OutboxEventId, RefreshTokenId, SessionId, TelegramBotId, TokenFamilyId, UserId,
    WebhookEndpointId,
};
use crate::secrets::{ExposeSecret, SecretBox, SecretString};

/// Maximum serialized byte size of `users.preferences` JSONB payload.
pub const MAX_USER_PREFERENCES_BYTES: usize = 4096;
/// Maximum allowed byte length for `users.avatar_url`.
pub const MAX_AVATAR_URL_BYTES: usize = 2048;
/// Minimum allowed character length for user-chosen `users.username`.
pub const MIN_USERNAME_LEN: usize = 3;
/// Maximum allowed character length for user-chosen `users.username`.
pub const MAX_USERNAME_LEN: usize = 64;
/// Maximum allowed character length for `users.display_name`.
pub const MAX_DISPLAY_NAME_LEN: usize = 100;
/// Maximum allowed character length for `users.locale`.
pub const MAX_LOCALE_LEN: usize = 35;
/// Maximum allowed character length for `users.zoneinfo`.
pub const MAX_ZONEINFO_LEN: usize = 64;

/// Computes the exact byte length of a JSON value when formatted by PostgreSQL `jsonb::text`
/// (which inserts a single space after every object `:` and `,` and array `,`).
fn pg_jsonb_text_len(value: &Value) -> usize {
    match value {
        Value::Null => 4,
        Value::Bool(true) => 4,
        Value::Bool(false) => 5,
        Value::Number(n) => n.to_string().len(),
        Value::String(s) => serde_json::to_string(s).map_or(s.len() + 2, |enc| enc.len()),
        Value::Array(items) => {
            if items.is_empty() {
                2
            } else {
                2 + items.iter().map(pg_jsonb_text_len).sum::<usize>()
                    + (items.len().saturating_sub(1) * 2)
            }
        }
        Value::Object(map) => {
            if map.is_empty() {
                2
            } else {
                2 + map
                    .iter()
                    .map(|(k, v)| {
                        let k_len = serde_json::to_string(k).map_or(k.len() + 2, |enc| enc.len());
                        k_len + 2 + pg_jsonb_text_len(v)
                    })
                    .sum::<usize>()
                    + (map.len().saturating_sub(1) * 2)
            }
        }
    }
}

/// Validates that a user preferences JSON value is a JSON object and stays within the 4 KiB bound
/// (accounting for PostgreSQL's `jsonb::text` spacing so memory and Postgres adapters agree).
pub fn validate_user_preferences(preferences: &Value) -> Result<(), CoreError> {
    if !preferences.is_object() {
        return Err(CoreError::InvalidInput(
            "user preferences must be a JSON object".into(),
        ));
    }
    let serialized = serde_json::to_vec(preferences)
        .map_err(|err| CoreError::InvalidInput(format!("invalid preferences JSON: {err}")))?;
    if serialized.len() > MAX_USER_PREFERENCES_BYTES
        || pg_jsonb_text_len(preferences) > MAX_USER_PREFERENCES_BYTES
    {
        return Err(CoreError::InvalidInput(format!(
            "user preferences exceed maximum allowed size of {MAX_USER_PREFERENCES_BYTES} bytes"
        )));
    }
    Ok(())
}

/// Validates that an avatar URL uses `https://`, has a valid host, contains no credentials or
/// control characters, and stays within length bounds.
pub fn validate_avatar_url(raw: &str) -> Result<(), CoreError> {
    if raw.len() > MAX_AVATAR_URL_BYTES {
        return Err(CoreError::InvalidInput(format!(
            "avatar_url exceeds maximum length of {MAX_AVATAR_URL_BYTES} bytes"
        )));
    }
    if raw.chars().any(|c| c.is_control()) {
        return Err(CoreError::InvalidInput(
            "avatar_url must not contain control characters".into(),
        ));
    }
    let parsed = url::Url::parse(raw)
        .map_err(|_| CoreError::InvalidInput("avatar_url must be a valid URL".into()))?;
    if parsed.scheme() != "https" {
        return Err(CoreError::InvalidInput(
            "avatar_url must use the https:// scheme".into(),
        ));
    }
    if parsed.host_str().is_none() {
        return Err(CoreError::InvalidInput(
            "avatar_url must include a valid host".into(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CoreError::InvalidInput(
            "avatar_url must not contain embedded credentials".into(),
        ));
    }
    Ok(())
}

/// Reserved system and route usernames that cannot be claimed via user profile updates.
pub const RESERVED_USERNAMES: &[&str] = &[
    "about",
    "account",
    "accounts",
    "admin",
    "administrator",
    "all",
    "anonymous",
    "api",
    "assets",
    "auth",
    "callback",
    "consent",
    "console",
    "dashboard",
    "device",
    "everyone",
    "guest",
    "health",
    "healthz",
    "help",
    "hostmaster",
    "idwick",
    "login",
    "logout",
    "mailer-daemon",
    "me",
    "metrics",
    "mod",
    "moderator",
    "no-reply",
    "nobody",
    "noreply",
    "null",
    "oauth",
    "oidc",
    "owner",
    "postmaster",
    "profile",
    "register",
    "reset",
    "root",
    "security",
    "settings",
    "signin",
    "signup",
    "staff",
    "static",
    "status",
    "superuser",
    "support",
    "sysadmin",
    "system",
    "undefined",
    "verify",
    "webmaster",
    "well-known",
    "abuse",
];

fn is_username_punctuation(b: u8) -> bool {
    matches!(b, b'.' | b'_' | b'-')
}

/// Validates a user-chosen profile `username` (`3..=64` ASCII `[A-Za-z0-9._-]`).
///
/// Rules:
/// - Length `3..=64` ASCII characters
/// - Only ASCII letters, digits, `.`, `_`, `-`
/// - Must start and end with an ASCII letter or digit (no leading/trailing punctuation)
/// - No consecutive punctuation characters (`..`, `__`, `--`, `._`, etc.)
/// - Must not match a reserved system or route username (case-insensitive)
pub fn validate_profile_username(username: &str) -> Result<(), CoreError> {
    let bytes = username.as_bytes();
    let len = bytes.len();
    if !(MIN_USERNAME_LEN..=MAX_USERNAME_LEN).contains(&len) {
        return Err(CoreError::InvalidInput(format!(
            "username must be between {MIN_USERNAME_LEN} and {MAX_USERNAME_LEN} characters"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || is_username_punctuation(*b))
    {
        return Err(CoreError::InvalidInput(
            "username may only contain ASCII letters, digits, '.', '_', and '-'".into(),
        ));
    }
    if !bytes[0].is_ascii_alphanumeric() || !bytes[len - 1].is_ascii_alphanumeric() {
        return Err(CoreError::InvalidInput(
            "username must start and end with an ASCII letter or digit".into(),
        ));
    }
    if bytes
        .windows(2)
        .any(|pair| is_username_punctuation(pair[0]) && is_username_punctuation(pair[1]))
    {
        return Err(CoreError::InvalidInput(
            "username must not contain consecutive punctuation characters".into(),
        ));
    }
    let lowered = username.to_ascii_lowercase();
    if RESERVED_USERNAMES.contains(&lowered.as_str()) {
        return Err(CoreError::InvalidInput(
            "username is reserved and cannot be used".into(),
        ));
    }
    Ok(())
}

/// Returns `true` if `c` is a deceptive invisible, formatting, or Unicode BiDi control character
/// that could spoof display names in the UI.
fn is_deceptive_display_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// Validates and trims a user `display_name` (`1..=100` Unicode scalar chars).
///
/// Rejects blank strings, ASCII/Unicode control characters (including newlines and tabs),
/// deceptive invisible or BiDi override/isolate characters, non-ASCII-space whitespace,
/// and consecutive spaces.
pub fn validate_display_name(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidInput(
            "display_name must not be blank (send null to clear)".into(),
        ));
    }
    let char_count = trimmed.chars().count();
    if char_count > MAX_DISPLAY_NAME_LEN {
        return Err(CoreError::InvalidInput(format!(
            "display_name must be at most {MAX_DISPLAY_NAME_LEN} characters"
        )));
    }
    let mut prev_space = false;
    for c in trimmed.chars() {
        if c.is_control() || is_deceptive_display_char(c) {
            return Err(CoreError::InvalidInput(
                "display_name must not contain control, invisible, or bidirectional override characters"
                    .into(),
            ));
        }
        if c.is_whitespace() {
            if c != ' ' {
                return Err(CoreError::InvalidInput(
                    "display_name may only use standard single spaces between words".into(),
                ));
            }
            if prev_space {
                return Err(CoreError::InvalidInput(
                    "display_name must not contain consecutive spaces".into(),
                ));
            }
            prev_space = true;
        } else {
            prev_space = false;
        }
    }
    Ok(trimmed.to_owned())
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

/// Maximum allowed length (in Unicode scalar values) for `users.suspended_reason`.
pub const MAX_SUSPENDED_REASON_LEN: usize = 500;

/// Account moderation and lifecycle status for a user (`users.status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserAccountStatus {
    #[default]
    Active,
    Suspended,
    Banned,
    PendingDeletion,
}

impl UserAccountStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Banned => "banned",
            Self::PendingDeletion => "pending_deletion",
        }
    }
}

impl fmt::Display for UserAccountStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for UserAccountStatus {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "active" => Ok(Self::Active),
            "suspended" => Ok(Self::Suspended),
            "banned" => Ok(Self::Banned),
            "pending_deletion" => Ok(Self::PendingDeletion),
            _ => Err(CoreError::InvalidInput(format!(
                "unknown user account status: '{s}'"
            ))),
        }
    }
}

/// Validates an optional moderation reason (`<= MAX_SUSPENDED_REASON_LEN`, no control characters).
///
/// Blank/whitespace-only strings normalize to `Ok(None)`.
pub fn validate_suspended_reason(raw: Option<&str>) -> Result<Option<String>, CoreError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_SUSPENDED_REASON_LEN {
        return Err(CoreError::InvalidInput(format!(
            "suspension reason must not exceed {MAX_SUSPENDED_REASON_LEN} characters"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(CoreError::InvalidInput(
            "suspension reason must not contain control characters".to_owned(),
        ));
    }
    Ok(Some(trimmed.to_owned()))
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
    #[serde(default)]
    pub status: UserAccountStatus,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub suspended_until: Option<OffsetDateTime>,
    #[serde(default)]
    pub suspended_reason: Option<String>,
    #[serde(default)]
    pub suspended_reason_public: bool,
    #[serde(default)]
    pub suspended_by: Option<UserId>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub suspended_at: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub deletion_requested_at: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub scheduled_deletion_at: Option<OffsetDateTime>,
    pub locale: Option<String>,
    pub zoneinfo: Option<String>,
    pub preferences: Value,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl User {
    /// Returns the effective account status at `now`.
    ///
    /// A temporary suspension (`UserAccountStatus::Suspended`) with `suspended_until <= now`
    /// is treated as `UserAccountStatus::Active`.
    #[must_use]
    pub fn effective_status(&self, now: OffsetDateTime) -> UserAccountStatus {
        match self.status {
            UserAccountStatus::Active => UserAccountStatus::Active,
            UserAccountStatus::Banned => UserAccountStatus::Banned,
            UserAccountStatus::PendingDeletion => UserAccountStatus::PendingDeletion,
            UserAccountStatus::Suspended => {
                if self.suspended_until.is_some_and(|until| until <= now) {
                    UserAccountStatus::Active
                } else {
                    UserAccountStatus::Suspended
                }
            }
        }
    }

    /// Returns `true` when the user account is effectively active at `now`.
    #[must_use]
    pub fn is_active(&self, now: OffsetDateTime) -> bool {
        self.effective_status(now) == UserAccountStatus::Active
    }

    /// Returns `true` when the user account is currently scheduled for deletion.
    #[must_use]
    pub fn is_pending_deletion(&self) -> bool {
        self.status == UserAccountStatus::PendingDeletion
    }

    /// Returns `true` when the persisted row still holds an expired temporary suspension.
    #[must_use]
    pub fn is_suspension_expired(&self, now: OffsetDateTime) -> bool {
        self.status == UserAccountStatus::Suspended
            && self.suspended_until.is_some_and(|until| until <= now)
    }

    /// Returns a clone with expired temporary suspension fields cleared at `now`.
    #[must_use]
    pub fn normalized_at(&self, now: OffsetDateTime) -> Self {
        if self.is_suspension_expired(now) {
            let mut copy = self.clone();
            copy.status = UserAccountStatus::Active;
            copy.suspended_until = None;
            copy.suspended_reason = None;
            copy.suspended_reason_public = false;
            copy.suspended_by = None;
            copy.suspended_at = None;
            copy
        } else {
            self.clone()
        }
    }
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

/// Canonical `user_credentials.kind` value for FIDO2 / WebAuthn Passkeys.
pub const CREDENTIAL_KIND_PASSKEY: &str = "passkey";

/// Canonical `user_credentials.kind` value for Argon2id password credentials.
pub const CREDENTIAL_KIND_PASSWORD: &str = "password";

/// Canonical `user_credentials.kind` value for encrypted TOTP authenticator secrets.
pub const CREDENTIAL_KIND_TOTP: &str = "totp";

/// Minimum allowed password length in Unicode scalar values (OWASP ASVS recommendation).
pub const PASSWORD_MIN_LEN: usize = 12;

/// Maximum allowed password length in Unicode scalar values.
pub const PASSWORD_MAX_LEN: usize = 128;

/// Hard upper bound in UTF-8 bytes to prevent oversized-input DoS before hashing.
pub const PASSWORD_MAX_BYTES: usize = 512;

/// Validates a plaintext password against idwick's length bounds (`12..=128` characters, `<= 512` bytes,
/// no NUL byte). Never trims whitespace (spaces are valid passphrase characters per NIST SP 800-63B).
pub fn validate_password_policy(raw: &str) -> Result<(), CoreError> {
    if raw.contains('\0') {
        return Err(CoreError::InvalidInput(
            "password must not contain NUL bytes".to_owned(),
        ));
    }
    if raw.len() > PASSWORD_MAX_BYTES {
        return Err(CoreError::InvalidInput(format!(
            "password must be between {PASSWORD_MIN_LEN} and {PASSWORD_MAX_LEN} characters"
        )));
    }
    let char_count = raw.chars().count();
    if !(PASSWORD_MIN_LEN..=PASSWORD_MAX_LEN).contains(&char_count) {
        return Err(CoreError::InvalidInput(format!(
            "password must be between {PASSWORD_MIN_LEN} and {PASSWORD_MAX_LEN} characters"
        )));
    }
    Ok(())
}

/// Curated built-in list of high-volume disposable / temporary email domains.
pub const BUILTIN_DISPOSABLE_EMAIL_DOMAINS: &[&str] = &[
    "10minutemail.com",
    "10minutemail.net",
    "burnermail.io",
    "dispostable.com",
    "dropmail.me",
    "emailondeck.com",
    "fakeinbox.com",
    "getairmail.com",
    "getnada.com",
    "guerrillamail.biz",
    "guerrillamail.com",
    "guerrillamail.de",
    "guerrillamail.info",
    "guerrillamail.net",
    "guerrillamail.org",
    "harakirimail.com",
    "inboxbear.com",
    "mailcatch.com",
    "maildrop.cc",
    "mailinator.com",
    "mailnesia.com",
    "mailsac.com",
    "mintemail.com",
    "mohmal.com",
    "mytemp.email",
    "sharklasers.com",
    "spam4.me",
    "temp-mail.io",
    "temp-mail.org",
    "tempail.com",
    "tempinbox.com",
    "tempmail.com",
    "tempmail.net",
    "tempmailo.com",
    "throwawaymail.com",
    "trashmail.com",
    "trashmail.me",
    "trashmail.net",
    "yopmail.com",
    "yopmail.fr",
    "yopmail.net",
];

/// Returns `true` if `email` belongs to a disposable email domain (exact match or subdomain match
/// against `BUILTIN_DISPOSABLE_EMAIL_DOMAINS` and/or caller-supplied `extra_blocked` domains).
#[must_use]
pub fn is_disposable_email_domain(
    email: &str,
    use_builtin: bool,
    extra_blocked: &[String],
) -> bool {
    let Some((_, raw_domain)) = email.rsplit_once('@') else {
        return false;
    };
    let domain = raw_domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        return false;
    }

    let matches_domain = |blocked: &str| {
        let candidate = blocked.trim().trim_start_matches('.').to_ascii_lowercase();
        if candidate.is_empty() {
            return false;
        }
        domain == candidate
            || (domain.len() > candidate.len()
                && domain.ends_with(&candidate)
                && domain.as_bytes()[domain.len() - candidate.len() - 1] == b'.')
    };

    if use_builtin
        && BUILTIN_DISPOSABLE_EMAIL_DOMAINS
            .iter()
            .any(|d| matches_domain(d))
    {
        return true;
    }

    extra_blocked.iter().any(|d| matches_domain(d))
}

/// Maximum length (in Unicode scalar values) for a user-assigned passkey label.
pub const MAX_PASSKEY_LABEL_CHARS: usize = 64;

/// Validates a user-supplied passkey label (trimmed, 1..=64 printable characters, no control chars).
pub fn validate_passkey_label(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_PASSKEY_LABEL_CHARS
        || trimmed.chars().any(char::is_control)
    {
        return Err(CoreError::InvalidInput(format!(
            "passkey label must be 1..={MAX_PASSKEY_LABEL_CHARS} printable characters without control characters"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Stored credential factor (Passkey, Password hash, TOTP secret, Backup codes).
pub struct UserCredential {
    pub id: CredentialId,
    pub user_id: UserId,
    pub kind: String,
    pub external_id: Option<String>,
    pub label: Option<String>,
    pub transports: Vec<String>,
    pub backup_eligible: Option<bool>,
    pub backup_state: Option<bool>,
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
            external_id: self.external_id.clone(),
            label: self.label.clone(),
            transports: self.transports.clone(),
            backup_eligible: self.backup_eligible,
            backup_state: self.backup_state,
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
            .field("external_id", &self.external_id)
            .field("label", &self.label)
            .field("transports", &self.transports)
            .field("backup_eligible", &self.backup_eligible)
            .field("backup_state", &self.backup_state)
            .field("secret_data", &"[REDACTED]")
            .field("created_at", &self.created_at)
            .field("last_used_at", &self.last_used_at)
            .finish()
    }
}

/// Supported JWS signing algorithms for OIDC/OAuth2 JWTs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum SigningAlgorithm {
    #[default]
    #[serde(rename = "EdDSA")]
    EdDsa,
    #[serde(rename = "ES256")]
    Es256,
    #[serde(rename = "RS256")]
    Rs256,
}

impl SigningAlgorithm {
    /// All supported signing algorithms in canonical order.
    pub const ALL: [Self; 3] = [Self::EdDsa, Self::Es256, Self::Rs256];

    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::EdDsa => "EdDSA",
            Self::Es256 => "ES256",
            Self::Rs256 => "RS256",
        }
    }
}

impl fmt::Display for SigningAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SigningAlgorithm {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "EdDSA" => Ok(Self::EdDsa),
            "ES256" => Ok(Self::Es256),
            "RS256" => Ok(Self::Rs256),
            _ => Err(CoreError::InvalidInput(format!(
                "unsupported signing algorithm: '{s}'"
            ))),
        }
    }
}

/// OAuth2 Authorization Code grant type identifier (RFC 6749).
pub const GRANT_AUTHORIZATION_CODE: &str = "authorization_code";
/// OAuth2 Refresh Token grant type identifier (RFC 6749).
pub const GRANT_REFRESH_TOKEN: &str = "refresh_token";
/// OAuth2 Client Credentials grant type identifier (RFC 6749 §4.4).
pub const GRANT_CLIENT_CREDENTIALS: &str = "client_credentials";
/// OAuth2 Device Authorization Grant type identifier (RFC 8628).
pub const GRANT_DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// Default OAuth2 grant types enabled for newly created clients.
pub const DEFAULT_OAUTH_GRANTS: &[&str] = &[GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN];

/// All OAuth2 grant types supported by idwick.
pub const SUPPORTED_OAUTH_GRANTS: &[&str] = &[
    GRANT_AUTHORIZATION_CODE,
    GRANT_REFRESH_TOKEN,
    GRANT_CLIENT_CREDENTIALS,
    GRANT_DEVICE_CODE,
];

/// Maximum serialized JSON byte size for `oauth_clients.custom_claims_config`.
pub const MAX_CUSTOM_CLAIMS_CONFIG_BYTES: usize = 4096;

/// Maximum number of custom claim mapping rules per OAuth client.
pub const MAX_CUSTOM_CLAIM_MAPPINGS: usize = 32;

/// Maximum character length for an admin impersonation reason.
pub const MAX_IMPERSONATION_REASON_CHARS: usize = 500;

/// Standard JWT / OIDC claim names that custom claims and `ClaimsEnricher` are strictly forbidden from overwriting.
pub const RESERVED_JWT_CLAIMS: &[&str] = &[
    "iss",
    "sub",
    "aud",
    "exp",
    "iat",
    "nbf",
    "jti",
    "nonce",
    "auth_time",
    "acr",
    "amr",
    "at_hash",
    "c_hash",
    "s_hash",
    "cnf",
    "scope",
    "token_use",
    "gty",
    "azp",
    "client_id",
    "act",
    "sid",
    "events",
    "email",
    "email_verified",
    "preferred_username",
    "name",
    "picture",
    "locale",
    "zoneinfo",
];

/// Validates a per-client RBAC role name against `^[a-z0-9][a-z0-9_.:-]{0,63}$`.
pub fn validate_client_role(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(CoreError::InvalidInput(
            "role must be between 1 and 64 characters".to_owned(),
        ));
    }
    let bytes = trimmed.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(CoreError::InvalidInput(
            "role must start with a lowercase ASCII letter or digit".to_owned(),
        ));
    }
    if !bytes[1..].iter().all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b':' | b'-')
    }) {
        return Err(CoreError::InvalidInput(
            "role may contain only lowercase ASCII letters, digits, '_', '.', ':', and '-'"
                .to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validates an admin impersonation reason (non-blank, <= `MAX_IMPERSONATION_REASON_CHARS`, no control chars).
pub fn validate_impersonation_reason(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidInput(
            "impersonation reason is required".to_owned(),
        ));
    }
    if trimmed.chars().count() > MAX_IMPERSONATION_REASON_CHARS {
        return Err(CoreError::InvalidInput(format!(
            "impersonation reason must not exceed {MAX_IMPERSONATION_REASON_CHARS} characters"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(CoreError::InvalidInput(
            "impersonation reason must not contain control characters".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Per-client RBAC role assignment (`user_client_roles`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientRoleAssignment {
    pub user_id: UserId,
    pub client_id: ClientId,
    pub role: String,
    pub granted_by: Option<UserId>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// OIDC surface where a custom claim may be emitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimTarget {
    IdToken,
    AccessToken,
    Userinfo,
}

/// Safe allowlisted user attribute source for a custom claim mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CustomClaimSource {
    Username,
    DisplayName,
    Email,
    EmailVerified,
    Locale,
    Zoneinfo,
    GlobalRole,
    Preference { key: String },
}

/// Single declarative custom claim mapping rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomClaimMapping {
    pub claim: String,
    pub source: CustomClaimSource,
    pub targets: Vec<ClaimTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_scope: Option<String>,
}

fn default_include_global_role() -> bool {
    true
}

/// Per-client declarative RBAC and custom claims configuration (`oauth_clients.custom_claims_config`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomClaimsConfig {
    #[serde(default)]
    pub include_roles_without_scope: bool,
    #[serde(default = "default_include_global_role")]
    pub include_global_role: bool,
    #[serde(default)]
    pub mappings: Vec<CustomClaimMapping>,
}

impl Default for CustomClaimsConfig {
    fn default() -> Self {
        Self {
            include_roles_without_scope: false,
            include_global_role: true,
            mappings: Vec::new(),
        }
    }
}

/// Validates a `CustomClaimsConfig` for size, reserved claim protection, and syntax.
pub fn validate_custom_claims_config(config: &CustomClaimsConfig) -> Result<(), CoreError> {
    if config.mappings.len() > MAX_CUSTOM_CLAIM_MAPPINGS {
        return Err(CoreError::InvalidInput(format!(
            "custom_claims_config supports at most {MAX_CUSTOM_CLAIM_MAPPINGS} mappings"
        )));
    }

    let serialized = serde_json::to_vec(config)
        .map_err(|err| CoreError::InvalidInput(format!("invalid custom_claims_config: {err}")))?;
    if serialized.len() > MAX_CUSTOM_CLAIMS_CONFIG_BYTES {
        return Err(CoreError::InvalidInput(format!(
            "custom_claims_config exceeds maximum size of {MAX_CUSTOM_CLAIMS_CONFIG_BYTES} bytes"
        )));
    }

    let mut seen_pairs = std::collections::BTreeSet::new();
    for mapping in &config.mappings {
        let claim = mapping.claim.trim();
        if claim != mapping.claim || claim.is_empty() || claim.len() > 64 {
            return Err(CoreError::InvalidInput(
                "custom claim name must be between 1 and 64 characters without surrounding whitespace".to_owned(),
            ));
        }
        let bytes = claim.as_bytes();
        if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
            || !bytes[1..]
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b':'))
        {
            return Err(CoreError::InvalidInput(format!(
                "invalid custom claim name '{claim}'"
            )));
        }
        if RESERVED_JWT_CLAIMS.contains(&claim) || claim == "roles" || claim == "role" {
            return Err(CoreError::InvalidInput(format!(
                "custom claim name '{claim}' is reserved and cannot be overridden"
            )));
        }
        if mapping.targets.is_empty() {
            return Err(CoreError::InvalidInput(format!(
                "custom claim '{claim}' must specify at least one target"
            )));
        }
        for target in &mapping.targets {
            if !seen_pairs.insert((claim.to_owned(), *target)) {
                return Err(CoreError::InvalidInput(format!(
                    "duplicate custom claim mapping for '{claim}'"
                )));
            }
        }
        if let CustomClaimSource::Preference { key } = &mapping.source {
            let trimmed_key = key.trim();
            if trimmed_key != key
                || trimmed_key.is_empty()
                || trimmed_key.len() > 128
                || trimmed_key.split('.').any(|seg| {
                    seg.is_empty()
                        || !seg
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                })
            {
                return Err(CoreError::InvalidInput(format!(
                    "invalid preference key '{key}' for custom claim '{claim}'"
                )));
            }
        }
        if let Some(scope) = &mapping.required_scope {
            let trimmed_scope = scope.trim();
            if trimmed_scope != scope
                || trimmed_scope.is_empty()
                || trimmed_scope.len() > 64
                || trimmed_scope
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            {
                return Err(CoreError::InvalidInput(format!(
                    "invalid required_scope '{scope}' for custom claim '{claim}'"
                )));
            }
        }
    }

    Ok(())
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
    pub allowed_grants: Vec<String>,
    pub signing_algorithm: SigningAlgorithm,
    pub is_public: bool,
    pub backchannel_logout_uri: Option<String>,
    pub backchannel_logout_session_required: bool,
    pub custom_claims_config: Option<CustomClaimsConfig>,
    pub default_max_age_secs: Option<u64>,
    pub default_acr_values: Vec<String>,
    pub require_pushed_authorization_requests: bool,
    pub allow_pat_introspection: bool,
    pub allowed_resources: Vec<String>,
    pub dynamically_registered: bool,
    pub dcr_expires_at: Option<OffsetDateTime>,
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
    pub amr: Vec<String>,
    pub auth_time: OffsetDateTime,
    pub acr: String,
    pub step_up_at: Option<OffsetDateTime>,
    pub impersonated_by: Option<UserId>,
    pub impersonation_reason: Option<String>,
    pub last_seen_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    pub revoked_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
}

impl Session {
    /// Returns `true` when this session was created via admin impersonation.
    #[must_use]
    pub const fn is_impersonated(&self) -> bool {
        self.impersonated_by.is_some()
    }
}

/// Per-user multi-factor authentication (2FA) preferences and TOTP replay guard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserMfaSettings {
    pub user_id: UserId,
    pub totp_enabled: bool,
    pub email_otp_enabled: bool,
    pub webauthn_enabled: bool,
    pub require_mfa_on_magic_link: bool,
    pub require_mfa_after_passkey: bool,
    pub totp_last_step: Option<i64>,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl UserMfaSettings {
    /// Returns `true` if at least one second-factor method is enabled.
    #[must_use]
    pub const fn any_enabled(&self) -> bool {
        self.totp_enabled || self.email_otp_enabled || self.webauthn_enabled
    }
}

/// Hashed single-use MFA recovery backup code.
#[derive(Clone)]
pub struct UserMfaBackupCode {
    pub id: MfaBackupCodeId,
    pub user_id: UserId,
    pub code_hash: SecretString,
    pub used_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
}

impl fmt::Debug for UserMfaBackupCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserMfaBackupCode")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("code_hash", &"[REDACTED]")
            .field("used_at", &self.used_at)
            .field("created_at", &self.created_at)
            .finish()
    }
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
    pub resource: Option<String>,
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

/// Minimum allowed length for a Telegram bot username (without leading `@`).
pub const MIN_TELEGRAM_BOT_USERNAME_LEN: usize = 5;
/// Maximum allowed length for a Telegram bot username (without leading `@`).
pub const MAX_TELEGRAM_BOT_USERNAME_LEN: usize = 32;

/// Normalizes and validates a Telegram bot username (strips optional leading `@`,
/// enforces `5..=32` ASCII `[A-Za-z0-9_]`).
pub fn validate_telegram_bot_username(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim().strip_prefix('@').unwrap_or(raw.trim());
    let len = trimmed.len();
    if !(MIN_TELEGRAM_BOT_USERNAME_LEN..=MAX_TELEGRAM_BOT_USERNAME_LEN).contains(&len) {
        return Err(CoreError::InvalidInput(format!(
            "bot_username must be between {MIN_TELEGRAM_BOT_USERNAME_LEN} and {MAX_TELEGRAM_BOT_USERNAME_LEN} characters"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(CoreError::InvalidInput(
            "bot_username may only contain ASCII letters, digits, and '_'".into(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Maximum allowed byte length for a Telegram bot token.
pub const MAX_TELEGRAM_BOT_TOKEN_LEN: usize = 256;

/// Validates a Telegram bot token (non-empty, `<= 256` bytes, printable ASCII without
/// whitespace or URL-structural characters `/`, `?`, `#`, `@`, `\`).
pub fn validate_telegram_bot_token(raw: &str) -> Result<&str, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_TELEGRAM_BOT_TOKEN_LEN {
        return Err(CoreError::InvalidInput(format!(
            "bot_token must be between 1 and {MAX_TELEGRAM_BOT_TOKEN_LEN} characters"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_graphic() && !matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\'))
    {
        return Err(CoreError::InvalidInput(
            "bot_token contains invalid characters".into(),
        ));
    }
    Ok(trimmed)
}

/// Registered Telegram bot persisted with a KEK-encrypted bot token.
#[derive(Clone, PartialEq, Eq)]
pub struct TelegramBot {
    pub bot_id: TelegramBotId,
    pub bot_username: String,
    pub kek_version: i16,
    pub bot_token_encrypted: Vec<u8>,
    pub enabled: bool,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

impl fmt::Debug for TelegramBot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelegramBot")
            .field("bot_id", &self.bot_id)
            .field("bot_username", &self.bot_username)
            .field("kek_version", &self.kek_version)
            .field("bot_token_encrypted", &"[REDACTED]")
            .field("enabled", &self.enabled)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Summary of rows pruned by a retention cleanup pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RetentionCleanupReport {
    pub expired_sessions: u64,
    pub expired_refresh_tokens: u64,
    pub expired_audit_logs: u64,
    pub expired_outbox_events: u64,
    pub expired_personal_access_tokens: u64,
    pub expired_dcr_clients: u64,
    pub expired_dcr_tokens: u64,
}

/// Maximum allowed byte length for an email address (RFC 5321).
pub const MAX_EMAIL_LEN: usize = 254;
/// Maximum allowed byte length for the local-part of an email address (RFC 5321).
pub const MAX_EMAIL_LOCAL_LEN: usize = 64;

/// Normalizes (`trim` + ASCII lowercase) and validates an email address,
/// rejecting control characters (CRLF header injection), whitespace, and malformed domains.
pub fn normalize_and_validate_email(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_EMAIL_LEN {
        return Err(CoreError::InvalidInput(format!(
            "email must be between 1 and {MAX_EMAIL_LEN} characters"
        )));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(CoreError::InvalidInput(
            "email must not contain whitespace or control characters".into(),
        ));
    }
    let normalized = trimmed.to_ascii_lowercase();
    let Some((local, domain)) = normalized.split_once('@') else {
        return Err(CoreError::InvalidInput(
            "email must contain a single '@' separator".into(),
        ));
    };
    if local.is_empty()
        || local.len() > MAX_EMAIL_LOCAL_LEN
        || domain.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return Err(CoreError::InvalidInput(
            "email address has an invalid format".into(),
        ));
    }
    if !domain
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(CoreError::InvalidInput(
            "email domain contains invalid characters".into(),
        ));
    }
    Ok(normalized)
}

/// Transport security mode for outbound SMTP connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTlsMode {
    #[default]
    Starttls,
    Smtps,
    None,
}

impl SmtpTlsMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Starttls => "starttls",
            Self::Smtps => "smtps",
            Self::None => "none",
        }
    }
}

impl fmt::Display for SmtpTlsMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SmtpTlsMode {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "starttls" => Ok(Self::Starttls),
            "smtps" | "tls" => Ok(Self::Smtps),
            "none" | "plain" => Ok(Self::None),
            other => Err(CoreError::InvalidInput(format!(
                "unknown SMTP TLS mode: '{other}' (expected starttls, smtps, or none)"
            ))),
        }
    }
}

/// Admin-managed SMTP configuration persisted with an optional KEK-encrypted password.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredEmailSmtpConfig {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub kek_version: Option<i16>,
    pub password_encrypted: Option<Vec<u8>>,
    pub tls_mode: SmtpTlsMode,
    pub from_address: String,
    pub from_name: Option<String>,
    pub timeout_secs: u64,
    pub magic_link_enabled: bool,
    pub otp_enabled: bool,
    pub updated_at: OffsetDateTime,
}

impl fmt::Debug for StoredEmailSmtpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredEmailSmtpConfig")
            .field("enabled", &self.enabled)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("kek_version", &self.kek_version)
            .field(
                "password_encrypted",
                &self.password_encrypted.as_ref().map(|_| "[REDACTED]"),
            )
            .field("tls_mode", &self.tls_mode)
            .field("from_address", &self.from_address)
            .field("from_name", &self.from_name)
            .field("timeout_secs", &self.timeout_secs)
            .field("magic_link_enabled", &self.magic_link_enabled)
            .field("otp_enabled", &self.otp_enabled)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Outbox topic for OIDC Back-Channel Logout 1.0 `logout_token` deliveries.
pub const OUTBOX_TOPIC_BACKCHANNEL_LOGOUT: &str = "oidc.backchannel_logout";
/// Outbox topic for signed HMAC-SHA256 webhook deliveries.
pub const OUTBOX_TOPIC_WEBHOOK: &str = "webhook.delivery";
/// Outbox topic for optional audit log exports (Webhook / RFC 5424 Syslog).
pub const OUTBOX_TOPIC_AUDIT_EXPORT: &str = "audit.export";
/// Outbox topic for localized registration invite emails (code encrypted at rest under active KEK).
pub const OUTBOX_TOPIC_EMAIL_INVITE: &str = "email.invite";
/// Outbox topic for asynchronous multi-channel new-device/new-IP login security alerts.
pub const OUTBOX_TOPIC_SECURITY_ALERT_NEW_LOGIN: &str = "security_alert.new_login";
/// Outbox topic for localized account-deletion-scheduled confirmation emails.
pub const OUTBOX_TOPIC_EMAIL_ACCOUNT_DELETION_SCHEDULED: &str = "email.account_deletion_scheduled";

/// Default maximum delivery attempts before an outbox event moves to `dead_letter`.
pub const DEFAULT_OUTBOX_MAX_ATTEMPTS: u32 = 8;
/// Maximum byte length stored in `outbox_events.last_error`.
pub const MAX_OUTBOX_ERROR_LEN: usize = 1024;
/// Maximum allowed URL length for `webhook_endpoints.url`.
pub const MAX_WEBHOOK_URL_LEN: usize = 2048;

/// Supported webhook event types that administrators may subscribe to.
pub const SUPPORTED_WEBHOOK_EVENTS: &[&str] = &[
    "user.created",
    "user.updated",
    "user.deleted",
    "user.deletion_scheduled",
    "user.deletion_cancelled",
    "user.suspended",
    "user.banned",
    "user.unsuspended",
    "login.succeeded",
    "session.revoked",
    "mfa.changed",
    "client.updated",
    "role.changed",
];

/// Validates and deduplicates a webhook subscription's event list against `SUPPORTED_WEBHOOK_EVENTS`.
pub fn validate_webhook_events(events: &[String]) -> Result<Vec<String>, CoreError> {
    if events.is_empty() {
        return Err(CoreError::InvalidInput(
            "webhook must subscribe to at least one supported event".into(),
        ));
    }
    let mut normalized = Vec::with_capacity(events.len());
    for raw in events {
        let ev = raw.trim();
        if !SUPPORTED_WEBHOOK_EVENTS.contains(&ev) {
            return Err(CoreError::InvalidInput(format!(
                "unsupported webhook event '{ev}'; supported events: {}",
                SUPPORTED_WEBHOOK_EVENTS.join(", ")
            )));
        }
        if !normalized.iter().any(|existing: &String| existing == ev) {
            normalized.push(ev.to_owned());
        }
    }
    Ok(normalized)
}

/// Delivery lifecycle state of a transactional outbox event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboxStatus {
    Pending,
    Processing,
    Delivered,
    DeadLetter,
}

impl OutboxStatus {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Processing => "processing",
            Self::Delivered => "delivered",
            Self::DeadLetter => "dead_letter",
        }
    }
}

impl fmt::Display for OutboxStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for OutboxStatus {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending" => Ok(Self::Pending),
            "processing" => Ok(Self::Processing),
            "delivered" => Ok(Self::Delivered),
            "dead_letter" => Ok(Self::DeadLetter),
            other => Err(CoreError::InvalidInput(format!(
                "invalid outbox status '{other}'"
            ))),
        }
    }
}

/// Transactional outbox event persisted atomically alongside auth/admin mutations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxEvent {
    pub id: OutboxEventId,
    pub topic: String,
    pub payload: Value,
    pub status: OutboxStatus,
    pub attempts: u32,
    pub max_attempts: u32,
    #[serde(with = "time::serde::rfc3339")]
    pub next_attempt_at: OffsetDateTime,
    pub last_error: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub delivered_at: Option<OffsetDateTime>,
}

/// Aggregated counts of outbox events grouped by status.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxStatusCounts {
    pub pending: u64,
    pub processing: u64,
    pub delivered: u64,
    pub dead_letter: u64,
}

/// Tracked OIDC Relying Party session (`sid`) linked to an idwick SSO session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcClientSession {
    pub sid: ClientSessionId,
    pub session_id: SessionId,
    pub user_id: UserId,
    pub client_id: ClientId,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub revoked_at: Option<OffsetDateTime>,
}

/// Registered outbound webhook endpoint with an AES-256-GCM KEK-encrypted signing secret.
#[derive(Clone, PartialEq, Eq)]
pub struct WebhookEndpoint {
    pub id: WebhookEndpointId,
    pub url: String,
    pub events: Vec<String>,
    pub signing_secret_encrypted: Vec<u8>,
    pub kek_version: i16,
    pub enabled: bool,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

impl fmt::Debug for WebhookEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookEndpoint")
            .field("id", &self.id)
            .field("url", &self.url)
            .field("events", &self.events)
            .field("signing_secret_encrypted", &"[REDACTED]")
            .field("kek_version", &self.kek_version)
            .field("enabled", &self.enabled)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn signing_algorithm_roundtrip_and_default() {
        assert_eq!(SigningAlgorithm::default(), SigningAlgorithm::EdDsa);
        assert_eq!(
            SigningAlgorithm::ALL,
            [
                SigningAlgorithm::EdDsa,
                SigningAlgorithm::Es256,
                SigningAlgorithm::Rs256
            ]
        );
        for (alg, wire) in [
            (SigningAlgorithm::EdDsa, "EdDSA"),
            (SigningAlgorithm::Es256, "ES256"),
            (SigningAlgorithm::Rs256, "RS256"),
        ] {
            assert_eq!(alg.as_str(), wire);
            assert_eq!(alg.to_string(), wire);
            assert_eq!(wire.parse::<SigningAlgorithm>().unwrap(), alg);
            let serialized = serde_json::to_string(&alg).unwrap();
            assert_eq!(serialized, format!("\"{wire}\""));
            assert_eq!(
                serde_json::from_str::<SigningAlgorithm>(&serialized).unwrap(),
                alg
            );
        }
        assert!(matches!(
            "HS256".parse::<SigningAlgorithm>(),
            Err(CoreError::InvalidInput(_))
        ));
        assert!(matches!(
            "eddsa".parse::<SigningAlgorithm>(),
            Err(CoreError::InvalidInput(_))
        ));
    }

    #[test]
    fn oauth_grant_constants_match_rfc_values() {
        assert_eq!(GRANT_AUTHORIZATION_CODE, "authorization_code");
        assert_eq!(GRANT_REFRESH_TOKEN, "refresh_token");
        assert_eq!(GRANT_CLIENT_CREDENTIALS, "client_credentials");
        assert_eq!(
            GRANT_DEVICE_CODE,
            "urn:ietf:params:oauth:grant-type:device_code"
        );
        assert_eq!(
            DEFAULT_OAUTH_GRANTS,
            &[GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN]
        );
        assert_eq!(
            SUPPORTED_OAUTH_GRANTS,
            &[
                GRANT_AUTHORIZATION_CODE,
                GRANT_REFRESH_TOKEN,
                GRANT_CLIENT_CREDENTIALS,
                GRANT_DEVICE_CODE
            ]
        );
    }

    #[test]
    fn validate_profile_username_enforces_hardened_rules() {
        // Valid usernames
        for valid in [
            "alice",
            "Alice_Dev",
            "user.name-01",
            "a1b",
            &"a".repeat(MAX_USERNAME_LEN),
        ] {
            assert!(
                validate_profile_username(valid).is_ok(),
                "expected '{valid}' to be valid"
            );
        }

        // Length bounds
        assert!(validate_profile_username("ab").is_err());
        assert!(validate_profile_username(&"a".repeat(MAX_USERNAME_LEN + 1)).is_err());

        // Invalid characters
        assert!(validate_profile_username("alice bob").is_err());
        assert!(validate_profile_username("алиса").is_err());
        assert!(validate_profile_username("alice@dev").is_err());

        // Leading/trailing punctuation
        for edge in [".alice", "alice.", "_alice", "alice_", "-alice", "alice-"] {
            assert!(
                validate_profile_username(edge).is_err(),
                "expected '{edge}' to be rejected"
            );
        }

        // Consecutive punctuation
        for dup in [
            "alice..dev",
            "alice__dev",
            "alice--dev",
            "alice._dev",
            "alice-.dev",
        ] {
            assert!(
                validate_profile_username(dup).is_err(),
                "expected '{dup}' to be rejected"
            );
        }

        // Reserved names (case-insensitive)
        for reserved in [
            "admin",
            "Admin",
            "ROOT",
            "system",
            "profile",
            "oauth",
            "oidc",
            "idwick",
            "null",
            "undefined",
        ] {
            assert!(
                validate_profile_username(reserved).is_err(),
                "expected reserved '{reserved}' to be rejected"
            );
        }
    }

    #[test]
    fn validate_display_name_allows_unicode_and_blocks_spoofing() {
        // Valid Unicode scripts
        assert_eq!(validate_display_name("  Alice Dev  ").unwrap(), "Alice Dev");
        assert_eq!(validate_display_name("Иван Петров").unwrap(), "Иван Петров");
        assert_eq!(validate_display_name("山田 太郎").unwrap(), "山田 太郎");
        assert_eq!(
            validate_display_name(&"Ж".repeat(MAX_DISPLAY_NAME_LEN))
                .unwrap()
                .chars()
                .count(),
            MAX_DISPLAY_NAME_LEN
        );

        // Blank / too long
        assert!(validate_display_name("").is_err());
        assert!(validate_display_name("   ").is_err());
        assert!(validate_display_name(&"a".repeat(MAX_DISPLAY_NAME_LEN + 1)).is_err());

        // Control characters, newlines, tabs
        assert!(validate_display_name("Alice\nBob").is_err());
        assert!(validate_display_name("Alice\rBob").is_err());
        assert!(validate_display_name("Alice\tBob").is_err());
        assert!(validate_display_name("Alice\x00Bob").is_err());
        assert!(validate_display_name("Alice\x7FBob").is_err());

        // Deceptive zero-width and BiDi characters
        assert!(validate_display_name("Alice\u{200B}Bob").is_err());
        assert!(validate_display_name("Alice\u{200D}Bob").is_err());
        assert!(validate_display_name("\u{FEFF}Alice").is_err());
        assert!(validate_display_name("Alice\u{202E}boB").is_err());
        assert!(validate_display_name("Alice\u{2066}Bob\u{2069}").is_err());

        // Consecutive or non-standard whitespace
        assert!(validate_display_name("Alice  Bob").is_err());
        assert!(validate_display_name("Alice\u{00A0}Bob").is_err());
    }

    #[test]
    fn validate_client_role_enforces_strict_allowlist() {
        assert_eq!(
            validate_client_role("billing_admin").unwrap(),
            "billing_admin"
        );
        assert_eq!(
            validate_client_role("org:editor-1.0").unwrap(),
            "org:editor-1.0"
        );
        assert_eq!(validate_client_role("a").unwrap(), "a");
        assert_eq!(validate_client_role(&"a".repeat(64)).unwrap().len(), 64);

        assert!(validate_client_role("").is_err());
        assert!(validate_client_role(&"a".repeat(65)).is_err());
        assert!(validate_client_role("Admin").is_err());
        assert!(validate_client_role("_leading").is_err());
        assert!(validate_client_role("-leading").is_err());
        assert!(validate_client_role("role with space").is_err());
        assert!(validate_client_role("role/slash").is_err());
    }

    #[test]
    fn validate_custom_claims_config_blocks_reserved_claims_and_oversize() {
        let valid = CustomClaimsConfig {
            include_roles_without_scope: true,
            include_global_role: true,
            mappings: vec![CustomClaimMapping {
                claim: "department".to_owned(),
                source: CustomClaimSource::Preference {
                    key: "org.department".to_owned(),
                },
                targets: vec![ClaimTarget::IdToken, ClaimTarget::Userinfo],
                required_scope: Some("profile".to_owned()),
            }],
        };
        assert!(validate_custom_claims_config(&valid).is_ok());

        for reserved in [
            "iss", "sub", "aud", "exp", "iat", "nbf", "jti", "nonce", "azp", "amr", "act", "role",
            "roles",
        ] {
            let bad = CustomClaimsConfig {
                mappings: vec![CustomClaimMapping {
                    claim: reserved.to_owned(),
                    source: CustomClaimSource::Username,
                    targets: vec![ClaimTarget::AccessToken],
                    required_scope: None,
                }],
                ..Default::default()
            };
            assert!(
                validate_custom_claims_config(&bad).is_err(),
                "expected reserved claim '{reserved}' to be rejected"
            );
        }
    }
}
