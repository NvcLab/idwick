use std::collections::HashSet;
use std::fmt;

use time::OffsetDateTime;

use crate::CoreError;
use crate::ids::{PersonalAccessTokenId, UserId};
use crate::secrets::SecretString;

/// Prefix for all Personal Access Tokens issued by idwick.
pub const PAT_TOKEN_PREFIX: &str = "idw_pat_";
/// Display-safe prefix length stored alongside the SHA-256 hash (`idw_pat_` + 8 chars).
pub const PAT_DISPLAY_PREFIX_LEN: usize = 16;
/// Maximum allowed character length of a PAT name.
pub const MAX_PAT_NAME_LEN: usize = 100;
/// Maximum length of a single PAT scope name (`^[a-z0-9:._-]{1,64}$`).
pub const MAX_PAT_SCOPE_LEN: usize = 64;
/// Maximum number of custom API scopes configurable in the PAT scope catalog.
pub const MAX_PAT_CUSTOM_SCOPES: usize = 100;
/// Maximum number of scopes attached to a single PAT.
pub const MAX_PAT_SCOPES_PER_TOKEN: usize = 32;
/// Minimum interval (5 minutes) between persisted `last_used_at`/`last_used_ip` updates.
pub const PAT_LAST_USED_THROTTLE_SECS: i64 = 300;

/// Default setting enabling Personal Access Tokens.
pub const DEFAULT_PAT_ENABLED: bool = true;
/// Default maximum number of active (non-revoked, non-expired) PATs per user.
pub const DEFAULT_PAT_MAX_ACTIVE_PER_USER: u32 = 50;
/// Minimum allowed `pat.max_active_per_user`.
pub const MIN_PAT_MAX_ACTIVE_PER_USER: u32 = 1;
/// Maximum allowed `pat.max_active_per_user`.
pub const MAX_PAT_MAX_ACTIVE_PER_USER: u32 = 500;
/// Default maximum PAT lifetime in days.
pub const DEFAULT_PAT_MAX_TTL_DAYS: u32 = 365;
/// Minimum allowed `pat.max_ttl_days`.
pub const MIN_PAT_MAX_TTL_DAYS: u32 = 1;
/// Maximum allowed `pat.max_ttl_days`.
pub const MAX_PAT_MAX_TTL_DAYS: u32 = 3650;
/// Default policy for non-expiring PATs (disabled by default).
pub const DEFAULT_PAT_ALLOW_NON_EXPIRING: bool = false;

/// Built-in safe scopes always present in the PAT scope catalog.
pub const BUILTIN_PAT_SCOPES: &[&str] = &["openid", "profile", "email", "roles"];

/// Persisted user Personal Access Token (`personal_access_tokens`).
///
/// The raw secret token (`idw_pat_<...>`) is NEVER stored; only its SHA-256 hex digest
/// (`token_hash`) and a display-safe prefix (`token_prefix`, e.g. `idw_pat_a1b2c3d4`) are persisted.
#[derive(Clone)]
pub struct PersonalAccessToken {
    pub id: PersonalAccessTokenId,
    pub user_id: UserId,
    pub name: String,
    pub token_prefix: String,
    pub token_hash: SecretString,
    pub scopes: Vec<String>,
    pub expires_at: Option<OffsetDateTime>,
    pub last_used_at: Option<OffsetDateTime>,
    pub last_used_ip: Option<String>,
    pub created_at: OffsetDateTime,
    pub revoked_at: Option<OffsetDateTime>,
}

impl PersonalAccessToken {
    /// Returns `true` iff the token has not been revoked and has not expired at `now`.
    #[must_use]
    pub fn is_active(&self, now: OffsetDateTime) -> bool {
        self.revoked_at.is_none() && self.expires_at.is_none_or(|exp| exp > now)
    }
}

impl fmt::Debug for PersonalAccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PersonalAccessToken")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("name", &self.name)
            .field("token_prefix", &self.token_prefix)
            .field("token_hash", &"[REDACTED]")
            .field("scopes", &self.scopes)
            .field("expires_at", &self.expires_at)
            .field("last_used_at", &self.last_used_at)
            .field("last_used_ip", &self.last_used_ip)
            .field("created_at", &self.created_at)
            .field("revoked_at", &self.revoked_at)
            .finish()
    }
}

/// Validates and trims a PAT display name (`1..=100` chars, no control characters).
pub fn validate_pat_name(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    let char_count = trimmed.chars().count();
    if char_count == 0 || char_count > MAX_PAT_NAME_LEN {
        return Err(CoreError::InvalidInput(format!(
            "token name must be between 1 and {MAX_PAT_NAME_LEN} characters"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(CoreError::InvalidInput(
            "token name must not contain control characters".into(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validates a single PAT scope string against `^[a-z0-9:._-]{1,64}$`.
pub fn validate_pat_scope_name(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PAT_SCOPE_LEN {
        return Err(CoreError::InvalidInput(format!(
            "PAT scope must be between 1 and {MAX_PAT_SCOPE_LEN} characters"
        )));
    }
    if !trimmed.bytes().all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b':' | b'.' | b'_' | b'-')
    }) {
        return Err(CoreError::InvalidInput(format!(
            "invalid PAT scope '{trimmed}'; must match ^[a-z0-9:._-]{{1,64}}$"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Normalizes, validates, and deduplicates admin-configured custom PAT scopes.
pub fn normalize_and_validate_pat_custom_scopes(
    scopes: &[String],
) -> Result<Vec<String>, CoreError> {
    let mut seen = HashSet::new();
    let mut normalized = Vec::with_capacity(scopes.len());
    for raw in scopes {
        let valid = validate_pat_scope_name(raw)?;
        if seen.insert(valid.clone()) {
            normalized.push(valid);
        }
    }
    if normalized.len() > MAX_PAT_CUSTOM_SCOPES {
        return Err(CoreError::InvalidInput(format!(
            "pat.custom_scopes may contain at most {MAX_PAT_CUSTOM_SCOPES} scopes"
        )));
    }
    Ok(normalized)
}

/// Validates `pat.max_active_per_user` (`1..=500`).
pub fn validate_pat_max_active_per_user(limit: u32) -> Result<u32, CoreError> {
    if !(MIN_PAT_MAX_ACTIVE_PER_USER..=MAX_PAT_MAX_ACTIVE_PER_USER).contains(&limit) {
        return Err(CoreError::InvalidInput(format!(
            "pat_max_active_per_user must be between {MIN_PAT_MAX_ACTIVE_PER_USER} and {MAX_PAT_MAX_ACTIVE_PER_USER}"
        )));
    }
    Ok(limit)
}

/// Validates `pat.max_ttl_days` (`1..=3650`).
pub fn validate_pat_max_ttl_days(days: u32) -> Result<u32, CoreError> {
    if !(MIN_PAT_MAX_TTL_DAYS..=MAX_PAT_MAX_TTL_DAYS).contains(&days) {
        return Err(CoreError::InvalidInput(format!(
            "pat_max_ttl_days must be between {MIN_PAT_MAX_TTL_DAYS} and {MAX_PAT_MAX_TTL_DAYS}"
        )));
    }
    Ok(days)
}

/// Returns the combined, deduplicated list of available PAT scopes (built-in + custom).
#[must_use]
pub fn available_pat_scopes(custom_scopes: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut catalog = Vec::with_capacity(BUILTIN_PAT_SCOPES.len() + custom_scopes.len());
    for &builtin in BUILTIN_PAT_SCOPES {
        let s = builtin.to_owned();
        if seen.insert(s.clone()) {
            catalog.push(s);
        }
    }
    for custom in custom_scopes {
        if seen.insert(custom.clone()) {
            catalog.push(custom.clone());
        }
    }
    catalog
}

/// Validates requested PAT scopes against the effective catalog (built-in + configured custom).
pub fn validate_requested_pat_scopes(
    requested: &[String],
    allowed_catalog: &[String],
) -> Result<Vec<String>, CoreError> {
    if requested.is_empty() {
        return Err(CoreError::InvalidInput(
            "at least one scope must be selected".into(),
        ));
    }
    if requested.len() > MAX_PAT_SCOPES_PER_TOKEN {
        return Err(CoreError::InvalidInput(format!(
            "a personal access token may have at most {MAX_PAT_SCOPES_PER_TOKEN} scopes"
        )));
    }
    let allowed: HashSet<&str> = allowed_catalog.iter().map(String::as_str).collect();
    let mut seen = HashSet::new();
    let mut validated = Vec::with_capacity(requested.len());
    for raw in requested {
        let scope = validate_pat_scope_name(raw)?;
        if !allowed.contains(scope.as_str()) {
            return Err(CoreError::InvalidInput(format!(
                "scope '{scope}' is not in the configured PAT scope catalog"
            )));
        }
        if seen.insert(scope.clone()) {
            validated.push(scope);
        }
    }
    Ok(validated)
}

/// Extracts the display-safe prefix from a freshly generated raw PAT (`idw_pat_<8chars>`).
#[must_use]
pub fn format_pat_display_prefix(raw_token: &str) -> String {
    raw_token.chars().take(PAT_DISPLAY_PREFIX_LEN).collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn pat_scope_validation_enforces_regex_and_catalog() {
        assert_eq!(validate_pat_scope_name("api:read").unwrap(), "api:read");
        assert_eq!(
            validate_pat_scope_name("repo.write_v1-beta").unwrap(),
            "repo.write_v1-beta"
        );
        assert!(validate_pat_scope_name("").is_err());
        assert!(validate_pat_scope_name("API:READ").is_err());
        assert!(validate_pat_scope_name("api read").is_err());
        assert!(validate_pat_scope_name("api/read").is_err());
        assert!(validate_pat_scope_name(&"a".repeat(65)).is_err());

        let catalog = available_pat_scopes(&["api:read".into(), "profile".into()]);
        assert_eq!(
            catalog,
            vec!["openid", "profile", "email", "roles", "api:read"]
        );

        let validated =
            validate_requested_pat_scopes(&["profile".into(), "api:read".into()], &catalog)
                .unwrap();
        assert_eq!(validated, vec!["profile", "api:read"]);
        assert!(validate_requested_pat_scopes(&[], &catalog).is_err());
        assert!(validate_requested_pat_scopes(&["unknown:scope".into()], &catalog).is_err());
    }

    #[test]
    fn pat_debug_redacts_token_hash() {
        let pat = PersonalAccessToken {
            id: PersonalAccessTokenId::new(),
            user_id: UserId::new(),
            name: "CI token".into(),
            token_prefix: "idw_pat_test0000".into(),
            token_hash: SecretString::from("super-secret-sha256-digest"),
            scopes: vec!["profile".into()],
            expires_at: None,
            last_used_at: None,
            last_used_ip: None,
            created_at: OffsetDateTime::UNIX_EPOCH,
            revoked_at: None,
        };
        let dbg = format!("{pat:?}");
        assert!(!dbg.contains("super-secret-sha256-digest"));
        assert!(dbg.contains("[REDACTED]"));
    }
}
