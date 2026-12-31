use std::collections::HashSet;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::CoreError;
use crate::ids::{McpAccessBundleId, McpServerId, UserId, UserMcpConnectionId};
use crate::secrets::SecretString;

/// Maximum byte length of an MCP gateway server slug (`^[a-z0-9][a-z0-9_-]{0,31}$`).
pub const MAX_MCP_SERVER_SLUG_LEN: usize = 32;
/// Maximum character length of an MCP gateway server display name.
pub const MAX_MCP_SERVER_NAME_LEN: usize = 100;
/// Maximum byte length of an MCP gateway upstream URL.
pub const MAX_MCP_SERVER_URL_LEN: usize = 2048;
/// Default per-upstream request timeout in seconds.
pub const DEFAULT_MCP_SERVER_TIMEOUT_SECS: i32 = 30;
/// Minimum allowed per-upstream request timeout in seconds.
pub const MIN_MCP_SERVER_TIMEOUT_SECS: i32 = 1;
/// Maximum allowed per-upstream request timeout in seconds.
pub const MAX_MCP_SERVER_TIMEOUT_SECS: i32 = 120;
/// Maximum number of entries in `allowed_roles`, `allowed_tools`, or `denied_tools`.
pub const MAX_MCP_SERVER_POLICY_ITEMS: usize = 128;
/// Maximum byte length of a single role or tool policy entry.
pub const MAX_MCP_SERVER_POLICY_ITEM_LEN: usize = 128;
/// Default maximum response size (in bytes) accepted from an upstream MCP server (2 MiB).
pub const DEFAULT_MCP_GATEWAY_MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
/// Minimum configurable `mcp_gateway.max_response_bytes` (64 KiB).
pub const MIN_MCP_GATEWAY_MAX_RESPONSE_BYTES: usize = 64 * 1024;
/// Maximum configurable `mcp_gateway.max_response_bytes` (16 MiB).
pub const MAX_MCP_GATEWAY_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum length of a static credential secret value (bytes).
pub const MAX_MCP_CREDENTIAL_SECRET_LEN: usize = 4096;
/// Maximum length of a custom static HTTP header name (bytes).
pub const MAX_MCP_CREDENTIAL_HEADER_NAME_LEN: usize = 128;
/// Maximum character length of an MCP access bundle description.
pub const MAX_MCP_BUNDLE_DESCRIPTION_LEN: usize = 512;
/// Maximum character length of a user MCP connection external account label.
pub const MAX_MCP_EXTERNAL_ACCOUNT_LABEL_LEN: usize = 128;
/// Default per-user per-tool MCP gateway rate limit (calls per minute).
pub const DEFAULT_MCP_GATEWAY_TOOL_RATE_LIMIT_PER_MINUTE: u32 = 60;
/// Default per-user aggregate MCP gateway rate limit (calls per minute).
pub const DEFAULT_MCP_GATEWAY_USER_RATE_LIMIT_PER_MINUTE: u32 = 120;
/// Maximum configurable MCP gateway per-minute rate limit.
pub const MAX_MCP_GATEWAY_RATE_LIMIT_PER_MINUTE: u32 = 10_000;

/// Authentication mode used by the Unified MCP Gateway when calling an upstream MCP server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpAuthType {
    /// No upstream authentication header is injected.
    #[default]
    None,
    /// Injects `Authorization: Bearer <token>` from the AES-256-GCM encrypted vault.
    BearerStatic,
    /// Injects a custom `<header_name>: <header_value>` from the AES-256-GCM encrypted vault.
    HeaderStatic,
    /// Forwards the caller's OAuth 2.1 Bearer token to the upstream MCP server.
    OauthDelegated,
}

impl McpAuthType {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::BearerStatic => "bearer_static",
            Self::HeaderStatic => "header_static",
            Self::OauthDelegated => "oauth_delegated",
        }
    }

    /// Returns `true` when this auth mode requires stored encrypted credentials.
    #[must_use]
    pub const fn requires_credentials(&self) -> bool {
        matches!(self, Self::BearerStatic | Self::HeaderStatic)
    }
}

impl fmt::Display for McpAuthType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for McpAuthType {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "bearer_static" => Ok(Self::BearerStatic),
            "header_static" => Ok(Self::HeaderStatic),
            "oauth_delegated" => Ok(Self::OauthDelegated),
            other => Err(CoreError::InvalidInput(format!(
                "invalid MCP auth_type '{other}'; expected 'none', 'bearer_static', 'header_static', or 'oauth_delegated'"
            ))),
        }
    }
}

/// Persisted upstream MCP server registered in the Unified MCP Gateway (`mcp_gateway_servers`).
///
/// `encrypted_credentials` is encrypted at rest via `KeyCipher` (AES-256-GCM + versioned KEK)
/// and is always redacted in `Debug` output.
#[derive(Clone, PartialEq, Eq)]
pub struct McpServer {
    pub id: McpServerId,
    pub slug: String,
    pub name: String,
    pub upstream_url: String,
    pub auth_type: McpAuthType,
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

impl fmt::Debug for McpServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpServer")
            .field("id", &self.id)
            .field("slug", &self.slug)
            .field("name", &self.name)
            .field("upstream_url", &self.upstream_url)
            .field("auth_type", &self.auth_type)
            .field("kek_version", &self.kek_version)
            .field(
                "encrypted_credentials",
                &self.encrypted_credentials.as_ref().map(|_| "[REDACTED]"),
            )
            .field("enabled", &self.enabled)
            .field("timeout_secs", &self.timeout_secs)
            .field("allowed_roles", &self.allowed_roles)
            .field("allowed_tools", &self.allowed_tools)
            .field("denied_tools", &self.denied_tools)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Decrypted upstream credential payload encrypted inside `McpServer::encrypted_credentials`.
///
/// Intentionally does NOT derive `Serialize` so plaintext upstream secrets can never be
/// accidentally serialized into HTTP responses or audit metadata.
#[derive(Clone)]
pub enum McpUpstreamCredentials {
    BearerStatic {
        token: SecretString,
    },
    HeaderStatic {
        header_name: String,
        header_value: SecretString,
    },
}

impl fmt::Debug for McpUpstreamCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BearerStatic { .. } => f
                .debug_struct("BearerStatic")
                .field("token", &"[REDACTED]")
                .finish(),
            Self::HeaderStatic { header_name, .. } => f
                .debug_struct("HeaderStatic")
                .field("header_name", header_name)
                .field("header_value", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Persisted Unified MCP Gateway access bundle (`mcp_access_bundles`) granting or restricting
/// tool access by caller role or explicit user ID, with optional step-up (AAL2) guardrails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpAccessBundle {
    pub id: McpAccessBundleId,
    pub slug: String,
    pub name: String,
    pub description: Option<String>,
    pub enabled: bool,
    pub server_ids: Vec<McpServerId>,
    pub allowed_roles: Vec<String>,
    pub allowed_user_ids: Vec<UserId>,
    pub allow_tools: Vec<String>,
    pub deny_tools: Vec<String>,
    pub step_up_tools: Vec<String>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// Persisted per-user delegated OAuth connection to an `oauth_delegated` MCP server
/// (`user_mcp_connections`).
///
/// `encrypted_credentials` is encrypted at rest via `KeyCipher` (AES-256-GCM + versioned KEK)
/// and is always redacted in `Debug` output.
#[derive(Clone, PartialEq, Eq)]
pub struct UserMcpConnection {
    pub id: UserMcpConnectionId,
    pub user_id: UserId,
    pub mcp_server_id: McpServerId,
    pub kek_version: i16,
    pub encrypted_credentials: Vec<u8>,
    pub external_account_label: Option<String>,
    pub expires_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

impl fmt::Debug for UserMcpConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserMcpConnection")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("mcp_server_id", &self.mcp_server_id)
            .field("kek_version", &self.kek_version)
            .field("encrypted_credentials", &"[REDACTED]")
            .field("external_account_label", &self.external_account_label)
            .field("expires_at", &self.expires_at)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Decrypted per-user OAuth credential payload stored inside
/// `UserMcpConnection::encrypted_credentials`.
///
/// Intentionally does NOT derive `Serialize` so plaintext OAuth tokens can never be
/// accidentally serialized into HTTP responses or audit metadata.
#[derive(Clone)]
pub struct UserMcpOAuthCredentials {
    pub access_token: SecretString,
    pub refresh_token: Option<SecretString>,
    pub token_url: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<SecretString>,
    pub expires_at: Option<OffsetDateTime>,
}

impl fmt::Debug for UserMcpOAuthCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserMcpOAuthCredentials")
            .field("access_token", &"[REDACTED]")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("token_url", &self.token_url)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Validates an MCP gateway server slug against `^[a-z0-9][a-z0-9_-]{0,31}$` and rejects `__`
/// so `<slug>__<tool>` namespacing is always unambiguous.
pub fn validate_mcp_server_slug(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_MCP_SERVER_SLUG_LEN {
        return Err(CoreError::InvalidInput(format!(
            "slug must be between 1 and {MAX_MCP_SERVER_SLUG_LEN} characters"
        )));
    }
    let bytes = trimmed.as_bytes();
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(CoreError::InvalidInput(
            "slug must start with a lowercase ASCII letter or digit".into(),
        ));
    }
    if !bytes
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
    {
        return Err(CoreError::InvalidInput(
            "slug may only contain lowercase ASCII letters, digits, '_' and '-'".into(),
        ));
    }
    if trimmed.contains("__") {
        return Err(CoreError::InvalidInput(
            "slug must not contain consecutive underscores ('__')".into(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validates an MCP gateway server display name (`1..=100` non-control characters).
pub fn validate_mcp_server_name(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    if count == 0 || count > MAX_MCP_SERVER_NAME_LEN {
        return Err(CoreError::InvalidInput(format!(
            "name must be between 1 and {MAX_MCP_SERVER_NAME_LEN} characters"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(CoreError::InvalidInput(
            "name must not contain control characters".into(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validates `timeout_secs` (`1..=120`).
pub fn validate_mcp_server_timeout_secs(secs: i32) -> Result<i32, CoreError> {
    if !(MIN_MCP_SERVER_TIMEOUT_SECS..=MAX_MCP_SERVER_TIMEOUT_SECS).contains(&secs) {
        return Err(CoreError::InvalidInput(format!(
            "timeout_secs must be between {MIN_MCP_SERVER_TIMEOUT_SECS} and {MAX_MCP_SERVER_TIMEOUT_SECS}"
        )));
    }
    Ok(secs)
}

/// Validates and deduplicates a policy list (`allowed_roles`, `allowed_tools`, `denied_tools`).
pub fn validate_mcp_server_policy_list(
    items: &[String],
    field: &str,
) -> Result<Vec<String>, CoreError> {
    if items.len() > MAX_MCP_SERVER_POLICY_ITEMS {
        return Err(CoreError::InvalidInput(format!(
            "{field} must contain at most {MAX_MCP_SERVER_POLICY_ITEMS} entries"
        )));
    }
    let mut seen = HashSet::with_capacity(items.len());
    let mut normalized = Vec::with_capacity(items.len());
    for raw in items {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_MCP_SERVER_POLICY_ITEM_LEN
            || trimmed.chars().any(char::is_control)
        {
            return Err(CoreError::InvalidInput(format!(
                "{field} entries must be 1..={MAX_MCP_SERVER_POLICY_ITEM_LEN} printable characters"
            )));
        }
        if seen.insert(trimmed.to_owned()) {
            normalized.push(trimmed.to_owned());
        }
    }
    Ok(normalized)
}

/// Validates a custom static HTTP header name for `header_static` upstream authentication.
pub fn validate_mcp_header_name(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_MCP_CREDENTIAL_HEADER_NAME_LEN {
        return Err(CoreError::InvalidInput(format!(
            "header_name must be between 1 and {MAX_MCP_CREDENTIAL_HEADER_NAME_LEN} bytes"
        )));
    }
    // RFC 9110 token characters (tchar)
    let is_valid = trimmed.bytes().all(|b| {
        matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
                | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
        )
    });
    if !is_valid {
        return Err(CoreError::InvalidInput(
            "header_name contains invalid HTTP header characters".into(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "host" | "content-length" | "transfer-encoding" | "connection" | "upgrade" | "te"
    ) {
        return Err(CoreError::InvalidInput(format!(
            "header_name '{trimmed}' is a forbidden hop-by-hop or framing header"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Validates a static credential secret value (`token` or `header_value`).
pub fn validate_mcp_credential_secret(raw: &str, field: &str) -> Result<String, CoreError> {
    if raw.is_empty() || raw.len() > MAX_MCP_CREDENTIAL_SECRET_LEN {
        return Err(CoreError::InvalidInput(format!(
            "{field} must be between 1 and {MAX_MCP_CREDENTIAL_SECRET_LEN} bytes"
        )));
    }
    if raw.chars().any(char::is_control) {
        return Err(CoreError::InvalidInput(format!(
            "{field} must not contain control characters"
        )));
    }
    Ok(raw.to_owned())
}

/// Validates an optional MCP access bundle description (`<= 512` chars, no control chars).
pub fn validate_mcp_bundle_description(raw: Option<&str>) -> Result<Option<String>, CoreError> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_MCP_BUNDLE_DESCRIPTION_LEN {
        return Err(CoreError::InvalidInput(format!(
            "description must be at most {MAX_MCP_BUNDLE_DESCRIPTION_LEN} characters"
        )));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(CoreError::InvalidInput(
            "description must not contain control characters".into(),
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

/// Validates an optional external account label on a `UserMcpConnection` (`<= 128` chars).
pub fn validate_mcp_external_account_label(raw: Option<&str>) -> Result<Option<String>, CoreError> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_MCP_EXTERNAL_ACCOUNT_LABEL_LEN {
        return Err(CoreError::InvalidInput(format!(
            "external_account_label must be at most {MAX_MCP_EXTERNAL_ACCOUNT_LABEL_LEN} characters"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(CoreError::InvalidInput(
            "external_account_label must not contain control characters".into(),
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn slug_validation_enforces_pattern_and_no_double_underscore() {
        assert_eq!(validate_mcp_server_slug("github").unwrap(), "github");
        assert_eq!(validate_mcp_server_slug("my_srv-01").unwrap(), "my_srv-01");
        assert!(validate_mcp_server_slug("").is_err());
        assert!(validate_mcp_server_slug("-bad").is_err());
        assert!(validate_mcp_server_slug("_bad").is_err());
        assert!(validate_mcp_server_slug("Upper").is_err());
        assert!(validate_mcp_server_slug("has__double").is_err());
        assert!(validate_mcp_server_slug(&"a".repeat(33)).is_err());
    }

    #[test]
    fn mcp_server_debug_redacts_encrypted_credentials() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let server = McpServer {
            id: McpServerId::new_at(now),
            slug: "docs".to_owned(),
            name: "Docs MCP".to_owned(),
            upstream_url: "https://mcp.example.com/mcp".to_owned(),
            auth_type: McpAuthType::BearerStatic,
            kek_version: Some(1),
            encrypted_credentials: Some(b"super-secret-ciphertext".to_vec()),
            enabled: true,
            timeout_secs: DEFAULT_MCP_SERVER_TIMEOUT_SECS,
            allowed_roles: vec![],
            allowed_tools: vec![],
            denied_tools: vec![],
            created_at: now,
            updated_at: now,
        };
        let dbg = format!("{server:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("super-secret-ciphertext"));
    }

    #[test]
    fn header_name_validation_rejects_framing_headers() {
        assert_eq!(validate_mcp_header_name("X-Api-Key").unwrap(), "X-Api-Key");
        assert!(validate_mcp_header_name("Host").is_err());
        assert!(validate_mcp_header_name("Content-Length").is_err());
        assert!(validate_mcp_header_name("Bad Header\r\n").is_err());
    }
}
