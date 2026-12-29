//! Optional Email + Password (`Argon2id`) provider and Have I Been Pwned (HIBP)
//! k-Anonymity breached-password checker.
//!
//! Security invariants:
//! - Never transmits plaintext passwords or full password hashes to any third party.
//! - HIBP requests send ONLY the 5-character uppercase SHA-1 prefix with `Add-Padding: true`
//!   and enforce strict `reqwest` timeouts.

use std::time::Duration;

use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::ports::{IdentityProvider, ProviderKind};
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::sha1_hex_upper;
use reqwest::Client;

/// Default HIBP Pwned Passwords range API base URL.
pub const HIBP_DEFAULT_API_BASE_URL: &str = "https://api.pwnedpasswords.com/range";
/// Default strict HTTP timeout for HIBP range queries (3 seconds).
pub const HIBP_DEFAULT_TIMEOUT_SECS: u64 = 3;

/// Configuration for the HIBP k-Anonymity password breach check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HibpConfig {
    pub enabled: bool,
    pub api_base_url: String,
    pub timeout_secs: u64,
    /// When `true`, upstream network/HTTP failures log a warning and allow the password.
    /// When `false` (fail-closed), upstream failures reject the password mutation.
    pub fail_open: bool,
}

impl Default for HibpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            api_base_url: HIBP_DEFAULT_API_BASE_URL.to_owned(),
            timeout_secs: HIBP_DEFAULT_TIMEOUT_SECS,
            fail_open: true,
        }
    }
}

/// Outcome of an HIBP k-Anonymity check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HibpCheckOutcome {
    /// Password was not found in the HIBP breach corpus (or HIBP check is disabled / failed open).
    Clear,
    /// Password appeared in known data breaches `count` times.
    Breached { count: u64 },
}

/// HTTP client implementing the HIBP Pwned Passwords k-Anonymity range protocol.
#[derive(Debug, Clone)]
pub struct HibpClient {
    config: HibpConfig,
    http: Client,
}

const MAX_HIBP_RESPONSE_BYTES: usize = 1024 * 1024;

impl HibpClient {
    /// Builds a new `HibpClient` with strict connection and request timeouts.
    pub fn new(config: HibpConfig) -> Result<Self, CoreError> {
        crate::common::validate_upstream_endpoint_url(
            &config.api_base_url,
            "hibp.api_base_url",
            true,
        )?;
        let timeout = Duration::from_secs(config.timeout_secs.clamp(1, 30));
        let http = Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("idwick-hibp-checker")
            .build()
            .map_err(|err| {
                CoreError::Internal(format!("failed to build HIBP HTTP client: {err}"))
            })?;
        Ok(Self { config, http })
    }

    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Checks `password` against the HIBP k-Anonymity range API.
    ///
    /// Only the first 5 uppercase hex characters of `SHA-1(password)` are sent over the network.
    pub async fn check_password(
        &self,
        password: &SecretString,
    ) -> Result<HibpCheckOutcome, CoreError> {
        if !self.config.enabled {
            return Ok(HibpCheckOutcome::Clear);
        }

        let digest = sha1_hex_upper(password.expose_secret().as_bytes());
        let (prefix, suffix) = digest.split_at(5);
        let base = self.config.api_base_url.trim_end_matches('/');
        let url = format!("{base}/{prefix}");

        let response = match self
            .http
            .get(&url)
            .header("Add-Padding", "true")
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                if self.config.fail_open {
                    tracing::warn!(
                        error = %err,
                        "HIBP k-Anonymity check failed open due to upstream request error"
                    );
                    return Ok(HibpCheckOutcome::Clear);
                }
                return Err(CoreError::Internal(format!(
                    "HIBP password check unavailable: {err}"
                )));
            }
        };

        if !response.status().is_success() {
            let status = response.status();
            if self.config.fail_open {
                tracing::warn!(
                    status = status.as_u16(),
                    "HIBP k-Anonymity check failed open due to non-2xx upstream status"
                );
                return Ok(HibpCheckOutcome::Clear);
            }
            return Err(CoreError::Internal(format!(
                "HIBP password check returned HTTP {}",
                status.as_u16()
            )));
        }

        let mut response = response;
        let mut buf = Vec::new();
        while let Some(chunk) = match response.chunk().await {
            Ok(c) => c,
            Err(err) => {
                if self.config.fail_open {
                    tracing::warn!(
                        error = %err,
                        "HIBP k-Anonymity check failed open while reading response body"
                    );
                    return Ok(HibpCheckOutcome::Clear);
                }
                return Err(CoreError::Internal(format!(
                    "HIBP password check body read failed: {err}"
                )));
            }
        } {
            if buf.len().saturating_add(chunk.len()) > MAX_HIBP_RESPONSE_BYTES {
                if self.config.fail_open {
                    tracing::warn!(
                        "HIBP k-Anonymity check failed open due to oversized response body"
                    );
                    return Ok(HibpCheckOutcome::Clear);
                }
                return Err(CoreError::Internal(
                    "HIBP password check response exceeded maximum allowed size".into(),
                ));
            }
            buf.extend_from_slice(&chunk);
        }
        let body = match String::from_utf8(buf) {
            Ok(text) => text,
            Err(err) => {
                if self.config.fail_open {
                    tracing::warn!(
                        error = %err,
                        "HIBP k-Anonymity check failed open due to non-UTF-8 response body"
                    );
                    return Ok(HibpCheckOutcome::Clear);
                }
                return Err(CoreError::Internal(
                    "HIBP password check response was not valid UTF-8".into(),
                ));
            }
        };

        if let Some(count) = find_hibp_suffix_count(&body, suffix) {
            return Ok(HibpCheckOutcome::Breached { count });
        }

        Ok(HibpCheckOutcome::Clear)
    }
}

/// Parses an HIBP range response (`SUFFIX:COUNT\r\n`) and returns `Some(count)` when `suffix`
/// matches with `count > 0` (entries with `count == 0` are HIBP `Add-Padding` decoys).
#[must_use]
pub fn find_hibp_suffix_count(body: &str, expected_suffix_upper: &str) -> Option<u64> {
    for line in body.lines() {
        let trimmed = line.trim();
        let Some((cand_suffix, raw_count)) = trimmed.split_once(':') else {
            continue;
        };
        if cand_suffix.eq_ignore_ascii_case(expected_suffix_upper) {
            let count = raw_count.trim().parse::<u64>().ok()?;
            if count > 0 {
                return Some(count);
            }
        }
    }
    None
}

/// Optional Email + Password (`Argon2id`) identity provider descriptor.
#[derive(Debug, Default, Clone, Copy)]
pub struct PasswordProvider;

#[async_trait]
impl IdentityProvider for PasswordProvider {
    fn id(&self) -> &str {
        "password"
    }

    fn display_name(&self) -> &str {
        "Email & Password"
    }

    fn kind(&self) -> ProviderKind {
        ProviderKind::Password
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hibp_parser_detects_breached_suffix_and_ignores_zero_padding() {
        let body = "\
0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n\
1E4C9B93F3F0682250B6CF8331B7EE68FD8:3861493\r\n\
FFFFFF00000000000000000000000000000:0\r\n";

        assert_eq!(
            find_hibp_suffix_count(body, "1E4C9B93F3F0682250B6CF8331B7EE68FD8"),
            Some(3_861_493)
        );
        // Padding decoy with count 0 must NOT be treated as breached.
        assert_eq!(
            find_hibp_suffix_count(body, "0018A45C4D1DEF81644B54AB7F969B88D65"),
            None
        );
        assert_eq!(
            find_hibp_suffix_count(body, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            None
        );
    }
}
