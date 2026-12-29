use std::collections::HashSet;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::CoreError;

/// Single-factor authentication assurance level (OAuth, password, Email OTP/Magic Link, Telegram).
pub const ACR_AAL1: &str = "urn:idwick:aal:1";

/// Strong multi-factor or user-verified Passkey authentication assurance level.
pub const ACR_AAL2: &str = "urn:idwick:aal:2";

/// All Authentication Context Class Reference (`acr`) values supported by idwick.
pub const SUPPORTED_ACR_VALUES: &[&str] = &[ACR_AAL1, ACR_AAL2];

/// Default maximum authentication age (seconds) for built-in `/profile` sensitive actions (5 minutes).
pub const DEFAULT_SENSITIVE_ACTION_MAX_AGE_SECS: u64 = 300;

/// Maximum permitted value for `sensitive_action_max_age_secs` (24 hours).
pub const MAX_SENSITIVE_ACTION_MAX_AGE_SECS: u64 = 86_400;

/// Ordered authentication assurance level (AAL2 strictly dominates AAL1).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum AuthAssuranceLevel {
    /// Single-factor authentication (`urn:idwick:aal:1`).
    #[default]
    Aal1,
    /// Multi-factor authentication or user-verified Passkey (`urn:idwick:aal:2`).
    Aal2,
}

impl AuthAssuranceLevel {
    /// Returns the canonical OIDC `acr` URN string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aal1 => ACR_AAL1,
            Self::Aal2 => ACR_AAL2,
        }
    }

    /// Returns `true` when `self` meets or exceeds `required`.
    #[must_use]
    pub const fn satisfies(self, required: Self) -> bool {
        matches!((self, required), (Self::Aal2, _) | (Self::Aal1, Self::Aal1))
    }
}

impl fmt::Display for AuthAssuranceLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AuthAssuranceLevel {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            ACR_AAL1 => Ok(Self::Aal1),
            ACR_AAL2 => Ok(Self::Aal2),
            other => Err(CoreError::InvalidInput(format!(
                "unsupported acr value '{other}'; supported values are '{ACR_AAL1}', '{ACR_AAL2}'"
            ))),
        }
    }
}

/// Derives the `AuthAssuranceLevel` achieved from a session's RFC 8176 `amr` vector.
///
/// Returns `Aal2` when:
/// - `amr` contains `"mfa"` (primary factor + 2FA TOTP/WebAuthn/Backup Code),
/// - `amr` contains `"hwk"`, `"passkey"`, or `"fido"` (Passkey / hardware authenticator), or
/// - `amr` combines `"otp"` with a distinct primary factor (`"pwd"` or `"fed"`).
///
/// Otherwise returns `Aal1` (single-factor OAuth, password, Email OTP/Magic Link, Telegram, etc.).
#[must_use]
pub fn acr_for_amr(amr: &[String]) -> AuthAssuranceLevel {
    let has_strong = amr
        .iter()
        .any(|m| matches!(m.as_str(), "mfa" | "hwk" | "passkey" | "fido"));
    if has_strong {
        return AuthAssuranceLevel::Aal2;
    }

    let has_otp = amr.iter().any(|m| m == "otp");
    let has_primary = amr.iter().any(|m| matches!(m.as_str(), "pwd" | "fed"));
    if has_otp && has_primary {
        return AuthAssuranceLevel::Aal2;
    }

    AuthAssuranceLevel::Aal1
}

/// Parses an OIDC `acr_values` parameter together with the client's `default_acr_values` floor
/// and returns the highest supported `AuthAssuranceLevel` required, if any.
///
/// `client_defaults` acts as an enforceable minimum floor: a request's `acr_values` can elevate
/// the required assurance level above the client default, but can never downgrade or clear it.
#[must_use]
pub fn parse_requested_acr(
    raw: Option<&str>,
    client_defaults: &[String],
) -> Option<AuthAssuranceLevel> {
    let requested = raw.and_then(|raw_str| {
        let trimmed = raw_str.trim();
        if trimmed.is_empty() {
            None
        } else {
            trimmed
                .split_whitespace()
                .filter_map(|token| AuthAssuranceLevel::from_str(token).ok())
                .max()
        }
    });

    let default_floor = client_defaults
        .iter()
        .filter_map(|token| AuthAssuranceLevel::from_str(token).ok())
        .max();

    match (requested, default_floor) {
        (Some(req), Some(floor)) => Some(req.max(floor)),
        (Some(req), None) => Some(req),
        (None, Some(floor)) => Some(floor),
        (None, None) => None,
    }
}

/// Validates and deduplicates a client's `default_acr_values` list against supported ACR URNs.
pub fn validate_default_acr_values(values: &[String]) -> Result<Vec<String>, CoreError> {
    if values.len() > 16 {
        return Err(CoreError::InvalidInput(
            "default_acr_values may contain at most 16 entries".into(),
        ));
    }
    let mut seen = HashSet::with_capacity(values.len());
    let mut out = Vec::with_capacity(values.len());
    for raw in values {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let level = AuthAssuranceLevel::from_str(trimmed)?;
        let canonical = level.as_str().to_owned();
        if seen.insert(canonical.clone()) {
            out.push(canonical);
        }
    }
    Ok(out)
}

/// Validates `default_max_age_secs` for an OAuth client (fits PostgreSQL non-negative `INTEGER`).
pub fn validate_default_max_age_secs(secs: Option<u64>) -> Result<Option<u64>, CoreError> {
    if let Some(val) = secs
        && val > u64::try_from(i32::MAX).unwrap_or(2_147_483_647)
    {
        return Err(CoreError::InvalidInput(
            "default_max_age_secs must be at most 2147483647 seconds".into(),
        ));
    }
    Ok(secs)
}

/// Validates `sensitive_action_max_age_secs` (`0` disables; max `86400` seconds).
pub fn validate_sensitive_action_max_age_secs(secs: u64) -> Result<u64, CoreError> {
    if secs > MAX_SENSITIVE_ACTION_MAX_AGE_SECS {
        return Err(CoreError::InvalidInput(format!(
            "sensitive_action_max_age_secs must be between 0 and {MAX_SENSITIVE_ACTION_MAX_AGE_SECS}"
        )));
    }
    Ok(secs)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn aal_ordering_and_parsing() {
        assert!(AuthAssuranceLevel::Aal2 > AuthAssuranceLevel::Aal1);
        assert!(AuthAssuranceLevel::Aal2.satisfies(AuthAssuranceLevel::Aal1));
        assert!(AuthAssuranceLevel::Aal2.satisfies(AuthAssuranceLevel::Aal2));
        assert!(AuthAssuranceLevel::Aal1.satisfies(AuthAssuranceLevel::Aal1));
        assert!(!AuthAssuranceLevel::Aal1.satisfies(AuthAssuranceLevel::Aal2));

        assert_eq!(
            AuthAssuranceLevel::from_str(ACR_AAL1).unwrap(),
            AuthAssuranceLevel::Aal1
        );
        assert_eq!(
            AuthAssuranceLevel::from_str(ACR_AAL2).unwrap(),
            AuthAssuranceLevel::Aal2
        );
        assert!(AuthAssuranceLevel::from_str("urn:unknown:aal:9").is_err());
    }

    #[test]
    fn acr_for_amr_maps_factors_accurately() {
        assert_eq!(acr_for_amr(&[]), AuthAssuranceLevel::Aal1);
        assert_eq!(acr_for_amr(&["pwd".into()]), AuthAssuranceLevel::Aal1);
        assert_eq!(acr_for_amr(&["fed".into()]), AuthAssuranceLevel::Aal1);
        assert_eq!(acr_for_amr(&["otp".into()]), AuthAssuranceLevel::Aal1);
        assert_eq!(
            acr_for_amr(&["impersonation".into()]),
            AuthAssuranceLevel::Aal1
        );
        assert_eq!(
            acr_for_amr(&["hwk".into(), "user".into()]),
            AuthAssuranceLevel::Aal2
        );
        assert_eq!(
            acr_for_amr(&["pwd".into(), "otp".into(), "mfa".into()]),
            AuthAssuranceLevel::Aal2
        );
        assert_eq!(
            acr_for_amr(&["fed".into(), "otp".into()]),
            AuthAssuranceLevel::Aal2
        );
    }

    #[test]
    fn parse_requested_acr_prefers_request_and_ignores_unknown() {
        assert_eq!(
            parse_requested_acr(Some("urn:other:foo urn:idwick:aal:2"), &[]),
            Some(AuthAssuranceLevel::Aal2)
        );
        assert_eq!(
            parse_requested_acr(None, &[ACR_AAL2.into()]),
            Some(AuthAssuranceLevel::Aal2)
        );
        assert_eq!(parse_requested_acr(Some("urn:unknown:only"), &[]), None);
    }

    #[test]
    fn parse_requested_acr_cannot_downgrade_or_clear_client_defaults() {
        // Requesting AAL1 cannot downgrade a client requiring AAL2
        assert_eq!(
            parse_requested_acr(Some(ACR_AAL1), &[ACR_AAL2.into()]),
            Some(AuthAssuranceLevel::Aal2)
        );
        // Requesting an unknown ACR cannot clear a client requiring AAL2
        assert_eq!(
            parse_requested_acr(Some("urn:unknown:invalid"), &[ACR_AAL2.into()]),
            Some(AuthAssuranceLevel::Aal2)
        );
        // Requesting AAL2 elevates a client defaulting to AAL1
        assert_eq!(
            parse_requested_acr(Some(ACR_AAL2), &[ACR_AAL1.into()]),
            Some(AuthAssuranceLevel::Aal2)
        );
    }

    #[test]
    fn validate_default_acr_values_and_sensitive_max_age() {
        let deduped =
            validate_default_acr_values(&[ACR_AAL2.into(), ACR_AAL1.into(), ACR_AAL2.into()])
                .unwrap();
        assert_eq!(deduped, vec![ACR_AAL2, ACR_AAL1]);
        assert!(validate_default_acr_values(&["urn:bad:aal".into()]).is_err());
        assert_eq!(validate_sensitive_action_max_age_secs(0).unwrap(), 0);
        assert_eq!(validate_sensitive_action_max_age_secs(300).unwrap(), 300);
        assert!(validate_sensitive_action_max_age_secs(86_401).is_err());
    }
}
