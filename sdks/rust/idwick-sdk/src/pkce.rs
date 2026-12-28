//! RFC 7636 PKCE (`S256`) code verifier and challenge generation.

use std::fmt;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use secrecy::{ExposeSecret, SecretString};

use crate::error::IdwickError;

/// PKCE challenge method enforced by idwick (`S256` only; `plain` is never used).
pub const PKCE_METHOD_S256: &str = "S256";

/// Generated PKCE (`S256`) pair containing a secret verifier and public challenge.
#[derive(Clone)]
pub struct PkceChallenge {
    /// Cryptographically random high-entropy verifier (43 base64url characters, 256 bits).
    pub code_verifier: SecretString,
    /// `BASE64URL(SHA256(ASCII(code_verifier)))`.
    pub code_challenge: String,
    /// Always `"S256"`.
    pub code_challenge_method: &'static str,
}

impl fmt::Debug for PkceChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PkceChallenge")
            .field("code_verifier", &"[REDACTED]")
            .field("code_challenge", &self.code_challenge)
            .field("code_challenge_method", &self.code_challenge_method)
            .finish()
    }
}

/// Minimum RFC 7636 §4.1 PKCE `code_verifier` length in characters.
pub const MIN_PKCE_VERIFIER_LEN: usize = 43;
/// Maximum RFC 7636 §4.1 PKCE `code_verifier` length in characters.
pub const MAX_PKCE_VERIFIER_LEN: usize = 128;

/// Generates a fresh 256-bit PKCE (`S256`) verifier and challenge using the OS CSPRNG.
pub fn generate_pkce() -> Result<PkceChallenge, IdwickError> {
    let rng = SystemRandom::new();
    let mut entropy = [0u8; 32];
    rng.fill(&mut entropy).map_err(|_| IdwickError::CryptoRng)?;

    let verifier = URL_SAFE_NO_PAD.encode(entropy);
    let challenge = compute_pkce_s256_challenge(&verifier)?;

    Ok(PkceChallenge {
        code_verifier: SecretString::from(verifier),
        code_challenge: challenge,
        code_challenge_method: PKCE_METHOD_S256,
    })
}

/// Computes `BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))` per RFC 7636 §4.2.
///
/// Validates that `code_verifier` length is within the RFC 7636 §4.1 bounds (`43..=128`).
pub fn compute_pkce_s256_challenge(code_verifier: &str) -> Result<String, IdwickError> {
    if !(MIN_PKCE_VERIFIER_LEN..=MAX_PKCE_VERIFIER_LEN).contains(&code_verifier.len()) {
        return Err(IdwickError::Config(format!(
            "PKCE code_verifier length must be between {MIN_PKCE_VERIFIER_LEN} and {MAX_PKCE_VERIFIER_LEN} characters"
        )));
    }
    let hash = digest(&SHA256, code_verifier.as_bytes());
    Ok(URL_SAFE_NO_PAD.encode(hash.as_ref()))
}

/// Verifies that `code_verifier` produces `expected_challenge` under `S256` using constant-time comparison.
#[must_use]
pub fn verify_pkce_s256(code_verifier: &SecretString, expected_challenge: &str) -> bool {
    let Ok(computed) = compute_pkce_s256_challenge(code_verifier.expose_secret()) else {
        return false;
    };
    verify_slices_are_equal(computed.as_bytes(), expected_challenge.as_bytes()).is_ok()
}
