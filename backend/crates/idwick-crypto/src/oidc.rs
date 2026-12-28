//! OIDC cryptographic helpers: CSPRNG opaque tokens, SHA-256 hashing, PKCE S256,
//! constant-time client secret verification, and `at_hash` computation.

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::hmac;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use idwick_core::CoreError;
use idwick_core::domain::SigningAlgorithm;
use idwick_core::secrets::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroize;

/// Minimum RFC 7636 PKCE `code_verifier` length.
pub const PKCE_VERIFIER_MIN_LEN: usize = 43;
/// Maximum RFC 7636 PKCE `code_verifier` length.
pub const PKCE_VERIFIER_MAX_LEN: usize = 128;

/// Generates a cryptographically secure URL-safe base64 (unpadded) opaque token with `num_bytes` of entropy.
pub fn generate_opaque_token(num_bytes: usize) -> Result<SecretString, CoreError> {
    if num_bytes < 16 {
        return Err(CoreError::InvalidInput(
            "opaque token entropy must be at least 16 bytes".into(),
        ));
    }
    let rng = SystemRandom::new();
    let mut bytes = vec![0u8; num_bytes];
    rng.fill(&mut bytes)
        .map_err(|_| CoreError::Crypto("system CSPRNG failed to generate opaque token".into()))?;
    let encoded = URL_SAFE_NO_PAD.encode(&bytes);
    bytes.zeroize();
    Ok(SecretString::from(encoded))
}

/// Computes raw 32-byte SHA-256 digest of `data`.
#[must_use]
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_slice());
    out
}

/// Computes lowercase hex-encoded SHA-256 digest of `input`.
#[must_use]
pub fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    base16ct::lower::encode_string(digest.as_slice())
}

/// Computes HMAC-SHA256(`key`, `data`) using `aws-lc-rs`.
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let signing_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&signing_key, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Generates an unbiased cryptographically secure numeric OTP string of `digits` (`4..=12`) digits.
pub fn generate_numeric_otp(digits: usize) -> Result<SecretString, CoreError> {
    if !(4..=12).contains(&digits) {
        return Err(CoreError::InvalidInput(
            "OTP length must be between 4 and 12 digits".into(),
        ));
    }
    let rng = SystemRandom::new();
    let mut out = String::with_capacity(digits);
    let mut buf = [0u8; 16];
    while out.len() < digits {
        rng.fill(&mut buf)
            .map_err(|_| CoreError::Crypto("system CSPRNG failed to generate OTP".into()))?;
        for &byte in &buf {
            // Rejection sampling: 250 is the largest multiple of 10 <= 256.
            if byte < 250 {
                let digit = char::from(b'0' + (byte % 10));
                out.push(digit);
                if out.len() == digits {
                    break;
                }
            }
        }
    }
    buf.zeroize();
    Ok(SecretString::from(out))
}

/// Computes the PKCE `S256` `code_challenge` (`BASE64URL_NO_PAD(SHA256(verifier))`).
#[must_use]
pub fn compute_pkce_s256_challenge(code_verifier: &str) -> String {
    let digest = Sha256::digest(code_verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Validates RFC 7636 §4.1 `code_verifier` syntax (`[A-Za-z0-9\-._~]{43,128}`).
#[must_use]
pub fn is_valid_pkce_verifier(code_verifier: &str) -> bool {
    let len = code_verifier.len();
    if !(PKCE_VERIFIER_MIN_LEN..=PKCE_VERIFIER_MAX_LEN).contains(&len) {
        return false;
    }
    code_verifier
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// Validates RFC 7636 PKCE `S256` challenge length and base64url charset (43 chars for 32-byte SHA-256).
#[must_use]
pub fn is_valid_pkce_s256_challenge(code_challenge: &str) -> bool {
    code_challenge.len() == 43
        && code_challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Verifies a PKCE `S256` `code_verifier` against `expected_challenge` in constant time.
#[must_use]
pub fn verify_pkce_s256(code_verifier: &str, expected_challenge: &str) -> bool {
    if !is_valid_pkce_verifier(code_verifier) || !is_valid_pkce_s256_challenge(expected_challenge) {
        return false;
    }
    let computed = compute_pkce_s256_challenge(code_verifier);
    verify_slices_are_equal(computed.as_bytes(), expected_challenge.as_bytes()).is_ok()
}

/// Constant-time comparison of two byte slices.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    verify_slices_are_equal(a, b).is_ok()
}

/// Hashes a confidential OAuth client secret into the canonical `sha256:<hex>` format.
#[must_use]
pub fn hash_client_secret(plaintext: &SecretString) -> SecretString {
    SecretString::from(format!("sha256:{}", sha256_hex(plaintext.expose_secret())))
}

/// Verifies a confidential OAuth client secret against a stored hash in constant time.
///
/// Supports both `sha256:<64-hex>` (recommended) and bare 64-char hex SHA-256 digests
/// (case-insensitive hex normalized to lowercase). The prefix scheme keeps the column
/// forward-compatible with Argon2id (`$argon2id$...`) in future releases.
#[must_use]
pub fn verify_client_secret_hash(plaintext: &SecretString, stored_hash: &SecretString) -> bool {
    let raw_stored = stored_hash.expose_secret().trim();
    let expected_hex = raw_stored.strip_prefix("sha256:").unwrap_or(raw_stored);

    let Ok(expected_bytes) = base16ct::mixed::decode_vec(expected_hex) else {
        return false;
    };
    if expected_bytes.len() != 32 {
        return false;
    }

    let computed = Sha256::digest(plaintext.expose_secret().as_bytes());
    verify_slices_are_equal(computed.as_slice(), expected_bytes.as_slice()).is_ok()
}

/// Computes OIDC Core §3.1.3.6 `at_hash` using the hash algorithm paired with `algorithm`:
/// - `EdDSA` (`Ed25519`): left-most half (256 bits / 32 bytes) of `SHA-512(access_token)`
/// - `ES256` / `RS256`: left-most half (128 bits / 16 bytes) of `SHA-256(access_token)`
///
/// Encoded as unpadded base64url.
#[must_use]
pub fn compute_at_hash(access_token: &str, algorithm: SigningAlgorithm) -> String {
    match algorithm {
        SigningAlgorithm::EdDsa => {
            let digest = Sha512::digest(access_token.as_bytes());
            URL_SAFE_NO_PAD.encode(&digest[..32])
        }
        SigningAlgorithm::Es256 | SigningAlgorithm::Rs256 => {
            let digest = Sha256::digest(access_token.as_bytes());
            URL_SAFE_NO_PAD.encode(&digest[..16])
        }
    }
}

/// Computes OIDC Core §3.1.3.6 `at_hash` for `EdDSA` (`Ed25519` uses SHA-512):
/// left-most half (256 bits) of `SHA-512(access_token)` encoded as unpadded base64url.
#[must_use]
pub fn compute_at_hash_sha512(access_token: &str) -> String {
    compute_at_hash(access_token, SigningAlgorithm::EdDsa)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256_rfc7636_test_vector() {
        // RFC 7636 Appendix B test vector.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(compute_pkce_s256_challenge(verifier), expected_challenge);
        assert!(verify_pkce_s256(verifier, expected_challenge));
        assert!(!verify_pkce_s256(
            "wrong_verifier_that_is_still_at_least_43_chars_long",
            expected_challenge
        ));
        assert!(!verify_pkce_s256("too-short", expected_challenge));
    }

    #[test]
    fn client_secret_hash_verifies_prefixed_and_raw_hex() {
        let secret = SecretString::from("super-secret-client-value");
        let prefixed = hash_client_secret(&secret);
        assert!(verify_client_secret_hash(&secret, &prefixed));

        let raw_hex = SecretString::from(sha256_hex(secret.expose_secret()));
        assert!(verify_client_secret_hash(&secret, &raw_hex));

        let wrong = SecretString::from("wrong-secret");
        assert!(!verify_client_secret_hash(&wrong, &prefixed));
        assert!(!verify_client_secret_hash(
            &secret,
            &SecretString::from("not-valid-hex")
        ));
    }

    #[test]
    fn opaque_token_generation_enforces_min_entropy_and_uniqueness() {
        assert!(generate_opaque_token(8).is_err());
        let t1 = generate_opaque_token(32).unwrap();
        let t2 = generate_opaque_token(32).unwrap();
        assert_ne!(t1.expose_secret(), t2.expose_secret());
        assert_eq!(t1.expose_secret().len(), 43);
    }
}
