//! Argon2id password hashing, HIBP k-Anonymity SHA-1 prefixing, and SHA-256 Proof-of-Work
//! verification primitives.
//!
//! All CPU-intensive Argon2id operations are executed on `tokio::task::spawn_blocking` so they
//! never starve async HTTP worker threads.

use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, PasswordHash, Version};
use aws_lc_rs::digest;
use idwick_core::CoreError;
use idwick_core::secrets::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};

/// OWASP-recommended default Argon2id memory cost (19 MiB = 19,456 KiB).
pub const DEFAULT_ARGON2_MEMORY_KIB: u32 = 19_456;
/// OWASP-recommended default Argon2id time cost (2 iterations).
pub const DEFAULT_ARGON2_ITERATIONS: u32 = 2;
/// OWASP-recommended default Argon2id parallelism (1 lane).
pub const DEFAULT_ARGON2_PARALLELISM: u32 = 1;

/// Configurable Argon2id hashing parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self {
            memory_kib: DEFAULT_ARGON2_MEMORY_KIB,
            iterations: DEFAULT_ARGON2_ITERATIONS,
            parallelism: DEFAULT_ARGON2_PARALLELISM,
        }
    }
}

impl Argon2Params {
    /// Builds a validated `argon2::Argon2` instance with Argon2id v0x13.
    fn build_hasher(self) -> Result<Argon2<'static>, CoreError> {
        let params = Params::new(self.memory_kib, self.iterations, self.parallelism, None)
            .map_err(|err| CoreError::Crypto(format!("invalid Argon2id parameters: {err}")))?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }
}

/// Synchronously hashes `password` into a PHC-encoded Argon2id string.
pub fn hash_password_sync(
    password: &SecretString,
    params: Argon2Params,
) -> Result<SecretString, CoreError> {
    let raw = password.expose_secret();
    if raw.len() > idwick_core::domain::PASSWORD_MAX_BYTES {
        return Err(CoreError::InvalidInput(format!(
            "password exceeds maximum length of {} bytes",
            idwick_core::domain::PASSWORD_MAX_BYTES
        )));
    }
    let hasher = params.build_hasher()?;
    let hash = hasher
        .hash_password(raw.as_bytes())
        .map_err(|err| CoreError::Crypto(format!("Argon2id hashing failed: {err}")))?
        .to_string();
    Ok(SecretString::from(hash))
}

/// Synchronously verifies `password` against a PHC-encoded Argon2id hash string.
pub fn verify_password_sync(
    password: &SecretString,
    phc_hash: &SecretString,
) -> Result<bool, CoreError> {
    let raw = password.expose_secret();
    if raw.len() > idwick_core::domain::PASSWORD_MAX_BYTES {
        return Ok(false);
    }
    let parsed = PasswordHash::new(phc_hash.expose_secret())
        .map_err(|err| CoreError::Crypto(format!("invalid PHC password hash: {err}")))?;
    match Argon2::default().verify_password(raw.as_bytes(), &parsed) {
        Ok(()) => Ok(true),
        Err(argon2::password_hash::Error::PasswordInvalid) => Ok(false),
        Err(err) => Err(CoreError::Crypto(format!(
            "Argon2id verification failed: {err}"
        ))),
    }
}

/// Asynchronously hashes `password` on Tokio's blocking thread pool so async HTTP workers are
/// never starved by CPU-bound Argon2id work.
pub async fn hash_password(
    password: SecretString,
    params: Argon2Params,
) -> Result<SecretString, CoreError> {
    tokio::task::spawn_blocking(move || hash_password_sync(&password, params))
        .await
        .map_err(|err| CoreError::Crypto(format!("Argon2id worker task failed: {err}")))?
}

/// Asynchronously verifies `password` against a PHC-encoded Argon2id hash on Tokio's blocking pool.
pub async fn verify_password(
    password: SecretString,
    phc_hash: SecretString,
) -> Result<bool, CoreError> {
    tokio::task::spawn_blocking(move || verify_password_sync(&password, &phc_hash))
        .await
        .map_err(|err| CoreError::Crypto(format!("Argon2id worker task failed: {err}")))?
}

/// Generates a fresh dummy Argon2id PHC hash with `params` for constant-work verification when a
/// login email does not exist (prevents timing-based user enumeration).
pub fn generate_dummy_password_hash(params: Argon2Params) -> Result<SecretString, CoreError> {
    let random_secret = crate::oidc::generate_opaque_token(32)?;
    hash_password_sync(&random_secret, params)
}

/// Computes an uppercase hexadecimal SHA-1 digest using `aws-lc-rs`.
///
/// Strictly intended for the Have I Been Pwned (HIBP) Pwned Passwords k-Anonymity protocol
/// (only the first 5 characters are ever transmitted over the network).
#[must_use]
pub fn sha1_hex_upper(input: &[u8]) -> String {
    let d = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, input);
    base16ct::upper::encode_string(d.as_ref())
}

/// Verifies a SHA-256 Proof-of-Work solution (`SHA-256("idwick-pow:v1:{challenge}:{nonce}")`)
/// against `difficulty_bits` leading zero bits.
#[must_use]
pub fn verify_pow_solution(challenge: &str, nonce: &str, difficulty_bits: u8) -> bool {
    if challenge.is_empty() || nonce.is_empty() || nonce.len() > 128 {
        return false;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"idwick-pow:v1:");
    hasher.update(challenge.as_bytes());
    hasher.update(b":");
    hasher.update(nonce.as_bytes());
    let hash = hasher.finalize();

    has_leading_zero_bits(&hash, difficulty_bits)
}

fn has_leading_zero_bits(bytes: &[u8], bits: u8) -> bool {
    let full_bytes = usize::from(bits / 8);
    let rem_bits = bits % 8;
    if full_bytes > bytes.len() {
        return false;
    }
    if bytes[..full_bytes].iter().any(|&b| b != 0) {
        return false;
    }
    if rem_bits == 0 {
        return true;
    }
    if full_bytes >= bytes.len() {
        return false;
    }
    let mask = 0xFFu8 << (8 - rem_bits);
    (bytes[full_bytes] & mask) == 0
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn fast_test_params() -> Argon2Params {
        Argon2Params {
            memory_kib: 1024,
            iterations: 1,
            parallelism: 1,
        }
    }

    #[tokio::test]
    async fn argon2id_round_trip_and_mismatch() {
        let secret = SecretString::from("correct horse battery staple".to_owned());
        let hash = hash_password(secret.clone(), fast_test_params())
            .await
            .expect("hashing must succeed");
        assert!(hash.expose_secret().starts_with("$argon2id$v=19$"));

        assert!(
            verify_password(secret, hash.clone())
                .await
                .expect("verification must succeed")
        );
        assert!(
            !verify_password(
                SecretString::from("wrong horse battery staple".to_owned()),
                hash
            )
            .await
            .expect("verification must succeed")
        );
    }

    #[test]
    fn sha1_hex_upper_matches_hibp_test_vector() {
        let expected = ["5BAA61E4", "C9B93F3F", "0682250B", "6CF8331B", "7EE68FD8"].concat();
        assert_eq!(sha1_hex_upper(b"password"), expected);
    }

    #[test]
    fn pow_verification_accepts_valid_nonce_and_rejects_invalid() {
        let challenge = "test-challenge-123";
        let difficulty = 8;
        let mut solved_nonce = None;
        for i in 0u64..10_000 {
            let candidate = i.to_string();
            if verify_pow_solution(challenge, &candidate, difficulty) {
                solved_nonce = Some(candidate);
                break;
            }
        }
        let nonce = solved_nonce.expect("must find 8-bit PoW nonce quickly");
        assert!(verify_pow_solution(challenge, &nonce, difficulty));
        assert!(!verify_pow_solution("other-challenge", &nonce, difficulty));
        assert!(!verify_pow_solution(challenge, "", difficulty));
    }

    #[test]
    fn password_length_cap_rejects_oversized_inputs() {
        let oversized = SecretString::from("a".repeat(idwick_core::domain::PASSWORD_MAX_BYTES + 1));
        assert!(hash_password_sync(&oversized, fast_test_params()).is_err());

        let valid = SecretString::from("valid-password-123".to_owned());
        let hash = hash_password_sync(&valid, fast_test_params()).expect("hash");
        assert!(!verify_password_sync(&oversized, &hash).expect("verify must return Ok(false)"));
    }
}
