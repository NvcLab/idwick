//! Multi-Factor Authentication (2FA) cryptographic helpers:
//! - RFC 6238 TOTP (SHA-1, 6 digits, 30s period, +/-1 step skew) via `totp-rs`
//! - At-rest TOTP seed encryption via `KeyCipher` (`AesGcmCipher` + `kek_version`)
//! - CSPRNG single-use Backup Codes with domain-separated SHA-256 hashing

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use idwick_core::CoreError;
use idwick_core::ports::KeyCipher;
use idwick_core::secrets::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use totp_rs::{Algorithm, Builder, Secret, Totp};
use zeroize::Zeroizing;

use crate::oidc::sha256_hex;

/// Standard RFC 6238 TOTP digit count.
pub const TOTP_DIGITS: usize = 6;

/// Standard RFC 6238 TOTP step period in seconds.
pub const TOTP_PERIOD_SECS: u64 = 30;

/// Accepted clock skew in steps (+/- 1 step = +/- 30s).
pub const TOTP_SKEW_STEPS: u8 = 1;

/// Number of single-use backup codes generated per enrollment/regeneration.
pub const BACKUP_CODE_COUNT: usize = 10;

/// 32-character uppercase alphanumeric alphabet excluding easily confused `1`/`I`/`L` and `O`
/// (`0` is included to provide 32 symbols for uniform 5-bit indexing).
const BACKUP_CODE_ALPHABET: &[u8; 32] = b"ABCDEFGHJKMNPQRSTUVWXYZ234567890";

const BACKUP_CODE_HASH_PREFIX: &str = "idwick:mfa:backup:v1:";

#[derive(Debug, Serialize, Deserialize)]
struct EncryptedTotpEnvelope {
    v: i16,
    ct: String,
}

/// Generates a new 160-bit (20-byte) CSPRNG TOTP secret encoded as unpadded Base32.
pub fn generate_totp_secret() -> Result<SecretString, CoreError> {
    let mut raw = Zeroizing::new([0u8; 20]);
    SystemRandom::new()
        .fill(raw.as_mut())
        .map_err(|_| CoreError::Crypto("failed to generate CSPRNG TOTP secret".into()))?;
    let encoded = Secret::new_stack(*raw).to_base32();
    Ok(SecretString::from(encoded))
}

fn build_totp_instance(
    secret_base32: &SecretString,
    issuer: Option<String>,
    account_name: String,
) -> Result<Totp, CoreError> {
    let secret = Secret::try_from_base32(secret_base32.expose_secret())
        .map_err(|err| CoreError::Crypto(format!("invalid Base32 TOTP secret: {err}")))?;
    let digits = u8::try_from(TOTP_DIGITS)
        .map_err(|_| CoreError::Crypto("invalid TOTP digit count".into()))?;
    Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(digits)
        .with_skew(u16::from(TOTP_SKEW_STEPS))
        .with_step_duration(TOTP_PERIOD_SECS)
        .with_secret(secret)
        .with_issuer(issuer)
        .with_account_name(account_name)
        .build()
        .map_err(|err| CoreError::Crypto(format!("failed to construct TOTP instance: {err}")))
}

/// Builds a standard `otpauth://totp/...` provisioning URI for authenticator apps.
pub fn build_totp_otpauth_uri(
    issuer: &str,
    account_name: &str,
    secret_base32: &SecretString,
) -> Result<SecretString, CoreError> {
    // `totp-rs` rejects `:` in issuer/account_name per Key Uri Format; sanitize to `-`.
    let clean_issuer = issuer.trim().replace(':', "-");
    let issuer_opt = if clean_issuer.is_empty() {
        Some("idwick".to_owned())
    } else {
        Some(clean_issuer)
    };
    let clean_account = account_name.trim().replace(':', "-");
    let account = if clean_account.is_empty() {
        "user".to_owned()
    } else {
        clean_account
    };
    let totp = build_totp_instance(secret_base32, issuer_opt, account)?;
    let url = totp
        .to_url()
        .map_err(|err| CoreError::Crypto(format!("failed to build TOTP otpauth URI: {err}")))?;
    Ok(SecretString::from(url))
}

/// Generates the 6-digit TOTP code for `secret_base32` at `unix_secs` (useful for deterministic tests).
pub fn generate_totp_code_at(
    secret_base32: &SecretString,
    unix_secs: u64,
) -> Result<String, CoreError> {
    let totp = build_totp_instance(secret_base32, None, "user".to_owned())?;
    Ok(totp.generate(unix_secs).to_string())
}

/// Verifies a 6-digit TOTP `code` at `unix_secs` within `+/- TOTP_SKEW_STEPS` steps,
/// rejecting any matched time-step `<= last_accepted_step` to prevent same-step replay.
///
/// Returns `Ok(Some(matched_step))` when valid and non-replayed, or `Ok(None)` otherwise.
pub fn verify_totp_code_at(
    secret_base32: &SecretString,
    code: &str,
    unix_secs: u64,
    last_accepted_step: Option<i64>,
) -> Result<Option<i64>, CoreError> {
    let normalized: String = code
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if normalized.len() != TOTP_DIGITS || !normalized.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }

    let totp = build_totp_instance(secret_base32, None, "user".to_owned())?;
    let Some(matched_step) = totp.check(&normalized, unix_secs) else {
        return Ok(None);
    };
    let candidate_step = i64::try_from(matched_step)
        .map_err(|_| CoreError::Crypto("timestamp out of range for TOTP step".into()))?;
    if let Some(last_step) = last_accepted_step
        && candidate_step <= last_step
    {
        return Ok(None);
    }

    Ok(Some(candidate_step))
}

/// Encrypts a Base32 TOTP secret at rest using `KeyCipher` (`AesGcmCipher` + `kek_version`).
pub fn encrypt_totp_secret(
    cipher: &dyn KeyCipher,
    secret_base32: &SecretString,
) -> Result<Vec<u8>, CoreError> {
    let (kek_version, ciphertext) = cipher.encrypt(secret_base32.expose_secret().as_bytes())?;
    let envelope = EncryptedTotpEnvelope {
        v: kek_version,
        ct: BASE64_STANDARD.encode(ciphertext),
    };
    serde_json::to_vec(&envelope)
        .map_err(|err| CoreError::Crypto(format!("failed to serialize encrypted TOTP: {err}")))
}

/// Extracts the KEK version (`v`) from an encrypted TOTP secret envelope without decrypting.
pub fn totp_secret_kek_version(encrypted_blob: &[u8]) -> Result<i16, CoreError> {
    let envelope: EncryptedTotpEnvelope = serde_json::from_slice(encrypted_blob)
        .map_err(|err| CoreError::Crypto(format!("corrupted encrypted TOTP envelope: {err}")))?;
    Ok(envelope.v)
}

/// Decrypts a TOTP secret encrypted by [`encrypt_totp_secret`].
pub fn decrypt_totp_secret(
    cipher: &dyn KeyCipher,
    encrypted_blob: &[u8],
) -> Result<SecretString, CoreError> {
    let envelope: EncryptedTotpEnvelope = serde_json::from_slice(encrypted_blob)
        .map_err(|err| CoreError::Crypto(format!("corrupted encrypted TOTP envelope: {err}")))?;
    let ciphertext = BASE64_STANDARD
        .decode(&envelope.ct)
        .map_err(|err| CoreError::Crypto(format!("invalid base64 TOTP ciphertext: {err}")))?;
    let plaintext = cipher.decrypt(envelope.v, &ciphertext)?;
    let buf = Zeroizing::new(plaintext.expose_secret().to_vec());
    let decoded = std::str::from_utf8(&buf)
        .map_err(|_| CoreError::Crypto("decrypted TOTP secret is not valid UTF-8".into()))?
        .to_owned();
    Ok(SecretString::from(decoded))
}

/// Generates `count` CSPRNG single-use backup codes formatted as `XXXX-XXXX-XXXX-XXXX` (80 bits entropy each).
pub fn generate_backup_codes(count: usize) -> Result<Vec<SecretString>, CoreError> {
    let rng = SystemRandom::new();
    let mut codes = Vec::with_capacity(count);
    let mut raw = Zeroizing::new([0u8; 16]);
    for _ in 0..count {
        rng.fill(raw.as_mut())
            .map_err(|_| CoreError::Crypto("failed to generate CSPRNG backup code".into()))?;
        let mut s = String::with_capacity(19);
        for (idx, byte) in raw.iter().enumerate() {
            if idx > 0 && idx % 4 == 0 {
                s.push('-');
            }
            let ch = BACKUP_CODE_ALPHABET[usize::from(byte & 0x1f)] as char;
            s.push(ch);
        }
        codes.push(SecretString::from(s));
    }
    Ok(codes)
}

/// Normalizes a user-submitted backup code by stripping whitespace/hyphens and uppercasing.
#[must_use]
pub fn normalize_backup_code(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Computes the domain-separated SHA-256 hash of a normalized single-use backup code.
#[must_use]
pub fn hash_backup_code(raw: &str) -> String {
    let normalized = normalize_backup_code(raw);
    sha256_hex(&format!("{BACKUP_CODE_HASH_PREFIX}{normalized}"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::cipher::{AesGcmCipher, KekFormat, generate_master_key};

    #[test]
    fn totp_generate_verify_skew_and_replay_guard() {
        let secret = generate_totp_secret().expect("secret");
        let uri = build_totp_otpauth_uri("idwick", "alice@example.com", &secret).expect("uri");
        assert!(uri.expose_secret().starts_with("otpauth://totp/"));
        assert!(uri.expose_secret().contains("issuer=idwick"));

        let t0: u64 = 1_700_000_010;
        let code_t0 = generate_totp_code_at(&secret, t0).expect("code");
        assert_eq!(code_t0.len(), 6);

        // Current step succeeds
        let step0 = verify_totp_code_at(&secret, &code_t0, t0, None)
            .expect("verify")
            .expect("accepted");
        assert_eq!(step0, i64::try_from(t0 / 30).expect("step"));

        // Same-step replay is rejected
        let replay = verify_totp_code_at(&secret, &code_t0, t0 + 5, Some(step0)).expect("verify");
        assert!(replay.is_none());

        // +1 step skew is accepted when step > last_accepted_step
        let t1 = t0 + 30;
        let code_t1 = generate_totp_code_at(&secret, t1).expect("code t1");
        let step1 = verify_totp_code_at(&secret, &code_t1, t0, Some(step0))
            .expect("verify")
            .expect("skew +1 accepted");
        assert_eq!(step1, step0 + 1);

        // -1 step code is rejected once step1 was accepted
        let old_code = verify_totp_code_at(&secret, &code_t0, t1, Some(step1)).expect("verify");
        assert!(old_code.is_none());

        // RFC 6238 Appendix B SHA-1 known-answer vector (20-byte ASCII "12345678901234567890", t=59 -> 287082)
        let rfc_secret = SecretString::from("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(
            generate_totp_code_at(&rfc_secret, 59).expect("rfc vector"),
            "287082"
        );
    }

    #[test]
    fn totp_secret_encrypt_decrypt_roundtrip() {
        let kek = generate_master_key(KekFormat::Hex).expect("kek");
        let cipher = AesGcmCipher::from_single_key(1, &kek).expect("cipher");

        let secret = generate_totp_secret().expect("secret");
        let encrypted = encrypt_totp_secret(&cipher, &secret).expect("encrypt");
        let decrypted = decrypt_totp_secret(&cipher, &encrypted).expect("decrypt");
        assert_eq!(secret.expose_secret(), decrypted.expose_secret());
    }

    #[test]
    fn backup_codes_format_and_normalization() {
        let codes = generate_backup_codes(BACKUP_CODE_COUNT).expect("codes");
        assert_eq!(codes.len(), BACKUP_CODE_COUNT);
        for code in &codes {
            let s = code.expose_secret();
            assert_eq!(s.len(), 19);
            assert_eq!(&s[4..5], "-");
            assert_eq!(&s[9..10], "-");
            assert_eq!(&s[14..15], "-");
            let h1 = hash_backup_code(s);
            let h2 = hash_backup_code(&format!("  {} ", s.to_lowercase().replace('-', "")));
            assert_eq!(h1, h2);
        }
    }
}
