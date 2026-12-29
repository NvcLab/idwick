//! AES-256-GCM Key-Encryption-Key (KEK) envelope cipher for private signing keys at rest.

use std::collections::BTreeMap;
use std::fmt;

use aes_gcm::aead::{Aead, AeadInOut, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use idwick_core::CoreError;
use idwick_core::ports::KeyCipher;
use idwick_core::secrets::{ExposeSecret, SecretBox, SecretString};
use zeroize::Zeroizing;

/// Required AES-256 key size in bytes (256 bits).
pub const KEK_LEN_BYTES: usize = 32;

/// AES-GCM standard 96-bit nonce size in bytes.
const NONCE_LEN_BYTES: usize = 12;

/// AES-GCM 128-bit authentication tag size in bytes.
const TAG_LEN_BYTES: usize = 16;

/// Domain separation prefix bound into AES-GCM AAD along with `kek_version`.
const AAD_PREFIX: &[u8] = b"idwick:kek:v1:";

/// Output encoding format for [`generate_master_key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KekFormat {
    /// 64 lowercase hexadecimal characters.
    Hex,
    /// 44 standard Base64 characters (with `=` padding).
    Base64,
}

/// Generates a fresh cryptographically random 256-bit `MASTER_ENCRYPTION_KEY`.
pub fn generate_master_key(format: KekFormat) -> Result<SecretString, CoreError> {
    let rng = SystemRandom::new();
    let mut raw = Zeroizing::new([0u8; KEK_LEN_BYTES]);
    rng.fill(&mut *raw)
        .map_err(|_| CoreError::Crypto("failed to generate random 256-bit KEK".into()))?;

    let encoded = match format {
        KekFormat::Hex => base16ct::lower::encode_string(raw.as_slice()),
        KekFormat::Base64 => STANDARD.encode(raw.as_slice()),
    };
    Ok(SecretString::from(encoded))
}

/// Parses `MASTER_ENCRYPTION_KEY` into a 32-byte (256-bit) `SecretBox<[u8; 32]>`.
///
/// Accepts two unambiguous, standard representations of 32 random bytes:
/// - **64 hexadecimal characters** (e.g. `openssl rand -hex 32`)
/// - **43 or 44 Base64 characters** (standard or URL-safe, with or without `=` padding;
///   e.g. `openssl rand -base64 32`)
///
/// Any empty value, invalid encoding, or key length other than 32 bytes is rejected.
pub fn parse_master_key(raw: &SecretString) -> Result<SecretBox<[u8; KEK_LEN_BYTES]>, CoreError> {
    let trimmed = raw.expose_secret().trim();
    if trimmed.is_empty() {
        return Err(CoreError::Crypto(
            "MASTER_ENCRYPTION_KEY must not be empty".into(),
        ));
    }

    let decoded: Zeroizing<Vec<u8>> = if trimmed.len() == KEK_LEN_BYTES * 2 {
        let bytes = base16ct::mixed::decode_vec(trimmed).map_err(|_| {
            CoreError::Crypto(
                "MASTER_ENCRYPTION_KEY has 64 characters but is not valid hexadecimal".into(),
            )
        })?;
        Zeroizing::new(bytes)
    } else if trimmed.len() == 43 || trimmed.len() == 44 {
        let bytes = decode_base64_32(trimmed)?;
        Zeroizing::new(bytes)
    } else {
        return Err(CoreError::Crypto(
            "MASTER_ENCRYPTION_KEY must be a 256-bit key encoded as 64 hex chars or 32-byte base64"
                .into(),
        ));
    };

    if decoded.len() != KEK_LEN_BYTES {
        return Err(CoreError::Crypto(
            "MASTER_ENCRYPTION_KEY must decode to exactly 32 bytes (256 bits)".into(),
        ));
    }

    Ok(SecretBox::init_with_mut(|dst: &mut [u8; KEK_LEN_BYTES]| {
        dst.copy_from_slice(&decoded);
    }))
}

fn decode_base64_32(input: &str) -> Result<Vec<u8>, CoreError> {
    let engines = [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD];
    for engine in engines {
        if let Ok(raw) = engine.decode(input) {
            let mut bytes = Zeroizing::new(raw);
            if bytes.len() == KEK_LEN_BYTES {
                return Ok(std::mem::take(&mut *bytes));
            }
        }
    }
    Err(CoreError::Crypto(
        "MASTER_ENCRYPTION_KEY is not valid 32-byte base64".into(),
    ))
}

fn build_aad(kek_version: i16) -> [u8; AAD_PREFIX.len() + 2] {
    let mut aad = [0u8; AAD_PREFIX.len() + 2];
    aad[..AAD_PREFIX.len()].copy_from_slice(AAD_PREFIX);
    aad[AAD_PREFIX.len()..].copy_from_slice(&kek_version.to_be_bytes());
    aad
}

/// Versioned AES-256-GCM envelope cipher for encrypting private signing keys at rest.
///
/// Ciphertext wire format: `[12-byte CSPRNG nonce || AES-256-GCM ciphertext || 16-byte tag]`.
/// The `kek_version` is cryptographically bound via GCM Additional Authenticated Data (AAD),
/// so modifying `kek_version` or any byte of the nonce/ciphertext fails authentication.
pub struct AesGcmCipher {
    active_version: i16,
    keys: BTreeMap<i16, SecretBox<[u8; KEK_LEN_BYTES]>>,
    rng: SystemRandom,
}

impl AesGcmCipher {
    /// Creates an `AesGcmCipher` with a single active KEK at `kek_version` (must be `> 0`).
    pub fn from_single_key(kek_version: i16, master_key: &SecretString) -> Result<Self, CoreError> {
        if kek_version <= 0 {
            return Err(CoreError::InvalidInput(
                "kek_version must be greater than zero".into(),
            ));
        }
        let parsed = parse_master_key(master_key)?;
        let mut keys = BTreeMap::new();
        keys.insert(kek_version, parsed);
        Ok(Self {
            active_version: kek_version,
            keys,
            rng: SystemRandom::new(),
        })
    }

    /// Creates an `AesGcmCipher` supporting both an active KEK and previous KEK versions
    /// for zero-downtime `MASTER_ENCRYPTION_KEY` rotation.
    pub fn from_versioned_keys(
        active_version: i16,
        raw_keys: &BTreeMap<i16, SecretString>,
    ) -> Result<Self, CoreError> {
        if active_version <= 0 {
            return Err(CoreError::InvalidInput(
                "active kek_version must be greater than zero".into(),
            ));
        }
        if !raw_keys.contains_key(&active_version) {
            return Err(CoreError::Crypto(format!(
                "active kek_version {active_version} is not present in configured encryption keys"
            )));
        }

        let mut keys = BTreeMap::new();
        for (&version, raw) in raw_keys {
            if version <= 0 {
                return Err(CoreError::InvalidInput(
                    "all kek_version values must be greater than zero".into(),
                ));
            }
            keys.insert(version, parse_master_key(raw)?);
        }

        Ok(Self {
            active_version,
            keys,
            rng: SystemRandom::new(),
        })
    }

    /// Returns the active KEK version used for new encryptions.
    #[must_use]
    pub const fn active_version(&self) -> i16 {
        self.active_version
    }

    /// Returns `true` if `kek_version` is loaded in the keyring for decryption.
    #[must_use]
    pub fn has_key_version(&self, kek_version: i16) -> bool {
        self.keys.contains_key(&kek_version)
    }

    fn cipher_for_version(&self, kek_version: i16) -> Result<Aes256Gcm, CoreError> {
        let key = self
            .keys
            .get(&kek_version)
            .ok_or_else(|| CoreError::Crypto(format!("unknown KEK version: {kek_version}")))?;
        Aes256Gcm::new_from_slice(key.expose_secret().as_slice())
            .map_err(|_| CoreError::Crypto("failed to initialize AES-256-GCM cipher".into()))
    }
}

impl fmt::Debug for AesGcmCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let versions: Vec<i16> = self.keys.keys().copied().collect();
        f.debug_struct("AesGcmCipher")
            .field("active_version", &self.active_version)
            .field("loaded_versions", &versions)
            .field("keys", &"[REDACTED]")
            .finish()
    }
}

impl KeyCipher for AesGcmCipher {
    fn active_kek_version(&self) -> i16 {
        self.active_version
    }

    fn has_kek_version(&self, kek_version: i16) -> bool {
        self.keys.contains_key(&kek_version)
    }

    fn encrypt(&self, plaintext: &[u8]) -> Result<(i16, Vec<u8>), CoreError> {
        let cipher = self.cipher_for_version(self.active_version)?;

        let mut nonce_bytes = [0u8; NONCE_LEN_BYTES];
        self.rng
            .fill(&mut nonce_bytes)
            .map_err(|_| CoreError::Crypto("failed to generate random AES-GCM nonce".into()))?;

        let aad = build_aad(self.active_version);
        let nonce = Nonce::from(nonce_bytes);
        let encrypted = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CoreError::Crypto("AES-256-GCM encryption failed".into()))?;

        let mut out = Vec::with_capacity(NONCE_LEN_BYTES + encrypted.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&encrypted);

        Ok((self.active_version, out))
    }

    fn decrypt(&self, kek_version: i16, ciphertext: &[u8]) -> Result<SecretBox<[u8]>, CoreError> {
        if ciphertext.len() < NONCE_LEN_BYTES + TAG_LEN_BYTES {
            return Err(CoreError::Crypto(
                "ciphertext is too short to contain AES-GCM nonce and tag".into(),
            ));
        }

        let cipher = self.cipher_for_version(kek_version)?;
        let (nonce_slice, body) = ciphertext.split_at(NONCE_LEN_BYTES);
        let mut nonce_bytes = [0u8; NONCE_LEN_BYTES];
        nonce_bytes.copy_from_slice(nonce_slice);
        let nonce = Nonce::from(nonce_bytes);
        let aad = build_aad(kek_version);

        let (ct_slice, tag_slice) = body.split_at(body.len() - TAG_LEN_BYTES);
        let mut tag_bytes = [0u8; TAG_LEN_BYTES];
        tag_bytes.copy_from_slice(tag_slice);
        let tag = Tag::from(tag_bytes);

        // Decrypt directly into an exact-sized `Zeroizing<Box<[u8]>>` so there is
        // zero reallocation (no unzeroized heap remnants) and automatic zeroization on error.
        let mut buf = Zeroizing::new(vec![0u8; ct_slice.len()].into_boxed_slice());
        buf.copy_from_slice(ct_slice);

        cipher
            .decrypt_inout_detached(&nonce, &aad, (&mut buf[..]).into(), &tag)
            .map_err(|_| {
                CoreError::Crypto(
                    "AES-256-GCM decryption failed (invalid KEK, version mismatch, or tampered ciphertext)"
                        .into(),
                )
            })?;

        let plaintext = std::mem::take(&mut *buf);
        Ok(SecretBox::new(plaintext))
    }
}
