//! Signing algorithms, Ed25519 key generation, and RFC 7517 / RFC 8037 JWK serialization.

use std::fmt;
use std::str::FromStr;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use idwick_core::CoreError;
use idwick_core::ids::KeyId;
use idwick_core::secrets::SecretBox;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Asymmetric JWT signing algorithm supported by idwick.
///
/// `EdDSA` (`Ed25519`) is the default. The enum and `signing_keys.algorithm` schema are
/// designed so `ES256` / `RS256` can be added in future releases without schema changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum SigningAlgorithm {
    #[default]
    #[serde(rename = "EdDSA")]
    EdDsa,
}

impl SigningAlgorithm {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EdDsa => "EdDSA",
        }
    }

    #[must_use]
    pub const fn jwt_algorithm(self) -> jsonwebtoken::Algorithm {
        match self {
            Self::EdDsa => jsonwebtoken::Algorithm::EdDSA,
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
            _ => Err(CoreError::InvalidInput(format!(
                "unsupported signing algorithm: '{s}'"
            ))),
        }
    }
}

/// Public JSON Web Key (RFC 7517 / RFC 8037 OKP for Ed25519).
///
/// Contains strictly public parameters — never private key material (`d`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicJwk {
    pub kty: String,
    pub crv: String,
    #[serde(rename = "use")]
    pub key_use: String,
    pub alg: String,
    pub kid: String,
    pub x: String,
}

/// Public JSON Web Key Set (RFC 7517 §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwkSet {
    pub keys: Vec<PublicJwk>,
}

/// Generates a fresh Ed25519 key pair using AWS-LC's CSPRNG.
///
/// Returns `(PublicJwk, SecretBox<[u8]>)` where the private key is PKCS#8 DER
/// wrapped in `SecretBox` so it is zeroized on drop and redacted in `Debug`.
pub fn generate_ed25519_keypair(kid: &KeyId) -> Result<(PublicJwk, SecretBox<[u8]>), CoreError> {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| CoreError::Crypto("failed to generate Ed25519 keypair".into()))?;
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| CoreError::Crypto("failed to parse generated Ed25519 PKCS#8 key".into()))?;

    let x = URL_SAFE_NO_PAD.encode(keypair.public_key().as_ref());
    let public_jwk = PublicJwk {
        kty: "OKP".to_owned(),
        crv: "Ed25519".to_owned(),
        key_use: "sig".to_owned(),
        alg: SigningAlgorithm::EdDsa.as_str().to_owned(),
        kid: kid.as_str().to_owned(),
        x,
    };

    let private_der = SecretBox::new(pkcs8.as_ref().to_vec().into_boxed_slice());
    Ok((public_jwk, private_der))
}

/// Computes a deterministic HTTP `ETag` (strong quoted SHA-256 prefix) for a serialized JWKS body.
#[must_use]
pub fn compute_jwks_etag(body: &[u8]) -> String {
    let digest = Sha256::digest(body);
    let hex_prefix = hex::encode(&digest[..16]);
    format!("\"{hex_prefix}\"")
}
