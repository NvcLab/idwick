//! Signing algorithms, multi-algorithm key generation (`EdDSA`, `ES256`, `RS256`),
//! and RFC 7517 / RFC 8037 JWK serialization.

use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize, PrivateDecryptingKey};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use idwick_core::CoreError;
pub use idwick_core::domain::SigningAlgorithm;
use idwick_core::ids::KeyId;
use idwick_core::secrets::SecretBox;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Maps an idwick `SigningAlgorithm` to the corresponding `jsonwebtoken::Algorithm`.
#[must_use]
pub const fn jwt_algorithm(alg: SigningAlgorithm) -> jsonwebtoken::Algorithm {
    match alg {
        SigningAlgorithm::EdDsa => jsonwebtoken::Algorithm::EdDSA,
        SigningAlgorithm::Es256 => jsonwebtoken::Algorithm::ES256,
        SigningAlgorithm::Rs256 => jsonwebtoken::Algorithm::RS256,
    }
}

/// Public JSON Web Key (RFC 7517 / RFC 8037) supporting `OKP` (`Ed25519`), `EC` (`P-256`),
/// and `RSA` (`RS256`).
///
/// Contains strictly public parameters — never private key material (`d`, `p`, `q`, `dp`, `dq`, `qi`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicJwk {
    pub kty: String,
    #[serde(rename = "use")]
    pub key_use: String,
    pub alg: String,
    pub kid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub n: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub e: Option<String>,
}

/// Public JSON Web Key Set (RFC 7517 §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwkSet {
    pub keys: Vec<PublicJwk>,
}

/// Generates a fresh asymmetric key pair for `algorithm` using AWS-LC's CSPRNG.
///
/// Returns `(PublicJwk, SecretBox<[u8]>)` where the private key is PKCS#8 DER
/// wrapped in `SecretBox` so it is zeroized on drop and redacted in `Debug`.
pub fn generate_keypair(
    algorithm: SigningAlgorithm,
    kid: &KeyId,
) -> Result<(PublicJwk, SecretBox<[u8]>), CoreError> {
    match algorithm {
        SigningAlgorithm::EdDsa => generate_ed25519_keypair(kid),
        SigningAlgorithm::Es256 => generate_es256_keypair(kid),
        SigningAlgorithm::Rs256 => generate_rs256_keypair(kid),
    }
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
        key_use: "sig".to_owned(),
        alg: SigningAlgorithm::EdDsa.as_str().to_owned(),
        kid: kid.as_str().to_owned(),
        crv: Some("Ed25519".to_owned()),
        x: Some(x),
        y: None,
        n: None,
        e: None,
    };

    let private_der = SecretBox::new(pkcs8.as_ref().to_vec().into_boxed_slice());
    Ok((public_jwk, private_der))
}

/// Generates a fresh ECDSA P-256 (`ES256`) key pair using AWS-LC's CSPRNG.
///
/// Returns `(PublicJwk, SecretBox<[u8]>)` where the private key is PKCS#8 DER
/// wrapped in `SecretBox` so it is zeroized on drop and redacted in `Debug`.
pub fn generate_es256_keypair(kid: &KeyId) -> Result<(PublicJwk, SecretBox<[u8]>), CoreError> {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| CoreError::Crypto("failed to generate ES256 keypair".into()))?;
    let keypair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
        .map_err(|_| CoreError::Crypto("failed to parse generated ES256 PKCS#8 key".into()))?;

    // Uncompressed SEC1 point: 0x04 || X (32 bytes) || Y (32 bytes).
    let pub_bytes = keypair.public_key().as_ref();
    if pub_bytes.len() != 65 || pub_bytes.first() != Some(&0x04) {
        return Err(CoreError::Crypto(
            "unexpected P-256 uncompressed public key encoding".into(),
        ));
    }
    let (Some(x_bytes), Some(y_bytes)) = (pub_bytes.get(1..33), pub_bytes.get(33..65)) else {
        return Err(CoreError::Crypto(
            "failed to extract P-256 public coordinates".into(),
        ));
    };

    let public_jwk = PublicJwk {
        kty: "EC".to_owned(),
        key_use: "sig".to_owned(),
        alg: SigningAlgorithm::Es256.as_str().to_owned(),
        kid: kid.as_str().to_owned(),
        crv: Some("P-256".to_owned()),
        x: Some(URL_SAFE_NO_PAD.encode(x_bytes)),
        y: Some(URL_SAFE_NO_PAD.encode(y_bytes)),
        n: None,
        e: None,
    };

    let private_der = SecretBox::new(pkcs8.as_ref().to_vec().into_boxed_slice());
    Ok((public_jwk, private_der))
}

/// Generates a fresh 2048-bit RSA (`RS256`) key pair using AWS-LC's CSPRNG.
///
/// Returns `(PublicJwk, SecretBox<[u8]>)` where the private key is PKCS#8 DER
/// wrapped in `SecretBox` so it is zeroized on drop and redacted in `Debug`.
pub fn generate_rs256_keypair(kid: &KeyId) -> Result<(PublicJwk, SecretBox<[u8]>), CoreError> {
    let private_key = PrivateDecryptingKey::generate(KeySize::Rsa2048)
        .map_err(|_| CoreError::Crypto("failed to generate RSA-2048 keypair".into()))?;
    let pkcs8: Pkcs8V1Der<'static> = private_key
        .as_der()
        .map_err(|_| CoreError::Crypto("failed to encode RSA-2048 private key as PKCS#8".into()))?;
    let keypair = RsaKeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| CoreError::Crypto("failed to parse generated RSA-2048 PKCS#8 key".into()))?;

    let n = URL_SAFE_NO_PAD.encode(
        keypair
            .public_key()
            .modulus()
            .big_endian_without_leading_zero(),
    );
    let e = URL_SAFE_NO_PAD.encode(
        keypair
            .public_key()
            .exponent()
            .big_endian_without_leading_zero(),
    );

    let public_jwk = PublicJwk {
        kty: "RSA".to_owned(),
        key_use: "sig".to_owned(),
        alg: SigningAlgorithm::Rs256.as_str().to_owned(),
        kid: kid.as_str().to_owned(),
        crv: None,
        x: None,
        y: None,
        n: Some(n),
        e: Some(e),
    };

    let private_der = SecretBox::new(pkcs8.as_ref().to_vec().into_boxed_slice());
    Ok((public_jwk, private_der))
}

/// Computes a deterministic HTTP `ETag` (strong quoted SHA-256 prefix) for a serialized JWKS body.
#[must_use]
pub fn compute_jwks_etag(body: &[u8]) -> String {
    let digest = Sha256::digest(body);
    let hex_prefix = base16ct::lower::encode_string(&digest[..16]);
    format!("\"{hex_prefix}\"")
}
