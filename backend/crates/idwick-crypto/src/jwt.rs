//! JWT signing and verification wrappers over `jsonwebtoken` v12 (`aws_lc_rs`).

use idwick_core::CoreError;
use idwick_core::ids::KeyId;
use idwick_core::secrets::{ExposeSecret, SecretBox};
use jsonwebtoken::{DecodingKey, EncodingKey, Header, TokenData, Validation};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::jwk::{PublicJwk, SigningAlgorithm};

/// Signs `claims` into a compact JWS using the provided PKCS#8 private key material.
pub fn sign_jwt<T: Serialize>(
    kid: &KeyId,
    algorithm: SigningAlgorithm,
    private_key_pkcs8: &SecretBox<[u8]>,
    claims: &T,
) -> Result<String, CoreError> {
    let mut header = Header::new(algorithm.jwt_algorithm());
    header.kid = Some(kid.as_str().to_owned());

    let encoding_key = match algorithm {
        SigningAlgorithm::EdDsa => EncodingKey::from_ed_der(private_key_pkcs8.expose_secret()),
    };

    jsonwebtoken::encode(&header, claims, &encoding_key)
        .map_err(|err| CoreError::Crypto(format!("failed to sign JWT: {err}")))
}

/// Extracts the `kid` header from an unverified JWT so the caller can select the verification key.
pub fn extract_jwt_kid(token: &str) -> Result<KeyId, CoreError> {
    let header = jsonwebtoken::decode_header(token)
        .map_err(|err| CoreError::Unauthorized(format!("invalid JWT header: {err}")))?;
    let raw_kid = header
        .kid
        .ok_or_else(|| CoreError::Unauthorized("JWT header missing required 'kid'".into()))?;
    KeyId::new(raw_kid).map_err(|_| CoreError::Unauthorized("JWT header has invalid 'kid'".into()))
}

/// Verifies a compact JWS against a specific `PublicJwk`, pinning the expected algorithm
/// to prevent algorithm-confusion attacks.
pub fn verify_jwt_with_jwk<T: DeserializeOwned>(
    token: &str,
    jwk: &PublicJwk,
    validation: &Validation,
) -> Result<TokenData<T>, CoreError> {
    let algorithm: SigningAlgorithm = jwk.alg.parse()?;
    let expected_alg = algorithm.jwt_algorithm();

    let header = jsonwebtoken::decode_header(token)
        .map_err(|err| CoreError::Unauthorized(format!("invalid JWT header: {err}")))?;
    if header.alg != expected_alg {
        return Err(CoreError::Unauthorized(format!(
            "JWT algorithm mismatch: expected {}",
            algorithm.as_str()
        )));
    }

    let decoding_key = match algorithm {
        SigningAlgorithm::EdDsa => DecodingKey::from_ed_components(&jwk.x)
            .map_err(|err| CoreError::Crypto(format!("invalid Ed25519 JWK public key: {err}")))?,
    };

    // Pin validation algorithms strictly to the key's algorithm.
    let mut pinned_validation = validation.clone();
    pinned_validation.algorithms = vec![expected_alg];

    jsonwebtoken::decode::<T>(token, &decoding_key, &pinned_validation)
        .map_err(|err| CoreError::Unauthorized(format!("JWT verification failed: {err}")))
}
