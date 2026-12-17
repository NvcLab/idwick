//! JWT signing and verification wrappers over `jsonwebtoken` v12 (`aws_lc_rs`).

use idwick_core::CoreError;
use idwick_core::ids::KeyId;
use idwick_core::secrets::{ExposeSecret, SecretBox, SecretString};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, TokenData, Validation};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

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

/// Decodes a PEM-encoded PKCS#8 or SEC1 EC private key into a zeroized DER buffer.
/// Also accepts literal `\n` sequences commonly produced by single-line environment variables.
fn decode_ec_private_key_pem(pem: &SecretString) -> Result<zeroize::Zeroizing<Vec<u8>>, CoreError> {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    let normalized = zeroize::Zeroizing::new(pem.expose_secret().replace("\\n", "\n"));
    let mut in_body = false;
    let mut found_end = false;
    let mut b64 = zeroize::Zeroizing::new(String::new());

    const PEM_DASHES: &str = "-----";

    for raw_line in normalized.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let marker = line
            .strip_prefix(PEM_DASHES)
            .and_then(|s| s.strip_suffix(PEM_DASHES));
        if !in_body {
            if matches!(marker, Some("BEGIN PRIVATE KEY" | "BEGIN EC PRIVATE KEY")) {
                in_body = true;
            }
            continue;
        }
        if matches!(marker, Some("END PRIVATE KEY" | "END EC PRIVATE KEY")) {
            found_end = true;
            break;
        }
        b64.push_str(line);
    }

    if !in_body || !found_end || b64.is_empty() {
        return Err(CoreError::Crypto("invalid ES256 EC private key PEM".into()));
    }

    let der = STANDARD
        .decode(b64.as_bytes())
        .map_err(|_| CoreError::Crypto("invalid ES256 EC private key PEM base64".into()))?;
    Ok(zeroize::Zeroizing::new(der))
}

/// Signs `claims` into a compact `ES256` (P-256) JWS using a PKCS#8/SEC1 PEM private key
/// wrapped in `SecretString` (used e.g. for Apple Sign In dynamic `client_secret` JWTs).
///
/// The returned JWT is wrapped in `SecretString` so client assertions are never printed in logs.
pub fn sign_es256_jwt<T: Serialize>(
    kid: &str,
    private_key_pem: &SecretString,
    claims: &T,
) -> Result<SecretString, CoreError> {
    let trimmed_kid = kid.trim();
    if trimmed_kid.is_empty() || trimmed_kid.chars().any(char::is_control) {
        return Err(CoreError::InvalidInput(
            "ES256 JWT 'kid' must be a non-empty printable string".into(),
        ));
    }

    let der = decode_ec_private_key_pem(private_key_pem)?;
    let encoding_key = EncodingKey::from_ec_der(&der);

    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some(trimmed_kid.to_owned());

    let token = jsonwebtoken::encode(&header, claims, &encoding_key)
        .map_err(|_| CoreError::Crypto("failed to sign ES256 JWT".into()))?;
    Ok(SecretString::from(token))
}

/// Decodes an unverified JWT header and validates its required `kid`.
pub fn decode_jwt_header(token: &str) -> Result<(Header, KeyId), CoreError> {
    let header = jsonwebtoken::decode_header(token)
        .map_err(|_| CoreError::Unauthorized("invalid JWT header".into()))?;
    let raw_kid = header
        .kid
        .as_deref()
        .ok_or_else(|| CoreError::Unauthorized("JWT header missing required 'kid'".into()))?;
    let kid = KeyId::new(raw_kid)
        .map_err(|_| CoreError::Unauthorized("JWT header has invalid 'kid'".into()))?;
    Ok((header, kid))
}

/// Extracts the `kid` header from an unverified JWT so the caller can select the verification key.
pub fn extract_jwt_kid(token: &str) -> Result<KeyId, CoreError> {
    decode_jwt_header(token).map(|(_, kid)| kid)
}

/// Verifies a compact JWS against a specific `PublicJwk`, pinning the expected algorithm
/// and validating JWK parameters (`kty`, `crv`, `use`, `kid`) to prevent algorithm confusion.
pub fn verify_jwt_with_jwk<T: DeserializeOwned>(
    token: &str,
    jwk: &PublicJwk,
    validation: &Validation,
) -> Result<TokenData<T>, CoreError> {
    let (header, _) = decode_jwt_header(token)?;
    verify_jwt_with_decoded_header(token, &header, jwk, validation)
}

pub(crate) fn verify_jwt_with_decoded_header<T: DeserializeOwned>(
    token: &str,
    header: &Header,
    jwk: &PublicJwk,
    validation: &Validation,
) -> Result<TokenData<T>, CoreError> {
    if jwk.key_use != "sig" {
        return Err(CoreError::Unauthorized(
            "JWK is not authorized for signature verification".into(),
        ));
    }
    if header.kid.as_deref() != Some(jwk.kid.as_str()) {
        return Err(CoreError::Unauthorized("JWT 'kid' mismatch".into()));
    }

    let algorithm: SigningAlgorithm = jwk.alg.parse()?;
    let expected_alg = algorithm.jwt_algorithm();
    if header.alg != expected_alg {
        return Err(CoreError::Unauthorized(format!(
            "JWT algorithm mismatch: expected {}",
            algorithm.as_str()
        )));
    }

    let decoding_key = match algorithm {
        SigningAlgorithm::EdDsa => {
            if jwk.kty != "OKP" || jwk.crv != "Ed25519" {
                return Err(CoreError::Crypto(
                    "invalid JWK parameters for EdDSA key".into(),
                ));
            }
            DecodingKey::from_ed_components(&jwk.x).map_err(|err| {
                CoreError::Crypto(format!("invalid Ed25519 JWK public key: {err}"))
            })?
        }
    };

    // Pin validation algorithms strictly to the key's algorithm.
    let mut pinned_validation = validation.clone();
    pinned_validation.algorithms = vec![expected_alg];

    jsonwebtoken::decode::<T>(token, &decoding_key, &pinned_validation)
        .map_err(|err| CoreError::Unauthorized(format!("JWT verification failed: {err}")))
}

/// External upstream JWK entry (supports `RS256` RSA, `ES256` P-256 EC, and `EdDSA` Ed25519 keys).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct UpstreamJwk {
    pub kty: String,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(rename = "use", default)]
    pub key_use: Option<String>,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub e: Option<String>,
    #[serde(default)]
    pub crv: Option<String>,
    #[serde(default)]
    pub x: Option<String>,
    #[serde(default)]
    pub y: Option<String>,
}

/// External upstream JWKS document returned by an upstream OIDC provider's `jwks_uri`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct UpstreamJwkSet {
    pub keys: Vec<UpstreamJwk>,
}

/// Verifies an upstream OIDC ID token against an `UpstreamJwk`, strictly pinning asymmetric
/// algorithms (`RS256` or `EdDSA`) and validating key parameters to prevent algorithm confusion.
pub fn verify_upstream_jwt<T: DeserializeOwned>(
    token: &str,
    jwk: &UpstreamJwk,
    validation: &Validation,
) -> Result<TokenData<T>, CoreError> {
    let (header, kid) = decode_jwt_header(token)?;

    if let Some(key_use) = jwk.key_use.as_deref()
        && key_use != "sig"
    {
        return Err(CoreError::Unauthorized(
            "upstream JWK is not authorized for signature verification".into(),
        ));
    }
    if jwk.kid.as_deref() != Some(kid.as_str()) {
        return Err(CoreError::Unauthorized(
            "upstream JWT 'kid' mismatch".into(),
        ));
    }

    let (expected_alg, decoding_key) = match header.alg {
        Algorithm::RS256 => {
            if let Some(alg) = jwk.alg.as_deref()
                && alg != "RS256"
            {
                return Err(CoreError::Unauthorized(
                    "upstream JWK algorithm mismatch for RS256".into(),
                ));
            }
            if jwk.kty != "RSA" {
                return Err(CoreError::Unauthorized(
                    "upstream JWK kty must be RSA for RS256".into(),
                ));
            }
            let n = jwk
                .n
                .as_deref()
                .ok_or_else(|| CoreError::Crypto("upstream RSA JWK missing 'n'".into()))?;
            let e = jwk
                .e
                .as_deref()
                .ok_or_else(|| CoreError::Crypto("upstream RSA JWK missing 'e'".into()))?;
            let key = DecodingKey::from_rsa_components(n, e)
                .map_err(|err| CoreError::Crypto(format!("invalid upstream RSA JWK: {err}")))?;
            (Algorithm::RS256, key)
        }
        Algorithm::EdDSA => {
            if let Some(alg) = jwk.alg.as_deref()
                && alg != "EdDSA"
            {
                return Err(CoreError::Unauthorized(
                    "upstream JWK algorithm mismatch for EdDSA".into(),
                ));
            }
            if jwk.kty != "OKP" || jwk.crv.as_deref() != Some("Ed25519") {
                return Err(CoreError::Unauthorized(
                    "upstream JWK must be OKP/Ed25519 for EdDSA".into(),
                ));
            }
            let x = jwk
                .x
                .as_deref()
                .ok_or_else(|| CoreError::Crypto("upstream Ed25519 JWK missing 'x'".into()))?;
            let key = DecodingKey::from_ed_components(x)
                .map_err(|err| CoreError::Crypto(format!("invalid upstream Ed25519 JWK: {err}")))?;
            (Algorithm::EdDSA, key)
        }
        Algorithm::ES256 => {
            if let Some(alg) = jwk.alg.as_deref()
                && alg != "ES256"
            {
                return Err(CoreError::Unauthorized(
                    "upstream JWK algorithm mismatch for ES256".into(),
                ));
            }
            if jwk.kty != "EC" || jwk.crv.as_deref() != Some("P-256") {
                return Err(CoreError::Unauthorized(
                    "upstream JWK must be EC/P-256 for ES256".into(),
                ));
            }
            let x = jwk
                .x
                .as_deref()
                .ok_or_else(|| CoreError::Crypto("upstream EC JWK missing 'x'".into()))?;
            let y = jwk
                .y
                .as_deref()
                .ok_or_else(|| CoreError::Crypto("upstream EC JWK missing 'y'".into()))?;
            let key = DecodingKey::from_ec_components(x, y)
                .map_err(|err| CoreError::Crypto(format!("invalid upstream P-256 JWK: {err}")))?;
            (Algorithm::ES256, key)
        }
        other => {
            return Err(CoreError::Unauthorized(format!(
                "unsupported upstream JWT algorithm: {other:?}"
            )));
        }
    };

    let mut pinned = validation.clone();
    pinned.algorithms = vec![expected_alg];

    jsonwebtoken::decode::<T>(token, &decoding_key, &pinned)
        .map_err(|err| CoreError::Unauthorized(format!("upstream JWT verification failed: {err}")))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::jwk::generate_ed25519_keypair;

    #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
    struct TestClaims {
        sub: String,
        exp: usize,
    }

    #[test]
    fn verify_upstream_jwt_accepts_eddsa_and_rejects_algorithm_confusion_and_kid_mismatch() {
        let kid = KeyId::new("upstream-k1").unwrap();
        let (pub_jwk, priv_pkcs8) = generate_ed25519_keypair(&kid).unwrap();
        let claims = TestClaims {
            sub: "u-1".into(),
            exp: 4_000_000_000,
        };
        let token = sign_jwt(&kid, SigningAlgorithm::EdDsa, &priv_pkcs8, &claims).unwrap();

        let upstream_jwk = UpstreamJwk {
            kty: "OKP".into(),
            kid: Some("upstream-k1".into()),
            key_use: Some("sig".into()),
            alg: Some("EdDSA".into()),
            n: None,
            e: None,
            crv: Some("Ed25519".into()),
            x: Some(pub_jwk.x.clone()),
            y: None,
        };

        let validation = Validation {
            validate_exp: false,
            ..Default::default()
        };
        let verified =
            verify_upstream_jwt::<TestClaims>(&token, &upstream_jwk, &validation).unwrap();
        assert_eq!(verified.claims, claims);

        // Missing kid on JWK must be rejected.
        let mut no_kid_jwk = upstream_jwk.clone();
        no_kid_jwk.kid = None;
        assert!(verify_upstream_jwt::<TestClaims>(&token, &no_kid_jwk, &validation).is_err());

        // Non-sig key use must be rejected.
        let mut enc_jwk = upstream_jwk.clone();
        enc_jwk.key_use = Some("enc".into());
        assert!(verify_upstream_jwt::<TestClaims>(&token, &enc_jwk, &validation).is_err());

        // HS256 algorithm confusion must be rejected.
        let mut hs_header = Header::new(Algorithm::HS256);
        hs_header.kid = Some("upstream-k1".into());
        let hs_token = jsonwebtoken::encode(
            &hs_header,
            &claims,
            &EncodingKey::from_secret(b"symmetric-secret").unwrap(),
        )
        .unwrap();
        assert!(verify_upstream_jwt::<TestClaims>(&hs_token, &upstream_jwk, &validation).is_err());
    }

    #[test]
    fn sign_es256_jwt_produces_verifiable_p256_token_and_rejects_invalid_pem() {
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
        use base64::Engine as _;
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();

        let pem_body = STANDARD.encode(pkcs8.as_ref());
        let dashes = "-----";
        let pem = SecretString::from(format!(
            "{dashes}BEGIN PRIVATE KEY{dashes}\n{pem_body}\n{dashes}END PRIVATE KEY{dashes}\n"
        ));

        let claims = TestClaims {
            sub: "com.example.idwick".into(),
            exp: 4_000_000_000,
        };
        let signed = sign_es256_jwt("APPLEKEY01", &pem, &claims).unwrap();
        assert_eq!(format!("{signed:?}"), "SecretBox<str>([REDACTED])");

        // Uncompressed SEC1 point: 0x04 || X (32 bytes) || Y (32 bytes)
        let pub_bytes = key_pair.public_key().as_ref();
        assert_eq!(pub_bytes.len(), 65);
        assert_eq!(pub_bytes[0], 0x04);
        let jwk = UpstreamJwk {
            kty: "EC".into(),
            kid: Some("APPLEKEY01".into()),
            key_use: Some("sig".into()),
            alg: Some("ES256".into()),
            n: None,
            e: None,
            crv: Some("P-256".into()),
            x: Some(URL_SAFE_NO_PAD.encode(&pub_bytes[1..33])),
            y: Some(URL_SAFE_NO_PAD.encode(&pub_bytes[33..65])),
        };

        let validation = Validation {
            validate_exp: false,
            ..Default::default()
        };
        let verified =
            verify_upstream_jwt::<TestClaims>(signed.expose_secret(), &jwk, &validation).unwrap();
        assert_eq!(verified.claims, claims);

        // Invalid PEM must be rejected without panicking or leaking key material.
        let bad_pem = SecretString::from("not-a-valid-pem");
        let err = sign_es256_jwt("APPLEKEY01", &bad_pem, &claims).unwrap_err();
        assert!(!err.to_string().contains("not-a-valid-pem"));
    }
}
