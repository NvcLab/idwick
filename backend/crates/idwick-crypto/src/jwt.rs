//! JWT signing and verification wrappers over `jsonwebtoken` v12 (`aws_lc_rs`).

use idwick_core::CoreError;
use idwick_core::ids::KeyId;
use idwick_core::secrets::{ExposeSecret, SecretBox, SecretString};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, TokenData, Validation};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::jwk::{PublicJwk, SigningAlgorithm, jwt_algorithm};

/// DER body of `AlgorithmIdentifier` for `rsaEncryption` (`OID 1.2.840.113549.1.1.1` + `NULL`).
const RSA_ENCRYPTION_ALG_ID_BODY: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
];

/// Reads a single DER tag-length-value element, returning `(value, remaining)`.
fn read_der_tlv(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8]), CoreError> {
    if input.first() != Some(&expected_tag) {
        return Err(CoreError::Crypto(
            "unexpected DER tag in RSA PKCS#8 private key".into(),
        ));
    }
    let &len_byte = input.get(1).ok_or_else(|| {
        CoreError::Crypto("truncated DER length in RSA PKCS#8 private key".into())
    })?;

    let (len, header_len) = if len_byte < 0x80 {
        (usize::from(len_byte), 2usize)
    } else {
        let num_bytes = usize::from(len_byte & 0x7f);
        if num_bytes == 0 || num_bytes > 4 {
            return Err(CoreError::Crypto(
                "invalid DER length encoding in RSA PKCS#8 private key".into(),
            ));
        }
        let len_slice = input.get(2..2 + num_bytes).ok_or_else(|| {
            CoreError::Crypto("truncated DER length bytes in RSA PKCS#8 private key".into())
        })?;
        let mut len = 0usize;
        for &b in len_slice {
            len = (len << 8) | usize::from(b);
        }
        (len, 2 + num_bytes)
    };

    let end = header_len
        .checked_add(len)
        .ok_or_else(|| CoreError::Crypto("DER length overflow in RSA PKCS#8 private key".into()))?;
    let value = input
        .get(header_len..end)
        .ok_or_else(|| CoreError::Crypto("truncated DER value in RSA PKCS#8 private key".into()))?;
    let rest = input.get(end..).unwrap_or(&[]);
    Ok((value, rest))
}

/// Extracts the inner PKCS#1 `RSAPrivateKey` DER slice from a PKCS#8 `PrivateKeyInfo` DER buffer.
///
/// `jsonwebtoken::EncodingKey::from_rsa_der` expects PKCS#1 DER (`aws_lc_rs::rsa::KeyPair::from_der`),
/// whereas idwick stores all asymmetric private keys uniformly in PKCS#8 DER.
fn extract_rsa_pkcs1_from_pkcs8(pkcs8: &[u8]) -> Result<&[u8], CoreError> {
    let (seq_body, trailing) = read_der_tlv(pkcs8, 0x30)?;
    if !trailing.is_empty() {
        return Err(CoreError::Crypto(
            "trailing bytes in RSA PKCS#8 private key".into(),
        ));
    }
    let (version, rest) = read_der_tlv(seq_body, 0x02)?;
    if version != [0x00] {
        return Err(CoreError::Crypto(
            "unsupported RSA PKCS#8 private key version".into(),
        ));
    }
    let (alg_id, rest) = read_der_tlv(rest, 0x30)?;
    if alg_id != RSA_ENCRYPTION_ALG_ID_BODY {
        return Err(CoreError::Crypto(
            "PKCS#8 private key is not an rsaEncryption key".into(),
        ));
    }
    let (pkcs1_der, _attrs) = read_der_tlv(rest, 0x04)?;
    Ok(pkcs1_der)
}

/// Builds a reusable `EncodingKey` from PKCS#8 DER private key material.
pub(crate) fn build_encoding_key(
    algorithm: SigningAlgorithm,
    private_key_pkcs8: &SecretBox<[u8]>,
) -> Result<EncodingKey, CoreError> {
    match algorithm {
        SigningAlgorithm::EdDsa => Ok(EncodingKey::from_ed_der(private_key_pkcs8.expose_secret())),
        SigningAlgorithm::Es256 => Ok(EncodingKey::from_ec_der(private_key_pkcs8.expose_secret())),
        SigningAlgorithm::Rs256 => {
            let pkcs1_der = extract_rsa_pkcs1_from_pkcs8(private_key_pkcs8.expose_secret())?;
            Ok(EncodingKey::from_rsa_der(pkcs1_der))
        }
    }
}

/// Signs `claims` using a pre-constructed `EncodingKey` (avoids re-parsing DER per signature).
pub(crate) fn sign_jwt_with_encoding_key<T: Serialize>(
    kid: &KeyId,
    algorithm: SigningAlgorithm,
    encoding_key: &EncodingKey,
    claims: &T,
    typ: Option<&str>,
) -> Result<String, CoreError> {
    let mut header = Header::new(jwt_algorithm(algorithm));
    header.kid = Some(kid.as_str().to_owned());
    if let Some(typ) = typ {
        header.typ = Some(typ.to_owned());
    }

    jsonwebtoken::encode(&header, claims, encoding_key)
        .map_err(|err| CoreError::Crypto(format!("failed to sign JWT: {err}")))
}

/// Signs `claims` into a compact JWS using the provided PKCS#8 private key material.
pub fn sign_jwt<T: Serialize>(
    kid: &KeyId,
    algorithm: SigningAlgorithm,
    private_key_pkcs8: &SecretBox<[u8]>,
    claims: &T,
) -> Result<String, CoreError> {
    sign_jwt_with_typ(kid, algorithm, private_key_pkcs8, claims, None)
}

/// Signs `claims` into a compact JWS with an optional explicit `typ` JOSE header
/// (e.g. `"logout+jwt"` for OIDC Back-Channel Logout 1.0 tokens).
pub fn sign_jwt_with_typ<T: Serialize>(
    kid: &KeyId,
    algorithm: SigningAlgorithm,
    private_key_pkcs8: &SecretBox<[u8]>,
    claims: &T,
    typ: Option<&str>,
) -> Result<String, CoreError> {
    let encoding_key = build_encoding_key(algorithm, private_key_pkcs8)?;
    sign_jwt_with_encoding_key(kid, algorithm, &encoding_key, claims, typ)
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

/// Pre-validated and parsed `DecodingKey` paired with its pinned `SigningAlgorithm`.
#[derive(Clone)]
pub(crate) struct PreparedDecodingKey {
    pub kid: String,
    pub algorithm: SigningAlgorithm,
    pub expected_alg: Algorithm,
    pub decoding_key: DecodingKey,
}

impl std::fmt::Debug for PreparedDecodingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedDecodingKey")
            .field("kid", &self.kid)
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// Validates JWK parameters (`kty`, `crv`, `use`, `alg`) and builds a reusable `DecodingKey`.
pub(crate) fn prepare_decoding_key(jwk: &PublicJwk) -> Result<PreparedDecodingKey, CoreError> {
    if jwk.key_use != "sig" {
        return Err(CoreError::Unauthorized(
            "JWK is not authorized for signature verification".into(),
        ));
    }

    let algorithm: SigningAlgorithm = jwk.alg.parse()?;
    let expected_alg = jwt_algorithm(algorithm);

    let decoding_key = match algorithm {
        SigningAlgorithm::EdDsa => {
            if jwk.kty != "OKP" || jwk.crv.as_deref() != Some("Ed25519") {
                return Err(CoreError::Crypto(
                    "invalid JWK parameters for EdDSA key".into(),
                ));
            }
            let x = jwk
                .x
                .as_deref()
                .ok_or_else(|| CoreError::Crypto("Ed25519 JWK missing 'x'".into()))?;
            DecodingKey::from_ed_components(x).map_err(|err| {
                CoreError::Crypto(format!("invalid Ed25519 JWK public key: {err}"))
            })?
        }
        SigningAlgorithm::Es256 => {
            if jwk.kty != "EC" || jwk.crv.as_deref() != Some("P-256") {
                return Err(CoreError::Crypto(
                    "invalid JWK parameters for ES256 key".into(),
                ));
            }
            let x = jwk
                .x
                .as_deref()
                .ok_or_else(|| CoreError::Crypto("P-256 JWK missing 'x'".into()))?;
            let y = jwk
                .y
                .as_deref()
                .ok_or_else(|| CoreError::Crypto("P-256 JWK missing 'y'".into()))?;
            DecodingKey::from_ec_components(x, y)
                .map_err(|err| CoreError::Crypto(format!("invalid P-256 JWK public key: {err}")))?
        }
        SigningAlgorithm::Rs256 => {
            if jwk.kty != "RSA" {
                return Err(CoreError::Crypto(
                    "invalid JWK parameters for RS256 key".into(),
                ));
            }
            let n = jwk
                .n
                .as_deref()
                .ok_or_else(|| CoreError::Crypto("RSA JWK missing 'n'".into()))?;
            let e = jwk
                .e
                .as_deref()
                .ok_or_else(|| CoreError::Crypto("RSA JWK missing 'e'".into()))?;
            DecodingKey::from_rsa_components(n, e)
                .map_err(|err| CoreError::Crypto(format!("invalid RSA JWK public key: {err}")))?
        }
    };

    Ok(PreparedDecodingKey {
        kid: jwk.kid.clone(),
        algorithm,
        expected_alg,
        decoding_key,
    })
}

pub(crate) fn verify_jwt_with_prepared_key<T: DeserializeOwned>(
    token: &str,
    header: &Header,
    prepared: &PreparedDecodingKey,
    validation: &Validation,
) -> Result<TokenData<T>, CoreError> {
    if header.kid.as_deref() != Some(prepared.kid.as_str()) {
        return Err(CoreError::Unauthorized("JWT 'kid' mismatch".into()));
    }
    if header.alg != prepared.expected_alg {
        return Err(CoreError::Unauthorized(format!(
            "JWT algorithm mismatch: expected {}",
            prepared.algorithm.as_str()
        )));
    }

    // Pin validation algorithms strictly to the key's algorithm.
    let mut pinned_validation = validation.clone();
    pinned_validation.algorithms = vec![prepared.expected_alg];

    jsonwebtoken::decode::<T>(token, &prepared.decoding_key, &pinned_validation)
        .map_err(|err| CoreError::Unauthorized(format!("JWT verification failed: {err}")))
}

pub(crate) fn verify_jwt_with_decoded_header<T: DeserializeOwned>(
    token: &str,
    header: &Header,
    jwk: &PublicJwk,
    validation: &Validation,
) -> Result<TokenData<T>, CoreError> {
    let prepared = prepare_decoding_key(jwk)?;
    verify_jwt_with_prepared_key(token, header, &prepared, validation)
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
            x: pub_jwk.x.clone(),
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
