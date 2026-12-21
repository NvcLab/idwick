//! Strict asymmetric JWT verification backed by `jsonwebtoken` + `aws-lc-rs`.

use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::jwk::{Jwk, KeyAlgorithm, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};

use crate::error::IdwickError;
use crate::jwks::JwksCache;
use crate::models::IdwickClaims;

/// Default strict asymmetric algorithm allowlist (`EdDSA`, `ES256`, `RS256`).
pub const DEFAULT_ALLOWED_ALGORITHMS: &[Algorithm] =
    &[Algorithm::EdDSA, Algorithm::ES256, Algorithm::RS256];

/// Validates that the caller-supplied algorithm allowlist contains only permitted asymmetric
/// algorithms (`EdDSA`, `ES256`, `RS256`) and is non-empty.
pub fn validate_allowed_algorithms(
    algorithms: &[Algorithm],
) -> Result<Vec<Algorithm>, IdwickError> {
    if algorithms.is_empty() {
        return Err(IdwickError::Config(
            "allowed_algorithms must not be empty".to_owned(),
        ));
    }

    for alg in algorithms {
        if !matches!(alg, Algorithm::EdDSA | Algorithm::ES256 | Algorithm::RS256) {
            return Err(IdwickError::Config(format!(
                "algorithm {alg:?} is not permitted; only EdDSA, ES256, and RS256 are allowed"
            )));
        }
    }

    Ok(algorithms.to_vec())
}

/// Verifies a JWT against the cached JWKS (with rate-limited `kid`-miss refresh).
///
/// Enforces:
/// - Strict asymmetric algorithm allowlist (rejects `alg: none` and `HS*`).
/// - Cryptographic signature verification via `jsonwebtoken` (`aws-lc-rs`).
/// - `iss`, `aud`, `exp`, and `nbf` claim validation.
pub async fn verify_jwt_with_jwks(
    jwks: &JwksCache,
    token: &str,
    issuer: &str,
    audiences: &[String],
    allowed_algorithms: &[Algorithm],
    leeway_secs: u64,
) -> Result<IdwickClaims, IdwickError> {
    if token.trim().is_empty() {
        return Err(IdwickError::MalformedToken(
            "JWT must not be empty".to_owned(),
        ));
    }

    // 1. Inspect header to enforce algorithm allowlist BEFORE touching keys.
    let header = decode_header(token).map_err(|err| match err.kind() {
        ErrorKind::InvalidAlgorithm | ErrorKind::InvalidAlgorithmName => {
            IdwickError::InvalidAlgorithm(err.to_string())
        }
        ErrorKind::Json(_) => {
            if let Some(raw_alg) = extract_raw_header_alg(token) {
                IdwickError::InvalidAlgorithm(raw_alg)
            } else {
                IdwickError::MalformedToken(err.to_string())
            }
        }
        _ => IdwickError::MalformedToken(err.to_string()),
    })?;

    if !allowed_algorithms.contains(&header.alg) {
        return Err(IdwickError::InvalidAlgorithm(format!("{:?}", header.alg)));
    }

    let kid = header.kid.as_deref().filter(|k| !k.is_empty());

    // 2. Locate signing key in cache; on kid-miss perform at most one rate-limited refresh.
    let keys = jwks.get_keys().await?;
    let selected = match select_jwk(&keys, kid, header.alg)? {
        Some(jwk) => jwk,
        None => {
            if let Some(refreshed_keys) = jwks.refresh_on_kid_miss().await?
                && let Some(jwk) = select_jwk(&refreshed_keys, kid, header.alg)?
            {
                jwk
            } else {
                return Err(IdwickError::UnknownKey(
                    kid.unwrap_or("<missing kid>").to_owned(),
                ));
            }
        }
    };

    let decoding_key = DecodingKey::from_jwk(&selected)
        .map_err(|err| IdwickError::JwksFetch(format!("invalid JWK material: {err}")))?;

    // 3. Configure strict Validation: pinned to header.alg (already in allowlist), iss, aud, exp, nbf.
    let mut validation = Validation::new(header.alg);
    validation.leeway = leeway_secs;
    validation.validate_exp = true;
    validation.validate_nbf = true;
    validation.validate_aud = true;
    validation.set_issuer(&[issuer]);
    validation.set_audience(audiences);
    validation.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);

    let token_data = decode::<IdwickClaims>(token, &decoding_key, &validation).map_err(|err| {
        match err.kind() {
            ErrorKind::ExpiredSignature => IdwickError::TokenExpired,
            ErrorKind::ImmatureSignature => IdwickError::TokenNotYetValid,
            ErrorKind::InvalidIssuer => IdwickError::InvalidIssuer,
            ErrorKind::InvalidAudience => IdwickError::InvalidAudience,
            ErrorKind::InvalidAlgorithm | ErrorKind::InvalidAlgorithmName => {
                IdwickError::InvalidAlgorithm(err.to_string())
            }
            ErrorKind::InvalidSignature => IdwickError::InvalidSignature,
            _ => IdwickError::MalformedToken(err.to_string()),
        }
    })?;

    if token_data.claims.sub.trim().is_empty() {
        return Err(IdwickError::MalformedToken(
            "JWT sub claim must not be empty".to_owned(),
        ));
    }

    Ok(token_data.claims)
}

/// Verifies an idwick OAuth2 access token (`token_use == "access"`).
pub async fn verify_access_token(
    jwks: &JwksCache,
    token: &str,
    issuer: &str,
    audiences: &[String],
    allowed_algorithms: &[Algorithm],
    leeway_secs: u64,
) -> Result<IdwickClaims, IdwickError> {
    let claims = verify_jwt_with_jwks(
        jwks,
        token,
        issuer,
        audiences,
        allowed_algorithms,
        leeway_secs,
    )
    .await?;

    if claims.token_use.as_deref() != Some("access") {
        return Err(IdwickError::InvalidTokenUse(
            "expected token_use=\"access\" for access token".to_owned(),
        ));
    }

    Ok(claims)
}

/// Verifies an idwick OIDC ID token (must NOT carry `token_use`; validates `nonce` if provided).
pub async fn verify_id_token(
    jwks: &JwksCache,
    token: &str,
    issuer: &str,
    audiences: &[String],
    allowed_algorithms: &[Algorithm],
    leeway_secs: u64,
    expected_nonce: Option<&str>,
) -> Result<IdwickClaims, IdwickError> {
    let claims = verify_jwt_with_jwks(
        jwks,
        token,
        issuer,
        audiences,
        allowed_algorithms,
        leeway_secs,
    )
    .await?;

    if claims.token_use.is_some() {
        return Err(IdwickError::InvalidTokenUse(
            "ID token must not include token_use claim".to_owned(),
        ));
    }

    if let Some(expected) = expected_nonce
        && claims.nonce.as_deref() != Some(expected)
    {
        return Err(IdwickError::InvalidNonce);
    }

    Ok(claims)
}

fn select_jwk(
    keys: &[Jwk],
    kid: Option<&str>,
    expected_alg: Algorithm,
) -> Result<Option<Jwk>, IdwickError> {
    let sig_keys: Vec<&Jwk> = keys
        .iter()
        .filter(|k| {
            matches!(
                k.common.public_key_use,
                None | Some(PublicKeyUse::Signature)
            )
        })
        .collect();

    let candidate = if let Some(target_kid) = kid {
        sig_keys
            .into_iter()
            .find(|k| k.common.key_id.as_deref() == Some(target_kid))
    } else if sig_keys.len() == 1 {
        sig_keys.into_iter().next()
    } else {
        None
    };

    let Some(jwk) = candidate else {
        return Ok(None);
    };

    if let Some(jwk_alg) = jwk.common.key_algorithm {
        let matches_alg = matches!(
            (expected_alg, jwk_alg),
            (Algorithm::EdDSA, KeyAlgorithm::EdDSA)
                | (Algorithm::ES256, KeyAlgorithm::ES256)
                | (Algorithm::RS256, KeyAlgorithm::RS256)
        );
        if !matches_alg {
            return Err(IdwickError::InvalidAlgorithm(format!(
                "JWT alg {expected_alg:?} does not match JWK alg {jwk_alg:?}"
            )));
        }
    }

    Ok(Some(jwk.clone()))
}

fn extract_raw_header_alg(token: &str) -> Option<String> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let encoded_header = token.split('.').next()?;
    let bytes = URL_SAFE_NO_PAD.decode(encoded_header).ok()?;
    let json: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    json.get("alg").and_then(|v| v.as_str()).map(str::to_owned)
}
