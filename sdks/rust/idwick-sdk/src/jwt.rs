//! Strict asymmetric JWT verification backed by `jsonwebtoken` + `aws-lc-rs`.

use std::time::{SystemTime, UNIX_EPOCH};

use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::jwk::KeyAlgorithm;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};

use crate::error::IdwickError;
use crate::jwks::{CachedKey, CachedKeySet, JwksCache};
use crate::models::{Audience, IdTokenVerifyOptions, IdwickClaims};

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

/// Builds a strict `Validation` pinned to `alg`, `issuer`, `audiences`, and `leeway_secs`.
pub(crate) fn build_validation(
    alg: Algorithm,
    issuer: &str,
    audiences: &[String],
    leeway_secs: u64,
) -> Validation {
    let mut validation = Validation::new(alg);
    validation.leeway = leeway_secs;
    validation.validate_exp = true;
    validation.validate_nbf = true;
    validation.validate_aud = true;
    validation.set_issuer(&[issuer]);
    validation.set_audience(audiences);
    validation.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);
    validation
}

/// Verifies a JWT against the cached JWKS using pre-built per-algorithm `Validation`s.
pub(crate) async fn verify_jwt_with_validations(
    jwks: &JwksCache,
    token: &str,
    validations: &[(Algorithm, Validation)],
) -> Result<(jsonwebtoken::Header, IdwickClaims), IdwickError> {
    let header = parse_and_validate_header(token)?;

    let validation = validations
        .iter()
        .find_map(|(alg, v)| (*alg == header.alg).then_some(v))
        .ok_or_else(|| IdwickError::InvalidAlgorithm(format!("{:?}", header.alg)))?;

    let kid = header.kid.as_deref().filter(|k| !k.is_empty());
    let claims = verify_with_key_set(jwks, token, kid, header.alg, validation).await?;
    Ok((header, claims))
}

async fn verify_jwt_with_jwks_and_header(
    jwks: &JwksCache,
    token: &str,
    issuer: &str,
    audiences: &[String],
    allowed_algorithms: &[Algorithm],
    leeway_secs: u64,
) -> Result<(jsonwebtoken::Header, IdwickClaims), IdwickError> {
    let header = parse_and_validate_header(token)?;

    if !allowed_algorithms.contains(&header.alg) {
        return Err(IdwickError::InvalidAlgorithm(format!("{:?}", header.alg)));
    }

    let kid = header.kid.as_deref().filter(|k| !k.is_empty());
    let validation = build_validation(header.alg, issuer, audiences, leeway_secs);
    let claims = verify_with_key_set(jwks, token, kid, header.alg, &validation).await?;
    Ok((header, claims))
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
    let (_header, claims) = verify_jwt_with_jwks_and_header(
        jwks,
        token,
        issuer,
        audiences,
        allowed_algorithms,
        leeway_secs,
    )
    .await?;
    Ok(claims)
}

fn parse_and_validate_header(token: &str) -> Result<jsonwebtoken::Header, IdwickError> {
    if token.trim().is_empty() {
        return Err(IdwickError::MalformedToken(
            "JWT must not be empty".to_owned(),
        ));
    }

    decode_header(token).map_err(|err| match err.kind() {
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
    })
}

async fn verify_with_key_set(
    jwks: &JwksCache,
    token: &str,
    kid: Option<&str>,
    header_alg: Algorithm,
    validation: &Validation,
) -> Result<IdwickClaims, IdwickError> {
    // Locate pre-parsed signing key in cache; on kid-miss perform at most one rate-limited refresh.
    let key_set = jwks.get_key_set().await?;
    let decoding_key = match select_decoding_key(&key_set, kid, header_alg)? {
        Some(key) => key,
        None => {
            let refreshed = jwks.refresh_key_set_on_kid_miss().await?;
            if let Some(refreshed_set) = refreshed.as_ref()
                && let Some(key) = select_decoding_key(refreshed_set, kid, header_alg)?
            {
                return decode_and_check_sub(token, key, validation);
            }
            return Err(IdwickError::UnknownKey(
                kid.unwrap_or("<missing kid>").to_owned(),
            ));
        }
    };

    decode_and_check_sub(token, decoding_key, validation)
}

fn decode_and_check_sub(
    token: &str,
    decoding_key: &DecodingKey,
    validation: &Validation,
) -> Result<IdwickClaims, IdwickError> {
    let token_data = decode::<IdwickClaims>(token, decoding_key, validation).map_err(|err| {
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

    validate_access_token_claims(claims)
}

/// Verifies an idwick OIDC ID token (rejects access tokens, `logout+jwt`, `events`, and validates `azp`/`nonce`).
pub async fn verify_id_token(
    jwks: &JwksCache,
    token: &str,
    issuer: &str,
    audiences: &[String],
    allowed_algorithms: &[Algorithm],
    leeway_secs: u64,
    expected_nonce: Option<&str>,
) -> Result<IdwickClaims, IdwickError> {
    verify_id_token_with_azp(
        jwks,
        token,
        issuer,
        audiences,
        allowed_algorithms,
        leeway_secs,
        expected_nonce,
        None,
    )
    .await
}

/// Verifies an idwick OIDC ID token with an optional explicit `authorized_party` (`azp`) override.
#[allow(clippy::too_many_arguments)]
pub async fn verify_id_token_with_azp(
    jwks: &JwksCache,
    token: &str,
    issuer: &str,
    audiences: &[String],
    allowed_algorithms: &[Algorithm],
    leeway_secs: u64,
    expected_nonce: Option<&str>,
    authorized_party: Option<&str>,
) -> Result<IdwickClaims, IdwickError> {
    let (header, claims) = verify_jwt_with_jwks_and_header(
        jwks,
        token,
        issuer,
        audiences,
        allowed_algorithms,
        leeway_secs,
    )
    .await?;

    validate_id_token_claims(&header, claims, audiences, authorized_party, expected_nonce)
}

/// Verifies an idwick OIDC ID token with full step-up options (`nonce`, `azp`, `max_age_secs`, `required_acr_values`).
#[allow(clippy::too_many_arguments)]
pub async fn verify_id_token_with_options(
    jwks: &JwksCache,
    token: &str,
    issuer: &str,
    audiences: &[String],
    allowed_algorithms: &[Algorithm],
    leeway_secs: u64,
    options: &IdTokenVerifyOptions<'_>,
) -> Result<IdwickClaims, IdwickError> {
    let (header, claims) = verify_jwt_with_jwks_and_header(
        jwks,
        token,
        issuer,
        audiences,
        allowed_algorithms,
        leeway_secs,
    )
    .await?;

    validate_id_token_claims_with_options(&header, claims, audiences, options, leeway_secs)
}

pub(crate) fn validate_access_token_claims(
    claims: IdwickClaims,
) -> Result<IdwickClaims, IdwickError> {
    if claims.token_use.as_deref() != Some("access") {
        return Err(IdwickError::InvalidTokenUse(
            "expected token_use=\"access\" for access token".to_owned(),
        ));
    }
    Ok(claims)
}

pub(crate) fn validate_id_token_claims(
    header: &jsonwebtoken::Header,
    claims: IdwickClaims,
    audiences: &[String],
    authorized_party: Option<&str>,
    expected_nonce: Option<&str>,
) -> Result<IdwickClaims, IdwickError> {
    validate_id_token_claims_with_options(
        header,
        claims,
        audiences,
        &IdTokenVerifyOptions {
            expected_nonce,
            authorized_party,
            max_age_secs: None,
            required_acr_values: None,
        },
        0,
    )
}

pub(crate) fn validate_id_token_claims_with_options(
    header: &jsonwebtoken::Header,
    claims: IdwickClaims,
    audiences: &[String],
    options: &IdTokenVerifyOptions<'_>,
    leeway_secs: u64,
) -> Result<IdwickClaims, IdwickError> {
    // OIDC Back-Channel Logout 1.0 §2.4 & §2.8: reject logout_token (`typ: "logout+jwt"`) and any
    // non-JWT typ header to prevent logout_token / access_token confusion.
    if let Some(typ) = header.typ.as_deref()
        && !typ.eq_ignore_ascii_case("jwt")
    {
        return Err(IdwickError::InvalidTokenUse(format!(
            "ID token has disallowed typ header: {typ}"
        )));
    }

    if claims.token_use.is_some() {
        return Err(IdwickError::InvalidTokenUse(
            "ID token must not include token_use claim".to_owned(),
        ));
    }

    if claims.extra.contains_key("events") {
        return Err(IdwickError::InvalidTokenUse(
            "ID token must not include events claim".to_owned(),
        ));
    }

    // OIDC Core 1.0 §3.1.3.7 rules 4 & 5: azp validation.
    let expected_azp = options
        .authorized_party
        .or_else(|| (audiences.len() == 1).then(|| audiences[0].as_str()));
    let has_multiple_aud = matches!(&claims.aud, Audience::Multiple(list) if list.len() > 1);

    match claims.azp.as_deref() {
        Some(azp) => {
            if azp.trim().is_empty() {
                return Err(IdwickError::InvalidAudience);
            }
            if let Some(expected) = expected_azp {
                if azp != expected {
                    return Err(IdwickError::InvalidAudience);
                }
            } else if !audiences.iter().any(|aud| aud == azp) {
                return Err(IdwickError::InvalidAudience);
            }
        }
        None if has_multiple_aud => {
            return Err(IdwickError::InvalidAudience);
        }
        None => {}
    }

    if let Some(expected) = options.expected_nonce
        && claims.nonce.as_deref() != Some(expected)
    {
        return Err(IdwickError::InvalidNonce);
    }

    if let Some(max_age_secs) = options.max_age_secs {
        let Some(auth_time) = claims.auth_time else {
            return Err(IdwickError::MaxAgeExceeded);
        };
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if now_secs.saturating_sub(auth_time) > max_age_secs.saturating_add(leeway_secs) {
            return Err(IdwickError::MaxAgeExceeded);
        }
    }

    if let Some(required_acrs) = options.required_acr_values
        && !required_acrs.is_empty()
    {
        let matched = claims
            .acr
            .as_deref()
            .is_some_and(|acr| required_acrs.contains(&acr));
        if !matched {
            return Err(IdwickError::InvalidAcr);
        }
    }

    Ok(claims)
}

fn select_decoding_key<'a>(
    key_set: &'a CachedKeySet,
    kid: Option<&str>,
    expected_alg: Algorithm,
) -> Result<Option<&'a DecodingKey>, IdwickError> {
    let Some(cached_key) = key_set.select(kid) else {
        return Ok(None);
    };
    check_cached_key_alg(cached_key, expected_alg)?;
    match &cached_key.decoding_key {
        Ok(key) => Ok(Some(key)),
        Err(err) => Err(IdwickError::JwksFetch(format!(
            "invalid JWK material: {err}"
        ))),
    }
}

fn check_cached_key_alg(
    cached_key: &CachedKey,
    expected_alg: Algorithm,
) -> Result<(), IdwickError> {
    if let Some(jwk_alg) = cached_key.key_algorithm {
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
    Ok(())
}

fn extract_raw_header_alg(token: &str) -> Option<String> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let encoded_header = token.split('.').next()?;
    let bytes = URL_SAFE_NO_PAD.decode(encoded_header).ok()?;
    let json: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    json.get("alg").and_then(|v| v.as_str()).map(str::to_owned)
}
