use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use idwick_crypto::{JwkSet, JwtValidation, verify_jwt_with_jwk};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use url::Url;

/// Signature verification status reported by `idwick token inspect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    Unverified,
    Verified,
    Invalid,
}

/// Token expiration status relative to the inspection timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpirationStatus {
    Valid,
    Expired,
    NoExpiration,
}

/// Structured result of inspecting a JWT (never contains the raw JWT string).
#[derive(Debug, Clone, Serialize)]
pub struct TokenInspectReport {
    pub signature_status: SignatureStatus,
    pub signature_detail: String,
    pub header: Value,
    pub sub: Option<String>,
    pub iss: Option<String>,
    pub aud: Vec<String>,
    pub scope: Option<String>,
    pub iat: Option<i64>,
    pub iat_rfc3339: Option<String>,
    pub exp: Option<i64>,
    pub exp_rfc3339: Option<String>,
    pub expiration_status: ExpirationStatus,
    pub expiration_delta_secs: Option<i64>,
    pub claims: Value,
}

#[derive(Debug, Deserialize)]
struct DiscoveryJwksUri {
    jwks_uri: Option<String>,
}

/// Locally decodes a JWT header and payload without verifying the signature.
/// Never echoes the raw token string in error messages.
pub fn inspect_jwt_local(token: &str, now: OffsetDateTime) -> anyhow::Result<TokenInspectReport> {
    let trimmed = token.trim();
    let mut parts = trimmed.split('.');
    let header_b64 = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("malformed JWT: expected 3 dot-separated segments"))?;
    let payload_b64 = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("malformed JWT: missing payload segment"))?;
    let _sig_b64 = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("malformed JWT: missing signature segment"))?;
    if parts.next().is_some() {
        anyhow::bail!("malformed JWT: expected exactly 3 dot-separated segments");
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| anyhow::anyhow!("malformed JWT: invalid base64url header"))?;
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| anyhow::anyhow!("malformed JWT: invalid base64url payload"))?;

    let header: Value = serde_json::from_slice(&header_bytes)
        .map_err(|_| anyhow::anyhow!("malformed JWT: header is not valid JSON"))?;
    let claims: Value = serde_json::from_slice(&payload_bytes)
        .map_err(|_| anyhow::anyhow!("malformed JWT: payload is not valid JSON"))?;

    let claims_obj = claims
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("malformed JWT: payload must be a JSON object"))?;

    Ok(build_report_from_decoded(
        header,
        claims_obj,
        claims.clone(),
        now,
        SignatureStatus::Unverified,
        "UNVERIFIED (local decode only; pass --issuer <url> to verify against JWKS)".to_owned(),
    ))
}

/// Inspects a JWT and verifies its signature against the issuer's JWKS endpoint.
/// Never echoes the raw token string in error messages.
pub async fn inspect_jwt_with_issuer(
    token: &str,
    issuer: &str,
    now: OffsetDateTime,
) -> anyhow::Result<TokenInspectReport> {
    let mut report = inspect_jwt_local(token, now)?;
    let issuer_trimmed = issuer.trim().trim_end_matches('/');
    let issuer_url = Url::parse(issuer_trimmed)
        .map_err(|_| anyhow::anyhow!("invalid --issuer URL '{issuer_trimmed}'"))?;
    if !matches!(issuer_url.scheme(), "http" | "https") {
        anyhow::bail!("--issuer URL must use http:// or https://");
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|err| anyhow::anyhow!("failed to build HTTP client: {err}"))?;

    let jwks_url = resolve_jwks_uri(&client, issuer_trimmed).await;
    let jwks_resp = client
        .get(&jwks_url)
        .send()
        .await
        .map_err(|err| anyhow::anyhow!("failed to fetch JWKS from '{jwks_url}': {err}"))?;

    if !jwks_resp.status().is_success() {
        anyhow::bail!(
            "JWKS endpoint '{}' returned HTTP {}",
            jwks_url,
            jwks_resp.status()
        );
    }

    let jwks: JwkSet = jwks_resp
        .json()
        .await
        .map_err(|err| anyhow::anyhow!("failed to parse JWKS JSON from '{jwks_url}': {err}"))?;

    let kid = report
        .header
        .get("kid")
        .and_then(Value::as_str)
        .map(str::to_owned);

    let Some(ref kid_str) = kid else {
        report.signature_status = SignatureStatus::Invalid;
        report.signature_detail =
            "INVALID (JWT header missing 'kid' required for JWKS verification)".to_owned();
        return Ok(report);
    };

    let Some(jwk) = jwks.keys.iter().find(|k| k.kid == *kid_str) else {
        report.signature_status = SignatureStatus::Invalid;
        report.signature_detail =
            format!("INVALID (no matching JWK found for kid='{kid_str}' at '{jwks_url}')");
        return Ok(report);
    };

    let mut validation = JwtValidation {
        validate_exp: false,
        validate_aud: false,
        ..Default::default()
    };
    validation.set_issuer(&[issuer_trimmed]);

    match verify_jwt_with_jwk::<Value>(token.trim(), jwk, &validation) {
        Ok(_) => {
            report.signature_status = SignatureStatus::Verified;
            report.signature_detail = format!(
                "VERIFIED (kid='{kid_str}', alg='{}', jwks='{jwks_url}')",
                jwk.alg
            );
        }
        Err(err) => {
            report.signature_status = SignatureStatus::Invalid;
            report.signature_detail = format!("INVALID ({err})");
        }
    }

    Ok(report)
}

async fn resolve_jwks_uri(client: &reqwest::Client, issuer: &str) -> String {
    let discovery_url = format!("{issuer}/.well-known/openid-configuration");
    if let Ok(resp) = client.get(&discovery_url).send().await
        && resp.status().is_success()
        && let Ok(doc) = resp.json::<DiscoveryJwksUri>().await
        && let Some(uri) = doc.jwks_uri.filter(|u| !u.trim().is_empty())
    {
        return uri;
    }
    format!("{issuer}/.well-known/jwks.json")
}

fn build_report_from_decoded(
    header: Value,
    claims_obj: &Map<String, Value>,
    claims: Value,
    now: OffsetDateTime,
    signature_status: SignatureStatus,
    signature_detail: String,
) -> TokenInspectReport {
    let sub = claims_obj
        .get("sub")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let iss = claims_obj
        .get("iss")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let aud = match claims_obj.get("aud") {
        Some(Value::String(single)) => vec![single.clone()],
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
        _ => Vec::new(),
    };
    let scope = claims_obj
        .get("scope")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let iat = claims_obj.get("iat").and_then(Value::as_i64);
    let exp = claims_obj.get("exp").and_then(Value::as_i64);

    let iat_rfc3339 = iat.and_then(format_unix_rfc3339);
    let exp_rfc3339 = exp.and_then(format_unix_rfc3339);

    let now_ts = now.unix_timestamp();
    let (expiration_status, expiration_delta_secs) = match exp {
        None => (ExpirationStatus::NoExpiration, None),
        Some(exp_ts) => {
            let delta = exp_ts.saturating_sub(now_ts);
            if delta > 0 {
                (ExpirationStatus::Valid, Some(delta))
            } else {
                (ExpirationStatus::Expired, Some(delta))
            }
        }
    };

    TokenInspectReport {
        signature_status,
        signature_detail,
        header,
        sub,
        iss,
        aud,
        scope,
        iat,
        iat_rfc3339,
        exp,
        exp_rfc3339,
        expiration_status,
        expiration_delta_secs,
        claims,
    }
}

fn format_unix_rfc3339(ts: i64) -> Option<String> {
    OffsetDateTime::from_unix_timestamp(ts)
        .ok()
        .and_then(|dt| dt.format(&Rfc3339).ok())
}

/// Formats a `TokenInspectReport` cleanly for terminal output without leaking the raw JWT.
#[must_use]
pub fn format_token_inspect_report(report: &TokenInspectReport) -> String {
    let alg = report
        .header
        .get("alg")
        .and_then(Value::as_str)
        .unwrap_or("<none>");
    let typ = report
        .header
        .get("typ")
        .and_then(Value::as_str)
        .unwrap_or("<none>");
    let kid = report
        .header
        .get("kid")
        .and_then(Value::as_str)
        .unwrap_or("<none>");

    let exp_line = match (&report.expiration_status, report.expiration_delta_secs) {
        (ExpirationStatus::NoExpiration, _) => "NO EXPIRATION".to_owned(),
        (ExpirationStatus::Valid, Some(delta)) => format!("VALID (expires in {delta}s)"),
        (ExpirationStatus::Expired, Some(delta)) => {
            format!("EXPIRED ({}s ago)", delta.saturating_abs())
        }
        (ExpirationStatus::Valid, None) => "VALID".to_owned(),
        (ExpirationStatus::Expired, None) => "EXPIRED".to_owned(),
    };

    let format_ts = |ts: Option<i64>, rfc: Option<&String>| -> String {
        match (ts, rfc) {
            (Some(t), Some(r)) => format!("{r} ({t})"),
            (Some(t), None) => t.to_string(),
            _ => "<none>".to_owned(),
        }
    };

    let aud_display = if report.aud.is_empty() {
        "<none>".to_owned()
    } else {
        report.aud.join(", ")
    };

    let lines = vec![
        format!("Signature : {}", report.signature_detail),
        format!("Header    : alg={alg}, typ={typ}, kid={kid}"),
        format!("sub       : {}", report.sub.as_deref().unwrap_or("<none>")),
        format!("iss       : {}", report.iss.as_deref().unwrap_or("<none>")),
        format!("aud       : {aud_display}"),
        format!(
            "scope     : {}",
            report.scope.as_deref().unwrap_or("<none>")
        ),
        format!(
            "iat       : {}",
            format_ts(report.iat, report.iat_rfc3339.as_ref())
        ),
        format!(
            "exp       : {}",
            format_ts(report.exp, report.exp_rfc3339.as_ref())
        ),
        format!("Status    : {exp_line}"),
    ];

    lines.join("\n")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use idwick_core::ids::KeyId;
    use idwick_crypto::{SigningAlgorithm, generate_ed25519_keypair, sign_jwt};
    use serde_json::json;

    use super::*;

    #[test]
    fn inspect_jwt_local_decodes_standard_claims_and_expiration() {
        let kid = KeyId::new("test-kid-1").unwrap();
        let (_jwk, priv_key) = generate_ed25519_keypair(&kid).unwrap();
        let now = OffsetDateTime::from_unix_timestamp(1_750_000_000).unwrap();
        let claims = json!({
            "sub": "user-123",
            "iss": "https://auth.example.com",
            "aud": ["client-a", "client-b"],
            "scope": "openid profile email",
            "iat": 1_750_000_000,
            "exp": 1_750_000_900,
        });
        let jwt = sign_jwt(&kid, SigningAlgorithm::EdDsa, &priv_key, &claims).unwrap();

        let report = inspect_jwt_local(&jwt, now).unwrap();
        assert_eq!(report.signature_status, SignatureStatus::Unverified);
        assert_eq!(report.sub.as_deref(), Some("user-123"));
        assert_eq!(report.iss.as_deref(), Some("https://auth.example.com"));
        assert_eq!(report.aud, vec!["client-a", "client-b"]);
        assert_eq!(report.scope.as_deref(), Some("openid profile email"));
        assert_eq!(report.expiration_status, ExpirationStatus::Valid);
        assert_eq!(report.expiration_delta_secs, Some(900));

        let formatted = format_token_inspect_report(&report);
        assert!(formatted.contains("UNVERIFIED"));
        assert!(formatted.contains("user-123"));
        assert!(!formatted.contains(&jwt));

        // Check expired state
        let later = OffsetDateTime::from_unix_timestamp(1_750_001_000).unwrap();
        let expired_report = inspect_jwt_local(&jwt, later).unwrap();
        assert_eq!(expired_report.expiration_status, ExpirationStatus::Expired);
        assert_eq!(expired_report.expiration_delta_secs, Some(-100));
    }

    #[test]
    fn inspect_jwt_local_rejects_malformed_token_without_echoing_input() {
        let secret_garbage = "not.a.valid-jwt-secret-sentinel-value";
        let err = inspect_jwt_local(secret_garbage, OffsetDateTime::UNIX_EPOCH).unwrap_err();
        assert!(!err.to_string().contains("secret-sentinel-value"));
    }
}
