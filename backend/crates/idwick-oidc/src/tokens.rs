use std::collections::BTreeMap;

use idwick_core::clock::Clock;
use idwick_core::domain::{RESERVED_JWT_CLAIMS, SigningAlgorithm, User};
use idwick_core::ids::{ClientId, UserId};
use idwick_crypto::{JwtValidation, KeyManager, compute_at_hash};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::{Duration, OffsetDateTime};
use uuid::{NoContext, Timestamp, Uuid};

use crate::error::OidcError;

/// RFC 8693 §4.1 actor claim identifying the acting admin during an impersonation session.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActorClaim {
    pub sub: String,
}

impl ActorClaim {
    #[must_use]
    pub fn from_user_id(user_id: UserId) -> Self {
        Self {
            sub: user_id.to_string(),
        }
    }
}

/// Strips all standard/reserved JWT and OIDC claim names from enriched custom claims (defense in depth).
#[must_use]
pub fn filter_safe_extra_claims(claims: BTreeMap<String, Value>) -> BTreeMap<String, Value> {
    claims
        .into_iter()
        .filter(|(k, _)| !RESERVED_JWT_CLAIMS.contains(&k.as_str()))
        .collect()
}

/// Claims embedded in an idwick JWT `access_token`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: i64,
    pub iat: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
    pub jti: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    pub scope: String,
    pub token_use: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub act: Option<ActorClaim>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Claims embedded in an OIDC `id_token`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: i64,
    pub iat: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amr: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zoneinfo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub act: Option<ActorClaim>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Builds `AccessTokenClaims` while filtering out any reserved claim keys returned by `ClaimsEnricher`.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn build_access_token_claims(
    issuer: &str,
    user_id: UserId,
    client_id: &ClientId,
    resource: Option<&str>,
    scopes: &[String],
    now: OffsetDateTime,
    ttl: Duration,
    sid: Option<String>,
    acr: Option<String>,
    act: Option<ActorClaim>,
    enriched_claims: BTreeMap<String, Value>,
) -> AccessTokenClaims {
    let iat = now.unix_timestamp();
    let exp = iat.saturating_add(ttl.whole_seconds());
    let extra = filter_safe_extra_claims(enriched_claims);

    let secs = u64::try_from(now.unix_timestamp()).unwrap_or(0);
    let jti = Uuid::new_v7(Timestamp::from_unix(NoContext, secs, now.nanosecond())).to_string();

    AccessTokenClaims {
        iss: issuer.to_owned(),
        sub: user_id.to_string(),
        aud: resource.unwrap_or_else(|| client_id.as_str()).to_owned(),
        exp,
        iat,
        nbf: Some(iat),
        jti,
        client_id: Some(client_id.as_str().to_owned()),
        sid,
        acr,
        scope: scopes.join(" "),
        token_use: "access".to_owned(),
        act,
        extra,
    }
}

/// Builds `AccessTokenClaims` for a `client_credentials` (M2M) grant where `sub == client_id`.
#[must_use]
pub fn build_client_credentials_access_token_claims(
    issuer: &str,
    client_id: &ClientId,
    resource: Option<&str>,
    scopes: &[String],
    now: OffsetDateTime,
    ttl: Duration,
) -> AccessTokenClaims {
    let iat = now.unix_timestamp();
    let exp = iat.saturating_add(ttl.whole_seconds());
    let secs = u64::try_from(now.unix_timestamp()).unwrap_or(0);
    let jti = Uuid::new_v7(Timestamp::from_unix(NoContext, secs, now.nanosecond())).to_string();

    AccessTokenClaims {
        iss: issuer.to_owned(),
        sub: client_id.as_str().to_owned(),
        aud: resource.unwrap_or_else(|| client_id.as_str()).to_owned(),
        exp,
        iat,
        nbf: Some(iat),
        jti,
        client_id: Some(client_id.as_str().to_owned()),
        sid: None,
        acr: None,
        scope: scopes.join(" "),
        token_use: "access".to_owned(),
        act: None,
        extra: BTreeMap::new(),
    }
}

/// Builds `IdTokenClaims` scoped to the granted OIDC scopes (`openid`, `profile`, `email`, `roles`).
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn build_id_token_claims(
    issuer: &str,
    user: &User,
    client_id: &ClientId,
    scopes: &[String],
    now: OffsetDateTime,
    ttl: Duration,
    auth_time: Option<OffsetDateTime>,
    acr: Option<String>,
    amr: Option<Vec<String>>,
    sid: Option<String>,
    nonce: Option<String>,
    access_token: &str,
    signing_algorithm: SigningAlgorithm,
    act: Option<ActorClaim>,
    enriched_claims: BTreeMap<String, Value>,
) -> IdTokenClaims {
    let has_profile = scopes.iter().any(|s| s == "profile");
    let has_email = scopes.iter().any(|s| s == "email");
    let amr = amr.filter(|methods| !methods.is_empty());

    let mut extra = filter_safe_extra_claims(enriched_claims);
    let enriched_role = extra
        .remove("role")
        .and_then(|v| v.as_str().map(str::to_owned));
    let role = if has_profile {
        Some(user.role.as_str().to_owned())
    } else {
        enriched_role
    };

    // Strip standard profile/email keys from `extra` to prevent duplicate JSON fields via flatten.
    for standard_key in [
        "preferred_username",
        "name",
        "picture",
        "locale",
        "zoneinfo",
        "email",
        "email_verified",
    ] {
        extra.remove(standard_key);
    }

    IdTokenClaims {
        iss: issuer.to_owned(),
        sub: user.id.to_string(),
        aud: client_id.as_str().to_owned(),
        exp: now.unix_timestamp().saturating_add(ttl.whole_seconds()),
        iat: now.unix_timestamp(),
        auth_time: auth_time.map(OffsetDateTime::unix_timestamp),
        acr,
        amr,
        sid,
        nonce,
        at_hash: Some(compute_at_hash(access_token, signing_algorithm)),
        preferred_username: if has_profile {
            user.username.clone()
        } else {
            None
        },
        name: if has_profile {
            user.display_name.clone()
        } else {
            None
        },
        picture: if has_profile {
            user.avatar_url.clone()
        } else {
            None
        },
        locale: if has_profile {
            user.locale.clone()
        } else {
            None
        },
        zoneinfo: if has_profile {
            user.zoneinfo.clone()
        } else {
            None
        },
        role,
        email: if has_email { user.email.clone() } else { None },
        email_verified: if has_email {
            Some(user.email_verified_at.is_some())
        } else {
            None
        },
        act,
        extra,
    }
}

/// Verifies an `access_token` JWT deterministically using the injected `Clock` (never system wall-clock).
pub async fn verify_access_token(
    key_manager: &KeyManager,
    clock: &dyn Clock,
    token: &str,
    expected_issuer: &str,
) -> Result<AccessTokenClaims, OidcError> {
    let mut validation = JwtValidation {
        validate_exp: false,
        validate_nbf: false,
        validate_aud: false,
        ..Default::default()
    };
    validation.set_issuer(&[expected_issuer]);

    let decoded = key_manager
        .verify_jwt::<AccessTokenClaims>(token, &validation)
        .await
        .map_err(|_| {
            OidcError::InvalidToken("access token signature or issuer is invalid".into())
        })?;

    let claims = decoded.claims;
    if claims.token_use != "access" {
        return Err(OidcError::InvalidToken(
            "token is not an access token".into(),
        ));
    }
    let now_ts = clock.now().unix_timestamp();
    if let Some(nbf) = claims.nbf
        && nbf > now_ts
    {
        return Err(OidcError::InvalidToken(
            "access token is not yet valid".into(),
        ));
    }
    if claims.exp <= now_ts {
        return Err(OidcError::InvalidToken("access token has expired".into()));
    }
    Ok(claims)
}

#[derive(Deserialize)]
struct IdTokenHintPayload {
    #[serde(flatten)]
    claims: IdTokenClaims,
    #[serde(default)]
    token_use: Option<String>,
    #[serde(default)]
    events: Option<serde_json::Value>,
}

/// Verifies an `id_token_hint` JWT signature and issuer (allowing expired tokens per OIDC RP-Initiated Logout §2)
/// while rejecting access tokens (`token_use` present) and back-channel logout tokens (`typ: logout+jwt` or `events`)
/// to prevent JWT type confusion.
pub async fn verify_id_token_hint(
    key_manager: &KeyManager,
    token: &str,
    expected_issuer: &str,
) -> Result<IdTokenClaims, OidcError> {
    let mut validation = JwtValidation {
        validate_exp: false,
        validate_nbf: false,
        validate_aud: false,
        ..Default::default()
    };
    validation.set_issuer(&[expected_issuer]);

    let decoded = key_manager
        .verify_jwt::<IdTokenHintPayload>(token, &validation)
        .await
        .map_err(|_| OidcError::InvalidRequest("id_token_hint is invalid".into()))?;

    if decoded.header.typ.as_deref() == Some("logout+jwt") || decoded.claims.events.is_some() {
        return Err(OidcError::InvalidRequest(
            "id_token_hint must be an ID token, not a logout token".into(),
        ));
    }

    if decoded.claims.token_use.is_some() {
        return Err(OidcError::InvalidRequest(
            "id_token_hint must be an ID token, not an access token".into(),
        ));
    }

    Ok(decoded.claims.claims)
}

/// OIDC Back-Channel Logout 1.0 event identifier URI.
pub const BACKCHANNEL_LOGOUT_EVENT_KEY: &str = "http://schemas.openid.net/event/backchannel-logout";
/// Default short TTL for signed OIDC Back-Channel Logout tokens (2 minutes).
pub const LOGOUT_TOKEN_TTL_SECS: i64 = 120;

/// Claims embedded in an OIDC Back-Channel Logout 1.0 `logout_token` JWT.
///
/// Strictly conforms to OpenID Connect Back-Channel Logout 1.0 §2.4:
/// - Contains `iss`, `sub`, `aud`, `iat`, `exp`, `jti`, optional `sid`, and
///   `events: {"http://schemas.openid.net/event/backchannel-logout": {}}`.
/// - Strictly omits `nonce` (the field does not exist on this struct).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LogoutTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    pub events: BTreeMap<String, Value>,
}

/// Builds an OIDC Back-Channel Logout 1.0 `LogoutTokenClaims` payload (strictly without `nonce`).
#[must_use]
pub fn build_logout_token_claims(
    issuer: &str,
    user_id: UserId,
    client_id: &ClientId,
    sid: Option<String>,
    now: OffsetDateTime,
) -> LogoutTokenClaims {
    let iat = now.unix_timestamp();
    let exp = iat.saturating_add(LOGOUT_TOKEN_TTL_SECS);
    let secs = u64::try_from(now.unix_timestamp()).unwrap_or(0);
    let jti = Uuid::new_v7(Timestamp::from_unix(NoContext, secs, now.nanosecond())).to_string();

    let mut events = BTreeMap::new();
    events.insert(
        BACKCHANNEL_LOGOUT_EVENT_KEY.to_owned(),
        Value::Object(serde_json::Map::new()),
    );

    LogoutTokenClaims {
        iss: issuer.to_owned(),
        sub: user_id.to_string(),
        aud: client_id.as_str().to_owned(),
        iat,
        exp,
        jti,
        sid,
        events,
    }
}

/// Signs an OIDC Back-Channel Logout 1.0 `logout_token` with `typ: "logout+jwt"`.
pub async fn sign_logout_token(
    key_manager: &KeyManager,
    algorithm: SigningAlgorithm,
    claims: &LogoutTokenClaims,
) -> Result<String, OidcError> {
    key_manager
        .sign_jwt_for_with_typ(algorithm, claims, Some("logout+jwt"))
        .await
        .map_err(OidcError::from)
}
