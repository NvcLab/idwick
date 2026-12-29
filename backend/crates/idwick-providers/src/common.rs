//! Shared OAuth2/OIDC HTTP client, endpoint validation, bounded JSON parsing,
//! singleflight Discovery/JWKS caching, and ID token verification helpers.

use std::sync::Arc;
use std::time::Duration;

use idwick_core::CoreError;
use idwick_core::clock::Clock;
use idwick_core::domain::validate_avatar_url;
use idwick_crypto::{
    JwtValidation, UpstreamJwk, UpstreamJwkSet, constant_time_eq, extract_jwt_kid,
    verify_upstream_jwt,
};
use serde::Deserialize;
use serde::de::{self, DeserializeOwned};
use time::OffsetDateTime;
use tokio::sync::RwLock;
use url::Url;

pub const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
pub const UPSTREAM_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(3600);
pub const MIN_JWKS_REFRESH_COOLDOWN_SECS: i64 = 30;
pub const ID_TOKEN_CLOCK_SKEW_SECS: i64 = 60;
pub const MAX_UPSTREAM_RESPONSE_BYTES: usize = 256 * 1024;

/// Builds a hardened outbound `reqwest::Client` with strict timeouts and redirects disabled.
pub fn build_upstream_http_client(provider_id: &str) -> Result<reqwest::Client, CoreError> {
    reqwest::Client::builder()
        .connect_timeout(UPSTREAM_CONNECT_TIMEOUT)
        .timeout(UPSTREAM_REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("idwick-oauth-client/0.2")
        .build()
        .map_err(|err| {
            CoreError::Internal(format!(
                "failed to initialize {provider_id} HTTP client: {err}"
            ))
        })
}

/// Returns `true` if `url` is a plain `http://` URL targeting a loopback host
/// (`localhost`, `127.0.0.1`, `[::1]` / `::1`).
#[must_use]
pub fn is_loopback_http_url(url: &Url) -> bool {
    url.scheme() == "http"
        && matches!(
            url.host_str(),
            Some("localhost" | "127.0.0.1" | "[::1]" | "::1")
        )
}

fn is_non_global_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.octets()[0] == 0 // "this network" 0.0.0.0/8 (includes 0.0.0.0)
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_non_global_ip(std::net::IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (seg0 & 0xffc0) == 0xfe80 // Link-local fe80::/10
        }
    }
}

/// Ensures upstream URLs use `https://`, permitting `http://` for loopback hosts
/// (`localhost`, `127.0.0.1`, `::1`) ONLY when `allow_loopback_http` is `true`
/// (e.g., when the operator-configured `discovery_url` itself uses loopback `http://`),
/// rejects embedded credentials, and blocks non-global IP literals when `!allow_loopback_http`.
pub fn validate_upstream_endpoint_url(
    raw: &str,
    label: &str,
    allow_loopback_http: bool,
) -> Result<Url, CoreError> {
    let parsed = Url::parse(raw)
        .map_err(|_| CoreError::InvalidInput(format!("upstream {label} must be a valid URL")))?;
    let permitted_loopback = allow_loopback_http && is_loopback_http_url(&parsed);
    if parsed.scheme() != "https" && !permitted_loopback {
        return Err(CoreError::InvalidInput(format!(
            "upstream {label} must use https://"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CoreError::InvalidInput(format!(
            "upstream {label} must not contain embedded credentials"
        )));
    }
    if !allow_loopback_http && let Some(host) = parsed.host() {
        match host {
            url::Host::Ipv4(v4) if is_non_global_ip(std::net::IpAddr::V4(v4)) => {
                return Err(CoreError::InvalidInput(format!(
                    "upstream {label} must not target a non-global IP address"
                )));
            }
            url::Host::Ipv6(v6) if is_non_global_ip(std::net::IpAddr::V6(v6)) => {
                return Err(CoreError::InvalidInput(format!(
                    "upstream {label} must not target a non-global IP address"
                )));
            }
            url::Host::Domain(domain)
                if domain.eq_ignore_ascii_case("localhost")
                    || domain.to_ascii_lowercase().ends_with(".localhost") =>
            {
                return Err(CoreError::InvalidInput(format!(
                    "upstream {label} must not target localhost"
                )));
            }
            _ => {}
        }
    }
    Ok(parsed)
}

/// Reads a bounded JSON response body (capped at `MAX_UPSTREAM_RESPONSE_BYTES`).
pub async fn read_bounded_json<T: DeserializeOwned>(
    mut resp: reqwest::Response,
    provider: &str,
    label: &str,
) -> Result<T, CoreError> {
    if let Some(len) = resp.content_length()
        && usize::try_from(len).unwrap_or(usize::MAX) > MAX_UPSTREAM_RESPONSE_BYTES
    {
        return Err(CoreError::Internal(format!(
            "upstream {label} response exceeded maximum allowed size"
        )));
    }

    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        tracing::warn!(provider = %provider, error = %err, "failed to read upstream {label} body");
        CoreError::Internal(format!("failed to read upstream {label} response"))
    })? {
        if buf.len().saturating_add(chunk.len()) > MAX_UPSTREAM_RESPONSE_BYTES {
            return Err(CoreError::Internal(format!(
                "upstream {label} response exceeded maximum allowed size"
            )));
        }
        buf.extend_from_slice(&chunk);
    }

    serde_json::from_slice(&buf)
        .map_err(|_| CoreError::Internal(format!("upstream {label} response JSON was malformed")))
}

/// Builds an upstream authorization URL by appending query parameters to a validated endpoint.
pub fn build_authorize_url(
    authorization_endpoint: &str,
    params: &[(&str, &str)],
    allow_loopback_http: bool,
) -> Result<String, CoreError> {
    let mut url = validate_upstream_endpoint_url(
        authorization_endpoint,
        "authorization_endpoint",
        allow_loopback_http,
    )?;
    {
        let mut pairs = url.query_pairs_mut();
        for (k, v) in params {
            pairs.append_pair(k, v);
        }
    }
    Ok(url.into())
}

/// Validates and sanitizes an optional upstream avatar URL (`https://` only).
#[must_use]
pub fn sanitize_avatar_url(raw: Option<String>) -> Option<String> {
    raw.and_then(|u| {
        let trimmed = u.trim();
        if trimmed.is_empty() {
            return None;
        }
        validate_avatar_url(trimmed)
            .ok()
            .map(|()| trimmed.to_owned())
    })
}

/// Deserializes a boolean claim that some IdPs (notably Apple) may serialize as `"true"` / `"false"`.
pub fn deserialize_optional_bool_or_string<'de, D>(
    deserializer: D,
) -> Result<Option<bool>, D::Error>
where
    D: de::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum BoolOrString {
        Bool(bool),
        String(String),
    }

    let opt: Option<BoolOrString> = Option::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(BoolOrString::Bool(b)) => Ok(Some(b)),
        Some(BoolOrString::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" => Ok(Some(true)),
            "false" | "0" => Ok(Some(false)),
            _ => Err(de::Error::custom(
                "expected boolean or 'true'/'false' string",
            )),
        },
    }
}

/// Standard OpenID Connect Discovery document fields used by upstream IdP adapters.
#[derive(Debug, Clone, Deserialize)]
pub struct UpstreamDiscoveryDocument {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
}

#[derive(Debug, Clone)]
struct CachedDiscovery {
    document: UpstreamDiscoveryDocument,
    expires_at: OffsetDateTime,
}

#[derive(Debug, Clone)]
struct CachedJwks {
    jwks: UpstreamJwkSet,
    fetched_at: OffsetDateTime,
    expires_at: OffsetDateTime,
}

/// Single-string or multi-string OIDC `aud` claim.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum AudienceClaim {
    Single(String),
    Multiple(Vec<String>),
}

impl AudienceClaim {
    #[must_use]
    pub fn contains(&self, client_id: &str) -> bool {
        match self {
            Self::Single(aud) => aud == client_id,
            Self::Multiple(list) => list.iter().any(|aud| aud == client_id),
        }
    }

    #[must_use]
    pub fn is_multiple(&self) -> bool {
        match self {
            Self::Single(_) => false,
            Self::Multiple(list) => list.len() > 1,
        }
    }
}

/// Normalized OIDC ID token claims covering standard OIDC, Google (`hd`), Apple (`is_private_email`),
/// and Telegram (`preferred_username`, `phone_number`).
#[derive(Debug, Deserialize)]
pub struct StandardOidcIdTokenClaims {
    pub sub: String,
    pub aud: AudienceClaim,
    #[serde(default)]
    pub azp: Option<String>,
    pub exp: i64,
    #[serde(default)]
    pub nbf: Option<i64>,
    #[serde(default)]
    pub nonce: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_bool_or_string")]
    pub email_verified: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_optional_bool_or_string")]
    pub is_private_email: Option<bool>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub preferred_username: Option<String>,
    #[serde(default)]
    pub picture: Option<String>,
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default)]
    pub phone_number: Option<String>,
    #[serde(default)]
    pub hd: Option<String>,
}

/// Shared singleflight cache for upstream OIDC Discovery and JWKS documents,
/// plus strict ID token signature & claim verification.
pub struct OidcDiscoveryJwksClient {
    provider_id: String,
    discovery_url: String,
    discovery_cache_ttl: Duration,
    jwks_cache_ttl: Duration,
    http: reqwest::Client,
    clock: Arc<dyn Clock>,
    allow_loopback_http: bool,
    discovery_cache: RwLock<Option<CachedDiscovery>>,
    jwks_cache: RwLock<Option<CachedJwks>>,
    discovery_reload_lock: tokio::sync::Mutex<()>,
    jwks_reload_lock: tokio::sync::Mutex<()>,
}

impl OidcDiscoveryJwksClient {
    pub fn new(
        provider_id: impl Into<String>,
        discovery_url: impl Into<String>,
        discovery_cache_ttl: Duration,
        jwks_cache_ttl: Duration,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CoreError> {
        let provider_id = provider_id.into();
        let discovery_url = discovery_url.into();
        let parsed_discovery =
            validate_upstream_endpoint_url(&discovery_url, "discovery_url", true)?;
        let allow_loopback_http = is_loopback_http_url(&parsed_discovery);
        let http = build_upstream_http_client(&provider_id)?;

        Ok(Self {
            provider_id,
            discovery_url,
            discovery_cache_ttl,
            jwks_cache_ttl,
            http,
            clock,
            allow_loopback_http,
            discovery_cache: RwLock::new(None),
            jwks_cache: RwLock::new(None),
            discovery_reload_lock: tokio::sync::Mutex::new(()),
            jwks_reload_lock: tokio::sync::Mutex::new(()),
        })
    }

    #[must_use]
    pub const fn allow_loopback_http(&self) -> bool {
        self.allow_loopback_http
    }

    #[must_use]
    pub fn http(&self) -> &reqwest::Client {
        &self.http
    }

    #[must_use]
    pub fn clock(&self) -> &dyn Clock {
        self.clock.as_ref()
    }

    /// Fetches or returns the cached OIDC Discovery document (singleflight-protected).
    pub async fn get_discovery(&self) -> Result<UpstreamDiscoveryDocument, CoreError> {
        let now = self.clock.now();
        {
            let guard = self.discovery_cache.read().await;
            if let Some(cached) = guard.as_ref()
                && cached.expires_at > now
            {
                return Ok(cached.document.clone());
            }
        }

        let _reload_guard = self.discovery_reload_lock.lock().await;
        let now = self.clock.now();
        {
            let guard = self.discovery_cache.read().await;
            if let Some(cached) = guard.as_ref()
                && cached.expires_at > now
            {
                return Ok(cached.document.clone());
            }
        }

        let resp = self
            .http
            .get(&self.discovery_url)
            .send()
            .await
            .map_err(|err| {
                tracing::warn!(
                    provider = %self.provider_id,
                    error = %err,
                    "failed to fetch upstream discovery"
                );
                CoreError::Internal("upstream OIDC discovery request failed".into())
            })?;

        if !resp.status().is_success() {
            tracing::warn!(
                provider = %self.provider_id,
                status = %resp.status(),
                "upstream discovery returned non-2xx status"
            );
            return Err(CoreError::Internal(
                "upstream OIDC discovery returned an error status".into(),
            ));
        }

        let document: UpstreamDiscoveryDocument =
            read_bounded_json(resp, &self.provider_id, "discovery").await?;
        validate_upstream_endpoint_url(&document.issuer, "issuer", self.allow_loopback_http)?;
        if let Some(expected_issuer) = self
            .discovery_url
            .strip_suffix("/.well-known/openid-configuration")
            && document.issuer.trim_end_matches('/') != expected_issuer.trim_end_matches('/')
        {
            return Err(CoreError::InvalidInput(
                "upstream discovery issuer does not match discovery_url".into(),
            ));
        }
        validate_upstream_endpoint_url(
            &document.authorization_endpoint,
            "authorization_endpoint",
            self.allow_loopback_http,
        )?;
        validate_upstream_endpoint_url(
            &document.token_endpoint,
            "token_endpoint",
            self.allow_loopback_http,
        )?;
        validate_upstream_endpoint_url(&document.jwks_uri, "jwks_uri", self.allow_loopback_http)?;
        if let Some(userinfo) = document.userinfo_endpoint.as_deref() {
            validate_upstream_endpoint_url(
                userinfo,
                "userinfo_endpoint",
                self.allow_loopback_http,
            )?;
        }

        let ttl =
            time::Duration::try_from(self.discovery_cache_ttl).unwrap_or(time::Duration::hours(1));
        let mut guard = self.discovery_cache.write().await;
        *guard = Some(CachedDiscovery {
            document: document.clone(),
            expires_at: now + ttl,
        });
        Ok(document)
    }

    async fn fetch_and_cache_jwks(&self, jwks_uri: &str) -> Result<UpstreamJwkSet, CoreError> {
        let now = self.clock.now();
        let resp = self.http.get(jwks_uri).send().await.map_err(|err| {
            tracing::warn!(
                provider = %self.provider_id,
                error = %err,
                "failed to fetch upstream JWKS"
            );
            CoreError::Internal("upstream JWKS request failed".into())
        })?;

        if !resp.status().is_success() {
            tracing::warn!(
                provider = %self.provider_id,
                status = %resp.status(),
                "upstream JWKS returned non-2xx status"
            );
            return Err(CoreError::Internal(
                "upstream JWKS returned an error status".into(),
            ));
        }

        let jwks: UpstreamJwkSet = read_bounded_json(resp, &self.provider_id, "jwks").await?;

        let ttl = time::Duration::try_from(self.jwks_cache_ttl).unwrap_or(time::Duration::hours(1));
        let mut guard = self.jwks_cache.write().await;
        *guard = Some(CachedJwks {
            jwks: jwks.clone(),
            fetched_at: now,
            expires_at: now + ttl,
        });
        Ok(jwks)
    }

    /// Resolves an upstream JWK by `kid`, refreshing on cache miss subject to cooldown.
    pub async fn resolve_jwk(&self, jwks_uri: &str, kid: &str) -> Result<UpstreamJwk, CoreError> {
        let now = self.clock.now();
        let (cached_match, can_force_refresh) = {
            let guard = self.jwks_cache.read().await;
            match guard.as_ref() {
                Some(cached) if cached.expires_at > now => {
                    let found = cached
                        .jwks
                        .keys
                        .iter()
                        .find(|k| {
                            k.kid.as_deref() == Some(kid)
                                && k.key_use.as_deref().is_none_or(|u| u == "sig")
                        })
                        .cloned();
                    let cooldown_passed =
                        (now - cached.fetched_at).whole_seconds() >= MIN_JWKS_REFRESH_COOLDOWN_SECS;
                    (found, cooldown_passed)
                }
                _ => (None, true),
            }
        };

        if let Some(jwk) = cached_match {
            return Ok(jwk);
        }

        if !can_force_refresh {
            return Err(CoreError::Unauthorized(
                "upstream ID token signing key not found".into(),
            ));
        }

        let _reload_guard = self.jwks_reload_lock.lock().await;
        let now = self.clock.now();
        {
            let guard = self.jwks_cache.read().await;
            if let Some(cached) = guard.as_ref()
                && cached.expires_at > now
            {
                if let Some(found) = cached
                    .jwks
                    .keys
                    .iter()
                    .find(|k| {
                        k.kid.as_deref() == Some(kid)
                            && k.key_use.as_deref().is_none_or(|u| u == "sig")
                    })
                    .cloned()
                {
                    return Ok(found);
                }
                if (now - cached.fetched_at).whole_seconds() < MIN_JWKS_REFRESH_COOLDOWN_SECS {
                    return Err(CoreError::Unauthorized(
                        "upstream ID token signing key not found".into(),
                    ));
                }
            }
        }

        let refreshed = self.fetch_and_cache_jwks(jwks_uri).await?;
        refreshed
            .keys
            .into_iter()
            .find(|k| {
                k.kid.as_deref() == Some(kid) && k.key_use.as_deref().is_none_or(|u| u == "sig")
            })
            .ok_or_else(|| {
                CoreError::Unauthorized("upstream ID token signing key not found".into())
            })
    }

    /// Verifies an upstream OIDC ID token's signature, `iss`, `aud`/`azp`, `exp`/`nbf`,
    /// constant-time `nonce`, and non-empty `sub`.
    pub async fn verify_id_token(
        &self,
        id_token: &str,
        discovery: &UpstreamDiscoveryDocument,
        client_id: &str,
        expected_nonce: &str,
        extra_allowed_issuers: &[&str],
    ) -> Result<StandardOidcIdTokenClaims, CoreError> {
        let kid = extract_jwt_kid(id_token)?;
        let jwk = self.resolve_jwk(&discovery.jwks_uri, kid.as_str()).await?;

        let mut allowed_issuers = Vec::with_capacity(1 + extra_allowed_issuers.len());
        allowed_issuers.push(discovery.issuer.as_str());
        allowed_issuers.extend_from_slice(extra_allowed_issuers);

        let mut validation = JwtValidation {
            validate_exp: false,
            validate_nbf: false,
            validate_aud: false,
            ..Default::default()
        };
        validation.set_issuer(&allowed_issuers);

        let token_data =
            verify_upstream_jwt::<StandardOidcIdTokenClaims>(id_token, &jwk, &validation)?;
        let claims = token_data.claims;

        let now_ts = self.clock.now().unix_timestamp();
        if now_ts > claims.exp.saturating_add(ID_TOKEN_CLOCK_SKEW_SECS) {
            return Err(CoreError::Unauthorized(
                "upstream ID token has expired".into(),
            ));
        }
        if let Some(nbf) = claims.nbf
            && now_ts.saturating_add(ID_TOKEN_CLOCK_SKEW_SECS) < nbf
        {
            return Err(CoreError::Unauthorized(
                "upstream ID token is not yet valid".into(),
            ));
        }

        if !claims.aud.contains(client_id) {
            return Err(CoreError::Unauthorized(
                "upstream ID token audience mismatch".into(),
            ));
        }
        if claims.aud.is_multiple() && claims.azp.is_none() {
            return Err(CoreError::Unauthorized(
                "upstream multi-audience ID token missing required 'azp' claim".into(),
            ));
        }
        if let Some(azp) = claims.azp.as_deref()
            && azp != client_id
        {
            return Err(CoreError::Unauthorized(
                "upstream ID token authorized party (azp) mismatch".into(),
            ));
        }

        let actual_nonce = claims
            .nonce
            .as_deref()
            .ok_or_else(|| CoreError::Unauthorized("upstream ID token missing nonce".into()))?;
        if !constant_time_eq(actual_nonce.as_bytes(), expected_nonce.as_bytes()) {
            return Err(CoreError::Unauthorized(
                "upstream ID token nonce mismatch".into(),
            ));
        }

        if claims.sub.trim().is_empty() {
            return Err(CoreError::Unauthorized(
                "upstream ID token missing subject".into(),
            ));
        }

        Ok(claims)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn read_bounded_json_decompresses_gzip_upstream_jwks()
    -> Result<(), Box<dyn std::error::Error>> {
        // Pre-compressed RFC 1952 gzip bytes for `{"keys":[{"kty":"RSA","kid":"oidc-1"}]}`.
        const GZIP_JWKS: &[u8] = &[
            0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff, 0xab, 0x56, 0xca, 0x4e,
            0xad, 0x2c, 0x56, 0xb2, 0x8a, 0xae, 0x56, 0xca, 0x2e, 0xa9, 0x54, 0xb2, 0x52, 0x0a,
            0x0a, 0x76, 0x54, 0xd2, 0x51, 0xca, 0xce, 0x4c, 0x01, 0xb2, 0xf3, 0x33, 0x53, 0x92,
            0x75, 0x0d, 0x95, 0x6a, 0x63, 0x6b, 0x01, 0xf0, 0xab, 0x93, 0x07, 0x27, 0x00, 0x00,
            0x00,
        ];

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await?;
            let mut req_buf = [0u8; 1024];
            let _ = socket.read(&mut req_buf).await?;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                GZIP_JWKS.len()
            );
            socket.write_all(header.as_bytes()).await?;
            socket.write_all(GZIP_JWKS).await?;
            let _ = socket.shutdown().await;
            Ok::<(), std::io::Error>(())
        });

        let client = build_upstream_http_client("telegram")?;
        let resp = client
            .get(format!("http://{addr}/.well-known/jwks.json"))
            .send()
            .await?;
        let jwks: UpstreamJwkSet = read_bounded_json(resp, "telegram", "jwks").await?;
        server.await??;

        assert_eq!(jwks.keys.len(), 1);
        assert_eq!(jwks.keys[0].kty, "RSA");
        assert_eq!(jwks.keys[0].kid.as_deref(), Some("oidc-1"));
        Ok(())
    }

    #[test]
    fn validate_upstream_endpoint_url_restricts_loopback_http_to_discovery_opt_in() {
        // HTTPS is always allowed regardless of allow_loopback_http.
        assert!(
            validate_upstream_endpoint_url("https://idp.example.com/jwks", "jwks_uri", false)
                .is_ok()
        );
        assert!(
            validate_upstream_endpoint_url("https://idp.example.com/jwks", "jwks_uri", true)
                .is_ok()
        );

        // Plain HTTP to loopback is REJECTED when discovery_url was HTTPS (allow_loopback_http = false).
        for loopback in [
            "http://127.0.0.1:8080/jwks",
            "http://localhost:8080/token",
            "http://[::1]:8080/userinfo",
        ] {
            assert!(
                validate_upstream_endpoint_url(loopback, "jwks_uri", false).is_err(),
                "expected '{loopback}' to be rejected when allow_loopback_http=false"
            );
            assert!(
                validate_upstream_endpoint_url(loopback, "jwks_uri", true).is_ok(),
                "expected '{loopback}' to be allowed when allow_loopback_http=true"
            );
        }

        // Plain HTTP to non-loopback and embedded credentials are ALWAYS rejected.
        assert!(
            validate_upstream_endpoint_url("http://169.254.169.254/latest", "jwks_uri", true)
                .is_err()
        );
        assert!(
            validate_upstream_endpoint_url("http://idp.example.com/jwks", "jwks_uri", true)
                .is_err()
        );
        assert!(
            validate_upstream_endpoint_url(
                "https://user:pass@idp.example.com/jwks",
                "jwks_uri",
                true
            )
            .is_err()
        );

        // Non-global IP literals and localhost over HTTPS are rejected when allow_loopback_http=false.
        for ssrf_target in [
            "https://127.0.0.1/jwks",
            "https://[::1]/token",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/userinfo",
            "https://192.168.1.1/token",
            "https://localhost/jwks",
        ] {
            assert!(
                validate_upstream_endpoint_url(ssrf_target, "jwks_uri", false).is_err(),
                "expected SSRF target '{ssrf_target}' to be rejected"
            );
        }
    }
}
