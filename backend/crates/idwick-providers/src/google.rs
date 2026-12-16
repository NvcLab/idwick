use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::clock::Clock;
use idwick_core::domain::validate_avatar_url;
use idwick_core::ports::{
    ExternalIdentity, IdentityProvider, ProviderAuthCompleteRequest, ProviderAuthStart,
    ProviderAuthStartRequest, ProviderKind,
};
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::{
    JwtValidation, UpstreamJwk, UpstreamJwkSet, constant_time_eq, extract_jwt_kid,
    verify_upstream_jwt,
};
use serde::Deserialize;
use serde_json::json;
use time::OffsetDateTime;
use tokio::sync::RwLock;
use url::Url;

/// Canonical Google OpenID Connect Discovery endpoint.
pub const GOOGLE_DEFAULT_DISCOVERY_URL: &str =
    "https://accounts.google.com/.well-known/openid-configuration";

const GOOGLE_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const GOOGLE_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(3600);
const MIN_JWKS_REFRESH_COOLDOWN_SECS: i64 = 30;
const ID_TOKEN_CLOCK_SKEW_SECS: i64 = 60;
const MAX_UPSTREAM_RESPONSE_BYTES: usize = 256 * 1024;

/// Ensures upstream OIDC URLs use `https://`, permitting `http://` only for loopback hosts
/// (`localhost`, `127.0.0.1`, `::1`) during local development and automated tests.
fn validate_upstream_endpoint_url(raw: &str, label: &str) -> Result<Url, CoreError> {
    let parsed = Url::parse(raw)
        .map_err(|_| CoreError::InvalidInput(format!("upstream {label} must be a valid URL")))?;
    let is_loopback_http = parsed.scheme() == "http"
        && matches!(
            parsed.host_str(),
            Some("localhost" | "127.0.0.1" | "[::1]" | "::1")
        );
    if parsed.scheme() != "https" && !is_loopback_http {
        return Err(CoreError::InvalidInput(format!(
            "upstream {label} must use https:// (http:// is only permitted for loopback)"
        )));
    }
    Ok(parsed)
}

async fn read_bounded_json<T: serde::de::DeserializeOwned>(
    mut resp: reqwest::Response,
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
        tracing::warn!(provider = "google", error = %err, "failed to read upstream {label} body");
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

/// Configuration for `GoogleOidcProvider`.
#[derive(Clone)]
pub struct GoogleOidcConfig {
    pub client_id: String,
    pub client_secret: SecretString,
    pub discovery_url: String,
    pub scopes: Vec<String>,
    pub hosted_domain: Option<String>,
    pub discovery_cache_ttl: Duration,
    pub jwks_cache_ttl: Duration,
}

impl GoogleOidcConfig {
    #[must_use]
    pub fn new(client_id: impl Into<String>, client_secret: SecretString) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret,
            discovery_url: GOOGLE_DEFAULT_DISCOVERY_URL.to_owned(),
            scopes: vec![
                "openid".to_owned(),
                "email".to_owned(),
                "profile".to_owned(),
            ],
            hosted_domain: None,
            discovery_cache_ttl: DEFAULT_CACHE_TTL,
            jwks_cache_ttl: DEFAULT_CACHE_TTL,
        }
    }
}

impl fmt::Debug for GoogleOidcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoogleOidcConfig")
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("discovery_url", &self.discovery_url)
            .field("scopes", &self.scopes)
            .field("hosted_domain", &self.hosted_domain)
            .field("discovery_cache_ttl", &self.discovery_cache_ttl)
            .field("jwks_cache_ttl", &self.jwks_cache_ttl)
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize)]
struct UpstreamDiscoveryDocument {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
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

#[derive(Deserialize)]
struct UpstreamTokenResponse {
    id_token: Option<SecretString>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum AudienceClaim {
    Single(String),
    Multiple(Vec<String>),
}

impl AudienceClaim {
    fn contains(&self, client_id: &str) -> bool {
        match self {
            Self::Single(aud) => aud == client_id,
            Self::Multiple(list) => list.iter().any(|aud| aud == client_id),
        }
    }

    fn is_multiple(&self) -> bool {
        match self {
            Self::Single(_) => false,
            Self::Multiple(list) => list.len() > 1,
        }
    }
}

#[derive(Debug, Deserialize)]
struct GoogleIdTokenClaims {
    sub: String,
    aud: AudienceClaim,
    #[serde(default)]
    azp: Option<String>,
    exp: i64,
    #[serde(default)]
    nbf: Option<i64>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    email_verified: Option<bool>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    picture: Option<String>,
    #[serde(default)]
    locale: Option<String>,
    #[serde(default)]
    hd: Option<String>,
}

/// Google OAuth2 / OIDC `IdentityProvider` adapter with cached Discovery/JWKS,
/// strict `reqwest` timeouts, PKCE `S256`, `state`/`nonce`, and RS256 ID token verification.
pub struct GoogleOidcProvider {
    config: GoogleOidcConfig,
    http: reqwest::Client,
    clock: Arc<dyn Clock>,
    discovery_cache: RwLock<Option<CachedDiscovery>>,
    jwks_cache: RwLock<Option<CachedJwks>>,
    discovery_reload_lock: tokio::sync::Mutex<()>,
    jwks_reload_lock: tokio::sync::Mutex<()>,
}

impl fmt::Debug for GoogleOidcProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoogleOidcProvider")
            .field("config", &self.config)
            .finish()
    }
}

impl GoogleOidcProvider {
    /// Creates a new `GoogleOidcProvider` with strict outbound HTTP timeouts and no redirects.
    pub fn new(mut config: GoogleOidcConfig, clock: Arc<dyn Clock>) -> Result<Self, CoreError> {
        if config.client_id.trim().is_empty() {
            return Err(CoreError::InvalidInput(
                "google provider client_id must not be empty".into(),
            ));
        }
        if config.client_secret.expose_secret().trim().is_empty() {
            return Err(CoreError::InvalidInput(
                "google provider client_secret must not be empty".into(),
            ));
        }
        validate_upstream_endpoint_url(&config.discovery_url, "discovery_url")?;
        if !config.scopes.iter().any(|s| s == "openid") {
            config.scopes.insert(0, "openid".to_owned());
        }
        config.hosted_domain = config
            .hosted_domain
            .map(|hd| hd.trim().to_ascii_lowercase())
            .filter(|hd| !hd.is_empty());

        let http = reqwest::Client::builder()
            .connect_timeout(GOOGLE_CONNECT_TIMEOUT)
            .timeout(GOOGLE_REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("idwick-oidc-client/0.2")
            .build()
            .map_err(|err| {
                CoreError::Internal(format!("failed to initialize google HTTP client: {err}"))
            })?;

        Ok(Self {
            config,
            http,
            clock,
            discovery_cache: RwLock::new(None),
            jwks_cache: RwLock::new(None),
            discovery_reload_lock: tokio::sync::Mutex::new(()),
            jwks_reload_lock: tokio::sync::Mutex::new(()),
        })
    }

    async fn get_discovery(&self) -> Result<UpstreamDiscoveryDocument, CoreError> {
        let now = self.clock.now();
        {
            let guard = self.discovery_cache.read().await;
            if let Some(cached) = guard.as_ref()
                && cached.expires_at > now
            {
                return Ok(cached.document.clone());
            }
        }

        // Singleflight reload to prevent cache stampede on cold start or TTL expiry.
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
            .get(&self.config.discovery_url)
            .send()
            .await
            .map_err(|err| {
                tracing::warn!(provider = "google", error = %err, "failed to fetch upstream discovery");
                CoreError::Internal("upstream OIDC discovery request failed".into())
            })?;

        if !resp.status().is_success() {
            tracing::warn!(
                provider = "google",
                status = %resp.status(),
                "upstream discovery returned non-2xx status"
            );
            return Err(CoreError::Internal(
                "upstream OIDC discovery returned an error status".into(),
            ));
        }

        let document: UpstreamDiscoveryDocument = read_bounded_json(resp, "discovery").await?;
        validate_upstream_endpoint_url(&document.authorization_endpoint, "authorization_endpoint")?;
        validate_upstream_endpoint_url(&document.token_endpoint, "token_endpoint")?;
        validate_upstream_endpoint_url(&document.jwks_uri, "jwks_uri")?;

        let ttl = time::Duration::try_from(self.config.discovery_cache_ttl)
            .unwrap_or(time::Duration::hours(1));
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
            tracing::warn!(provider = "google", error = %err, "failed to fetch upstream JWKS");
            CoreError::Internal("upstream JWKS request failed".into())
        })?;

        if !resp.status().is_success() {
            tracing::warn!(
                provider = "google",
                status = %resp.status(),
                "upstream JWKS returned non-2xx status"
            );
            return Err(CoreError::Internal(
                "upstream JWKS returned an error status".into(),
            ));
        }

        let jwks: UpstreamJwkSet = read_bounded_json(resp, "jwks").await?;

        let ttl = time::Duration::try_from(self.config.jwks_cache_ttl)
            .unwrap_or(time::Duration::hours(1));
        let mut guard = self.jwks_cache.write().await;
        *guard = Some(CachedJwks {
            jwks: jwks.clone(),
            fetched_at: now,
            expires_at: now + ttl,
        });
        Ok(jwks)
    }

    async fn resolve_jwk(&self, jwks_uri: &str, kid: &str) -> Result<UpstreamJwk, CoreError> {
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

        // Singleflight JWKS refresh with double-check under mutex to prevent stampede.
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
}

#[async_trait]
impl IdentityProvider for GoogleOidcProvider {
    fn id(&self) -> &str {
        "google"
    }

    fn display_name(&self) -> &str {
        "Google"
    }

    fn kind(&self) -> ProviderKind {
        ProviderKind::Oidc
    }

    async fn start_auth(
        &self,
        req: &ProviderAuthStartRequest,
    ) -> Result<ProviderAuthStart, CoreError> {
        let discovery = self.get_discovery().await?;
        let mut url = Url::parse(&discovery.authorization_endpoint).map_err(|_| {
            CoreError::Internal("upstream authorization_endpoint is not a valid URL".into())
        })?;

        let scope = self.config.scopes.join(" ");
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("response_type", "code");
            pairs.append_pair("client_id", &self.config.client_id);
            pairs.append_pair("redirect_uri", &req.redirect_uri);
            pairs.append_pair("scope", &scope);
            pairs.append_pair("state", &req.state);
            pairs.append_pair("nonce", &req.nonce);
            pairs.append_pair("code_challenge", &req.code_challenge);
            pairs.append_pair("code_challenge_method", "S256");
            if let Some(hd) = self.config.hosted_domain.as_deref() {
                pairs.append_pair("hd", hd);
            }
        }

        Ok(ProviderAuthStart {
            authorization_url: url.to_string(),
        })
    }

    async fn complete_auth(
        &self,
        req: &ProviderAuthCompleteRequest,
    ) -> Result<ExternalIdentity, CoreError> {
        let discovery = self.get_discovery().await?;

        let form_params = [
            ("grant_type", "authorization_code"),
            ("code", req.code.expose_secret()),
            ("redirect_uri", req.redirect_uri.as_str()),
            ("client_id", self.config.client_id.as_str()),
            ("client_secret", self.config.client_secret.expose_secret()),
            ("code_verifier", req.code_verifier.expose_secret()),
        ];

        let resp = self
            .http
            .post(&discovery.token_endpoint)
            .form(&form_params)
            .send()
            .await
            .map_err(|err| {
                tracing::warn!(provider = "google", error = %err, "upstream token exchange failed");
                CoreError::Unauthorized("upstream token exchange failed".into())
            })?;

        if !resp.status().is_success() {
            tracing::warn!(
                provider = "google",
                status = %resp.status(),
                "upstream token endpoint rejected authorization code"
            );
            return Err(CoreError::Unauthorized(
                "upstream provider rejected authorization code".into(),
            ));
        }

        let token_response: UpstreamTokenResponse = read_bounded_json(resp, "token")
            .await
            .map_err(|_| CoreError::Unauthorized("upstream token response was malformed".into()))?;

        let id_token = token_response.id_token.ok_or_else(|| {
            CoreError::Unauthorized("upstream token response missing id_token".into())
        })?;

        let kid = extract_jwt_kid(id_token.expose_secret())?;
        let jwk = self.resolve_jwk(&discovery.jwks_uri, kid.as_str()).await?;

        let mut allowed_issuers = vec![discovery.issuer.as_str()];
        if discovery.issuer == "https://accounts.google.com" {
            allowed_issuers.push("accounts.google.com");
        }

        let mut validation = JwtValidation::default();
        validation.set_audience(&[&self.config.client_id]);
        validation.set_issuer(&allowed_issuers);
        validation.validate_exp = false;
        validation.validate_nbf = false;

        let verified = verify_upstream_jwt::<GoogleIdTokenClaims>(
            id_token.expose_secret(),
            &jwk,
            &validation,
        )?;
        let claims = verified.claims;

        // OIDC Core §3.1.3.7: validate `aud` membership and `azp` for multi-audience ID tokens.
        if !claims.aud.contains(&self.config.client_id) {
            return Err(CoreError::Unauthorized(
                "upstream ID token 'aud' does not include client_id".into(),
            ));
        }
        if claims.aud.is_multiple() && claims.azp.is_none() {
            return Err(CoreError::Unauthorized(
                "upstream multi-audience ID token missing required 'azp' claim".into(),
            ));
        }
        if let Some(azp) = claims.azp.as_deref()
            && azp != self.config.client_id
        {
            return Err(CoreError::Unauthorized(
                "upstream ID token 'azp' does not match client_id".into(),
            ));
        }

        let now_unix = self.clock.now().unix_timestamp();
        if now_unix > claims.exp.saturating_add(ID_TOKEN_CLOCK_SKEW_SECS) {
            return Err(CoreError::Unauthorized(
                "upstream ID token has expired".into(),
            ));
        }
        if let Some(nbf) = claims.nbf
            && now_unix.saturating_add(ID_TOKEN_CLOCK_SKEW_SECS) < nbf
        {
            return Err(CoreError::Unauthorized(
                "upstream ID token is not yet valid".into(),
            ));
        }

        let returned_nonce = claims.nonce.as_deref().ok_or_else(|| {
            CoreError::Unauthorized("upstream ID token missing required nonce".into())
        })?;
        if !constant_time_eq(returned_nonce.as_bytes(), req.expected_nonce.as_bytes()) {
            return Err(CoreError::Unauthorized(
                "upstream ID token nonce mismatch".into(),
            ));
        }

        if claims.sub.trim().is_empty() {
            return Err(CoreError::Unauthorized(
                "upstream ID token missing subject".into(),
            ));
        }

        if let Some(expected_hd) = self.config.hosted_domain.as_deref() {
            let actual_hd = claims.hd.as_deref().map(|s| s.trim().to_ascii_lowercase());
            if actual_hd.as_deref() != Some(expected_hd) {
                return Err(CoreError::Forbidden(
                    "Google account is not part of the allowed Workspace domain".into(),
                ));
            }
        }

        let avatar_url = claims
            .picture
            .filter(|pic| validate_avatar_url(pic).is_ok());

        let metadata = match claims.hd {
            Some(hd) => json!({ "hd": hd }),
            None => json!({}),
        };

        Ok(ExternalIdentity {
            provider: "google".to_owned(),
            provider_user_id: claims.sub,
            email: claims.email,
            email_verified: claims.email_verified.unwrap_or(false),
            display_name: claims.name,
            avatar_url,
            locale: claims.locale,
            metadata,
        })
    }
}
