//! Async HTTP client for idwick OIDC and internal service-to-service endpoints.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use jsonwebtoken::{Algorithm, Validation};
use reqwest::header::AUTHORIZATION;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use crate::error::IdwickError;
use crate::jwks::{DEFAULT_JWKS_TTL, DEFAULT_KID_REFRESH_COOLDOWN, JwksCache};
use crate::jwt::{
    DEFAULT_ALLOWED_ALGORITHMS, build_validation, validate_access_token_claims,
    validate_allowed_algorithms, validate_id_token_claims, verify_jwt_with_validations,
};
use crate::models::{
    DiscoveryDocument, IdwickClaims, InternalTelegramMiniAppResponse, InternalUsersBatchResponse,
    IntrospectResponse, TokenExchangeRequest, TokenResponse, UserInfoResponse,
};
use crate::pkce::PkceChallenge;

/// Default TCP/TLS connect timeout for outbound requests to idwick.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default end-to-end request timeout for outbound requests to idwick.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Configuration for [`IdwickClient`].
#[derive(Clone)]
pub struct IdwickClientConfig {
    /// Canonical OIDC issuer URL (e.g. `https://auth.example.com`).
    pub issuer: String,
    /// Expected JWT audience(s) (typically your OAuth2 `client_id` or API audience).
    pub audiences: Vec<String>,
    /// Optional OAuth2 client ID used for `/oauth/token` and `/oauth/introspect`.
    pub client_id: Option<String>,
    /// Optional confidential OAuth2 client secret.
    pub client_secret: Option<SecretString>,
    /// Optional pre-shared `INTERNAL_API_KEY` for `/internal/*` endpoints.
    pub internal_api_key: Option<SecretString>,
    /// Optional explicit JWKS URI override (defaults to OIDC discovery `jwks_uri`).
    pub jwks_uri: Option<String>,
    /// Strict asymmetric signing algorithm allowlist (defaults to `[EdDSA, ES256, RS256]`).
    pub allowed_algorithms: Vec<Algorithm>,
    /// Allowed clock skew leeway in seconds during `exp`/`nbf` checks (default `0`).
    pub leeway_secs: u64,
    /// Connect timeout for HTTP requests (default 5s).
    pub connect_timeout: Duration,
    /// Total request timeout for HTTP requests (default 10s).
    pub request_timeout: Duration,
    /// Default JWKS cache TTL when server omits `Cache-Control` (default 5m).
    pub jwks_default_ttl: Duration,
    /// Minimum interval between forced JWKS refreshes on unknown `kid` (default 30s).
    pub kid_refresh_cooldown: Duration,
}

impl fmt::Debug for IdwickClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdwickClientConfig")
            .field("issuer", &self.issuer)
            .field("audiences", &self.audiences)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "internal_api_key",
                &self.internal_api_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("jwks_uri", &self.jwks_uri)
            .field("allowed_algorithms", &self.allowed_algorithms)
            .field("leeway_secs", &self.leeway_secs)
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

impl IdwickClientConfig {
    /// Creates a minimal configuration with `issuer` and a single expected `audience`.
    #[must_use]
    pub fn new(issuer: impl Into<String>, audience: impl Into<String>) -> Self {
        let audience_str = audience.into();
        Self {
            issuer: issuer.into(),
            audiences: vec![audience_str.clone()],
            client_id: Some(audience_str),
            client_secret: None,
            internal_api_key: None,
            jwks_uri: None,
            allowed_algorithms: DEFAULT_ALLOWED_ALGORITHMS.to_vec(),
            leeway_secs: 0,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            jwks_default_ttl: DEFAULT_JWKS_TTL,
            kid_refresh_cooldown: DEFAULT_KID_REFRESH_COOLDOWN,
        }
    }

    /// Sets the confidential OAuth2 client secret.
    #[must_use]
    pub fn with_client_secret(mut self, secret: SecretString) -> Self {
        self.client_secret = Some(secret);
        self
    }

    /// Sets the pre-shared `INTERNAL_API_KEY` for `/internal/*` endpoints.
    #[must_use]
    pub fn with_internal_api_key(mut self, key: SecretString) -> Self {
        self.internal_api_key = Some(key);
        self
    }

    /// Overrides the JWKS URI instead of resolving it via OIDC discovery.
    #[must_use]
    pub fn with_jwks_uri(mut self, jwks_uri: impl Into<String>) -> Self {
        self.jwks_uri = Some(jwks_uri.into());
        self
    }

    /// Sets the asymmetric JWT algorithm allowlist (`EdDSA`, `ES256`, `RS256`).
    #[must_use]
    pub fn with_allowed_algorithms(mut self, algorithms: Vec<Algorithm>) -> Self {
        self.allowed_algorithms = algorithms;
        self
    }

    /// Sets the cooldown between forced JWKS refreshes on unknown `kid`.
    #[must_use]
    pub fn with_kid_refresh_cooldown(mut self, cooldown: Duration) -> Self {
        self.kid_refresh_cooldown = cooldown;
        self
    }
}

/// Thin, cloneable async client for idwick OIDC verification and API calls.
#[derive(Clone)]
pub struct IdwickClient {
    http: reqwest::Client,
    issuer: String,
    audiences: Vec<String>,
    client_id: Option<String>,
    client_secret: Option<SecretString>,
    internal_api_key: Option<SecretString>,
    allowed_algorithms: Vec<Algorithm>,
    validations: Arc<Vec<(Algorithm, Validation)>>,
    jwks: JwksCache,
}

impl fmt::Debug for IdwickClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdwickClient")
            .field("issuer", &self.issuer)
            .field("audiences", &self.audiences)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "internal_api_key",
                &self.internal_api_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("allowed_algorithms", &self.allowed_algorithms)
            .finish()
    }
}

impl IdwickClient {
    /// Builds a new [`IdwickClient`] with strict connect/request timeouts and algorithm checks.
    pub fn new(config: IdwickClientConfig) -> Result<Self, IdwickError> {
        let issuer = config.issuer.trim().trim_end_matches('/').to_owned();
        if issuer.is_empty() {
            return Err(IdwickError::Config("issuer must not be empty".to_owned()));
        }
        let parsed_issuer = Url::parse(&issuer)
            .map_err(|err| IdwickError::Config(format!("invalid issuer URL: {err}")))?;
        if !matches!(parsed_issuer.scheme(), "http" | "https") {
            return Err(IdwickError::Config(
                "issuer URL must use http:// or https://".to_owned(),
            ));
        }
        if config.audiences.is_empty() || config.audiences.iter().any(|a| a.trim().is_empty()) {
            return Err(IdwickError::Config(
                "audiences must contain at least one non-empty audience".to_owned(),
            ));
        }

        let allowed_algorithms = validate_allowed_algorithms(&config.allowed_algorithms)?;

        let http = reqwest::Client::builder()
            .connect_timeout(config.connect_timeout)
            .timeout(config.request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| IdwickError::Config(format!("failed to build HTTP client: {err}")))?;

        let jwks = JwksCache::new(
            http.clone(),
            issuer.clone(),
            config.jwks_uri,
            config.jwks_default_ttl,
            config.kid_refresh_cooldown,
        );

        let validations: Vec<(Algorithm, Validation)> = allowed_algorithms
            .iter()
            .map(|&alg| {
                (
                    alg,
                    build_validation(alg, &issuer, &config.audiences, config.leeway_secs),
                )
            })
            .collect();

        Ok(Self {
            http,
            issuer,
            audiences: config.audiences,
            client_id: config.client_id,
            client_secret: config.client_secret,
            internal_api_key: config.internal_api_key,
            allowed_algorithms,
            validations: Arc::new(validations),
            jwks,
        })
    }

    /// Returns the configured canonical OIDC issuer URL.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Fetches (and caches) `{issuer}/.well-known/openid-configuration`.
    pub async fn discover(&self) -> Result<DiscoveryDocument, IdwickError> {
        self.jwks.discovery().await
    }

    /// Builds an OIDC authorization URL with PKCE `S256` parameters.
    pub fn build_authorization_url(
        &self,
        redirect_uri: &str,
        scopes: &[&str],
        state: &str,
        pkce: &PkceChallenge,
        nonce: Option<&str>,
    ) -> Result<Url, IdwickError> {
        let client_id = self
            .client_id
            .as_deref()
            .ok_or(IdwickError::MissingCredential("client_id"))?;
        let mut url = Url::parse(&format!("{}/oauth/authorize", self.issuer))
            .map_err(|err| IdwickError::Config(format!("invalid authorize URL: {err}")))?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("response_type", "code");
            query.append_pair("client_id", client_id);
            query.append_pair("redirect_uri", redirect_uri);
            query.append_pair("scope", &scopes.join(" "));
            query.append_pair("state", state);
            query.append_pair("code_challenge", &pkce.code_challenge);
            query.append_pair("code_challenge_method", pkce.code_challenge_method);
            if let Some(n) = nonce {
                query.append_pair("nonce", n);
            }
        }
        Ok(url)
    }

    /// Verifies an idwick OAuth2 JWT `access_token` (`token_use == "access"`).
    pub async fn verify_access_token(&self, token: &str) -> Result<IdwickClaims, IdwickError> {
        let claims = verify_jwt_with_validations(&self.jwks, token, &self.validations).await?;
        validate_access_token_claims(claims)
    }

    /// Verifies an idwick OIDC `id_token` (rejects access tokens carrying `token_use`).
    pub async fn verify_id_token(
        &self,
        token: &str,
        expected_nonce: Option<&str>,
    ) -> Result<IdwickClaims, IdwickError> {
        let claims = verify_jwt_with_validations(&self.jwks, token, &self.validations).await?;
        validate_id_token_claims(claims, expected_nonce)
    }

    /// Exchanges an OAuth2 authorization code at `POST /oauth/token`.
    pub async fn exchange_code(
        &self,
        req: &TokenExchangeRequest,
    ) -> Result<TokenResponse, IdwickError> {
        let client_id = self
            .client_id
            .as_deref()
            .ok_or(IdwickError::MissingCredential("client_id"))?;

        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "authorization_code"),
            ("code", req.code.as_str()),
            ("redirect_uri", req.redirect_uri.as_str()),
            ("client_id", client_id),
        ];
        if let Some(verifier) = &req.code_verifier {
            form.push(("code_verifier", verifier.expose_secret()));
        }
        if let Some(secret) = &self.client_secret {
            form.push(("client_secret", secret.expose_secret()));
        }

        let resp = self
            .http
            .post(format!("{}/oauth/token", self.issuer))
            .form(&form)
            .send()
            .await?;

        parse_json_response(resp).await
    }

    /// Refreshes tokens using a rotating `refresh_token` at `POST /oauth/token`.
    pub async fn refresh_token(
        &self,
        refresh_token: &SecretString,
        scope: Option<&str>,
    ) -> Result<TokenResponse, IdwickError> {
        let client_id = self
            .client_id
            .as_deref()
            .ok_or(IdwickError::MissingCredential("client_id"))?;

        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.expose_secret()),
            ("client_id", client_id),
        ];
        if let Some(s) = scope {
            form.push(("scope", s));
        }
        if let Some(secret) = &self.client_secret {
            form.push(("client_secret", secret.expose_secret()));
        }

        let resp = self
            .http
            .post(format!("{}/oauth/token", self.issuer))
            .form(&form)
            .send()
            .await?;

        parse_json_response(resp).await
    }

    /// Calls `GET /oauth/userinfo` with the provided Bearer access token.
    pub async fn userinfo(
        &self,
        access_token: &SecretString,
    ) -> Result<UserInfoResponse, IdwickError> {
        let resp = self
            .http
            .get(format!("{}/oauth/userinfo", self.issuer))
            .header(
                AUTHORIZATION,
                format!("Bearer {}", access_token.expose_secret()),
            )
            .send()
            .await?;

        parse_json_response(resp).await
    }

    /// Calls RFC 7662 `POST /oauth/introspect` using confidential client credentials.
    pub async fn introspect(
        &self,
        token: &SecretString,
        token_type_hint: Option<&str>,
    ) -> Result<IntrospectResponse, IdwickError> {
        let client_id = self
            .client_id
            .as_deref()
            .ok_or(IdwickError::MissingCredential("client_id"))?;
        let client_secret = self
            .client_secret
            .as_ref()
            .ok_or(IdwickError::MissingCredential("client_secret"))?;

        let mut form: Vec<(&str, &str)> = vec![("token", token.expose_secret())];
        if let Some(hint) = token_type_hint {
            form.push(("token_type_hint", hint));
        }

        let resp = self
            .http
            .post(format!("{}/oauth/introspect", self.issuer))
            .basic_auth(client_id, Some(client_secret.expose_secret()))
            .form(&form)
            .send()
            .await?;

        parse_json_response(resp).await
    }

    /// Resolves minimal public profiles for up to 100 user UUIDs via `POST /internal/users/batch`.
    pub async fn batch_users(
        &self,
        user_ids: &[Uuid],
    ) -> Result<InternalUsersBatchResponse, IdwickError> {
        let api_key = self
            .internal_api_key
            .as_ref()
            .ok_or(IdwickError::MissingCredential("internal_api_key"))?;

        if user_ids.is_empty() || user_ids.len() > 100 {
            return Err(IdwickError::Config(
                "user_ids must contain between 1 and 100 UUIDs".to_owned(),
            ));
        }

        #[derive(Serialize)]
        struct BatchBody<'a> {
            user_ids: &'a [Uuid],
        }

        let resp = self
            .http
            .post(format!("{}/internal/users/batch", self.issuer))
            .header(AUTHORIZATION, format!("Bearer {}", api_key.expose_secret()))
            .json(&BatchBody { user_ids })
            .send()
            .await?;

        parse_json_response(resp).await
    }

    /// Exchanges Telegram Mini App `initData` via `POST /internal/auth/telegram-miniapp`.
    pub async fn exchange_telegram_miniapp(
        &self,
        bot_id: &str,
        init_data: &SecretString,
    ) -> Result<InternalTelegramMiniAppResponse, IdwickError> {
        let api_key = self
            .internal_api_key
            .as_ref()
            .ok_or(IdwickError::MissingCredential("internal_api_key"))?;

        if bot_id.trim().is_empty() {
            return Err(IdwickError::Config("bot_id must not be empty".to_owned()));
        }

        #[derive(Serialize)]
        struct MiniAppBody<'a> {
            bot_id: &'a str,
            init_data: &'a str,
        }

        let resp = self
            .http
            .post(format!("{}/internal/auth/telegram-miniapp", self.issuer))
            .header(AUTHORIZATION, format!("Bearer {}", api_key.expose_secret()))
            .json(&MiniAppBody {
                bot_id,
                init_data: init_data.expose_secret(),
            })
            .send()
            .await?;

        parse_json_response(resp).await
    }
}

#[derive(Deserialize)]
struct ErrorEnvelope {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
    #[serde(default)]
    detail: Option<String>,
    #[serde(default)]
    title: Option<String>,
}

async fn parse_json_response<T: for<'de> Deserialize<'de>>(
    resp: reqwest::Response,
) -> Result<T, IdwickError> {
    let status = resp.status();
    if status.is_success() {
        return resp.json::<T>().await.map_err(IdwickError::from);
    }

    let status_code = status.as_u16();
    let body_text = resp.text().await.unwrap_or_default();
    if let Ok(env) = serde_json::from_str::<ErrorEnvelope>(&body_text) {
        let code = env.error.or(env.code);
        let message = env
            .error_description
            .or(env.detail)
            .or(env.title)
            .unwrap_or_else(|| format!("HTTP {status_code}"));
        return Err(IdwickError::Api {
            status: status_code,
            code,
            message,
        });
    }

    Err(IdwickError::Api {
        status: status_code,
        code: None,
        message: if body_text.is_empty() {
            format!("HTTP {status_code}")
        } else {
            body_text
        },
    })
}
