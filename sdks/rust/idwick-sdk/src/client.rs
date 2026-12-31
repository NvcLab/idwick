//! Async HTTP client for idwick OIDC and internal service-to-service endpoints.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use jsonwebtoken::{Algorithm, Validation};
use reqwest::header::AUTHORIZATION;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use crate::error::IdwickError;
use crate::jwks::{
    DEFAULT_JWKS_TTL, DEFAULT_KID_REFRESH_COOLDOWN, JwksCache, MAX_RESPONSE_BYTES,
    ReadBoundedError, read_bounded_bytes, validate_http_url,
};
use crate::jwt::{
    DEFAULT_ALLOWED_ALGORITHMS, build_validation, validate_access_token_claims,
    validate_allowed_algorithms, validate_id_token_claims, validate_id_token_claims_with_options,
    verify_jwt_with_validations,
};
use crate::models::{
    AuthorizeUrlOptions, DeviceAuthorizationResponse, DiscoveryDocument, IdTokenVerifyOptions,
    IdwickClaims, InternalTelegramMiniAppResponse, InternalUsersBatchResponse, IntrospectResponse,
    ParClientAuthMethod, ParRequest, ParResponse, ProvidersListResponse, TokenExchangeRequest,
    TokenResponse, UiConfigResponse, UserInfoResponse,
};
use crate::pkce::PkceChallenge;

/// RFC 8628 OAuth2 Device Authorization Grant type URI.
const DEVICE_CODE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// Default TCP/TLS connect timeout for outbound requests to idwick.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default end-to-end request timeout for outbound requests to idwick.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Configuration for [`IdwickClient`].
#[derive(Clone)]
pub struct IdwickClientConfig {
    /// Canonical OIDC issuer URL (e.g. `https://auth.example.com`).
    pub issuer: String,
    /// Optional internal base URL override for split-horizon deployments (defaults to `issuer`).
    pub base_url: Option<String>,
    /// Expected JWT audience(s) (typically your OAuth2 `client_id` or API audience).
    pub audiences: Vec<String>,
    /// Optional strict RFC 8707 expected resource URI enforced against the JWT `aud` claim.
    pub expected_resource: Option<String>,
    /// Optional RFC 9728 Protected Resource Metadata URL emitted in `WWW-Authenticate` headers.
    pub resource_metadata_url: Option<String>,
    /// Optional OAuth2 client ID used for `/oauth/token`, `/oauth/revoke`, `/oauth/introspect`, and Device Flow.
    pub client_id: Option<String>,
    /// Optional confidential OAuth2 client secret.
    pub client_secret: Option<SecretString>,
    /// Optional pre-shared `INTERNAL_API_KEY` for `/internal/*` and `/oauth/introspect` endpoints.
    pub internal_api_key: Option<SecretString>,
    /// Optional explicit JWKS URI override (defaults to OIDC discovery `jwks_uri`).
    pub jwks_uri: Option<String>,
    /// Allow plain `http://` for non-loopback hosts (loopback `localhost`/`127.0.0.1`/`[::1]` is always allowed).
    pub allow_insecure_http: bool,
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
            .field("base_url", &self.base_url)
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
            .field("allow_insecure_http", &self.allow_insecure_http)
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
            base_url: None,
            audiences: vec![audience_str.clone()],
            expected_resource: None,
            resource_metadata_url: None,
            client_id: Some(audience_str),
            client_secret: None,
            internal_api_key: None,
            jwks_uri: None,
            allow_insecure_http: false,
            allowed_algorithms: DEFAULT_ALLOWED_ALGORITHMS.to_vec(),
            leeway_secs: 0,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            jwks_default_ttl: DEFAULT_JWKS_TTL,
            kid_refresh_cooldown: DEFAULT_KID_REFRESH_COOLDOWN,
        }
    }

    /// Creates a configuration initialized from `issuer` alone (auto-discovering endpoints & JWKS).
    /// Pair with `.with_expected_resource(...)` or `.with_client_id(...)` as needed.
    #[must_use]
    pub fn from_issuer(issuer: impl Into<String>) -> Self {
        let issuer_str = issuer.into();
        Self {
            issuer: issuer_str.clone(),
            base_url: None,
            audiences: vec![issuer_str],
            expected_resource: None,
            resource_metadata_url: None,
            client_id: None,
            client_secret: None,
            internal_api_key: None,
            jwks_uri: None,
            allow_insecure_http: false,
            allowed_algorithms: DEFAULT_ALLOWED_ALGORITHMS.to_vec(),
            leeway_secs: 0,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            jwks_default_ttl: DEFAULT_JWKS_TTL,
            kid_refresh_cooldown: DEFAULT_KID_REFRESH_COOLDOWN,
        }
    }

    /// Enforces strict RFC 8707 resource audience matching (`aud`) on verified access tokens.
    #[must_use]
    pub fn with_expected_resource(mut self, resource: impl Into<String>) -> Self {
        let res = resource.into();
        self.audiences = vec![res.clone()];
        self.expected_resource = Some(res);
        self
    }

    /// Sets the RFC 9728 Protected Resource Metadata URL emitted in `WWW-Authenticate` on `401`.
    #[must_use]
    pub fn with_resource_metadata_url(mut self, url: impl Into<String>) -> Self {
        self.resource_metadata_url = Some(url.into());
        self
    }

    /// Sets an internal `base_url` override for split-horizon HTTP calls while validating `issuer`.
    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = Some(base_url.into());
        self
    }

    /// Allows plain `http://` URLs on non-loopback hosts (default `false`).
    #[must_use]
    pub const fn with_allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }

    /// Overrides the OAuth2 `client_id` separately from `audiences`.
    #[must_use]
    pub fn with_client_id(mut self, client_id: impl Into<String>) -> Self {
        self.client_id = Some(client_id.into());
        self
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
    base_url: String,
    audiences: Vec<String>,
    expected_resource: Option<String>,
    resource_metadata_url: Option<String>,
    client_id: Option<String>,
    client_secret: Option<SecretString>,
    internal_api_key: Option<SecretString>,
    allowed_algorithms: Vec<Algorithm>,
    leeway_secs: u64,
    validations: Arc<Vec<(Algorithm, Validation)>>,
    jwks: JwksCache,
}

impl fmt::Debug for IdwickClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdwickClient")
            .field("issuer", &self.issuer)
            .field("base_url", &self.base_url)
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
        validate_http_url(&issuer, config.allow_insecure_http, "issuer")?;

        let base_url = match config.base_url {
            Some(raw) => {
                let cleaned = raw.trim().trim_end_matches('/').to_owned();
                if cleaned.is_empty() {
                    return Err(IdwickError::Config("base_url must not be empty".to_owned()));
                }
                validate_http_url(&cleaned, config.allow_insecure_http, "base_url")?;
                cleaned
            }
            None => issuer.clone(),
        };

        let explicit_jwks_uri = match config.jwks_uri {
            Some(raw) => {
                let cleaned = raw.trim().to_owned();
                validate_http_url(&cleaned, config.allow_insecure_http, "jwks_uri")?;
                Some(cleaned)
            }
            None => None,
        };

        let expected_resource = config
            .expected_resource
            .map(|r| r.trim().to_owned())
            .filter(|r| !r.is_empty());

        let effective_audiences = match &expected_resource {
            Some(res) => vec![res.clone()],
            None => config.audiences,
        };

        if effective_audiences.is_empty() || effective_audiences.iter().any(|a| a.trim().is_empty())
        {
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
            explicit_jwks_uri,
            config.jwks_default_ttl,
            config.kid_refresh_cooldown,
        )
        .with_base_url(base_url.clone())
        .with_allow_insecure_http(config.allow_insecure_http);

        let validations: Vec<(Algorithm, Validation)> = allowed_algorithms
            .iter()
            .map(|&alg| {
                (
                    alg,
                    build_validation(alg, &issuer, &effective_audiences, config.leeway_secs),
                )
            })
            .collect();

        Ok(Self {
            http,
            issuer,
            base_url,
            audiences: effective_audiences,
            expected_resource,
            resource_metadata_url: config.resource_metadata_url,
            client_id: config.client_id,
            client_secret: config.client_secret,
            internal_api_key: config.internal_api_key,
            allowed_algorithms,
            leeway_secs: config.leeway_secs,
            validations: Arc::new(validations),
            jwks,
        })
    }

    /// Returns the configured canonical OIDC issuer URL.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Returns the configured HTTP base URL (equals `issuer()` unless overridden via `base_url`).
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Returns the configured OAuth2 `client_id`, if any.
    #[must_use]
    pub fn client_id(&self) -> Option<&str> {
        self.client_id.as_deref()
    }

    /// Returns the configured strict RFC 8707 `expected_resource`, if any.
    #[must_use]
    pub fn expected_resource(&self) -> Option<&str> {
        self.expected_resource.as_deref()
    }

    /// Returns the configured RFC 9728 `resource_metadata_url`, if any.
    #[must_use]
    pub fn resource_metadata_url(&self) -> Option<&str> {
        self.resource_metadata_url.as_deref()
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
        self.build_authorization_url_with_options(
            redirect_uri,
            scopes,
            state,
            pkce,
            nonce,
            &AuthorizeUrlOptions::default(),
        )
    }

    /// Builds an OIDC authorization URL with PKCE `S256` and optional step-up parameters
    /// (`prompt`, `acr_values`, `max_age`).
    pub fn build_authorization_url_with_options(
        &self,
        redirect_uri: &str,
        scopes: &[&str],
        state: &str,
        pkce: &PkceChallenge,
        nonce: Option<&str>,
        options: &AuthorizeUrlOptions,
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
            if let Some(prompt) = options
                .prompt
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                query.append_pair("prompt", prompt);
            }
            if let Some(ref acrs) = options.acr_values {
                let joined = acrs
                    .iter()
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(" ");
                if !joined.is_empty() {
                    query.append_pair("acr_values", &joined);
                }
            }
            if let Some(max_age) = options.max_age {
                query.append_pair("max_age", &max_age.to_string());
            }
            if let Some(resource) = options
                .resource
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                query.append_pair("resource", resource);
            }
        }
        Ok(url)
    }

    /// Builds an RFC 9126 authorization redirect URL referencing a previously pushed `request_uri`.
    pub fn build_authorize_url_with_request_uri(
        &self,
        request_uri: &str,
    ) -> Result<Url, IdwickError> {
        let client_id = self
            .client_id
            .as_deref()
            .ok_or(IdwickError::MissingCredential("client_id"))?;
        build_authorize_url_with_request_uri(
            &format!("{}/oauth/authorize", self.issuer),
            client_id,
            request_uri,
        )
    }

    /// Pushes an OAuth 2.1 authorization request via RFC 9126 `POST /oauth/par`.
    pub async fn push_authorization_request(
        &self,
        req: &ParRequest,
    ) -> Result<ParResponse, IdwickError> {
        let client_id = self
            .client_id
            .as_deref()
            .ok_or(IdwickError::MissingCredential("client_id"))?;
        if req.redirect_uri.trim().is_empty() || req.code_challenge.trim().is_empty() {
            return Err(IdwickError::Config(
                "redirect_uri and code_challenge are required for push_authorization_request"
                    .to_owned(),
            ));
        }

        let scope_str = if req.scopes.is_empty() {
            "openid profile email".to_owned()
        } else {
            req.scopes.join(" ")
        };
        let acr_joined = req.acr_values.as_ref().map(|v| {
            v.iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ")
        });
        let max_age_str = req.max_age.map(|m| m.to_string());

        let mut form: Vec<(&str, &str)> = vec![
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", req.redirect_uri.as_str()),
            ("scope", scope_str.as_str()),
            ("code_challenge", req.code_challenge.as_str()),
            ("code_challenge_method", "S256"),
        ];
        if let Some(state) = req.state.as_deref().filter(|s| !s.is_empty()) {
            form.push(("state", state));
        }
        if let Some(nonce) = req.nonce.as_deref().filter(|s| !s.is_empty()) {
            form.push(("nonce", nonce));
        }
        if let Some(prompt) = req
            .prompt
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            form.push(("prompt", prompt));
        }
        if let Some(acr) = acr_joined.as_deref().filter(|s| !s.is_empty()) {
            form.push(("acr_values", acr));
        }
        if let Some(max_age) = max_age_str.as_deref() {
            form.push(("max_age", max_age));
        }
        if let Some(resource) = req
            .resource
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            form.push(("resource", resource));
        }

        let mut request_builder = self.http.post(format!("{}/oauth/par", self.base_url));
        if let Some(secret) = &self.client_secret {
            match req.auth_method {
                ParClientAuthMethod::ClientSecretBasic => {
                    request_builder = request_builder.header(
                        AUTHORIZATION,
                        encode_basic_auth_rfc6749(client_id, secret.expose_secret()),
                    );
                }
                ParClientAuthMethod::ClientSecretPost => {
                    form.push(("client_secret", secret.expose_secret()));
                }
            }
        }

        let resp = request_builder.form(&form).send().await?;
        parse_json_response(resp).await
    }

    /// Verifies an idwick OAuth2 JWT `access_token` (`token_use == "access"`).
    ///
    /// When `expected_resource` is configured on this client, tokens minted for another audience
    /// are rejected with [`IdwickError::AudienceMismatch`].
    pub async fn verify_access_token(&self, token: &str) -> Result<IdwickClaims, IdwickError> {
        let res = verify_jwt_with_validations(&self.jwks, token, &self.validations).await;
        match res {
            Ok((_header, claims)) => validate_access_token_claims(claims),
            Err(IdwickError::InvalidAudience) if self.expected_resource.is_some() => {
                Err(IdwickError::AudienceMismatch {
                    expected: self.audiences.clone(),
                    actual: extract_unverified_aud(token),
                })
            }
            Err(err) => Err(err),
        }
    }

    /// Verifies an idwick OAuth2 JWT `access_token` against an explicit RFC 8707 `expected_resource`,
    /// rejecting tokens minted for any other resource with [`IdwickError::AudienceMismatch`].
    pub async fn verify_access_token_for_resource(
        &self,
        token: &str,
        expected_resource: &str,
    ) -> Result<IdwickClaims, IdwickError> {
        let resource = expected_resource.trim();
        if resource.is_empty() {
            return Err(IdwickError::Config(
                "expected_resource must not be empty".to_owned(),
            ));
        }
        let target_audiences = vec![resource.to_owned()];
        let validations: Vec<(Algorithm, Validation)> = self
            .allowed_algorithms
            .iter()
            .map(|&alg| {
                (
                    alg,
                    build_validation(alg, &self.issuer, &target_audiences, self.leeway_secs),
                )
            })
            .collect();
        match verify_jwt_with_validations(&self.jwks, token, &validations).await {
            Ok((_header, claims)) => validate_access_token_claims(claims),
            Err(IdwickError::InvalidAudience) => Err(IdwickError::AudienceMismatch {
                expected: target_audiences,
                actual: extract_unverified_aud(token),
            }),
            Err(err) => Err(err),
        }
    }

    /// Verifies an idwick OIDC `id_token` (rejects access tokens, `logout_token`, and enforces `azp`/`nonce`).
    pub async fn verify_id_token(
        &self,
        token: &str,
        expected_nonce: Option<&str>,
    ) -> Result<IdwickClaims, IdwickError> {
        self.verify_id_token_with_azp(token, expected_nonce, self.client_id.as_deref())
            .await
    }

    /// Verifies an idwick OIDC `id_token` with an explicit `authorized_party` (`azp`) override.
    pub async fn verify_id_token_with_azp(
        &self,
        token: &str,
        expected_nonce: Option<&str>,
        authorized_party: Option<&str>,
    ) -> Result<IdwickClaims, IdwickError> {
        let (header, claims) =
            verify_jwt_with_validations(&self.jwks, token, &self.validations).await?;
        validate_id_token_claims(
            &header,
            claims,
            &self.audiences,
            authorized_party,
            expected_nonce,
        )
    }

    /// Verifies an idwick OIDC `id_token` with step-up assurance checks (`max_age_secs`, `required_acr_values`).
    pub async fn verify_id_token_with_options(
        &self,
        token: &str,
        options: &IdTokenVerifyOptions<'_>,
    ) -> Result<IdwickClaims, IdwickError> {
        let (header, claims) =
            verify_jwt_with_validations(&self.jwks, token, &self.validations).await?;
        let effective = IdTokenVerifyOptions {
            expected_nonce: options.expected_nonce,
            authorized_party: options.authorized_party.or(self.client_id.as_deref()),
            max_age_secs: options.max_age_secs,
            required_acr_values: options.required_acr_values,
        };
        let leeway_secs = self.validations.first().map_or(0, |(_, v)| v.leeway);
        validate_id_token_claims_with_options(
            &header,
            claims,
            &self.audiences,
            &effective,
            leeway_secs,
        )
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
        if let Some(resource) = req
            .resource
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            form.push(("resource", resource));
        }

        let resp = self
            .http
            .post(format!("{}/oauth/token", self.base_url))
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
            .post(format!("{}/oauth/token", self.base_url))
            .form(&form)
            .send()
            .await?;

        parse_json_response(resp).await
    }

    /// Requests an M2M access token via `grant_type=client_credentials` at `POST /oauth/token` (RFC 6749 §4.4).
    pub async fn client_credentials_token(
        &self,
        scope: Option<&str>,
    ) -> Result<TokenResponse, IdwickError> {
        let client_id = self
            .client_id
            .as_deref()
            .ok_or(IdwickError::MissingCredential("client_id"))?;
        let client_secret = self
            .client_secret
            .as_ref()
            .ok_or(IdwickError::MissingCredential("client_secret"))?;

        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "client_credentials"),
            ("client_id", client_id),
            ("client_secret", client_secret.expose_secret()),
        ];
        if let Some(s) = scope {
            form.push(("scope", s));
        }

        let resp = self
            .http
            .post(format!("{}/oauth/token", self.base_url))
            .form(&form)
            .send()
            .await?;

        parse_json_response(resp).await
    }

    /// Revokes an access or refresh token via RFC 7009 `POST /oauth/revoke`.
    pub async fn revoke_token(
        &self,
        token: &SecretString,
        token_type_hint: Option<&str>,
    ) -> Result<(), IdwickError> {
        let client_id = self
            .client_id
            .as_deref()
            .ok_or(IdwickError::MissingCredential("client_id"))?;

        let mut form: Vec<(&str, &str)> =
            vec![("token", token.expose_secret()), ("client_id", client_id)];
        if let Some(hint) = token_type_hint {
            form.push(("token_type_hint", hint));
        }
        if let Some(secret) = &self.client_secret {
            form.push(("client_secret", secret.expose_secret()));
        }

        let resp = self
            .http
            .post(format!("{}/oauth/revoke", self.base_url))
            .form(&form)
            .send()
            .await?;

        check_empty_response(resp).await
    }

    /// Initiates an RFC 8628 Device Authorization Grant via `POST /oauth/device_authorization`.
    pub async fn authorize_device(
        &self,
        scope: Option<&str>,
    ) -> Result<DeviceAuthorizationResponse, IdwickError> {
        let client_id = self
            .client_id
            .as_deref()
            .ok_or(IdwickError::MissingCredential("client_id"))?;

        let mut form: Vec<(&str, &str)> = vec![("client_id", client_id)];
        if let Some(secret) = &self.client_secret {
            form.push(("client_secret", secret.expose_secret()));
        }
        if let Some(s) = scope {
            form.push(("scope", s));
        }

        let resp = self
            .http
            .post(format!("{}/oauth/device_authorization", self.base_url))
            .form(&form)
            .send()
            .await?;

        parse_json_response(resp).await
    }

    /// Polls `POST /oauth/token` with RFC 8628 `device_code` grant type.
    pub async fn poll_device_token(
        &self,
        device_code: &SecretString,
    ) -> Result<TokenResponse, IdwickError> {
        let client_id = self
            .client_id
            .as_deref()
            .ok_or(IdwickError::MissingCredential("client_id"))?;

        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", DEVICE_CODE_GRANT_TYPE),
            ("client_id", client_id),
            ("device_code", device_code.expose_secret()),
        ];
        if let Some(secret) = &self.client_secret {
            form.push(("client_secret", secret.expose_secret()));
        }

        let resp = self
            .http
            .post(format!("{}/oauth/token", self.base_url))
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
            .get(format!("{}/oauth/userinfo", self.base_url))
            .header(
                AUTHORIZATION,
                format!("Bearer {}", access_token.expose_secret()),
            )
            .send()
            .await?;

        parse_json_response(resp).await
    }

    /// Calls RFC 7662 `POST /oauth/introspect` using confidential client credentials
    /// (with RFC 6749 §2.3.1 percent-encoded HTTP Basic Auth) or `internal_api_key` Bearer auth.
    pub async fn introspect(
        &self,
        token: &SecretString,
        token_type_hint: Option<&str>,
    ) -> Result<IntrospectResponse, IdwickError> {
        let mut form: Vec<(&str, &str)> = vec![("token", token.expose_secret())];
        if let Some(hint) = token_type_hint {
            form.push(("token_type_hint", hint));
        }

        let auth_header = if let (Some(client_id), Some(client_secret)) =
            (self.client_id.as_deref(), self.client_secret.as_ref())
        {
            encode_basic_auth_rfc6749(client_id, client_secret.expose_secret())
        } else if let Some(api_key) = &self.internal_api_key {
            format!("Bearer {}", api_key.expose_secret())
        } else if self.client_id.is_none() {
            return Err(IdwickError::MissingCredential("client_id"));
        } else {
            return Err(IdwickError::MissingCredential("client_secret"));
        };

        let resp = self
            .http
            .post(format!("{}/oauth/introspect", self.base_url))
            .header(AUTHORIZATION, auth_header)
            .form(&form)
            .send()
            .await?;

        parse_json_response(resp).await
    }

    /// Fetches public UI branding & runtime configuration from `GET /api/v1/ui/config`.
    pub async fn get_ui_config(&self) -> Result<UiConfigResponse, IdwickError> {
        let resp = self
            .http
            .get(format!("{}/api/v1/ui/config", self.base_url))
            .send()
            .await?;

        parse_json_response(resp).await
    }

    /// Fetches enabled authentication providers and Passkey availability from `GET /api/v1/auth/providers`.
    pub async fn get_auth_providers(&self) -> Result<ProvidersListResponse, IdwickError> {
        let resp = self
            .http
            .get(format!("{}/api/v1/auth/providers", self.base_url))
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
            .post(format!("{}/internal/users/batch", self.base_url))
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
            .post(format!("{}/internal/auth/telegram-miniapp", self.base_url))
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

fn encode_basic_auth_rfc6749(client_id: &str, client_secret: &str) -> String {
    let encoded_id: String = url::form_urlencoded::byte_serialize(client_id.as_bytes()).collect();
    let encoded_secret: String =
        url::form_urlencoded::byte_serialize(client_secret.as_bytes()).collect();
    let credentials = format!("{encoded_id}:{encoded_secret}");
    format!("Basic {}", BASE64_STANDARD.encode(credentials.as_bytes()))
}

/// Builds an RFC 9126 authorization redirect URL referencing a previously pushed `request_uri`.
pub fn build_authorize_url_with_request_uri(
    authorization_endpoint: &str,
    client_id: &str,
    request_uri: &str,
) -> Result<Url, IdwickError> {
    if client_id.trim().is_empty() {
        return Err(IdwickError::Config(
            "client_id must not be empty".to_owned(),
        ));
    }
    if request_uri.trim().is_empty() {
        return Err(IdwickError::Config(
            "request_uri must not be empty".to_owned(),
        ));
    }
    let mut url = Url::parse(authorization_endpoint.trim())
        .map_err(|err| IdwickError::Config(format!("invalid authorize URL: {err}")))?;
    {
        let mut query = url.query_pairs_mut();
        query.append_pair("client_id", client_id.trim());
        query.append_pair("request_uri", request_uri.trim());
    }
    Ok(url)
}

fn extract_unverified_aud(token: &str) -> Option<Vec<String>> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let payload_b64 = token.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let val: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    match val.get("aud")? {
        serde_json::Value::String(s) => Some(vec![s.clone()]),
        serde_json::Value::Array(arr) => Some(
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect(),
        ),
        _ => None,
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

async fn read_api_body(resp: reqwest::Response) -> Result<Vec<u8>, IdwickError> {
    read_bounded_bytes(resp, MAX_RESPONSE_BYTES)
        .await
        .map_err(|err| match err {
            ReadBoundedError::Http(e) => IdwickError::Http(e),
            ReadBoundedError::TooLarge(max_bytes) => IdwickError::ResponseTooLarge { max_bytes },
        })
}

fn parse_error_body(status_code: u16, body: &[u8]) -> IdwickError {
    let body_text = String::from_utf8_lossy(body);
    if let Ok(env) = serde_json::from_slice::<ErrorEnvelope>(body) {
        let code = env.error.or(env.code);
        let message = env
            .error_description
            .or(env.detail)
            .or(env.title)
            .unwrap_or_else(|| format!("HTTP {status_code}"));
        return IdwickError::Api {
            status: status_code,
            code,
            message,
        };
    }

    IdwickError::Api {
        status: status_code,
        code: None,
        message: if body_text.is_empty() {
            format!("HTTP {status_code}")
        } else {
            body_text.into_owned()
        },
    }
}

async fn check_empty_response(resp: reqwest::Response) -> Result<(), IdwickError> {
    let status = resp.status();
    let body = read_api_body(resp).await?;
    if status.is_success() {
        return Ok(());
    }
    Err(parse_error_body(status.as_u16(), &body))
}

async fn parse_json_response<T: for<'de> Deserialize<'de>>(
    resp: reqwest::Response,
) -> Result<T, IdwickError> {
    let status = resp.status();
    let body = read_api_body(resp).await?;
    if status.is_success() {
        return serde_json::from_slice::<T>(&body).map_err(|err| IdwickError::Api {
            status: status.as_u16(),
            code: Some("invalid_json".to_owned()),
            message: format!("invalid JSON response: {err}"),
        });
    }

    Err(parse_error_body(status.as_u16(), &body))
}
