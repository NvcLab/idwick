//! Sign in with Apple OpenID Connect `IdentityProvider` adapter with dynamic `ES256`
//! `client_secret` JWT generation, cached Apple Discovery/JWKS verification, and
//! `response_mode=form_post` support.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::clock::Clock;
use idwick_core::ports::{
    ExternalIdentity, IdentityProvider, ProviderAuthCompleteRequest, ProviderAuthStart,
    ProviderAuthStartRequest, ProviderKind,
};
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::sign_es256_jwt;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::common::{
    DEFAULT_CACHE_TTL, OidcDiscoveryJwksClient, build_authorize_url, read_bounded_json,
};

pub const APPLE_DEFAULT_DISCOVERY_URL: &str =
    "https://appleid.apple.com/.well-known/openid-configuration";
pub const APPLE_DEFAULT_TOKEN_AUDIENCE: &str = "https://appleid.apple.com";
pub const APPLE_DEFAULT_CLIENT_SECRET_TTL_SECS: u64 = 300;
const APPLE_MAX_CLIENT_SECRET_TTL_SECS: u64 = 15_552_000; // 180 days (Apple's 6-month max)

/// Configuration for `AppleOidcProvider`.
#[derive(Clone)]
pub struct AppleOidcConfig {
    /// Apple Services ID (used as `client_id` and `sub` of the dynamic `client_secret` JWT).
    pub client_id: String,
    /// Apple 10-character Developer Team ID (used as `iss` of the `client_secret` JWT).
    pub team_id: String,
    /// Apple Sign In Key ID (used as `kid` in the `ES256` JWT header).
    pub key_id: String,
    /// P-256 `.p8` private key in PEM format wrapped in `SecretString`.
    pub private_key_pem: SecretString,
    pub discovery_url: String,
    pub token_audience: String,
    pub scopes: Vec<String>,
    pub client_secret_ttl_secs: u64,
    pub discovery_cache_ttl: Duration,
    pub jwks_cache_ttl: Duration,
}

impl AppleOidcConfig {
    #[must_use]
    pub fn new(
        client_id: impl Into<String>,
        team_id: impl Into<String>,
        key_id: impl Into<String>,
        private_key_pem: SecretString,
    ) -> Self {
        Self {
            client_id: client_id.into(),
            team_id: team_id.into(),
            key_id: key_id.into(),
            private_key_pem,
            discovery_url: APPLE_DEFAULT_DISCOVERY_URL.to_owned(),
            token_audience: APPLE_DEFAULT_TOKEN_AUDIENCE.to_owned(),
            scopes: vec!["openid".to_owned(), "name".to_owned(), "email".to_owned()],
            client_secret_ttl_secs: APPLE_DEFAULT_CLIENT_SECRET_TTL_SECS,
            discovery_cache_ttl: DEFAULT_CACHE_TTL,
            jwks_cache_ttl: DEFAULT_CACHE_TTL,
        }
    }
}

impl fmt::Debug for AppleOidcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppleOidcConfig")
            .field("client_id", &self.client_id)
            .field("team_id", &self.team_id)
            .field("key_id", &self.key_id)
            .field("private_key_pem", &"[REDACTED]")
            .field("discovery_url", &self.discovery_url)
            .field("token_audience", &self.token_audience)
            .field("scopes", &self.scopes)
            .field("client_secret_ttl_secs", &self.client_secret_ttl_secs)
            .field("discovery_cache_ttl", &self.discovery_cache_ttl)
            .field("jwks_cache_ttl", &self.jwks_cache_ttl)
            .finish()
    }
}

#[derive(Serialize)]
struct AppleClientSecretClaims<'a> {
    iss: &'a str,
    iat: i64,
    exp: i64,
    aud: &'a str,
    sub: &'a str,
}

#[derive(Deserialize)]
struct AppleTokenResponse {
    id_token: Option<SecretString>,
}

/// Sign in with Apple OIDC `IdentityProvider` adapter.
pub struct AppleOidcProvider {
    config: AppleOidcConfig,
    oidc: OidcDiscoveryJwksClient,
}

impl fmt::Debug for AppleOidcProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppleOidcProvider")
            .field("config", &self.config)
            .finish()
    }
}

impl AppleOidcProvider {
    pub fn new(mut config: AppleOidcConfig, clock: Arc<dyn Clock>) -> Result<Self, CoreError> {
        if config.client_id.trim().is_empty() {
            return Err(CoreError::InvalidInput(
                "apple provider client_id must not be empty".into(),
            ));
        }
        if config.team_id.trim().is_empty() {
            return Err(CoreError::InvalidInput(
                "apple provider team_id must not be empty".into(),
            ));
        }
        if config.key_id.trim().is_empty() {
            return Err(CoreError::InvalidInput(
                "apple provider key_id must not be empty".into(),
            ));
        }
        if config.private_key_pem.expose_secret().trim().is_empty() {
            return Err(CoreError::InvalidInput(
                "apple provider private_key_pem must not be empty".into(),
            ));
        }
        if config.client_secret_ttl_secs == 0
            || config.client_secret_ttl_secs > APPLE_MAX_CLIENT_SECRET_TTL_SECS
        {
            return Err(CoreError::InvalidInput(format!(
                "apple client_secret_ttl_secs must be between 1 and {APPLE_MAX_CLIENT_SECRET_TTL_SECS}"
            )));
        }
        if !config.scopes.iter().any(|s| s == "openid") {
            config.scopes.insert(0, "openid".to_owned());
        }

        let oidc = OidcDiscoveryJwksClient::new(
            "apple",
            config.discovery_url.clone(),
            config.discovery_cache_ttl,
            config.jwks_cache_ttl,
            clock,
        )?;

        Ok(Self { config, oidc })
    }

    /// Apple strictly requires `response_mode=form_post` whenever `name` or `email` scopes are requested.
    #[must_use]
    pub fn uses_form_post(&self) -> bool {
        self.config
            .scopes
            .iter()
            .any(|s| s == "name" || s == "email")
    }

    fn build_client_secret(&self) -> Result<SecretString, CoreError> {
        let now = self.oidc.clock().now().unix_timestamp();
        let ttl = i64::try_from(self.config.client_secret_ttl_secs).unwrap_or(300);
        let claims = AppleClientSecretClaims {
            iss: self.config.team_id.trim(),
            iat: now,
            exp: now.saturating_add(ttl),
            aud: self.config.token_audience.trim(),
            sub: self.config.client_id.trim(),
        };
        sign_es256_jwt(&self.config.key_id, &self.config.private_key_pem, &claims)
    }
}

#[async_trait]
impl IdentityProvider for AppleOidcProvider {
    fn id(&self) -> &str {
        "apple"
    }

    fn display_name(&self) -> &str {
        "Apple"
    }

    fn kind(&self) -> ProviderKind {
        ProviderKind::Oidc
    }

    fn uses_form_post(&self) -> bool {
        Self::uses_form_post(self)
    }

    async fn start_auth(
        &self,
        req: &ProviderAuthStartRequest,
    ) -> Result<ProviderAuthStart, CoreError> {
        let discovery = self.oidc.get_discovery().await?;
        let scope = self.config.scopes.join(" ");

        let mut params = vec![
            ("response_type", "code"),
            ("client_id", self.config.client_id.as_str()),
            ("redirect_uri", req.redirect_uri.as_str()),
            ("scope", scope.as_str()),
            ("state", req.state.as_str()),
            ("nonce", req.nonce.as_str()),
            ("code_challenge", req.code_challenge.as_str()),
            ("code_challenge_method", "S256"),
        ];
        if self.uses_form_post() {
            params.push(("response_mode", "form_post"));
        }
        if let Some(prompt) = req.prompt.as_deref() {
            params.push(("prompt", prompt));
        }

        Ok(ProviderAuthStart {
            authorization_url: build_authorize_url(
                &discovery.authorization_endpoint,
                &params,
                self.oidc.allow_loopback_http(),
            )?,
        })
    }

    async fn complete_auth(
        &self,
        req: &ProviderAuthCompleteRequest,
    ) -> Result<ExternalIdentity, CoreError> {
        let discovery = self.oidc.get_discovery().await?;
        let client_secret = self.build_client_secret()?;

        let form_params = [
            ("grant_type", "authorization_code"),
            ("code", req.code.expose_secret()),
            ("redirect_uri", req.redirect_uri.as_str()),
            ("client_id", self.config.client_id.as_str()),
            ("client_secret", client_secret.expose_secret()),
            ("code_verifier", req.code_verifier.expose_secret()),
        ];

        let resp = self
            .oidc
            .http()
            .post(&discovery.token_endpoint)
            .form(&form_params)
            .send()
            .await
            .map_err(|err| {
                tracing::warn!(provider = "apple", error = %err, "upstream token exchange failed");
                CoreError::Unauthorized("upstream token exchange failed".into())
            })?;

        if !resp.status().is_success() {
            tracing::warn!(
                provider = "apple",
                status = %resp.status(),
                "upstream token endpoint rejected authorization code"
            );
            return Err(CoreError::Unauthorized(
                "upstream provider rejected authorization code".into(),
            ));
        }

        let token_response: AppleTokenResponse = read_bounded_json(resp, "apple", "token")
            .await
            .map_err(|_| CoreError::Unauthorized("upstream token response was malformed".into()))?;

        let id_token = token_response.id_token.ok_or_else(|| {
            CoreError::Unauthorized("upstream token response missing id_token".into())
        })?;

        let claims = self
            .oidc
            .verify_id_token(
                id_token.expose_secret(),
                &discovery,
                &self.config.client_id,
                &req.expected_nonce,
                &[],
            )
            .await?;

        let metadata = match claims.is_private_email {
            Some(is_private) => json!({ "is_private_email": is_private }),
            None => json!({}),
        };

        Ok(ExternalIdentity {
            provider: "apple".to_owned(),
            provider_user_id: claims.sub,
            email: claims.email,
            email_verified: claims.email_verified.unwrap_or(false),
            display_name: claims.name,
            avatar_url: None,
            locale: claims.locale,
            metadata,
        })
    }
}
