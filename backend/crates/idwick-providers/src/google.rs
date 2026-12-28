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
use serde::Deserialize;
use serde_json::json;

use crate::common::{
    DEFAULT_CACHE_TTL, OidcDiscoveryJwksClient, build_authorize_url, read_bounded_json,
    sanitize_avatar_url,
};

/// Canonical Google OpenID Connect Discovery endpoint.
pub const GOOGLE_DEFAULT_DISCOVERY_URL: &str =
    "https://accounts.google.com/.well-known/openid-configuration";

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

#[derive(Deserialize)]
struct UpstreamTokenResponse {
    id_token: Option<SecretString>,
}

/// Google OAuth2 / OIDC `IdentityProvider` adapter with cached Discovery/JWKS,
/// strict `reqwest` timeouts, PKCE `S256`, `state`/`nonce`, and ID token verification.
pub struct GoogleOidcProvider {
    config: GoogleOidcConfig,
    oidc: OidcDiscoveryJwksClient,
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
        if !config.scopes.iter().any(|s| s == "openid") {
            config.scopes.insert(0, "openid".to_owned());
        }
        config.hosted_domain = config
            .hosted_domain
            .map(|hd| hd.trim().to_ascii_lowercase())
            .filter(|hd| !hd.is_empty());

        let oidc = OidcDiscoveryJwksClient::new(
            "google",
            config.discovery_url.clone(),
            config.discovery_cache_ttl,
            config.jwks_cache_ttl,
            clock,
        )?;

        Ok(Self { config, oidc })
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
        if let Some(hd) = self.config.hosted_domain.as_deref() {
            params.push(("hd", hd));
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

        let form_params = [
            ("grant_type", "authorization_code"),
            ("code", req.code.expose_secret()),
            ("redirect_uri", req.redirect_uri.as_str()),
            ("client_id", self.config.client_id.as_str()),
            ("client_secret", self.config.client_secret.expose_secret()),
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

        let token_response: UpstreamTokenResponse = read_bounded_json(resp, "google", "token")
            .await
            .map_err(|_| CoreError::Unauthorized("upstream token response was malformed".into()))?;

        let id_token = token_response.id_token.ok_or_else(|| {
            CoreError::Unauthorized("upstream token response missing id_token".into())
        })?;

        let extra_issuers: &[&str] = if discovery.issuer == "https://accounts.google.com" {
            &["accounts.google.com"]
        } else {
            &[]
        };

        let claims = self
            .oidc
            .verify_id_token(
                id_token.expose_secret(),
                &discovery,
                &self.config.client_id,
                &req.expected_nonce,
                extra_issuers,
            )
            .await?;

        if let Some(expected_hd) = self.config.hosted_domain.as_deref() {
            let actual_hd = claims.hd.as_deref().map(|s| s.trim().to_ascii_lowercase());
            if actual_hd.as_deref() != Some(expected_hd) {
                return Err(CoreError::Forbidden(
                    "Google account is not part of the allowed Workspace domain".into(),
                ));
            }
        }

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
            avatar_url: sanitize_avatar_url(claims.picture),
            locale: claims.locale,
            metadata,
        })
    }
}
