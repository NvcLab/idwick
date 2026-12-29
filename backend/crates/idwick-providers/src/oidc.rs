//! Generic config-driven OpenID Connect `IdentityProvider` adapter supporting arbitrary
//! external OIDC IdPs (Keycloak, Authentik, Okta, Auth0, Entra ID, etc.) via issuer discovery,
//! cached JWKS verification, PKCE `S256`, and optional `userinfo_endpoint` enrichment.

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
    DEFAULT_CACHE_TTL, OidcDiscoveryJwksClient, build_authorize_url,
    deserialize_optional_bool_or_string, read_bounded_json, sanitize_avatar_url,
};

/// Built-in provider identifiers reserved from use by custom OIDC entries.
pub const RESERVED_PROVIDER_IDS: &[&str] = &[
    "google", "github", "discord", "apple", "telegram", "dev", "password", "webauthn", "email",
    "mfa", "totp",
];

/// Validates a custom OIDC provider identifier slug (`^[a-z0-9][a-z0-9_-]{0,31}$`).
pub fn validate_custom_oidc_provider_id(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 32 {
        return Err(CoreError::InvalidInput(
            "custom OIDC provider id must be 1..=32 characters".into(),
        ));
    }
    let bytes = trimmed.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(CoreError::InvalidInput(
            "custom OIDC provider id must start with an ASCII letter or digit".into(),
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    {
        return Err(CoreError::InvalidInput(
            "custom OIDC provider id may only contain lowercase ASCII letters, digits, '-' or '_'"
                .into(),
        ));
    }
    if RESERVED_PROVIDER_IDS.contains(&trimmed.as_str()) {
        return Err(CoreError::InvalidInput(format!(
            "custom OIDC provider id '{trimmed}' collides with a reserved built-in provider"
        )));
    }
    Ok(trimmed)
}

/// Configuration for `CustomOidcProvider`.
#[derive(Clone)]
pub struct CustomOidcConfig {
    pub id: String,
    pub display_name: String,
    pub client_id: String,
    pub client_secret: SecretString,
    pub discovery_url: String,
    pub scopes: Vec<String>,
    pub pkce_enabled: bool,
    pub fetch_userinfo: bool,
    pub discovery_cache_ttl: Duration,
    pub jwks_cache_ttl: Duration,
}

impl CustomOidcConfig {
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        display_name: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: SecretString,
        discovery_url: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            display_name: display_name.into(),
            client_id: client_id.into(),
            client_secret,
            discovery_url: discovery_url.into(),
            scopes: vec![
                "openid".to_owned(),
                "email".to_owned(),
                "profile".to_owned(),
            ],
            pkce_enabled: true,
            fetch_userinfo: true,
            discovery_cache_ttl: DEFAULT_CACHE_TTL,
            jwks_cache_ttl: DEFAULT_CACHE_TTL,
        }
    }
}

impl fmt::Debug for CustomOidcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomOidcConfig")
            .field("id", &self.id)
            .field("display_name", &self.display_name)
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("discovery_url", &self.discovery_url)
            .field("scopes", &self.scopes)
            .field("pkce_enabled", &self.pkce_enabled)
            .field("fetch_userinfo", &self.fetch_userinfo)
            .field("discovery_cache_ttl", &self.discovery_cache_ttl)
            .field("jwks_cache_ttl", &self.jwks_cache_ttl)
            .finish()
    }
}

#[derive(Deserialize)]
struct OidcTokenResponse {
    id_token: Option<SecretString>,
    #[serde(default)]
    access_token: Option<SecretString>,
}

#[derive(Deserialize)]
struct OidcUserInfoResponse {
    sub: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_bool_or_string")]
    email_verified: Option<bool>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    preferred_username: Option<String>,
    #[serde(default)]
    picture: Option<String>,
    #[serde(default)]
    locale: Option<String>,
}

/// Config-driven generic OIDC `IdentityProvider` adapter.
pub struct CustomOidcProvider {
    config: CustomOidcConfig,
    oidc: OidcDiscoveryJwksClient,
}

impl fmt::Debug for CustomOidcProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomOidcProvider")
            .field("config", &self.config)
            .finish()
    }
}

impl CustomOidcProvider {
    pub fn new(mut config: CustomOidcConfig, clock: Arc<dyn Clock>) -> Result<Self, CoreError> {
        config.id = validate_custom_oidc_provider_id(&config.id)?;
        let display_name = config.display_name.trim();
        if display_name.is_empty()
            || display_name.chars().count() > 64
            || display_name.chars().any(char::is_control)
        {
            return Err(CoreError::InvalidInput(
                "custom OIDC provider display_name must be 1..=64 printable characters".into(),
            ));
        }
        config.display_name = display_name.to_owned();

        if config.client_id.trim().is_empty() {
            return Err(CoreError::InvalidInput(format!(
                "custom OIDC provider '{}' client_id must not be empty",
                config.id
            )));
        }
        if config.client_secret.expose_secret().trim().is_empty() {
            return Err(CoreError::InvalidInput(format!(
                "custom OIDC provider '{}' client_secret must not be empty",
                config.id
            )));
        }
        if !config.scopes.iter().any(|s| s == "openid") {
            config.scopes.insert(0, "openid".to_owned());
        }

        let oidc = OidcDiscoveryJwksClient::new(
            config.id.clone(),
            config.discovery_url.clone(),
            config.discovery_cache_ttl,
            config.jwks_cache_ttl,
            clock,
        )?;

        Ok(Self { config, oidc })
    }

    async fn fetch_userinfo(
        &self,
        userinfo_endpoint: &str,
        access_token: &SecretString,
        expected_sub: &str,
    ) -> Option<OidcUserInfoResponse> {
        let resp = self
            .oidc
            .http()
            .get(userinfo_endpoint)
            .bearer_auth(access_token.expose_secret())
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let info: OidcUserInfoResponse = read_bounded_json(resp, &self.config.id, "userinfo")
            .await
            .ok()?;
        // OIDC Core §5.3.4: reject UserInfo responses whose `sub` does not match the ID token `sub`.
        if info.sub != expected_sub {
            tracing::warn!(
                provider = %self.config.id,
                "upstream userinfo 'sub' did not match ID token 'sub'; ignoring userinfo response"
            );
            return None;
        }
        Some(info)
    }
}

#[async_trait]
impl IdentityProvider for CustomOidcProvider {
    fn id(&self) -> &str {
        &self.config.id
    }

    fn display_name(&self) -> &str {
        &self.config.display_name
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
        ];
        if self.config.pkce_enabled {
            params.push(("code_challenge", req.code_challenge.as_str()));
            params.push(("code_challenge_method", "S256"));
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

        let mut form_params = vec![
            ("grant_type", "authorization_code"),
            ("code", req.code.expose_secret()),
            ("redirect_uri", req.redirect_uri.as_str()),
            ("client_id", self.config.client_id.as_str()),
            ("client_secret", self.config.client_secret.expose_secret()),
        ];
        if self.config.pkce_enabled {
            form_params.push(("code_verifier", req.code_verifier.expose_secret()));
        }

        let resp = self
            .oidc
            .http()
            .post(&discovery.token_endpoint)
            .form(&form_params)
            .send()
            .await
            .map_err(|err| {
                tracing::warn!(provider = %self.config.id, error = %err, "upstream token exchange failed");
                CoreError::Unauthorized("upstream token exchange failed".into())
            })?;

        if !resp.status().is_success() {
            tracing::warn!(
                provider = %self.config.id,
                status = %resp.status(),
                "upstream token endpoint rejected authorization code"
            );
            return Err(CoreError::Unauthorized(
                "upstream provider rejected authorization code".into(),
            ));
        }

        let token_response: OidcTokenResponse = read_bounded_json(resp, &self.config.id, "token")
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

        let mut email = claims.email;
        let mut email_verified = claims.email_verified.unwrap_or(false);
        let mut display_name = claims.name;
        let mut picture = claims.picture;
        let mut locale = claims.locale;

        let needs_userinfo =
            email.is_none() || display_name.is_none() || picture.is_none() || locale.is_none();
        if self.config.fetch_userinfo
            && needs_userinfo
            && let (Some(endpoint), Some(access_token)) = (
                discovery.userinfo_endpoint.as_deref(),
                token_response.access_token.as_ref(),
            )
            && let Some(info) = self
                .fetch_userinfo(endpoint, access_token, &claims.sub)
                .await
        {
            if email.is_none() && info.email.is_some() {
                email = info.email;
                email_verified = info.email_verified.unwrap_or(false);
            }
            if display_name.is_none() {
                display_name = info.name.or(info.preferred_username);
            }
            if picture.is_none() {
                picture = info.picture;
            }
            if locale.is_none() {
                locale = info.locale;
            }
        }

        Ok(ExternalIdentity {
            provider: self.config.id.clone(),
            provider_user_id: claims.sub,
            email,
            email_verified,
            display_name,
            avatar_url: sanitize_avatar_url(picture),
            locale,
            metadata: json!({ "issuer": discovery.issuer }),
        })
    }
}
