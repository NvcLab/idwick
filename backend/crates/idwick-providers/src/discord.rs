//! Discord OAuth2 `IdentityProvider` adapter with PKCE `S256`, bounded HTTP responses,
//! stable Discord snowflake ID mapping, and verified email handling.

use std::fmt;

use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::ports::{
    ExternalIdentity, IdentityProvider, ProviderAuthCompleteRequest, ProviderAuthStart,
    ProviderAuthStartRequest, ProviderKind,
};
use idwick_core::secrets::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::json;

use crate::common::{
    build_authorize_url, build_upstream_http_client, read_bounded_json, sanitize_avatar_url,
    validate_upstream_endpoint_url,
};

pub const DISCORD_DEFAULT_AUTHORIZE_URL: &str = "https://discord.com/oauth2/authorize";
pub const DISCORD_DEFAULT_TOKEN_URL: &str = "https://discord.com/api/oauth2/token";
pub const DISCORD_DEFAULT_API_BASE_URL: &str = "https://discord.com/api/v10";
pub const DISCORD_DEFAULT_CDN_BASE_URL: &str = "https://cdn.discordapp.com";

/// Configuration for `DiscordOAuthProvider`.
#[derive(Clone)]
pub struct DiscordOAuthConfig {
    pub client_id: String,
    pub client_secret: SecretString,
    pub authorize_url: String,
    pub token_url: String,
    pub api_base_url: String,
    pub cdn_base_url: String,
    pub scopes: Vec<String>,
}

impl DiscordOAuthConfig {
    #[must_use]
    pub fn new(client_id: impl Into<String>, client_secret: SecretString) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret,
            authorize_url: DISCORD_DEFAULT_AUTHORIZE_URL.to_owned(),
            token_url: DISCORD_DEFAULT_TOKEN_URL.to_owned(),
            api_base_url: DISCORD_DEFAULT_API_BASE_URL.to_owned(),
            cdn_base_url: DISCORD_DEFAULT_CDN_BASE_URL.to_owned(),
            scopes: vec!["identify".to_owned(), "email".to_owned()],
        }
    }
}

impl fmt::Debug for DiscordOAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscordOAuthConfig")
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("authorize_url", &self.authorize_url)
            .field("token_url", &self.token_url)
            .field("api_base_url", &self.api_base_url)
            .field("cdn_base_url", &self.cdn_base_url)
            .field("scopes", &self.scopes)
            .finish()
    }
}

#[derive(Deserialize)]
struct DiscordTokenResponse {
    access_token: Option<SecretString>,
}

#[derive(Deserialize)]
struct DiscordUserResponse {
    id: String,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    global_name: Option<String>,
    #[serde(default)]
    avatar: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    verified: Option<bool>,
    #[serde(default)]
    locale: Option<String>,
}

/// Discord OAuth2 `IdentityProvider` adapter.
pub struct DiscordOAuthProvider {
    config: DiscordOAuthConfig,
    http: reqwest::Client,
}

impl fmt::Debug for DiscordOAuthProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscordOAuthProvider")
            .field("config", &self.config)
            .finish()
    }
}

impl DiscordOAuthProvider {
    pub fn new(mut config: DiscordOAuthConfig) -> Result<Self, CoreError> {
        if config.client_id.trim().is_empty() {
            return Err(CoreError::InvalidInput(
                "discord provider client_id must not be empty".into(),
            ));
        }
        if config.client_secret.expose_secret().trim().is_empty() {
            return Err(CoreError::InvalidInput(
                "discord provider client_secret must not be empty".into(),
            ));
        }
        validate_upstream_endpoint_url(&config.authorize_url, "authorize_url", true)?;
        validate_upstream_endpoint_url(&config.token_url, "token_url", true)?;
        validate_upstream_endpoint_url(&config.api_base_url, "api_base_url", true)?;
        validate_upstream_endpoint_url(&config.cdn_base_url, "cdn_base_url", true)?;
        config.api_base_url = config.api_base_url.trim_end_matches('/').to_owned();
        config.cdn_base_url = config.cdn_base_url.trim_end_matches('/').to_owned();

        let http = build_upstream_http_client("discord")?;
        Ok(Self { config, http })
    }
}

#[async_trait]
impl IdentityProvider for DiscordOAuthProvider {
    fn id(&self) -> &str {
        "discord"
    }

    fn display_name(&self) -> &str {
        "Discord"
    }

    fn kind(&self) -> ProviderKind {
        ProviderKind::OAuth2
    }

    async fn start_auth(
        &self,
        req: &ProviderAuthStartRequest,
    ) -> Result<ProviderAuthStart, CoreError> {
        let scope = self.config.scopes.join(" ");
        let mut params = vec![
            ("response_type", "code"),
            ("client_id", self.config.client_id.as_str()),
            ("redirect_uri", req.redirect_uri.as_str()),
            ("scope", scope.as_str()),
            ("state", req.state.as_str()),
            ("code_challenge", req.code_challenge.as_str()),
            ("code_challenge_method", "S256"),
        ];
        if let Some(prompt) = req.prompt.as_deref() {
            params.push(("prompt", prompt));
        }
        Ok(ProviderAuthStart {
            authorization_url: build_authorize_url(&self.config.authorize_url, &params, true)?,
        })
    }

    async fn complete_auth(
        &self,
        req: &ProviderAuthCompleteRequest,
    ) -> Result<ExternalIdentity, CoreError> {
        let form_params = [
            ("grant_type", "authorization_code"),
            ("client_id", self.config.client_id.as_str()),
            ("client_secret", self.config.client_secret.expose_secret()),
            ("code", req.code.expose_secret()),
            ("redirect_uri", req.redirect_uri.as_str()),
            ("code_verifier", req.code_verifier.expose_secret()),
        ];

        let resp = self
            .http
            .post(&self.config.token_url)
            .form(&form_params)
            .send()
            .await
            .map_err(|err| {
                tracing::warn!(provider = "discord", error = %err, "upstream token exchange failed");
                CoreError::Unauthorized("upstream token exchange failed".into())
            })?;

        if !resp.status().is_success() {
            tracing::warn!(
                provider = "discord",
                status = %resp.status(),
                "upstream token endpoint rejected authorization code"
            );
            return Err(CoreError::Unauthorized(
                "upstream provider rejected authorization code".into(),
            ));
        }

        let token_response: DiscordTokenResponse = read_bounded_json(resp, "discord", "token")
            .await
            .map_err(|_| CoreError::Unauthorized("upstream token response was malformed".into()))?;

        let access_token = token_response.access_token.ok_or_else(|| {
            CoreError::Unauthorized("upstream token response missing access_token".into())
        })?;

        let user_url = format!("{}/users/@me", self.config.api_base_url);
        let user_resp = self
            .http
            .get(&user_url)
            .bearer_auth(access_token.expose_secret())
            .send()
            .await
            .map_err(|err| {
                tracing::warn!(provider = "discord", error = %err, "failed to fetch discord user profile");
                CoreError::Unauthorized("failed to fetch upstream user profile".into())
            })?;

        if !user_resp.status().is_success() {
            tracing::warn!(
                provider = "discord",
                status = %user_resp.status(),
                "discord user endpoint returned non-2xx status"
            );
            return Err(CoreError::Unauthorized(
                "failed to fetch upstream user profile".into(),
            ));
        }

        let user: DiscordUserResponse = read_bounded_json(user_resp, "discord", "users/@me")
            .await
            .map_err(|_| CoreError::Unauthorized("upstream user response was malformed".into()))?;

        let user_id = user.id.trim().to_owned();
        if user_id.is_empty() || !user_id.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CoreError::Unauthorized(
                "upstream discord user id must be a numeric snowflake".into(),
            ));
        }

        let avatar_url = user
            .avatar
            .as_deref()
            .map(str::trim)
            .filter(|hash| {
                !hash.is_empty()
                    && hash.len() <= 64
                    && hash.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
            .map(|hash| format!("{}/avatars/{user_id}/{hash}.png", self.config.cdn_base_url));

        let display_name = user
            .global_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                user.username
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .map(str::to_owned);

        let email = user
            .email
            .map(|e| e.trim().to_owned())
            .filter(|e| !e.is_empty());

        let metadata = match user.username {
            Some(username) if !username.trim().is_empty() => {
                json!({ "username": username.trim() })
            }
            _ => json!({}),
        };

        Ok(ExternalIdentity {
            provider: "discord".to_owned(),
            provider_user_id: user_id,
            email,
            email_verified: user.verified.unwrap_or(false),
            display_name,
            avatar_url: sanitize_avatar_url(avatar_url),
            locale: user.locale,
            metadata,
        })
    }
}
