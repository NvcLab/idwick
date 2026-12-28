//! GitHub OAuth2 `IdentityProvider` adapter with PKCE `S256`, bounded HTTP responses,
//! stable numeric user ID mapping, and primary verified email resolution.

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

pub const GITHUB_DEFAULT_AUTHORIZE_URL: &str = "https://github.com/login/oauth/authorize";
pub const GITHUB_DEFAULT_TOKEN_URL: &str = "https://github.com/login/oauth/access_token";
pub const GITHUB_DEFAULT_API_BASE_URL: &str = "https://api.github.com";

/// Configuration for `GitHubOAuthProvider`.
#[derive(Clone)]
pub struct GitHubOAuthConfig {
    pub client_id: String,
    pub client_secret: SecretString,
    pub authorize_url: String,
    pub token_url: String,
    pub api_base_url: String,
    pub scopes: Vec<String>,
}

impl GitHubOAuthConfig {
    #[must_use]
    pub fn new(client_id: impl Into<String>, client_secret: SecretString) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret,
            authorize_url: GITHUB_DEFAULT_AUTHORIZE_URL.to_owned(),
            token_url: GITHUB_DEFAULT_TOKEN_URL.to_owned(),
            api_base_url: GITHUB_DEFAULT_API_BASE_URL.to_owned(),
            scopes: vec!["read:user".to_owned(), "user:email".to_owned()],
        }
    }
}

impl fmt::Debug for GitHubOAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitHubOAuthConfig")
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("authorize_url", &self.authorize_url)
            .field("token_url", &self.token_url)
            .field("api_base_url", &self.api_base_url)
            .field("scopes", &self.scopes)
            .finish()
    }
}

#[derive(Deserialize)]
struct GitHubTokenResponse {
    access_token: Option<SecretString>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
struct GitHubUserResponse {
    id: u64,
    #[serde(default)]
    login: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    avatar_url: Option<String>,
}

#[derive(Deserialize)]
struct GitHubEmailEntry {
    email: String,
    #[serde(default)]
    primary: bool,
    #[serde(default)]
    verified: bool,
}

/// GitHub OAuth2 `IdentityProvider` adapter.
pub struct GitHubOAuthProvider {
    config: GitHubOAuthConfig,
    http: reqwest::Client,
}

impl fmt::Debug for GitHubOAuthProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitHubOAuthProvider")
            .field("config", &self.config)
            .finish()
    }
}

impl GitHubOAuthProvider {
    pub fn new(mut config: GitHubOAuthConfig) -> Result<Self, CoreError> {
        if config.client_id.trim().is_empty() {
            return Err(CoreError::InvalidInput(
                "github provider client_id must not be empty".into(),
            ));
        }
        if config.client_secret.expose_secret().trim().is_empty() {
            return Err(CoreError::InvalidInput(
                "github provider client_secret must not be empty".into(),
            ));
        }
        validate_upstream_endpoint_url(&config.authorize_url, "authorize_url", true)?;
        validate_upstream_endpoint_url(&config.token_url, "token_url", true)?;
        validate_upstream_endpoint_url(&config.api_base_url, "api_base_url", true)?;
        config.api_base_url = config.api_base_url.trim_end_matches('/').to_owned();

        let http = build_upstream_http_client("github")?;
        Ok(Self { config, http })
    }

    async fn fetch_primary_email(&self, access_token: &SecretString) -> Option<(String, bool)> {
        if !self.config.scopes.iter().any(|s| s == "user:email") {
            return None;
        }
        let emails_url = format!("{}/user/emails", self.config.api_base_url);
        let resp = self
            .http
            .get(&emails_url)
            .bearer_auth(access_token.expose_secret())
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let entries: Vec<GitHubEmailEntry> = read_bounded_json(resp, "github", "user/emails")
            .await
            .ok()?;

        // Prefer primary verified email, then any verified email, then primary unverified email.
        entries
            .iter()
            .find(|e| e.primary && e.verified && !e.email.trim().is_empty())
            .or_else(|| {
                entries
                    .iter()
                    .find(|e| e.verified && !e.email.trim().is_empty())
            })
            .or_else(|| {
                entries
                    .iter()
                    .find(|e| e.primary && !e.email.trim().is_empty())
            })
            .map(|e| (e.email.trim().to_owned(), e.verified))
    }
}

#[async_trait]
impl IdentityProvider for GitHubOAuthProvider {
    fn id(&self) -> &str {
        "github"
    }

    fn display_name(&self) -> &str {
        "GitHub"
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
            ("client_id", self.config.client_id.as_str()),
            ("client_secret", self.config.client_secret.expose_secret()),
            ("code", req.code.expose_secret()),
            ("redirect_uri", req.redirect_uri.as_str()),
            ("code_verifier", req.code_verifier.expose_secret()),
        ];

        let resp = self
            .http
            .post(&self.config.token_url)
            .header(reqwest::header::ACCEPT, "application/json")
            .form(&form_params)
            .send()
            .await
            .map_err(|err| {
                tracing::warn!(provider = "github", error = %err, "upstream token exchange failed");
                CoreError::Unauthorized("upstream token exchange failed".into())
            })?;

        if !resp.status().is_success() {
            tracing::warn!(
                provider = "github",
                status = %resp.status(),
                "upstream token endpoint rejected authorization code"
            );
            return Err(CoreError::Unauthorized(
                "upstream provider rejected authorization code".into(),
            ));
        }

        let token_response: GitHubTokenResponse = read_bounded_json(resp, "github", "token")
            .await
            .map_err(|_| CoreError::Unauthorized("upstream token response was malformed".into()))?;

        if token_response.error.is_some() {
            return Err(CoreError::Unauthorized(
                "upstream provider rejected authorization code".into(),
            ));
        }

        let access_token = token_response.access_token.ok_or_else(|| {
            CoreError::Unauthorized("upstream token response missing access_token".into())
        })?;

        let user_url = format!("{}/user", self.config.api_base_url);
        let user_resp = self
            .http
            .get(&user_url)
            .bearer_auth(access_token.expose_secret())
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await
            .map_err(|err| {
                tracing::warn!(provider = "github", error = %err, "failed to fetch github user profile");
                CoreError::Unauthorized("failed to fetch upstream user profile".into())
            })?;

        if !user_resp.status().is_success() {
            tracing::warn!(
                provider = "github",
                status = %user_resp.status(),
                "github user endpoint returned non-2xx status"
            );
            return Err(CoreError::Unauthorized(
                "failed to fetch upstream user profile".into(),
            ));
        }

        let user: GitHubUserResponse = read_bounded_json(user_resp, "github", "user")
            .await
            .map_err(|_| CoreError::Unauthorized("upstream user response was malformed".into()))?;

        if user.id == 0 {
            return Err(CoreError::Unauthorized(
                "upstream user response missing valid numeric id".into(),
            ));
        }

        let (email, email_verified) =
            if let Some((addr, verified)) = self.fetch_primary_email(&access_token).await {
                (Some(addr), verified)
            } else {
                let fallback = user
                    .email
                    .map(|e| e.trim().to_owned())
                    .filter(|e| !e.is_empty());
                (fallback, false)
            };

        let display_name = user
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                user.login
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .map(str::to_owned);

        let metadata = match user.login {
            Some(login) if !login.trim().is_empty() => json!({ "login": login.trim() }),
            _ => json!({}),
        };

        Ok(ExternalIdentity {
            provider: "github".to_owned(),
            provider_user_id: user.id.to_string(),
            email,
            email_verified,
            display_name,
            avatar_url: sanitize_avatar_url(user.avatar_url),
            locale: None,
            metadata,
        })
    }
}
