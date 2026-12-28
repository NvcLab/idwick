use std::collections::HashSet;
use std::sync::Arc;

use anyhow::Context;
use idwick_core::clock::Clock;
use idwick_core::domain::{
    OAuthClient, TelegramBot, validate_telegram_bot_token, validate_telegram_bot_username,
};
#[cfg(feature = "provider-oidc")]
use idwick_core::ports::IdentityProvider;
use idwick_core::ports::KeyCipher;
use idwick_core::{ExposeSecret, TelegramBotId};
use idwick_providers::ProviderRegistry;
#[cfg(feature = "provider-apple")]
use idwick_providers::{AppleOidcConfig, AppleOidcProvider};
#[cfg(feature = "provider-oidc")]
use idwick_providers::{CustomOidcConfig, CustomOidcProvider};
#[cfg(feature = "provider-discord")]
use idwick_providers::{DiscordOAuthConfig, DiscordOAuthProvider};
#[cfg(feature = "provider-github")]
use idwick_providers::{GitHubOAuthConfig, GitHubOAuthProvider};
#[cfg(feature = "provider-google")]
use idwick_providers::{GoogleOidcConfig, GoogleOidcProvider};
#[cfg(feature = "provider-telegram")]
use idwick_providers::{TelegramOidcConfig, TelegramOidcProvider};
use time::OffsetDateTime;

use super::AppConfig;

impl AppConfig {
    /// Builds the runtime `ProviderRegistry` from enabled declarative provider settings.
    pub fn build_provider_registry(
        &self,
        clock: Arc<dyn Clock>,
    ) -> anyhow::Result<ProviderRegistry> {
        #[cfg_attr(
            not(any(
                feature = "provider-google",
                feature = "provider-github",
                feature = "provider-discord",
                feature = "provider-apple",
                feature = "provider-oidc",
                feature = "provider-telegram"
            )),
            allow(unused_mut)
        )]
        let mut registry = ProviderRegistry::new();

        if self.providers.google.enabled {
            #[cfg(feature = "provider-google")]
            {
                let mut google_cfg = GoogleOidcConfig::new(
                    self.providers.google.client_id.trim(),
                    self.providers.google.client_secret.clone(),
                );
                google_cfg.discovery_url = self.providers.google.discovery_url.trim().to_owned();
                if !self.providers.google.scopes.is_empty() {
                    google_cfg.scopes = self.providers.google.scopes.clone();
                }
                google_cfg.hosted_domain = self.providers.google.hosted_domain.clone();

                let provider =
                    GoogleOidcProvider::new(google_cfg, Arc::clone(&clock)).map_err(|err| {
                        anyhow::anyhow!("failed to initialize google provider: {err}")
                    })?;
                registry.register(Arc::new(provider));
            }
            #[cfg(not(feature = "provider-google"))]
            {
                anyhow::bail!(
                    "providers.google.enabled is true, but idwick was compiled without the 'provider-google' feature"
                );
            }
        }

        if self.providers.github.enabled {
            #[cfg(feature = "provider-github")]
            {
                let mut github_cfg = GitHubOAuthConfig::new(
                    self.providers.github.client_id.trim(),
                    self.providers.github.client_secret.clone(),
                );
                github_cfg.authorize_url = self.providers.github.authorize_url.trim().to_owned();
                github_cfg.token_url = self.providers.github.token_url.trim().to_owned();
                github_cfg.api_base_url = self.providers.github.api_base_url.trim().to_owned();
                if !self.providers.github.scopes.is_empty() {
                    github_cfg.scopes = self.providers.github.scopes.clone();
                }
                let provider = GitHubOAuthProvider::new(github_cfg).map_err(|err| {
                    anyhow::anyhow!("failed to initialize github provider: {err}")
                })?;
                registry.register(Arc::new(provider));
            }
            #[cfg(not(feature = "provider-github"))]
            {
                anyhow::bail!(
                    "providers.github.enabled is true, but idwick was compiled without the 'provider-github' feature"
                );
            }
        }

        if self.providers.discord.enabled {
            #[cfg(feature = "provider-discord")]
            {
                let mut discord_cfg = DiscordOAuthConfig::new(
                    self.providers.discord.client_id.trim(),
                    self.providers.discord.client_secret.clone(),
                );
                discord_cfg.authorize_url = self.providers.discord.authorize_url.trim().to_owned();
                discord_cfg.token_url = self.providers.discord.token_url.trim().to_owned();
                discord_cfg.api_base_url = self.providers.discord.api_base_url.trim().to_owned();
                discord_cfg.cdn_base_url = self.providers.discord.cdn_base_url.trim().to_owned();
                if !self.providers.discord.scopes.is_empty() {
                    discord_cfg.scopes = self.providers.discord.scopes.clone();
                }
                let provider = DiscordOAuthProvider::new(discord_cfg).map_err(|err| {
                    anyhow::anyhow!("failed to initialize discord provider: {err}")
                })?;
                registry.register(Arc::new(provider));
            }
            #[cfg(not(feature = "provider-discord"))]
            {
                anyhow::bail!(
                    "providers.discord.enabled is true, but idwick was compiled without the 'provider-discord' feature"
                );
            }
        }

        if self.providers.apple.enabled {
            #[cfg(feature = "provider-apple")]
            {
                let mut apple_cfg = AppleOidcConfig::new(
                    self.providers.apple.client_id.trim(),
                    self.providers.apple.team_id.trim(),
                    self.providers.apple.key_id.trim(),
                    self.providers.apple.private_key_pem.clone(),
                );
                apple_cfg.discovery_url = self.providers.apple.discovery_url.trim().to_owned();
                apple_cfg.token_audience = self.providers.apple.token_audience.trim().to_owned();
                apple_cfg.client_secret_ttl_secs = self.providers.apple.client_secret_ttl_secs;
                if !self.providers.apple.scopes.is_empty() {
                    apple_cfg.scopes = self.providers.apple.scopes.clone();
                }
                let provider = AppleOidcProvider::new(apple_cfg, Arc::clone(&clock))
                    .map_err(|err| anyhow::anyhow!("failed to initialize apple provider: {err}"))?;
                registry.register(Arc::new(provider));
            }
            #[cfg(not(feature = "provider-apple"))]
            {
                anyhow::bail!(
                    "providers.apple.enabled is true, but idwick was compiled without the 'provider-apple' feature"
                );
            }
        }

        if self.providers.telegram.enabled
            && !self.providers.telegram.oidc.client_id.trim().is_empty()
            && !self
                .providers
                .telegram
                .oidc
                .client_secret
                .expose_secret()
                .trim()
                .is_empty()
        {
            #[cfg(feature = "provider-telegram")]
            {
                let mut tg_oidc_cfg = TelegramOidcConfig::new(
                    self.providers.telegram.oidc.client_id.trim(),
                    self.providers.telegram.oidc.client_secret.clone(),
                );
                tg_oidc_cfg.discovery_url =
                    self.providers.telegram.oidc.discovery_url.trim().to_owned();
                if !self.providers.telegram.oidc.scopes.is_empty() {
                    tg_oidc_cfg.scopes = self.providers.telegram.oidc.scopes.clone();
                }

                let provider =
                    TelegramOidcProvider::new(tg_oidc_cfg, Arc::clone(&clock)).map_err(|err| {
                        anyhow::anyhow!("failed to initialize telegram OIDC provider: {err}")
                    })?;
                registry.register(Arc::new(provider));
            }
            #[cfg(not(feature = "provider-telegram"))]
            {
                anyhow::bail!(
                    "providers.telegram.enabled is true, but idwick was compiled without the 'provider-telegram' feature"
                );
            }
        }

        #[cfg(feature = "provider-oidc")]
        let mut seen_custom_ids: HashSet<String> = HashSet::new();
        for entry in &self.providers.custom_oidc {
            if !entry.enabled {
                continue;
            }
            #[cfg(feature = "provider-oidc")]
            {
                let discovery_url = match (
                    entry
                        .discovery_url
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    entry
                        .issuer_url
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                ) {
                    (Some(disc), _) => disc.to_owned(),
                    (None, Some(iss)) => {
                        format!(
                            "{}/.well-known/openid-configuration",
                            iss.trim_end_matches('/')
                        )
                    }
                    (None, None) => {
                        anyhow::bail!(
                            "providers.custom_oidc entry '{}' must specify either discovery_url or issuer_url",
                            entry.id
                        );
                    }
                };

                let mut custom_cfg = CustomOidcConfig::new(
                    entry.id.trim(),
                    entry.display_name.trim(),
                    entry.client_id.trim(),
                    entry.client_secret.clone(),
                    discovery_url,
                );
                if !entry.scopes.is_empty() {
                    custom_cfg.scopes = entry.scopes.clone();
                }
                custom_cfg.pkce_enabled = entry.pkce_enabled;
                custom_cfg.fetch_userinfo = entry.fetch_userinfo;

                let provider =
                    CustomOidcProvider::new(custom_cfg, Arc::clone(&clock)).map_err(|err| {
                        anyhow::anyhow!(
                            "failed to initialize custom OIDC provider '{}': {err}",
                            entry.id
                        )
                    })?;
                if !seen_custom_ids.insert(provider.id().to_owned()) {
                    anyhow::bail!(
                        "duplicate custom OIDC provider id '{}' in providers.custom_oidc",
                        provider.id()
                    );
                }
                registry.register(Arc::new(provider));
            }
            #[cfg(not(feature = "provider-oidc"))]
            {
                anyhow::bail!(
                    "providers.custom_oidc entry '{}' is enabled, but idwick was compiled without the 'provider-oidc' feature",
                    entry.id
                );
            }
        }

        let _ = clock;
        Ok(registry)
    }

    /// Encrypts and converts declaratively configured Telegram bots into domain entities stamped at `now`.
    pub fn declarative_telegram_bots(
        &self,
        cipher: &dyn KeyCipher,
        now: OffsetDateTime,
    ) -> anyhow::Result<Vec<TelegramBot>> {
        let mut bots = Vec::with_capacity(self.providers.telegram.bots.len());
        let mut seen = HashSet::with_capacity(self.providers.telegram.bots.len());
        for entry in &self.providers.telegram.bots {
            let bot_id = TelegramBotId::new(entry.bot_id.trim()).with_context(|| {
                format!("invalid providers.telegram.bots bot_id '{}'", entry.bot_id)
            })?;
            if !seen.insert(bot_id.clone()) {
                anyhow::bail!(
                    "duplicate bot_id '{}' in providers.telegram.bots",
                    bot_id.as_str()
                );
            }
            let bot_username =
                validate_telegram_bot_username(&entry.bot_username).with_context(|| {
                    format!(
                        "invalid bot_username '{}' for telegram bot '{}'",
                        entry.bot_username,
                        bot_id.as_str()
                    )
                })?;
            let token = validate_telegram_bot_token(entry.bot_token.expose_secret()).with_context(
                || format!("invalid bot_token for telegram bot '{}'", bot_id.as_str()),
            )?;
            let (kek_version, bot_token_encrypted) = cipher
                .encrypt(token.as_bytes())
                .map_err(|err| anyhow::anyhow!("failed to encrypt telegram bot token: {err}"))?;
            bots.push(TelegramBot {
                bot_id,
                bot_username,
                kek_version,
                bot_token_encrypted,
                enabled: entry.enabled,
                created_at: now,
                updated_at: now,
            });
        }
        Ok(bots)
    }

    /// Converts all declaratively configured OAuth clients into domain entities stamped at `now`.
    pub fn declarative_oauth_clients(
        &self,
        now: OffsetDateTime,
    ) -> anyhow::Result<Vec<OAuthClient>> {
        self.oauth_clients
            .iter()
            .map(|cfg| cfg.to_domain(now))
            .collect()
    }
}
