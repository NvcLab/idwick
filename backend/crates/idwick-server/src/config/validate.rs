use std::collections::HashSet;
use std::path::PathBuf;

use anyhow::Context;
use idwick_core::{ExposeSecret, SecretString, TelegramBotId};
use idwick_crypto::{AesGcmCipher, KeyRotationPolicy, SigningAlgorithm};
use idwick_oidc::{OidcConfig, validate_redirect_uri_syntax};
#[cfg(feature = "provider-telegram")]
use idwick_providers::{TelegramBotApiClient, validate_telegram_endpoint_url};
use ipnet::IpNet;
use time::OffsetDateTime;

use super::security::validate_impersonation_config;
use super::{
    AppConfig, DatabaseBackend, RuntimeConfig, TelegramRuntimeConfig, default_ui_dir,
    validate_anti_abuse_config, validate_branding, validate_email_config, validate_mcp_config,
    validate_mcp_gateway_config, validate_password_config, validate_pat_config,
    validate_privacy_config, validate_registration_config, validate_security_alerts_config,
    validate_security_config, validate_webauthn_config,
};

impl AppConfig {
    /// Validates configuration invariants (fail-fast on missing/invalid `MASTER_ENCRYPTION_KEY`, etc.).
    pub fn validate(&self) -> anyhow::Result<()> {
        self.validate_with_options(true, true, true)
    }

    pub(super) fn validate_with_options(
        &self,
        require_database: bool,
        require_valkey: bool,
        require_crypto: bool,
    ) -> anyhow::Result<()> {
        if require_database && self.database.url.expose_secret().trim().is_empty() {
            anyhow::bail!("database.url (or DATABASE_URL) must be configured");
        }
        if let Some(db_backend) = self.database_backend()?
            && db_backend == DatabaseBackend::Sqlite
        {
            #[cfg(not(feature = "sqlite"))]
            {
                anyhow::bail!(
                    "database.url uses sqlite://, but idwick was compiled without the 'sqlite' feature"
                );
            }
        }
        if self.database.max_connections == 0 {
            anyhow::bail!("database.max_connections must be greater than zero");
        }
        if self.database.connect_timeout_secs == 0 {
            anyhow::bail!("database.connect_timeout_secs must be greater than zero");
        }
        if require_valkey {
            let _ = self.resolved_cache_backend()?;
        }
        if self.valkey.command_timeout_secs == 0 {
            anyhow::bail!("valkey.command_timeout_secs must be greater than zero");
        }
        // Fail fast if MASTER_ENCRYPTION_KEY or rotation policy is missing/invalid.
        if require_crypto
            || !self
                .crypto
                .master_encryption_key
                .expose_secret()
                .trim()
                .is_empty()
        {
            self.build_key_cipher()
                .context("invalid crypto configuration (check MASTER_ENCRYPTION_KEY)")?;
        }
        self.key_rotation_policy()
            .context("invalid key rotation policy configuration")?;
        self.runtime_config()
            .context("invalid OIDC / proxy / rate-limit runtime configuration")?;
        if self.retention.audit_retention_days == 0 || self.retention.audit_retention_days > 365_000
        {
            anyhow::bail!("retention.audit_retention_days must be between 1 and 365000");
        }
        if self.retention.cleanup_interval_secs == 0 {
            anyhow::bail!("retention.cleanup_interval_secs must be greater than zero");
        }
        if self.observability.metrics.enabled {
            if self.observability.metrics.host.trim().is_empty() {
                anyhow::bail!("observability.metrics.host (or METRICS_HOST) must not be empty");
            }
            if self.observability.metrics.port == 0 {
                anyhow::bail!("observability.metrics.port (or METRICS_PORT) must be > 0");
            }
        }
        if !(0.0..=1.0).contains(&self.observability.sentry_traces_sample_rate)
            || self.observability.sentry_traces_sample_rate.is_nan()
        {
            anyhow::bail!(
                "observability.sentry_traces_sample_rate (or SENTRY_TRACES_SAMPLE_RATE) must be between 0.0 and 1.0"
            );
        }
        if !(0.0..=1.0).contains(&self.observability.otel_traces_sampler_arg)
            || self.observability.otel_traces_sampler_arg.is_nan()
        {
            anyhow::bail!(
                "observability.otel_traces_sampler_arg (or OTEL_TRACES_SAMPLER_ARG) must be between 0.0 and 1.0"
            );
        }
        if let Some(endpoint) = self
            .observability
            .otlp_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|ep| !ep.is_empty())
        {
            let parsed = url::Url::parse(endpoint).with_context(|| {
                format!(
                    "observability.otlp_endpoint (or OTEL_EXPORTER_OTLP_ENDPOINT) is not a valid URL: '{endpoint}'"
                )
            })?;
            if !matches!(parsed.scheme(), "http" | "https") {
                anyhow::bail!(
                    "observability.otlp_endpoint (or OTEL_EXPORTER_OTLP_ENDPOINT) must use http:// or https://"
                );
            }
        }
        if let Some(path) = self.geoip.mmdb_path.as_deref()
            && !path.as_os_str().is_empty()
        {
            #[cfg(not(feature = "geoip"))]
            {
                anyhow::bail!(
                    "geoip.mmdb_path (or GEOIP_MMDB_PATH) is set to '{}', but idwick was compiled without the 'geoip' feature",
                    path.display()
                );
            }
        }
        if self.providers.google.enabled {
            #[cfg(not(feature = "provider-google"))]
            {
                anyhow::bail!(
                    "providers.google.enabled is true, but idwick was compiled without the 'provider-google' feature"
                );
            }
            #[cfg(feature = "provider-google")]
            {
                if self.providers.google.client_id.trim().is_empty() {
                    anyhow::bail!(
                        "providers.google.client_id (or GOOGLE_CLIENT_ID) must be configured when Google provider is enabled"
                    );
                }
                if self
                    .providers
                    .google
                    .client_secret
                    .expose_secret()
                    .trim()
                    .is_empty()
                {
                    anyhow::bail!(
                        "providers.google.client_secret (or GOOGLE_CLIENT_SECRET) must be configured when Google provider is enabled"
                    );
                }
                let parsed_discovery = url::Url::parse(&self.providers.google.discovery_url)
                    .context("invalid providers.google.discovery_url")?;
                let is_loopback_http = parsed_discovery.scheme() == "http"
                    && matches!(
                        parsed_discovery.host_str(),
                        Some("localhost" | "127.0.0.1" | "[::1]" | "::1")
                    );
                if parsed_discovery.scheme() != "https" && !is_loopback_http {
                    anyhow::bail!(
                        "providers.google.discovery_url must use https:// (http:// is only permitted for loopback)"
                    );
                }
            }
        }
        let mut seen_clients = HashSet::with_capacity(self.oauth_clients.len());
        for client in &self.oauth_clients {
            let domain_client = client.to_domain(OffsetDateTime::UNIX_EPOCH)?;
            if !seen_clients.insert(domain_client.client_id.as_str().to_owned()) {
                anyhow::bail!(
                    "duplicate client_id '{}' in oauth_clients configuration",
                    domain_client.client_id
                );
            }
        }
        Ok(())
    }

    /// Builds the versioned `AesGcmCipher` from `MASTER_ENCRYPTION_KEY` and any configured previous KEKs.
    pub fn build_key_cipher(&self) -> anyhow::Result<AesGcmCipher> {
        if self
            .crypto
            .previous_encryption_keys
            .contains_key(&self.crypto.kek_version)
        {
            anyhow::bail!(
                "crypto.previous_encryption_keys must not contain active kek_version {}",
                self.crypto.kek_version
            );
        }
        let mut keys = self.crypto.previous_encryption_keys.clone();
        keys.insert(
            self.crypto.kek_version,
            self.crypto.master_encryption_key.clone(),
        );
        AesGcmCipher::from_versioned_keys(self.crypto.kek_version, &keys)
            .map_err(|err| anyhow::anyhow!("{err}"))
    }

    /// Builds the `KeyRotationPolicy` from configured token TTL, buffer, and JWKS cache TTL.
    pub fn key_rotation_policy(&self) -> anyhow::Result<KeyRotationPolicy> {
        KeyRotationPolicy::from_secs(
            SigningAlgorithm::EdDsa,
            self.crypto.max_token_ttl_secs,
            self.crypto.key_rotation_buffer_secs,
            self.crypto.jwks_cache_ttl_secs,
        )
        .map_err(|err| anyhow::anyhow!("{err}"))
    }

    /// Builds the hot-reloadable `RuntimeConfig` (validating OIDC issuer, TTLs, CIDRs, and rate limits).
    pub fn runtime_config(&self) -> anyhow::Result<RuntimeConfig> {
        let access_ttl = i64::try_from(self.oidc.access_token_ttl_secs)
            .context("oidc.access_token_ttl_secs out of range")?;
        let id_ttl = i64::try_from(self.oidc.id_token_ttl_secs)
            .context("oidc.id_token_ttl_secs out of range")?;
        let refresh_ttl = i64::try_from(self.oidc.refresh_token_ttl_secs)
            .context("oidc.refresh_token_ttl_secs out of range")?;
        let code_ttl = i64::try_from(self.oidc.auth_code_ttl_secs)
            .context("oidc.auth_code_ttl_secs out of range")?;
        let device_code_ttl = i64::try_from(self.oidc.device_code_ttl_secs)
            .context("oidc.device_code_ttl_secs out of range")?;
        let device_poll_interval = i64::try_from(self.oidc.device_poll_interval_secs)
            .context("oidc.device_poll_interval_secs out of range")?;
        let par_ttl = i64::try_from(self.oidc.par_ttl_seconds)
            .context("oidc.par_ttl_seconds out of range")?;

        let oidc = OidcConfig::new(
            &self.oidc.issuer,
            time::Duration::seconds(access_ttl),
            time::Duration::seconds(id_ttl),
            time::Duration::seconds(refresh_ttl),
            time::Duration::seconds(code_ttl),
        )
        .and_then(|cfg| {
            cfg.with_device_config(
                time::Duration::seconds(device_code_ttl),
                time::Duration::seconds(device_poll_interval),
                self.oidc.device_verification_url.clone(),
            )
        })
        .and_then(|cfg| {
            cfg.with_par_config(
                time::Duration::seconds(par_ttl),
                self.oidc.require_pushed_authorization_requests,
            )
        })
        .map_err(|err| anyhow::anyhow!("{err}"))?;

        let cookie_name = self.oidc.session_cookie_name.trim();
        if cookie_name.is_empty()
            || !cookie_name.bytes().all(|b| {
                b.is_ascii_graphic()
                    && !matches!(
                        b,
                        b'(' | b')'
                            | b'<'
                            | b'>'
                            | b'@'
                            | b','
                            | b';'
                            | b':'
                            | b'\\'
                            | b'"'
                            | b'/'
                            | b'['
                            | b']'
                            | b'?'
                            | b'='
                            | b'{'
                            | b'}'
                    )
            })
        {
            anyhow::bail!("oidc.session_cookie_name must be a valid RFC 6265 cookie token name");
        }

        let validated_login_url = match self.oidc.login_url.as_deref() {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control()) {
                    anyhow::bail!("oidc.login_url must not be empty or contain control characters");
                }
                if trimmed.starts_with('/') {
                    if trimmed.starts_with("//")
                        || trimmed.contains('\\')
                        || trimmed.contains('#')
                        || trimmed.bytes().any(|b| b.is_ascii_whitespace())
                        || axum::http::HeaderValue::from_str(trimmed).is_err()
                    {
                        anyhow::bail!(
                            "relative oidc.login_url must be a valid HTTP header value without '//', '\\', '#', or whitespace"
                        );
                    }
                } else {
                    validate_redirect_uri_syntax(trimmed)
                        .map_err(|err| anyhow::anyhow!("invalid oidc.login_url: {err}"))?;
                }
                Some(trimmed.to_owned())
            }
            None => None,
        };

        if self.oidc.access_token_ttl_secs > self.crypto.max_token_ttl_secs
            || self.oidc.id_token_ttl_secs > self.crypto.max_token_ttl_secs
        {
            anyhow::bail!(
                "oidc access_token_ttl_secs and id_token_ttl_secs must not exceed crypto.max_token_ttl_secs ({})",
                self.crypto.max_token_ttl_secs
            );
        }

        let client_ip_header = self.proxy.client_ip_header.trim();
        if client_ip_header.is_empty()
            || axum::http::header::HeaderName::from_bytes(client_ip_header.as_bytes()).is_err()
        {
            anyhow::bail!("proxy.client_ip_header must be a valid HTTP header name");
        }

        let mut trusted_proxies = Vec::with_capacity(self.proxy.trusted_proxies.len());
        for raw_cidr in &self.proxy.trusted_proxies {
            let trimmed = raw_cidr.trim();
            let parsed = trimmed.parse::<IpNet>().with_context(|| {
                format!("invalid CIDR '{trimmed}' in proxy.trusted_proxies / TRUSTED_PROXIES")
            })?;
            trusted_proxies.push(parsed);
        }

        if self.rate_limit.token_max_requests == 0 || self.rate_limit.token_window_secs == 0 {
            anyhow::bail!("rate_limit token_max_requests and token_window_secs must be > 0");
        }
        if self.rate_limit.auth_max_requests == 0 || self.rate_limit.auth_window_secs == 0 {
            anyhow::bail!("rate_limit auth_max_requests and auth_window_secs must be > 0");
        }

        const MAX_SESSION_TTL_SECS: u64 = 365 * 24 * 60 * 60;
        if self.oidc.session_ttl_secs == 0 || self.oidc.session_ttl_secs > MAX_SESSION_TTL_SECS {
            anyhow::bail!(
                "oidc.session_ttl_secs must be between 1 and {MAX_SESSION_TTL_SECS} seconds"
            );
        }
        let session_ttl = i64::try_from(self.oidc.session_ttl_secs)
            .context("oidc.session_ttl_secs out of range")?;

        let csrf_cookie_name = self.oidc.csrf_cookie_name.trim();
        if csrf_cookie_name.is_empty()
            || !csrf_cookie_name.bytes().all(|b| {
                b.is_ascii_graphic()
                    && !matches!(
                        b,
                        b'(' | b')'
                            | b'<'
                            | b'>'
                            | b'@'
                            | b','
                            | b';'
                            | b':'
                            | b'\\'
                            | b'"'
                            | b'/'
                            | b'['
                            | b']'
                            | b'?'
                            | b'='
                            | b'{'
                            | b'}'
                    )
            })
        {
            anyhow::bail!("oidc.csrf_cookie_name must be a valid RFC 6265 cookie token name");
        }

        if cookie_name == csrf_cookie_name
            || cookie_name == crate::http::session::AUTH_TX_COOKIE_NAME
            || csrf_cookie_name == crate::http::session::AUTH_TX_COOKIE_NAME
        {
            anyhow::bail!(
                "oidc.session_cookie_name, oidc.csrf_cookie_name, and internal '{}' cookie must have distinct names",
                crate::http::session::AUTH_TX_COOKIE_NAME
            );
        }

        let mut forward_auth_allowed_origins =
            Vec::with_capacity(self.proxy.forward_auth_allowed_origins.len());
        for raw_origin in &self.proxy.forward_auth_allowed_origins {
            let trimmed = raw_origin.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parsed = url::Url::parse(trimmed).with_context(|| {
                format!(
                    "invalid origin '{trimmed}' in proxy.forward_auth_allowed_origins / FORWARD_AUTH_ALLOWED_ORIGINS"
                )
            })?;
            if !matches!(parsed.scheme(), "https" | "http")
                || parsed.host_str().is_none()
                || !parsed.username().is_empty()
                || parsed.password().is_some()
                || parsed.query().is_some()
                || parsed.fragment().is_some()
                || (parsed.path() != "/" && !parsed.path().is_empty())
            {
                anyhow::bail!(
                    "forward_auth_allowed_origins entry '{trimmed}' must be a bare http(s)://host[:port] origin"
                );
            }
            let canonical = parsed.origin().ascii_serialization();
            if canonical == "null" {
                anyhow::bail!("forward_auth_allowed_origins entry '{trimmed}' has opaque origin");
            }
            if !forward_auth_allowed_origins.contains(&canonical) {
                forward_auth_allowed_origins.push(canonical);
            }
        }

        let internal_api_key = self
            .internal
            .api_key
            .as_ref()
            .map(|s| s.expose_secret().trim().to_owned())
            .filter(|s| !s.is_empty())
            .map(SecretString::from);
        if let Some(ref key) = internal_api_key
            && key.expose_secret().len() < 16
        {
            anyhow::bail!(
                "internal.api_key (or INTERNAL_API_KEY) must be at least 16 characters when configured"
            );
        }

        let branding = validate_branding(&self.branding)?;
        let ui_dir = self
            .server
            .ui_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(default_ui_dir);

        let tg = &self.providers.telegram;
        let tg_oidc_has_id = !tg.oidc.client_id.trim().is_empty();
        let tg_oidc_has_secret = !tg.oidc.client_secret.expose_secret().trim().is_empty();
        if tg_oidc_has_id != tg_oidc_has_secret {
            anyhow::bail!(
                "providers.telegram.oidc.client_id and client_secret must both be set when configuring Telegram OIDC"
            );
        }
        let tg_oidc_enabled = tg.enabled && tg_oidc_has_id && tg_oidc_has_secret;
        if tg.enabled {
            #[cfg(not(feature = "provider-telegram"))]
            {
                anyhow::bail!(
                    "providers.telegram.enabled is true, but idwick was compiled without the 'provider-telegram' feature"
                );
            }
            #[cfg(feature = "provider-telegram")]
            {
                if tg.auth_date_max_age_secs == 0 || tg.auth_date_max_age_secs > 86_400 {
                    anyhow::bail!(
                        "providers.telegram.auth_date_max_age_secs must be between 1 and 86400"
                    );
                }
                if tg.otp_ttl_secs < 30 || tg.otp_ttl_secs > 1800 {
                    anyhow::bail!("providers.telegram.otp_ttl_secs must be between 30 and 1800");
                }
                if tg.otp_max_requests == 0 || tg.otp_window_secs == 0 {
                    anyhow::bail!(
                        "providers.telegram.otp_max_requests and otp_window_secs must be > 0"
                    );
                }
                validate_telegram_endpoint_url(&tg.api_base_url, "api_base_url")
                    .map_err(|err| anyhow::anyhow!("{err}"))?;
                if tg_oidc_enabled {
                    validate_telegram_endpoint_url(&tg.oidc.discovery_url, "oidc.discovery_url")
                        .map_err(|err| anyhow::anyhow!("{err}"))?;
                }
            }
        }
        let default_widget_bot_id = match tg.default_widget_bot_id.as_deref() {
            Some(raw) if !raw.trim().is_empty() => Some(
                TelegramBotId::new(raw.trim())
                    .map_err(|err| anyhow::anyhow!("invalid default_widget_bot_id: {err}"))?,
            ),
            _ => None,
        };
        #[cfg(feature = "provider-telegram")]
        let bot_api_client = if tg.enabled {
            Some(
                TelegramBotApiClient::new(&tg.api_base_url)
                    .map_err(|err| anyhow::anyhow!("invalid telegram api_base_url: {err}"))?,
            )
        } else {
            None
        };

        let telegram_runtime = TelegramRuntimeConfig {
            enabled: tg.enabled,
            oidc_enabled: tg_oidc_enabled,
            auth_date_max_age_secs: tg.auth_date_max_age_secs,
            default_widget_bot_id,
            otp_enabled: tg.enabled && tg.otp_enabled,
            otp_ttl_secs: tg.otp_ttl_secs,
            otp_max_requests: tg.otp_max_requests,
            otp_window_secs: tg.otp_window_secs,
            api_base_url: tg.api_base_url.trim_end_matches('/').to_owned(),
            #[cfg(feature = "provider-telegram")]
            bot_api_client,
        };

        let webauthn_runtime = validate_webauthn_config(&self.webauthn, self.dev_mode)?;
        let email_runtime = validate_email_config(&self.email, self.dev_mode)?;
        let password_runtime = validate_password_config(&self.password, self.dev_mode)?;
        let anti_abuse_runtime = validate_anti_abuse_config(&self.anti_abuse, self.dev_mode)?;
        let impersonation_runtime = validate_impersonation_config(&self.impersonation)?;
        let registration_runtime = validate_registration_config(&self.registration)?;
        let security_runtime = validate_security_config(&self.security)?;
        let security_alerts_runtime = validate_security_alerts_config(&self.security_alerts)?;
        let privacy_runtime = validate_privacy_config(&self.privacy)?;
        let pat_runtime = validate_pat_config(&self.pat)?;
        let mcp_runtime = validate_mcp_config(&self.mcp)?;
        let mcp_gateway_runtime = validate_mcp_gateway_config(&self.mcp_gateway)?;

        Ok(RuntimeConfig {
            oidc,
            serve_ui: self.server.serve_ui,
            enable_docs: self.server.enable_docs,
            ui_dir,
            branding,
            session_ttl: time::Duration::seconds(session_ttl),
            session_cookie_name: cookie_name.to_owned(),
            csrf_cookie_name: csrf_cookie_name.to_owned(),
            login_url: validated_login_url,
            trusted_proxies,
            client_ip_header: client_ip_header.to_owned(),
            forward_auth_allowed_origins,
            internal_api_key,
            rate_limit: self.rate_limit.clone(),
            telegram: telegram_runtime,
            webauthn: webauthn_runtime,
            email: email_runtime,
            password: password_runtime,
            anti_abuse: anti_abuse_runtime,
            impersonation: impersonation_runtime,
            registration: registration_runtime,
            security: security_runtime,
            security_alerts: security_alerts_runtime,
            privacy: privacy_runtime,
            pat: pat_runtime,
            mcp: mcp_runtime,
            mcp_gateway: mcp_gateway_runtime,
            outbound: self.outbound.clone(),
            audit_export: self.audit_export.clone(),
        })
    }
}
