//! Telegram authentication adapters:
//! - Constant-time HMAC-SHA256 Mini App `initData` verification (`WebAppData` key derivation)
//! - Constant-time HMAC-SHA256 Login Widget verification (`SHA256(bot_token)` key derivation)
//! - Modern Telegram OpenID Connect (`https://oauth.telegram.org`) `IdentityProvider` with PKCE `S256`
//! - Hardened Telegram Bot API client (`sendMessage`) for Telegram OTP delivery

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::clock::Clock;
use idwick_core::domain::{
    MAX_DISPLAY_NAME_LEN, MAX_LOCALE_LEN, validate_avatar_url, validate_telegram_bot_token,
};
use idwick_core::ports::{
    ExternalIdentity, IdentityProvider, ProviderAuthCompleteRequest, ProviderAuthStart,
    ProviderAuthStartRequest, ProviderKind,
};
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::{
    JwtValidation, UpstreamJwk, UpstreamJwkSet, constant_time_eq, extract_jwt_kid, hmac_sha256,
    sha256_bytes, verify_upstream_jwt,
};
use serde::Deserialize;
use serde_json::json;
use time::OffsetDateTime;
use tokio::sync::RwLock;
use url::Url;

/// Canonical Telegram OpenID Connect Discovery endpoint.
pub const TELEGRAM_DEFAULT_DISCOVERY_URL: &str =
    "https://oauth.telegram.org/.well-known/openid-configuration";
/// Canonical Telegram Bot API base URL.
pub const TELEGRAM_DEFAULT_API_BASE_URL: &str = "https://api.telegram.org";
/// Default `auth_date` freshness window in seconds (5 minutes).
pub const DEFAULT_TELEGRAM_AUTH_DATE_MAX_AGE_SECS: u64 = 300;
/// Maximum tolerated future clock skew on `auth_date` (seconds).
const AUTH_DATE_MAX_FUTURE_SKEW_SECS: i64 = 60;

const TELEGRAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const TELEGRAM_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(3600);
const MIN_JWKS_REFRESH_COOLDOWN_SECS: i64 = 30;
const ID_TOKEN_CLOCK_SKEW_SECS: i64 = 60;
const MAX_UPSTREAM_RESPONSE_BYTES: usize = 256 * 1024;

/// Ensures upstream URLs use `https://`, permitting `http://` only for loopback hosts
/// (`localhost`, `127.0.0.1`, `::1`) during local development and automated tests.
pub fn validate_telegram_endpoint_url(raw: &str, label: &str) -> Result<Url, CoreError> {
    let parsed = Url::parse(raw)
        .map_err(|_| CoreError::InvalidInput(format!("telegram {label} must be a valid URL")))?;
    let is_loopback_http = parsed.scheme() == "http"
        && matches!(
            parsed.host_str(),
            Some("localhost" | "127.0.0.1" | "[::1]" | "::1")
        );
    if parsed.scheme() != "https" && !is_loopback_http {
        return Err(CoreError::InvalidInput(format!(
            "telegram {label} must use https:// (http:// is only permitted for loopback)"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CoreError::InvalidInput(format!(
            "telegram {label} must not contain embedded credentials"
        )));
    }
    Ok(parsed)
}

fn validate_auth_date_freshness(
    auth_date: i64,
    clock: &dyn Clock,
    max_age_secs: u64,
) -> Result<(), CoreError> {
    let now = clock.now().unix_timestamp();
    let max_age = i64::try_from(max_age_secs).unwrap_or(i64::MAX);
    if auth_date <= 0 {
        return Err(CoreError::Unauthorized(
            "telegram auth_date must be a positive unix timestamp".into(),
        ));
    }
    if auth_date > now.saturating_add(AUTH_DATE_MAX_FUTURE_SKEW_SECS) {
        return Err(CoreError::Unauthorized(
            "telegram auth_date is too far in the future".into(),
        ));
    }
    if now.saturating_sub(auth_date) > max_age {
        return Err(CoreError::Unauthorized(
            "telegram authentication payload has expired".into(),
        ));
    }
    Ok(())
}

fn decode_hex_32(raw_hex: &str) -> Result<[u8; 32], CoreError> {
    if raw_hex.len() != 64
        || !raw_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(CoreError::Unauthorized(
            "invalid telegram signature format".into(),
        ));
    }
    let bytes = hex::decode(raw_hex)
        .map_err(|_| CoreError::Unauthorized("invalid telegram signature format".into()))?;
    let mut out = [0u8; 32];
    if bytes.len() != 32 {
        return Err(CoreError::Unauthorized(
            "invalid telegram signature length".into(),
        ));
    }
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn format_display_name(first_name: &str, last_name: Option<&str>) -> Option<String> {
    let first = first_name.trim();
    let last = last_name.map(str::trim).filter(|s| !s.is_empty());
    let combined = match (first.is_empty(), last) {
        (true, None) => return None,
        (true, Some(l)) => l.to_owned(),
        (false, None) => first.to_owned(),
        (false, Some(l)) => format!("{first} {l}"),
    };
    Some(combined.chars().take(MAX_DISPLAY_NAME_LEN).collect())
}

fn sanitize_locale(raw: Option<String>) -> Option<String> {
    raw.and_then(|l| {
        let trimmed = l.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_LOCALE_LEN
            || trimmed.chars().any(char::is_control)
        {
            None
        } else {
            Some(trimmed.to_owned())
        }
    })
}

fn sanitize_photo_url(raw: Option<String>) -> Option<String> {
    raw.and_then(|u| {
        let trimmed = u.trim();
        if trimmed.is_empty() {
            return None;
        }
        validate_avatar_url(trimmed)
            .ok()
            .map(|()| trimmed.to_owned())
    })
}

#[derive(Debug, Deserialize)]
struct MiniAppUserPayload {
    id: i64,
    #[serde(default)]
    first_name: String,
    #[serde(default)]
    last_name: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    language_code: Option<String>,
    #[serde(default)]
    photo_url: Option<String>,
    #[serde(default)]
    is_premium: Option<bool>,
}

/// Verifies a Telegram Mini App `initData` query string using constant-time HMAC-SHA256:
/// `secret_key = HMAC_SHA256("WebAppData", bot_token)`
/// `expected   = HMAC_SHA256(secret_key, sorted_data_check_string)`
///
/// Preserves Bot API 8.0+ fields (including `signature`) inside `data_check_string`
/// while excluding only `hash`, enforces `auth_date` freshness via `clock`,
/// and returns a normalized `ExternalIdentity` keyed strictly on `("telegram", user.id)`.
pub fn verify_mini_app_init_data(
    init_data: &SecretString,
    bot_token: &SecretString,
    clock: &dyn Clock,
    max_age_secs: u64,
) -> Result<ExternalIdentity, CoreError> {
    let raw = init_data.expose_secret().trim();
    if raw.is_empty() {
        return Err(CoreError::Unauthorized(
            "telegram init_data must not be empty".into(),
        ));
    }

    let mut pairs: BTreeMap<String, String> = BTreeMap::new();
    let mut provided_hash: Option<String> = None;

    for (key, value) in url::form_urlencoded::parse(raw.as_bytes()) {
        let k = key.into_owned();
        let v = value.into_owned();
        if k == "hash" {
            if provided_hash.is_some() {
                return Err(CoreError::Unauthorized(
                    "duplicate hash parameter in telegram init_data".into(),
                ));
            }
            provided_hash = Some(v);
        } else if pairs.insert(k, v).is_some() {
            return Err(CoreError::Unauthorized(
                "duplicate parameter in telegram init_data".into(),
            ));
        }
    }

    let hash_hex = provided_hash
        .ok_or_else(|| CoreError::Unauthorized("missing hash in telegram init_data".into()))?;
    let provided_bytes = decode_hex_32(&hash_hex)?;

    let data_check_string = pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("\n");

    let secret_key = hmac_sha256(b"WebAppData", bot_token.expose_secret().as_bytes());
    let expected = hmac_sha256(&secret_key, data_check_string.as_bytes());

    if !constant_time_eq(&expected, &provided_bytes) {
        return Err(CoreError::Unauthorized(
            "invalid telegram init_data signature".into(),
        ));
    }

    let auth_date: i64 = pairs
        .get("auth_date")
        .ok_or_else(|| CoreError::Unauthorized("missing auth_date in telegram init_data".into()))?
        .parse()
        .map_err(|_| CoreError::Unauthorized("invalid auth_date in telegram init_data".into()))?;
    validate_auth_date_freshness(auth_date, clock, max_age_secs)?;

    let user_raw = pairs
        .get("user")
        .ok_or_else(|| CoreError::Unauthorized("missing user in telegram init_data".into()))?;
    let user: MiniAppUserPayload = serde_json::from_str(user_raw)
        .map_err(|_| CoreError::Unauthorized("invalid user JSON in telegram init_data".into()))?;
    if user.id <= 0 {
        return Err(CoreError::Unauthorized(
            "invalid telegram user id in init_data".into(),
        ));
    }

    let display_name = format_display_name(&user.first_name, user.last_name.as_deref());
    let avatar_url = sanitize_photo_url(user.photo_url);

    Ok(ExternalIdentity {
        provider: "telegram".to_owned(),
        provider_user_id: user.id.to_string(),
        email: None,
        email_verified: false,
        display_name,
        avatar_url,
        locale: sanitize_locale(user.language_code),
        metadata: json!({
            "source": "mini_app",
            "telegram_id": user.id,
            "telegram_username": user.username,
            "is_premium": user.is_premium,
        }),
    })
}

/// Verified input payload for the legacy Telegram Login Widget callback.
#[derive(Clone)]
pub struct TelegramLoginWidgetPayload {
    pub id: i64,
    pub first_name: String,
    pub last_name: Option<String>,
    pub username: Option<String>,
    pub photo_url: Option<String>,
    pub auth_date: i64,
    pub hash: SecretString,
}

impl fmt::Debug for TelegramLoginWidgetPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelegramLoginWidgetPayload")
            .field("id", &self.id)
            .field("first_name", &self.first_name)
            .field("last_name", &self.last_name)
            .field("username", &self.username)
            .field("photo_url", &self.photo_url)
            .field("auth_date", &self.auth_date)
            .field("hash", &"[REDACTED]")
            .finish()
    }
}

/// Verifies a Telegram Login Widget payload using constant-time HMAC-SHA256:
/// `secret_key = SHA256(bot_token)`
/// `expected   = HMAC_SHA256(secret_key, sorted_data_check_string)`
pub fn verify_login_widget(
    payload: &TelegramLoginWidgetPayload,
    bot_token: &SecretString,
    clock: &dyn Clock,
    max_age_secs: u64,
) -> Result<ExternalIdentity, CoreError> {
    if payload.id <= 0 {
        return Err(CoreError::Unauthorized(
            "invalid telegram user id in login widget payload".into(),
        ));
    }

    let provided_bytes = decode_hex_32(payload.hash.expose_secret())?;

    let field_has_control = |s: &str| s.chars().any(char::is_control);
    if field_has_control(&payload.first_name)
        || payload.last_name.as_deref().is_some_and(field_has_control)
        || payload.username.as_deref().is_some_and(field_has_control)
        || payload.photo_url.as_deref().is_some_and(field_has_control)
    {
        return Err(CoreError::Unauthorized(
            "telegram login widget fields must not contain control characters".into(),
        ));
    }

    let mut pairs: BTreeMap<&'static str, String> = BTreeMap::new();
    pairs.insert("auth_date", payload.auth_date.to_string());
    if !payload.first_name.is_empty() {
        pairs.insert("first_name", payload.first_name.clone());
    }
    pairs.insert("id", payload.id.to_string());
    if let Some(last_name) = payload.last_name.as_deref().filter(|s| !s.is_empty()) {
        pairs.insert("last_name", last_name.to_owned());
    }
    if let Some(photo_url) = payload.photo_url.as_deref().filter(|s| !s.is_empty()) {
        pairs.insert("photo_url", photo_url.to_owned());
    }
    if let Some(username) = payload.username.as_deref().filter(|s| !s.is_empty()) {
        pairs.insert("username", username.to_owned());
    }

    let data_check_string = pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("\n");

    let secret_key = sha256_bytes(bot_token.expose_secret().as_bytes());
    let expected = hmac_sha256(&secret_key, data_check_string.as_bytes());

    if !constant_time_eq(&expected, &provided_bytes) {
        return Err(CoreError::Unauthorized(
            "invalid telegram login widget signature".into(),
        ));
    }

    validate_auth_date_freshness(payload.auth_date, clock, max_age_secs)?;

    let display_name = format_display_name(&payload.first_name, payload.last_name.as_deref());
    let avatar_url = sanitize_photo_url(payload.photo_url.clone());

    Ok(ExternalIdentity {
        provider: "telegram".to_owned(),
        provider_user_id: payload.id.to_string(),
        email: None,
        email_verified: false,
        display_name,
        avatar_url,
        locale: None,
        metadata: json!({
            "source": "login_widget",
            "telegram_id": payload.id,
            "telegram_username": payload.username,
        }),
    })
}

/// Hardened HTTP client for Telegram Bot API calls (e.g., OTP `sendMessage`).
///
/// Enforces strict connect/request timeouts, disables redirects, and never logs
/// bot tokens, request URLs containing tokens, or OTP message bodies.
#[derive(Clone)]
pub struct TelegramBotApiClient {
    base_url: String,
    http: reqwest::Client,
}

impl fmt::Debug for TelegramBotApiClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelegramBotApiClient")
            .field("base_url", &self.base_url)
            .finish()
    }
}

#[derive(Deserialize)]
struct BotApiResponse {
    ok: bool,
    #[serde(default)]
    error_code: Option<u16>,
}

impl TelegramBotApiClient {
    /// Creates a new `TelegramBotApiClient` pointing at `base_url` (defaults to `https://api.telegram.org`).
    pub fn new(base_url: impl Into<String>) -> Result<Self, CoreError> {
        let base_url = base_url.into().trim_end_matches('/').to_owned();
        validate_telegram_endpoint_url(&base_url, "api_base_url")?;

        let http = reqwest::Client::builder()
            .connect_timeout(TELEGRAM_CONNECT_TIMEOUT)
            .timeout(TELEGRAM_REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("idwick-telegram-client/0.3")
            .build()
            .map_err(|err| {
                CoreError::Internal(format!("failed to initialize telegram HTTP client: {err}"))
            })?;

        Ok(Self { base_url, http })
    }

    /// Sends a short-lived OTP message via Telegram Bot API `sendMessage`.
    pub async fn send_otp_message(
        &self,
        bot_token: &SecretString,
        chat_id: i64,
        text: &SecretString,
    ) -> Result<(), CoreError> {
        if chat_id <= 0 {
            return Err(CoreError::InvalidInput(
                "telegram_user_id must be a positive integer".into(),
            ));
        }
        let token = validate_telegram_bot_token(bot_token.expose_secret())?;

        let endpoint = format!("{}/bot{}/sendMessage", self.base_url, token);
        let resp = self
            .http
            .post(&endpoint)
            .json(&json!({
                "chat_id": chat_id,
                "text": text.expose_secret(),
            }))
            .send()
            .await
            .map_err(|err| {
                // Never log `err` directly because reqwest errors include the URL containing bot_token.
                tracing::warn!(
                    provider = "telegram",
                    is_timeout = err.is_timeout(),
                    is_connect = err.is_connect(),
                    "telegram bot API sendMessage request failed"
                );
                CoreError::Internal("failed to deliver Telegram OTP message".into())
            })?;

        let status = resp.status();
        let body: BotApiResponse = read_bounded_json(resp, "bot_api").await.map_err(|_| {
            tracing::warn!(
                provider = "telegram",
                http_status = status.as_u16(),
                "telegram bot API returned malformed JSON"
            );
            CoreError::Internal("telegram OTP delivery failed".into())
        })?;

        if !status.is_success() || !body.ok {
            tracing::warn!(
                provider = "telegram",
                http_status = status.as_u16(),
                telegram_error_code = body.error_code,
                "telegram bot API rejected sendMessage"
            );
            return Err(CoreError::InvalidInput(
                "unable to deliver OTP via Telegram (ensure you have started the bot)".into(),
            ));
        }

        Ok(())
    }
}

async fn read_bounded_json<T: serde::de::DeserializeOwned>(
    mut resp: reqwest::Response,
    label: &str,
) -> Result<T, CoreError> {
    if let Some(len) = resp.content_length()
        && usize::try_from(len).unwrap_or(usize::MAX) > MAX_UPSTREAM_RESPONSE_BYTES
    {
        return Err(CoreError::Internal(format!(
            "upstream telegram {label} response exceeded maximum allowed size"
        )));
    }

    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|_| {
        tracing::warn!(
            provider = "telegram",
            label = label,
            "failed to read upstream telegram body"
        );
        CoreError::Internal(format!("failed to read upstream telegram {label} response"))
    })? {
        if buf.len().saturating_add(chunk.len()) > MAX_UPSTREAM_RESPONSE_BYTES {
            return Err(CoreError::Internal(format!(
                "upstream telegram {label} response exceeded maximum allowed size"
            )));
        }
        buf.extend_from_slice(&chunk);
    }

    serde_json::from_slice(&buf).map_err(|_| {
        CoreError::Internal(format!(
            "upstream telegram {label} response JSON was malformed"
        ))
    })
}

/// Configuration for the modern Telegram OpenID Connect (`oauth.telegram.org`) provider.
#[derive(Clone)]
pub struct TelegramOidcConfig {
    pub client_id: String,
    pub client_secret: SecretString,
    pub discovery_url: String,
    pub scopes: Vec<String>,
    pub discovery_cache_ttl: Duration,
    pub jwks_cache_ttl: Duration,
}

impl TelegramOidcConfig {
    #[must_use]
    pub fn new(client_id: impl Into<String>, client_secret: SecretString) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret,
            discovery_url: TELEGRAM_DEFAULT_DISCOVERY_URL.to_owned(),
            scopes: vec!["openid".to_owned(), "profile".to_owned()],
            discovery_cache_ttl: DEFAULT_CACHE_TTL,
            jwks_cache_ttl: DEFAULT_CACHE_TTL,
        }
    }
}

impl fmt::Debug for TelegramOidcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelegramOidcConfig")
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("discovery_url", &self.discovery_url)
            .field("scopes", &self.scopes)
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
struct TelegramIdTokenClaims {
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
    name: Option<String>,
    #[serde(default)]
    preferred_username: Option<String>,
    #[serde(default)]
    picture: Option<String>,
    #[serde(default)]
    phone_number: Option<String>,
}

/// Modern Telegram OpenID Connect (`oauth.telegram.org`) `IdentityProvider` adapter
/// with cached Discovery/JWKS, PKCE `S256`, `state`/`nonce`, and `RS256`/`ES256`/`EdDSA`
/// ID token verification.
pub struct TelegramOidcProvider {
    config: TelegramOidcConfig,
    http: reqwest::Client,
    clock: Arc<dyn Clock>,
    discovery_cache: RwLock<Option<CachedDiscovery>>,
    jwks_cache: RwLock<Option<CachedJwks>>,
    discovery_reload_lock: tokio::sync::Mutex<()>,
    jwks_reload_lock: tokio::sync::Mutex<()>,
}

impl fmt::Debug for TelegramOidcProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelegramOidcProvider")
            .field("config", &self.config)
            .finish()
    }
}

impl TelegramOidcProvider {
    /// Creates a new `TelegramOidcProvider` with strict outbound HTTP timeouts and no redirects.
    pub fn new(mut config: TelegramOidcConfig, clock: Arc<dyn Clock>) -> Result<Self, CoreError> {
        if config.client_id.trim().is_empty() {
            return Err(CoreError::InvalidInput(
                "telegram OIDC client_id must not be empty".into(),
            ));
        }
        if config.client_secret.expose_secret().trim().is_empty() {
            return Err(CoreError::InvalidInput(
                "telegram OIDC client_secret must not be empty".into(),
            ));
        }
        validate_telegram_endpoint_url(&config.discovery_url, "discovery_url")?;
        if !config.scopes.iter().any(|s| s == "openid") {
            config.scopes.insert(0, "openid".to_owned());
        }

        let http = reqwest::Client::builder()
            .connect_timeout(TELEGRAM_CONNECT_TIMEOUT)
            .timeout(TELEGRAM_REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("idwick-oidc-client/0.3")
            .build()
            .map_err(|err| {
                CoreError::Internal(format!(
                    "failed to initialize telegram OIDC HTTP client: {err}"
                ))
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
            .map_err(|_| {
                tracing::warn!(
                    provider = "telegram",
                    "failed to fetch upstream OIDC discovery"
                );
                CoreError::Internal("upstream Telegram OIDC discovery request failed".into())
            })?;

        if !resp.status().is_success() {
            tracing::warn!(
                provider = "telegram",
                status = %resp.status(),
                "upstream Telegram discovery returned non-2xx status"
            );
            return Err(CoreError::Internal(
                "upstream Telegram OIDC discovery returned an error status".into(),
            ));
        }

        let document: UpstreamDiscoveryDocument = read_bounded_json(resp, "discovery").await?;
        validate_telegram_endpoint_url(&document.authorization_endpoint, "authorization_endpoint")?;
        validate_telegram_endpoint_url(&document.token_endpoint, "token_endpoint")?;
        validate_telegram_endpoint_url(&document.jwks_uri, "jwks_uri")?;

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
        let resp = self.http.get(jwks_uri).send().await.map_err(|_| {
            tracing::warn!(provider = "telegram", "failed to fetch upstream JWKS");
            CoreError::Internal("upstream Telegram JWKS request failed".into())
        })?;

        if !resp.status().is_success() {
            tracing::warn!(
                provider = "telegram",
                status = %resp.status(),
                "upstream Telegram JWKS returned non-2xx status"
            );
            return Err(CoreError::Internal(
                "upstream Telegram JWKS returned an error status".into(),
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

    async fn find_jwk_for_kid(&self, jwks_uri: &str, kid: &str) -> Result<UpstreamJwk, CoreError> {
        let now = self.clock.now();
        {
            let guard = self.jwks_cache.read().await;
            if let Some(cached) = guard.as_ref()
                && cached.expires_at > now
                && let Some(key) = cached.jwks.keys.iter().find(|k| {
                    k.kid.as_deref() == Some(kid) && k.key_use.as_deref().is_none_or(|u| u == "sig")
                })
            {
                return Ok(key.clone());
            }
        }

        let _reload_guard = self.jwks_reload_lock.lock().await;
        let now = self.clock.now();
        {
            let guard = self.jwks_cache.read().await;
            if let Some(cached) = guard.as_ref()
                && cached.expires_at > now
            {
                if let Some(key) = cached.jwks.keys.iter().find(|k| {
                    k.kid.as_deref() == Some(kid) && k.key_use.as_deref().is_none_or(|u| u == "sig")
                }) {
                    return Ok(key.clone());
                }
                if (now - cached.fetched_at).whole_seconds() < MIN_JWKS_REFRESH_COOLDOWN_SECS {
                    return Err(CoreError::Unauthorized(
                        "upstream Telegram ID token signed with unknown key id".into(),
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
                CoreError::Unauthorized(
                    "upstream Telegram ID token signed with unknown key id".into(),
                )
            })
    }
}

#[async_trait]
impl IdentityProvider for TelegramOidcProvider {
    fn id(&self) -> &str {
        "telegram"
    }

    fn display_name(&self) -> &str {
        "Telegram"
    }

    fn kind(&self) -> ProviderKind {
        ProviderKind::Telegram
    }

    async fn start_auth(
        &self,
        req: &ProviderAuthStartRequest,
    ) -> Result<ProviderAuthStart, CoreError> {
        let discovery = self.get_discovery().await?;
        let mut url = validate_telegram_endpoint_url(
            &discovery.authorization_endpoint,
            "authorization_endpoint",
        )?;

        let scope_param = self.config.scopes.join(" ");
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.config.client_id)
            .append_pair("redirect_uri", &req.redirect_uri)
            .append_pair("scope", &scope_param)
            .append_pair("state", &req.state)
            .append_pair("nonce", &req.nonce)
            .append_pair("code_challenge", &req.code_challenge)
            .append_pair("code_challenge_method", "S256");

        Ok(ProviderAuthStart {
            authorization_url: url.into(),
        })
    }

    async fn complete_auth(
        &self,
        req: &ProviderAuthCompleteRequest,
    ) -> Result<ExternalIdentity, CoreError> {
        let discovery = self.get_discovery().await?;

        let form = [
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
            .form(&form)
            .send()
            .await
            .map_err(|_| {
                tracing::warn!(provider = "telegram", "upstream token exchange failed");
                CoreError::Unauthorized("upstream Telegram token exchange failed".into())
            })?;

        if !resp.status().is_success() {
            tracing::warn!(
                provider = "telegram",
                status = %resp.status(),
                "upstream Telegram token endpoint rejected authorization code"
            );
            return Err(CoreError::Unauthorized(
                "upstream Telegram authentication failed".into(),
            ));
        }

        let token_resp: UpstreamTokenResponse = read_bounded_json(resp, "token").await?;
        let id_token = token_resp.id_token.ok_or_else(|| {
            CoreError::Unauthorized("upstream Telegram token response missing id_token".into())
        })?;

        let kid = extract_jwt_kid(id_token.expose_secret())?;
        let jwk = self
            .find_jwk_for_kid(&discovery.jwks_uri, kid.as_str())
            .await?;

        let mut validation = JwtValidation {
            validate_exp: false,
            validate_nbf: false,
            validate_aud: false,
            ..Default::default()
        };
        validation.set_issuer(&[discovery.issuer.as_str()]);

        let token_data = verify_upstream_jwt::<TelegramIdTokenClaims>(
            id_token.expose_secret(),
            &jwk,
            &validation,
        )?;
        let claims = token_data.claims;

        let now_ts = self.clock.now().unix_timestamp();
        if claims.exp.saturating_add(ID_TOKEN_CLOCK_SKEW_SECS) <= now_ts {
            return Err(CoreError::Unauthorized(
                "upstream Telegram ID token has expired".into(),
            ));
        }
        if let Some(nbf) = claims.nbf
            && nbf.saturating_sub(ID_TOKEN_CLOCK_SKEW_SECS) > now_ts
        {
            return Err(CoreError::Unauthorized(
                "upstream Telegram ID token is not yet valid".into(),
            ));
        }
        if !claims.aud.contains(&self.config.client_id) {
            return Err(CoreError::Unauthorized(
                "upstream Telegram ID token audience mismatch".into(),
            ));
        }
        if claims.aud.is_multiple() && claims.azp.as_deref() != Some(self.config.client_id.as_str())
        {
            return Err(CoreError::Unauthorized(
                "upstream Telegram ID token authorized party (azp) mismatch".into(),
            ));
        }
        if let Some(azp) = claims.azp.as_deref()
            && azp != self.config.client_id
        {
            return Err(CoreError::Unauthorized(
                "upstream Telegram ID token authorized party (azp) mismatch".into(),
            ));
        }
        let actual_nonce = claims.nonce.as_deref().ok_or_else(|| {
            CoreError::Unauthorized("upstream Telegram ID token missing required nonce".into())
        })?;
        if !constant_time_eq(actual_nonce.as_bytes(), req.expected_nonce.as_bytes()) {
            return Err(CoreError::Unauthorized(
                "upstream Telegram ID token nonce mismatch".into(),
            ));
        }

        let sub = claims.sub.trim();
        if sub.is_empty() {
            return Err(CoreError::Unauthorized(
                "upstream Telegram ID token missing subject".into(),
            ));
        }

        let avatar_url = sanitize_photo_url(claims.picture);

        Ok(ExternalIdentity {
            provider: "telegram".to_owned(),
            provider_user_id: sub.to_owned(),
            email: None,
            email_verified: false,
            display_name: claims.name,
            avatar_url,
            locale: None,
            metadata: json!({
                "source": "oidc",
                "telegram_username": claims.preferred_username,
                "phone_number_present": claims.phone_number.is_some(),
            }),
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use idwick_core::clock::FakeClock;

    fn sign_mini_app(pairs: &[(&str, &str)], bot_token: &str) -> SecretString {
        let mut sorted: BTreeMap<&str, &str> = BTreeMap::new();
        for &(k, v) in pairs {
            sorted.insert(k, v);
        }
        let dcs = sorted
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("\n");
        let secret_key = hmac_sha256(b"WebAppData", bot_token.as_bytes());
        let hash = hex::encode(hmac_sha256(&secret_key, dcs.as_bytes()));

        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for &(k, v) in pairs {
            ser.append_pair(k, v);
        }
        ser.append_pair("hash", &hash);
        SecretString::from(ser.finish())
    }

    fn sign_widget(
        id: i64,
        first_name: &str,
        username: Option<&str>,
        auth_date: i64,
        bot_token: &str,
    ) -> TelegramLoginWidgetPayload {
        let mut sorted: BTreeMap<&str, String> = BTreeMap::new();
        sorted.insert("auth_date", auth_date.to_string());
        sorted.insert("first_name", first_name.to_owned());
        sorted.insert("id", id.to_string());
        if let Some(u) = username {
            sorted.insert("username", u.to_owned());
        }
        let dcs = sorted
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("\n");
        let secret_key = sha256_bytes(bot_token.as_bytes());
        let hash = hex::encode(hmac_sha256(&secret_key, dcs.as_bytes()));

        TelegramLoginWidgetPayload {
            id,
            first_name: first_name.to_owned(),
            last_name: None,
            username: username.map(str::to_owned),
            photo_url: None,
            auth_date,
            hash: SecretString::from(hash),
        }
    }

    #[test]
    fn mini_app_valid_forged_expired_and_cross_bot() {
        let now = OffsetDateTime::from_unix_timestamp(1_750_000_000).unwrap();
        let clock = FakeClock::new(now);
        let token_a = SecretString::from("123456:ABC-bot-a-secret");
        let token_b = SecretString::from("999999:XYZ-bot-b-secret");

        let user_json = r#"{"id":424242,"first_name":"Alice","last_name":"Smith","username":"alice_tg","language_code":"en"}"#;
        let auth_date = now.unix_timestamp().to_string();
        let init_data = sign_mini_app(
            &[
                ("auth_date", &auth_date),
                ("query_id", "AAHdF6IQAAAAAN0XohDhrOrc"),
                ("signature", "bot-api-8-ed25519-sig-preserved"),
                ("user", user_json),
            ],
            token_a.expose_secret(),
        );

        let identity = verify_mini_app_init_data(&init_data, &token_a, &clock, 300).unwrap();
        assert_eq!(identity.provider, "telegram");
        assert_eq!(identity.provider_user_id, "424242");
        assert_eq!(identity.display_name.as_deref(), Some("Alice Smith"));

        // Cross-bot confusion must fail.
        assert!(verify_mini_app_init_data(&init_data, &token_b, &clock, 300).is_err());

        // Forged hash must fail.
        let forged = SecretString::from(format!(
            "{}00",
            &init_data.expose_secret()[..init_data.expose_secret().len() - 2]
        ));
        assert!(verify_mini_app_init_data(&forged, &token_a, &clock, 300).is_err());

        // Expired auth_date via FakeClock must fail.
        clock.advance(time::Duration::seconds(301));
        assert!(verify_mini_app_init_data(&init_data, &token_a, &clock, 300).is_err());
    }

    #[test]
    fn login_widget_valid_forged_expired_and_cross_bot() {
        let now = OffsetDateTime::from_unix_timestamp(1_750_000_000).unwrap();
        let clock = FakeClock::new(now);
        let token_a = SecretString::from("123456:ABC-bot-a-secret");
        let token_b = SecretString::from("999999:XYZ-bot-b-secret");

        let payload = sign_widget(
            777_888,
            "Bob",
            Some("bob_tg"),
            now.unix_timestamp(),
            token_a.expose_secret(),
        );
        let identity = verify_login_widget(&payload, &token_a, &clock, 300).unwrap();
        assert_eq!(identity.provider, "telegram");
        assert_eq!(identity.provider_user_id, "777888");
        assert_eq!(identity.display_name.as_deref(), Some("Bob"));

        // Cross-bot mismatch must fail.
        assert!(verify_login_widget(&payload, &token_b, &clock, 300).is_err());

        // Forged payload must fail.
        let mut forged = payload.clone();
        forged.first_name = "Mallory".to_owned();
        assert!(verify_login_widget(&forged, &token_a, &clock, 300).is_err());

        // Uppercase hex variant must be rejected to prevent case-permutation replay bypass.
        let mut upper = payload.clone();
        upper.hash = SecretString::from(payload.hash.expose_secret().to_ascii_uppercase());
        assert!(verify_login_widget(&upper, &token_a, &clock, 300).is_err());

        // Expired auth_date must fail.
        clock.advance(time::Duration::seconds(301));
        assert!(verify_login_widget(&payload, &token_a, &clock, 300).is_err());
    }
}
