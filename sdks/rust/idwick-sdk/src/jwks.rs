//! OIDC Discovery and in-memory JWKS cache with rate-limited `kid`-miss refresh.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, Instant};

use jsonwebtoken::DecodingKey;
use jsonwebtoken::jwk::{Jwk, JwkSet, KeyAlgorithm, PublicKeyUse};
use reqwest::header::{CACHE_CONTROL, ETAG, IF_NONE_MATCH};
use tokio::sync::Mutex;
use url::{Host, Url};

use crate::error::IdwickError;
use crate::models::DiscoveryDocument;

/// Default OIDC Discovery cache TTL (5 minutes).
pub const DEFAULT_DISCOVERY_TTL: Duration = Duration::from_secs(300);
/// Default JWKS cache TTL when the server omits `Cache-Control: max-age`.
pub const DEFAULT_JWKS_TTL: Duration = Duration::from_secs(300);
/// Minimum allowed JWKS cache TTL.
pub const MIN_JWKS_TTL: Duration = Duration::from_secs(5);
/// Maximum allowed JWKS cache TTL.
pub const MAX_JWKS_TTL: Duration = Duration::from_secs(3600);
/// Default minimum cooldown between forced unknown-`kid` JWKS refreshes (anti-DoS debounce).
pub const DEFAULT_KID_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);
/// Hard cap (1 MiB) on HTTP response bodies read by the SDK.
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

pub(crate) enum ReadBoundedError {
    Http(reqwest::Error),
    TooLarge(usize),
}

pub(crate) fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

pub(crate) fn validate_http_url(
    raw: &str,
    allow_insecure_http: bool,
    label: &str,
) -> Result<Url, IdwickError> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed)
        .map_err(|err| IdwickError::Config(format!("invalid {label} URL: {err}")))?;
    match parsed.scheme() {
        "https" => {}
        "http" => {
            if !allow_insecure_http && !is_loopback_url(&parsed) {
                return Err(IdwickError::Config(format!(
                    "{label} URL must use https:// for non-loopback hosts (set allow_insecure_http: true to override)"
                )));
            }
        }
        _ => {
            return Err(IdwickError::Config(format!(
                "{label} URL must use http:// or https://"
            )));
        }
    }
    if parsed.host().is_none() {
        return Err(IdwickError::Config(format!(
            "{label} URL must include a host"
        )));
    }
    Ok(parsed)
}

fn validate_discovery_jwks_uri(
    raw: &str,
    allow_insecure_http: bool,
) -> Result<String, IdwickError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IdwickError::JwksFetch(
            "discovery document missing jwks_uri".to_owned(),
        ));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|err| IdwickError::JwksFetch(format!("invalid jwks_uri URL: {err}")))?;
    match parsed.scheme() {
        "https" => {}
        "http" => {
            if !allow_insecure_http && !is_loopback_url(&parsed) {
                return Err(IdwickError::JwksFetch(
                    "jwks_uri must use https:// for non-loopback hosts".to_owned(),
                ));
            }
        }
        _ => {
            return Err(IdwickError::JwksFetch(
                "jwks_uri must use http:// or https://".to_owned(),
            ));
        }
    }
    if parsed.host().is_none() {
        return Err(IdwickError::JwksFetch(
            "jwks_uri must include a host".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

pub(crate) async fn read_bounded_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, ReadBoundedError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(ReadBoundedError::TooLarge(max_bytes));
    }

    let initial_cap = resp
        .content_length()
        .and_then(|len| usize::try_from(len).ok())
        .map_or(0, |len| len.min(max_bytes));
    let mut buf = Vec::with_capacity(initial_cap);

    while let Some(chunk) = resp.chunk().await.map_err(ReadBoundedError::Http)? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ReadBoundedError::TooLarge(max_bytes));
        }
        buf.extend_from_slice(&chunk);
    }

    Ok(buf)
}

/// Pre-parsed signing key stored inside [`CachedKeySet`].
pub(crate) struct CachedKey {
    pub(crate) key_algorithm: Option<KeyAlgorithm>,
    pub(crate) decoding_key: Result<DecodingKey, String>,
}

impl fmt::Debug for CachedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedKey")
            .field("key_algorithm", &self.key_algorithm)
            .field("decoding_key_valid", &self.decoding_key.is_ok())
            .finish()
    }
}

/// Immutable snapshot of pre-parsed JWKS signing keys for lock-free O(1) JWT verification.
#[derive(Debug)]
pub(crate) struct CachedKeySet {
    by_kid: HashMap<String, CachedKey>,
    single_key: Option<CachedKey>,
    raw_keys: Vec<Jwk>,
}

impl CachedKeySet {
    fn from_jwks(keys: Vec<Jwk>) -> Self {
        let mut by_kid = HashMap::new();
        let mut single_key: Option<CachedKey> = None;
        let mut sig_count: usize = 0;

        for jwk in &keys {
            if !matches!(
                jwk.common.public_key_use,
                None | Some(PublicKeyUse::Signature)
            ) {
                continue;
            }

            let parsed = CachedKey {
                key_algorithm: jwk.common.key_algorithm,
                decoding_key: DecodingKey::from_jwk(jwk).map_err(|err| err.to_string()),
            };

            sig_count += 1;
            if sig_count == 1 {
                single_key = Some(CachedKey {
                    key_algorithm: parsed.key_algorithm,
                    decoding_key: parsed.decoding_key.clone(),
                });
            } else {
                single_key = None;
            }

            if let Some(kid) = jwk.common.key_id.as_deref()
                && !kid.is_empty()
                && !by_kid.contains_key(kid)
            {
                by_kid.insert(kid.to_owned(), parsed);
            }
        }

        Self {
            by_kid,
            single_key,
            raw_keys: keys,
        }
    }

    pub(crate) fn select(&self, kid: Option<&str>) -> Option<&CachedKey> {
        match kid {
            Some(target_kid) => self.by_kid.get(target_kid),
            None => self.single_key.as_ref(),
        }
    }

    pub(crate) fn raw_keys(&self) -> &[Jwk] {
        &self.raw_keys
    }
}

#[derive(Debug)]
struct CachedJwks {
    key_set: Arc<CachedKeySet>,
    etag: Option<String>,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct CachedDiscovery {
    doc: DiscoveryDocument,
    expires_at: Instant,
}

/// Thread-safe in-memory OIDC Discovery & JWKS cache.
#[derive(Debug, Clone)]
pub struct JwksCache {
    http: reqwest::Client,
    issuer: String,
    base_url: String,
    explicit_jwks_uri: Option<String>,
    allow_insecure_http: bool,
    discovery_ttl: Duration,
    default_ttl: Duration,
    kid_refresh_cooldown: Duration,
    /// Short-lived lock for cached discovery document — never held across `.await`.
    discovery: Arc<StdRwLock<Option<CachedDiscovery>>>,
    /// Serializes concurrent discovery fetches (single-flight).
    discovery_lock: Arc<Mutex<()>>,
    /// Short-lived lock used ONLY for cloning or swapping `Arc<CachedJwks>` — never held across `.await`.
    state: Arc<StdRwLock<Option<Arc<CachedJwks>>>>,
    /// Tracks last forced unknown-`kid` refresh timestamp independently of upstream success/failure.
    last_forced_refresh: Arc<StdMutex<Option<Instant>>>,
    /// Serializes remote JWKS refreshes (single-flight) without blocking concurrent readers.
    refresh_lock: Arc<Mutex<()>>,
}

impl JwksCache {
    /// Creates a new JWKS cache for `issuer` (optionally bypassing discovery with `jwks_uri`).
    #[must_use]
    pub fn new(
        http: reqwest::Client,
        issuer: String,
        explicit_jwks_uri: Option<String>,
        default_ttl: Duration,
        kid_refresh_cooldown: Duration,
    ) -> Self {
        let normalized_issuer = issuer.trim().trim_end_matches('/').to_owned();
        Self {
            http,
            base_url: normalized_issuer.clone(),
            issuer: normalized_issuer,
            explicit_jwks_uri,
            allow_insecure_http: false,
            discovery_ttl: DEFAULT_DISCOVERY_TTL,
            default_ttl,
            kid_refresh_cooldown,
            discovery: Arc::new(StdRwLock::new(None)),
            discovery_lock: Arc::new(Mutex::new(())),
            state: Arc::new(StdRwLock::new(None)),
            last_forced_refresh: Arc::new(StdMutex::new(None)),
            refresh_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Configures a separate internal `base_url` for fetching discovery metadata (split-horizon).
    #[must_use]
    pub fn with_base_url(mut self, base_url: String) -> Self {
        self.base_url = base_url.trim().trim_end_matches('/').to_owned();
        self
    }

    /// Allows plain `http://` discovery / JWKS endpoints on non-loopback hosts.
    #[must_use]
    pub const fn with_allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }

    /// Configures the TTL for cached OIDC Discovery documents (default 5 minutes).
    #[must_use]
    pub const fn with_discovery_ttl(mut self, ttl: Duration) -> Self {
        self.discovery_ttl = ttl;
        self
    }

    fn load_discovery(&self) -> Option<CachedDiscovery> {
        let guard = self
            .discovery
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clone()
    }

    fn store_discovery(&self, next: CachedDiscovery) {
        let mut guard = self
            .discovery
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(next);
    }

    fn load_last_forced_refresh(&self) -> Option<Instant> {
        *self
            .last_forced_refresh
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn store_last_forced_refresh(&self, ts: Instant) {
        let mut guard = self
            .last_forced_refresh
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(ts);
    }

    fn load_cached(&self) -> Option<Arc<CachedJwks>> {
        let guard = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clone()
    }

    fn store_cached(&self, next: Arc<CachedJwks>) {
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(next);
    }

    /// Fetches (and caches with TTL + single-flight) `{base_url}/.well-known/openid-configuration`,
    /// strictly validating `doc.issuer` and `doc.jwks_uri`.
    pub async fn discovery(&self) -> Result<DiscoveryDocument, IdwickError> {
        let now = Instant::now();
        if let Some(cached) = self.load_discovery()
            && now < cached.expires_at
        {
            return Ok(cached.doc);
        }

        let _discovery_guard = self.discovery_lock.lock().await;
        let now = Instant::now();
        if let Some(cached) = self.load_discovery()
            && now < cached.expires_at
        {
            return Ok(cached.doc);
        }

        let base = self.base_url.trim_end_matches('/');
        let oauth_url = format!("{base}/.well-known/oauth-authorization-server");
        let mut resp =
            self.http.get(&oauth_url).send().await.map_err(|err| {
                IdwickError::JwksFetch(format!("discovery request failed: {err}"))
            })?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            let oidc_url = format!("{base}/.well-known/openid-configuration");
            resp = self.http.get(&oidc_url).send().await.map_err(|err| {
                IdwickError::JwksFetch(format!("discovery request failed: {err}"))
            })?;
        }

        if !resp.status().is_success() {
            return Err(IdwickError::JwksFetch(format!(
                "discovery endpoint returned HTTP {}",
                resp.status().as_u16()
            )));
        }

        let body = read_bounded_bytes(resp, MAX_RESPONSE_BYTES)
            .await
            .map_err(|err| match err {
                ReadBoundedError::Http(e) => {
                    IdwickError::JwksFetch(format!("failed to read discovery response: {e}"))
                }
                ReadBoundedError::TooLarge(limit) => IdwickError::JwksFetch(format!(
                    "discovery response exceeded maximum size of {limit} bytes"
                )),
            })?;

        let doc: DiscoveryDocument = serde_json::from_slice(&body)
            .map_err(|err| IdwickError::JwksFetch(format!("invalid discovery JSON: {err}")))?;

        if doc.issuer.trim().trim_end_matches('/') != self.issuer {
            return Err(IdwickError::JwksFetch(
                "OIDC discovery issuer mismatch".to_owned(),
            ));
        }

        validate_discovery_jwks_uri(&doc.jwks_uri, self.allow_insecure_http)?;

        self.store_discovery(CachedDiscovery {
            doc: doc.clone(),
            expires_at: Instant::now() + self.discovery_ttl,
        });
        Ok(doc)
    }

    /// Resolves the JWKS URI from explicit config or OIDC discovery.
    pub async fn jwks_uri(&self) -> Result<String, IdwickError> {
        if let Some(uri) = &self.explicit_jwks_uri {
            return validate_discovery_jwks_uri(uri, self.allow_insecure_http);
        }
        let doc = self.discovery().await?;
        validate_discovery_jwks_uri(&doc.jwks_uri, self.allow_insecure_http)
    }

    /// Returns cached pre-parsed JWKS keys, fetching from the remote endpoint when empty or expired.
    pub(crate) async fn get_key_set(&self) -> Result<Arc<CachedKeySet>, IdwickError> {
        let now = Instant::now();
        if let Some(cached) = self.load_cached()
            && now < cached.expires_at
        {
            return Ok(Arc::clone(&cached.key_set));
        }

        self.refresh_inner(false).await
    }

    /// Attempts a rate-limited forced refresh after a `kid` cache miss, returning pre-parsed keys.
    pub(crate) async fn refresh_key_set_on_kid_miss(
        &self,
    ) -> Result<Option<Arc<CachedKeySet>>, IdwickError> {
        let now = Instant::now();
        if let Some(last_forced) = self.load_last_forced_refresh()
            && now.duration_since(last_forced) < self.kid_refresh_cooldown
        {
            return Ok(None);
        }

        let key_set = self.refresh_inner(true).await?;
        Ok(Some(key_set))
    }

    /// Returns cached JWKS keys, fetching from the remote JWKS endpoint when empty or expired.
    pub async fn get_keys(&self) -> Result<Vec<Jwk>, IdwickError> {
        let key_set = self.get_key_set().await?;
        Ok(key_set.raw_keys().to_vec())
    }

    /// Attempts a rate-limited forced refresh after a `kid` cache miss.
    ///
    /// Returns `Ok(Some(keys))` if a refresh was executed, or `Ok(None)` if debounced by
    /// `kid_refresh_cooldown`.
    pub async fn refresh_on_kid_miss(&self) -> Result<Option<Vec<Jwk>>, IdwickError> {
        let refreshed = self.refresh_key_set_on_kid_miss().await?;
        Ok(refreshed.map(|key_set| key_set.raw_keys().to_vec()))
    }

    async fn refresh_inner(
        &self,
        is_forced_kid_miss: bool,
    ) -> Result<Arc<CachedKeySet>, IdwickError> {
        let _refresh_guard = self.refresh_lock.lock().await;
        let now = Instant::now();

        let previous = self.load_cached();

        // Double-check under refresh_lock to coalesce concurrent callers (single-flight).
        if is_forced_kid_miss {
            if let Some(last_forced) = self.load_last_forced_refresh()
                && now.duration_since(last_forced) < self.kid_refresh_cooldown
            {
                if let Some(cached) = previous {
                    return Ok(Arc::clone(&cached.key_set));
                }
                return Err(IdwickError::JwksFetch(
                    "JWKS forced refresh rate-limited by kid_refresh_cooldown".to_owned(),
                ));
            }
            // Record forced-refresh attempt BEFORE any upstream I/O so 5xx/timeouts cannot bypass cooldown.
            self.store_last_forced_refresh(now);
        } else if let Some(cached) = previous.as_ref()
            && now < cached.expires_at
        {
            return Ok(Arc::clone(&cached.key_set));
        }

        let jwks_uri = self.jwks_uri().await?;

        let mut req = self.http.get(&jwks_uri);
        if let Some(etag) = previous.as_ref().and_then(|c| c.etag.as_deref()) {
            req = req.header(IF_NONE_MATCH, etag);
        }

        let resp = req
            .send()
            .await
            .map_err(|err| IdwickError::JwksFetch(format!("JWKS request failed: {err}")))?;

        let ttl = parse_cache_control_max_age(
            resp.headers()
                .get(CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
        )
        .unwrap_or(self.default_ttl)
        .clamp(MIN_JWKS_TTL, MAX_JWKS_TTL);

        let next_etag = resp
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
            if let Some(cached) = previous {
                let refreshed_at = Instant::now();
                let next = Arc::new(CachedJwks {
                    key_set: Arc::clone(&cached.key_set),
                    etag: next_etag.or_else(|| cached.etag.clone()),
                    expires_at: refreshed_at + ttl,
                });
                let key_set = Arc::clone(&next.key_set);
                self.store_cached(next);
                return Ok(key_set);
            }
            return Err(IdwickError::JwksFetch(
                "JWKS endpoint returned 304 Not Modified without cached keys".to_owned(),
            ));
        }

        if !resp.status().is_success() {
            return Err(IdwickError::JwksFetch(format!(
                "JWKS endpoint returned HTTP {}",
                resp.status().as_u16()
            )));
        }

        let body = read_bounded_bytes(resp, MAX_RESPONSE_BYTES)
            .await
            .map_err(|err| match err {
                ReadBoundedError::Http(e) => {
                    IdwickError::JwksFetch(format!("failed to read JWKS response: {e}"))
                }
                ReadBoundedError::TooLarge(limit) => IdwickError::JwksFetch(format!(
                    "JWKS response exceeded maximum size of {limit} bytes"
                )),
            })?;

        let jwk_set: JwkSet = serde_json::from_slice(&body)
            .map_err(|err| IdwickError::JwksFetch(format!("invalid JWKS JSON: {err}")))?;

        let key_set = Arc::new(CachedKeySet::from_jwks(jwk_set.keys));
        let fetched_at = Instant::now();

        self.store_cached(Arc::new(CachedJwks {
            key_set: Arc::clone(&key_set),
            etag: next_etag,
            expires_at: fetched_at + ttl,
        }));

        Ok(key_set)
    }
}

fn parse_cache_control_max_age(header: Option<&str>) -> Option<Duration> {
    let raw = header?;
    for directive in raw.split(',') {
        let trimmed = directive.trim();
        if let Some(val) = trimmed
            .strip_prefix("max-age=")
            .or_else(|| trimmed.strip_prefix("MAX-AGE="))
            && let Ok(secs) = val.trim().trim_matches('"').parse::<u64>()
        {
            return Some(Duration::from_secs(secs));
        }
    }
    None
}
