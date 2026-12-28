//! OIDC Discovery and in-memory JWKS cache with rate-limited `kid`-miss refresh.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::{Duration, Instant};

use jsonwebtoken::DecodingKey;
use jsonwebtoken::jwk::{Jwk, JwkSet, KeyAlgorithm, PublicKeyUse};
use reqwest::header::{CACHE_CONTROL, ETAG, IF_NONE_MATCH};
use tokio::sync::{Mutex, RwLock};

use crate::error::IdwickError;
use crate::models::DiscoveryDocument;

/// Default JWKS cache TTL when the server omits `Cache-Control: max-age`.
pub const DEFAULT_JWKS_TTL: Duration = Duration::from_secs(300);
/// Minimum allowed JWKS cache TTL.
pub const MIN_JWKS_TTL: Duration = Duration::from_secs(5);
/// Maximum allowed JWKS cache TTL.
pub const MAX_JWKS_TTL: Duration = Duration::from_secs(3600);
/// Default minimum cooldown between forced unknown-`kid` JWKS refreshes (anti-DoS debounce).
pub const DEFAULT_KID_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);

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
    last_forced_refresh: Option<Instant>,
}

/// Thread-safe in-memory OIDC Discovery & JWKS cache.
#[derive(Debug, Clone)]
pub struct JwksCache {
    http: reqwest::Client,
    issuer: String,
    explicit_jwks_uri: Option<String>,
    default_ttl: Duration,
    kid_refresh_cooldown: Duration,
    discovery: Arc<RwLock<Option<DiscoveryDocument>>>,
    /// Short-lived lock used ONLY for cloning or swapping `Arc<CachedJwks>` — never held across `.await`.
    state: Arc<StdRwLock<Option<Arc<CachedJwks>>>>,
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
        Self {
            http,
            issuer,
            explicit_jwks_uri,
            default_ttl,
            kid_refresh_cooldown,
            discovery: Arc::new(RwLock::new(None)),
            state: Arc::new(StdRwLock::new(None)),
            refresh_lock: Arc::new(Mutex::new(())),
        }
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

    /// Fetches (and caches) `{issuer}/.well-known/openid-configuration`.
    pub async fn discovery(&self) -> Result<DiscoveryDocument, IdwickError> {
        {
            let guard = self.discovery.read().await;
            if let Some(doc) = guard.as_ref() {
                return Ok(doc.clone());
            }
        }

        let url = format!(
            "{}/.well-known/openid-configuration",
            self.issuer.trim_end_matches('/')
        );
        let resp =
            self.http.get(&url).send().await.map_err(|err| {
                IdwickError::JwksFetch(format!("discovery request failed: {err}"))
            })?;

        if !resp.status().is_success() {
            return Err(IdwickError::JwksFetch(format!(
                "discovery endpoint returned HTTP {}",
                resp.status().as_u16()
            )));
        }

        let doc: DiscoveryDocument = resp
            .json()
            .await
            .map_err(|err| IdwickError::JwksFetch(format!("invalid discovery JSON: {err}")))?;

        let mut guard = self.discovery.write().await;
        *guard = Some(doc.clone());
        Ok(doc)
    }

    /// Resolves the JWKS URI from explicit config or OIDC discovery.
    pub async fn jwks_uri(&self) -> Result<String, IdwickError> {
        if let Some(uri) = &self.explicit_jwks_uri {
            return Ok(uri.clone());
        }
        let doc = self.discovery().await?;
        if doc.jwks_uri.trim().is_empty() {
            return Err(IdwickError::JwksFetch(
                "discovery document missing jwks_uri".to_owned(),
            ));
        }
        Ok(doc.jwks_uri)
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
        if let Some(cached) = self.load_cached()
            && let Some(last_forced) = cached.last_forced_refresh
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
        let jwks_uri = self.jwks_uri().await?;
        let _refresh_guard = self.refresh_lock.lock().await;
        let now = Instant::now();

        let previous = self.load_cached();

        // Double-check under refresh_lock to coalesce concurrent callers (single-flight).
        if let Some(cached) = previous.as_ref() {
            if is_forced_kid_miss {
                if let Some(last_forced) = cached.last_forced_refresh
                    && now.duration_since(last_forced) < self.kid_refresh_cooldown
                {
                    return Ok(Arc::clone(&cached.key_set));
                }
            } else if now < cached.expires_at {
                return Ok(Arc::clone(&cached.key_set));
            }
        }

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
                    last_forced_refresh: if is_forced_kid_miss {
                        Some(refreshed_at)
                    } else {
                        cached.last_forced_refresh
                    },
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

        let jwk_set: JwkSet = resp
            .json()
            .await
            .map_err(|err| IdwickError::JwksFetch(format!("invalid JWKS JSON: {err}")))?;

        let key_set = Arc::new(CachedKeySet::from_jwks(jwk_set.keys));
        let fetched_at = Instant::now();
        let last_forced_refresh = if is_forced_kid_miss {
            Some(fetched_at)
        } else {
            previous.as_ref().and_then(|c| c.last_forced_refresh)
        };

        self.store_cached(Arc::new(CachedJwks {
            key_set: Arc::clone(&key_set),
            etag: next_etag,
            expires_at: fetched_at + ttl,
            last_forced_refresh,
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
