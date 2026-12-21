//! OIDC Discovery and in-memory JWKS cache with rate-limited `kid`-miss refresh.

use std::sync::Arc;
use std::time::{Duration, Instant};

use jsonwebtoken::jwk::{Jwk, JwkSet};
use reqwest::header::{CACHE_CONTROL, ETAG, IF_NONE_MATCH};
use tokio::sync::RwLock;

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

#[derive(Debug)]
struct CachedJwks {
    keys: Vec<Jwk>,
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
    state: Arc<RwLock<Option<CachedJwks>>>,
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
            state: Arc::new(RwLock::new(None)),
        }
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

    /// Returns cached JWKS keys, fetching from the remote JWKS endpoint when empty or expired.
    pub async fn get_keys(&self) -> Result<Vec<Jwk>, IdwickError> {
        let now = Instant::now();
        {
            let guard = self.state.read().await;
            if let Some(cached) = guard.as_ref()
                && now < cached.expires_at
            {
                return Ok(cached.keys.clone());
            }
        }

        self.refresh_inner(false).await
    }

    /// Attempts a rate-limited forced refresh after a `kid` cache miss.
    ///
    /// Returns `Ok(Some(keys))` if a refresh was executed, or `Ok(None)` if debounced by
    /// `kid_refresh_cooldown`.
    pub async fn refresh_on_kid_miss(&self) -> Result<Option<Vec<Jwk>>, IdwickError> {
        let now = Instant::now();
        {
            let guard = self.state.read().await;
            if let Some(cached) = guard.as_ref()
                && let Some(last_forced) = cached.last_forced_refresh
                && now.duration_since(last_forced) < self.kid_refresh_cooldown
            {
                return Ok(None);
            }
        }

        let keys = self.refresh_inner(true).await?;
        Ok(Some(keys))
    }

    async fn refresh_inner(&self, is_forced_kid_miss: bool) -> Result<Vec<Jwk>, IdwickError> {
        let jwks_uri = self.jwks_uri().await?;
        let mut guard = self.state.write().await;
        let now = Instant::now();

        // Double-check under write lock to coalesce concurrent callers (single-flight).
        if let Some(cached) = guard.as_ref() {
            if is_forced_kid_miss {
                if let Some(last_forced) = cached.last_forced_refresh
                    && now.duration_since(last_forced) < self.kid_refresh_cooldown
                {
                    return Ok(cached.keys.clone());
                }
            } else if now < cached.expires_at {
                return Ok(cached.keys.clone());
            }
        }

        let mut req = self.http.get(&jwks_uri);
        if let Some(etag) = guard.as_ref().and_then(|c| c.etag.as_deref()) {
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
            if let Some(cached) = guard.as_mut() {
                cached.expires_at = Instant::now() + ttl;
                if let Some(etag) = next_etag {
                    cached.etag = Some(etag);
                }
                if is_forced_kid_miss {
                    cached.last_forced_refresh = Some(Instant::now());
                }
                return Ok(cached.keys.clone());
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

        let keys = jwk_set.keys;
        let fetched_at = Instant::now();
        let last_forced_refresh = if is_forced_kid_miss {
            Some(fetched_at)
        } else {
            guard.as_ref().and_then(|c| c.last_forced_refresh)
        };

        *guard = Some(CachedJwks {
            keys: keys.clone(),
            etag: next_etag,
            expires_at: fetched_at + ttl,
            last_forced_refresh,
        });

        Ok(keys)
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
