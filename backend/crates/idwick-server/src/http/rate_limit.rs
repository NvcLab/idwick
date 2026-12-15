//! Hybrid Valkey sliding-window rate limiter with automatic local in-memory `governor` fallback.

use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use governor::clock::DefaultClock;
use governor::state::keyed::DefaultKeyedStateStore;
use governor::{Quota, RateLimiter};
use idwick_core::CoreError;
use idwick_core::clock::Clock;
use idwick_core::ports::{CacheStore, RateLimitOutcome};

use crate::config::RateLimitConfig;
use crate::observability::{Metrics, RateLimitBackendLabel, RateLimitBucketLabel};

/// Evict stale IP entries from the local `governor` table every N fallback checks.
const LOCAL_RETENTION_STRIDE: u64 = 256;

/// Rate-limit policy bucket applied to OIDC endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitBucket {
    /// `/oauth/token` and `/oauth/revoke`.
    Token,
    /// `/oauth/authorize` and `/oauth/logout`.
    Auth,
}

impl RateLimitBucket {
    #[must_use]
    const fn key_prefix(self) -> &'static str {
        match self {
            Self::Token => "rl:oidc:token:",
            Self::Auth => "rl:oidc:auth:",
        }
    }

    #[must_use]
    const fn limits(self, cfg: &RateLimitConfig) -> (u64, u64) {
        match self {
            Self::Token => (cfg.token_max_requests, cfg.token_window_secs),
            Self::Auth => (cfg.auth_max_requests, cfg.auth_window_secs),
        }
    }
}

type KeyedGovernor = RateLimiter<IpAddr, DefaultKeyedStateStore<IpAddr>, DefaultClock>;

struct LocalBucketState {
    max_requests: u64,
    window_secs: u64,
    limiter: KeyedGovernor,
}

impl LocalBucketState {
    fn new(max_requests: u64, window_secs: u64) -> Self {
        let burst = u32::try_from(max_requests.clamp(1, u64::from(u32::MAX))).unwrap_or(1);
        let burst_nz = NonZeroU32::new(burst).unwrap_or(NonZeroU32::MIN);
        let replenish_ms = (window_secs.max(1).saturating_mul(1000))
            .checked_div(u64::from(burst))
            .unwrap_or(1)
            .max(1);
        let quota = Quota::with_period(Duration::from_millis(replenish_ms))
            .unwrap_or_else(|| Quota::per_second(NonZeroU32::MIN))
            .allow_burst(burst_nz);
        Self {
            max_requests,
            window_secs,
            limiter: RateLimiter::keyed(quota),
        }
    }
}

/// Hybrid rate limiter: uses distributed Valkey sliding-window via `CacheStore::check_rate_limit`
/// and automatically falls back to local in-memory `governor` if Valkey is temporarily unavailable.
pub struct HybridRateLimiter {
    token_fallback: RwLock<LocalBucketState>,
    auth_fallback: RwLock<LocalBucketState>,
    fallback_checks: AtomicU64,
    metrics: Option<Arc<Metrics>>,
}

impl HybridRateLimiter {
    #[must_use]
    pub fn new(cfg: &RateLimitConfig) -> Self {
        Self::build(cfg, None)
    }

    #[must_use]
    pub fn with_metrics(cfg: &RateLimitConfig, metrics: Arc<Metrics>) -> Self {
        Self::build(cfg, Some(metrics))
    }

    fn build(cfg: &RateLimitConfig, metrics: Option<Arc<Metrics>>) -> Self {
        Self {
            token_fallback: RwLock::new(LocalBucketState::new(
                cfg.token_max_requests,
                cfg.token_window_secs,
            )),
            auth_fallback: RwLock::new(LocalBucketState::new(
                cfg.auth_max_requests,
                cfg.auth_window_secs,
            )),
            fallback_checks: AtomicU64::new(0),
            metrics,
        }
    }

    /// Evaluates the rate limit for `client_ip` in `bucket`.
    ///
    /// Attempts Valkey sliding-window first; on `CoreError::Cache` falls back to local `governor`.
    pub async fn check(
        &self,
        cache: &dyn CacheStore,
        clock: &dyn Clock,
        cfg: &RateLimitConfig,
        bucket: RateLimitBucket,
        client_ip: IpAddr,
    ) -> RateLimitOutcome {
        let (limit, window_secs) = bucket.limits(cfg);
        let key = format!("{}{}", bucket.key_prefix(), client_ip);
        let window = Duration::from_secs(window_secs.max(1));

        let (outcome, backend) = match cache
            .check_rate_limit(&key, limit, window, clock.now())
            .await
        {
            Ok(outcome) => (outcome, RateLimitBackendLabel::Valkey),
            Err(CoreError::Cache(msg)) => {
                tracing::warn!(
                    error = %msg,
                    bucket = ?bucket,
                    "valkey rate limiter unavailable; falling back to local in-memory governor"
                );
                (
                    self.check_local_fallback(bucket, limit, window_secs, client_ip),
                    RateLimitBackendLabel::LocalFallback,
                )
            }
            Err(err) => {
                tracing::error!(
                    error = %err,
                    bucket = ?bucket,
                    "unexpected rate limiter error; falling back to local in-memory governor"
                );
                (
                    self.check_local_fallback(bucket, limit, window_secs, client_ip),
                    RateLimitBackendLabel::LocalFallback,
                )
            }
        };

        if !outcome.allowed
            && let Some(ref metrics) = self.metrics
        {
            let bucket_label = match bucket {
                RateLimitBucket::Token => RateLimitBucketLabel::Token,
                RateLimitBucket::Auth => RateLimitBucketLabel::Auth,
            };
            metrics.record_rate_limit_hit(bucket_label, backend);
        }

        outcome
    }

    fn check_local_fallback(
        &self,
        bucket: RateLimitBucket,
        limit: u64,
        window_secs: u64,
        client_ip: IpAddr,
    ) -> RateLimitOutcome {
        let lock = match bucket {
            RateLimitBucket::Token => &self.token_fallback,
            RateLimitBucket::Auth => &self.auth_fallback,
        };

        // Rebuild local limiter if RuntimeConfig hot-reloaded rate-limit bounds (double-checked).
        let needs_rebuild = lock
            .read()
            .map(|guard| guard.max_requests != limit || guard.window_secs != window_secs)
            .unwrap_or(false);
        if needs_rebuild
            && let Ok(mut guard) = lock.write()
            && (guard.max_requests != limit || guard.window_secs != window_secs)
        {
            *guard = LocalBucketState::new(limit, window_secs);
        }

        let guard = lock
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = self.fallback_checks.fetch_add(1, Ordering::Relaxed) + 1;
        if count.is_multiple_of(LOCAL_RETENTION_STRIDE) {
            guard.limiter.retain_recent();
        }
        match guard.limiter.check_key(&client_ip) {
            Ok(()) => RateLimitOutcome {
                allowed: true,
                remaining: 1,
                reset_after_secs: window_secs.max(1),
            },
            Err(not_until) => {
                let wait =
                    not_until.wait_time_from(governor::clock::Clock::now(&DefaultClock::default()));
                RateLimitOutcome {
                    allowed: false,
                    remaining: 0,
                    reset_after_secs: wait.as_secs().max(1),
                }
            }
        }
    }
}
