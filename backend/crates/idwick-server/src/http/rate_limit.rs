//! Hybrid Valkey sliding-window rate limiter with automatic local in-memory `governor` fallback.

use std::net::{IpAddr, Ipv6Addr};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
/// Hard cap on distinct IP keys retained in a local fallback table (prevents OOM under IP-rotation DDoS).
const MAX_LOCAL_FALLBACK_KEYS: usize = 10_000;
/// Number of consecutive Valkey errors before short-circuiting to local fallback.
const VALKEY_CIRCUIT_FAILURE_THRESHOLD: u64 = 3;
/// Duration (ms) to short-circuit Valkey rate-limit calls after tripping the circuit breaker.
const VALKEY_CIRCUIT_COOLDOWN_MS: u64 = 5_000;

/// Normalizes an IP address for rate-limiting: IPv4 is kept verbatim while IPv6 is masked to `/64`
/// to prevent trivial per-address rotation across a single residential/VPS `/64` prefix.
#[must_use]
pub fn normalize_rate_limit_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            IpAddr::V6(Ipv6Addr::new(
                segs[0], segs[1], segs[2], segs[3], 0, 0, 0, 0,
            ))
        }
    }
}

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
    checks: AtomicU64,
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
            checks: AtomicU64::new(0),
            limiter: RateLimiter::keyed(quota),
        }
    }
}

/// Hybrid rate limiter: uses distributed Valkey sliding-window via `CacheStore::check_rate_limit`
/// and automatically falls back to local in-memory `governor` if Valkey is temporarily unavailable.
pub struct HybridRateLimiter {
    token_fallback: RwLock<LocalBucketState>,
    auth_fallback: RwLock<LocalBucketState>,
    fallback_dirty: AtomicBool,
    valkey_consecutive_errors: AtomicU64,
    valkey_circuit_open_until_ms: AtomicU64,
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
            fallback_dirty: AtomicBool::new(false),
            valkey_consecutive_errors: AtomicU64::new(0),
            valkey_circuit_open_until_ms: AtomicU64::new(0),
            metrics,
        }
    }

    /// Evaluates the rate limit for `client_ip` in `bucket`.
    ///
    /// Attempts Valkey sliding-window first; on `CoreError::Cache` falls back to local `governor`
    /// with a short circuit-breaker cooldown to avoid cascading timeouts during Valkey outages.
    pub async fn check(
        &self,
        cache: &dyn CacheStore,
        clock: &dyn Clock,
        cfg: &RateLimitConfig,
        bucket: RateLimitBucket,
        client_ip: IpAddr,
    ) -> RateLimitOutcome {
        let normalized_ip = normalize_rate_limit_ip(client_ip);
        let (limit, window_secs) = bucket.limits(cfg);
        let key = format!("{}{}", bucket.key_prefix(), normalized_ip);
        let window = Duration::from_secs(window_secs.max(1));
        let now = clock.now();
        let now_ms = u64::try_from((now.unix_timestamp_nanos() / 1_000_000).max(0)).unwrap_or(0);

        let circuit_open_until = self.valkey_circuit_open_until_ms.load(Ordering::Relaxed);
        let (outcome, backend) = if circuit_open_until > 0 && now_ms < circuit_open_until {
            (
                self.check_local_fallback(bucket, limit, window_secs, normalized_ip),
                RateLimitBackendLabel::LocalFallback,
            )
        } else {
            match cache.check_rate_limit(&key, limit, window, now).await {
                Ok(outcome) => {
                    self.valkey_consecutive_errors.store(0, Ordering::Relaxed);
                    self.valkey_circuit_open_until_ms
                        .store(0, Ordering::Relaxed);
                    if self.fallback_dirty.swap(false, Ordering::AcqRel) {
                        self.shrink_fallback_tables();
                    }
                    (outcome, RateLimitBackendLabel::Valkey)
                }
                Err(CoreError::Cache(msg)) => {
                    self.record_valkey_failure(now_ms);
                    tracing::warn!(
                        error = %msg,
                        bucket = ?bucket,
                        "valkey rate limiter unavailable; falling back to local in-memory governor"
                    );
                    (
                        self.check_local_fallback(bucket, limit, window_secs, normalized_ip),
                        RateLimitBackendLabel::LocalFallback,
                    )
                }
                Err(err) => {
                    self.record_valkey_failure(now_ms);
                    tracing::error!(
                        error = %err,
                        bucket = ?bucket,
                        "unexpected rate limiter error; falling back to local in-memory governor"
                    );
                    (
                        self.check_local_fallback(bucket, limit, window_secs, normalized_ip),
                        RateLimitBackendLabel::LocalFallback,
                    )
                }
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

    fn record_valkey_failure(&self, now_ms: u64) {
        let failures = self
            .valkey_consecutive_errors
            .fetch_add(1, Ordering::Relaxed)
            + 1;
        if failures >= VALKEY_CIRCUIT_FAILURE_THRESHOLD {
            self.valkey_circuit_open_until_ms.store(
                now_ms.saturating_add(VALKEY_CIRCUIT_COOLDOWN_MS),
                Ordering::Relaxed,
            );
        }
    }

    /// Reclaims fallback memory after Valkey recovers from an outage.
    fn shrink_fallback_tables(&self) {
        for lock in [&self.token_fallback, &self.auth_fallback] {
            if let Ok(mut guard) = lock.write() {
                let (max_requests, window_secs) = (guard.max_requests, guard.window_secs);
                *guard = LocalBucketState::new(max_requests, window_secs);
            }
        }
    }

    fn check_local_fallback(
        &self,
        bucket: RateLimitBucket,
        limit: u64,
        window_secs: u64,
        client_ip: IpAddr,
    ) -> RateLimitOutcome {
        self.fallback_dirty.store(true, Ordering::Release);
        let lock = match bucket {
            RateLimitBucket::Token => &self.token_fallback,
            RateLimitBucket::Auth => &self.auth_fallback,
        };

        // Rebuild local limiter if RuntimeConfig hot-reloaded rate-limit bounds or key cap was exceeded.
        let needs_rebuild = lock
            .read()
            .map(|guard| {
                guard.max_requests != limit
                    || guard.window_secs != window_secs
                    || guard.limiter.len() >= MAX_LOCAL_FALLBACK_KEYS
            })
            .unwrap_or(false);
        if needs_rebuild && let Ok(mut guard) = lock.write() {
            if guard.max_requests != limit || guard.window_secs != window_secs {
                *guard = LocalBucketState::new(limit, window_secs);
            } else if guard.limiter.len() >= MAX_LOCAL_FALLBACK_KEYS {
                guard.limiter.retain_recent();
                guard.limiter.shrink_to_fit();
                if guard.limiter.len() >= MAX_LOCAL_FALLBACK_KEYS {
                    tracing::warn!(
                        bucket = ?bucket,
                        max_keys = MAX_LOCAL_FALLBACK_KEYS,
                        "local rate-limit fallback reached key cap; resetting table to bound memory"
                    );
                    *guard = LocalBucketState::new(limit, window_secs);
                }
            }
        }

        let guard = lock
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = guard.checks.fetch_add(1, Ordering::Relaxed) + 1;
        if count.is_multiple_of(LOCAL_RETENTION_STRIDE) {
            guard.limiter.retain_recent();
            guard.limiter.shrink_to_fit();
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn normalize_rate_limit_ip_masks_ipv6_to_slash_64() {
        let v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
        assert_eq!(normalize_rate_limit_ip(v4), v4);

        let v6_a = IpAddr::V6("2001:db8:abcd:0012::1".parse::<Ipv6Addr>().unwrap());
        let v6_b = IpAddr::V6(
            "2001:db8:abcd:0012:ffff:ffff:ffff:ffff"
                .parse::<Ipv6Addr>()
                .unwrap(),
        );
        let expected = IpAddr::V6("2001:db8:abcd:0012::".parse::<Ipv6Addr>().unwrap());
        assert_eq!(normalize_rate_limit_ip(v6_a), expected);
        assert_eq!(normalize_rate_limit_ip(v6_b), expected);
    }
}
