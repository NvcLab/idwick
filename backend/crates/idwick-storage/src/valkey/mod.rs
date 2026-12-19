use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fred::prelude::*;
use idwick_core::CoreError;
use idwick_core::ports::{CacheStore, RateLimitOutcome};
use time::OffsetDateTime;
use tokio::task::JoinHandle;
use uuid::Uuid;

/// Hard cap on queued Valkey commands during an outage to prevent unbounded memory growth.
const MAX_VALKEY_COMMAND_BUFFER: usize = 1_024;

/// Atomic Valkey compare-and-swap Lua script.
///
/// KEYS[1] = cache key
/// ARGV[1] = expected current value
/// ARGV[2] = new value
/// ARGV[3] = ttl_ms (PX expiration in milliseconds)
/// Returns `1` if swapped, `0` if key is missing or value did not match.
const COMPARE_AND_SWAP_LUA: &str = r#"
if redis.call('GET', KEYS[1]) == ARGV[1] then
    redis.call('SET', KEYS[1], ARGV[2], 'PX', tonumber(ARGV[3]))
    return 1
else
    return 0
end
"#;

/// Atomic Valkey sliding-window rate-limit Lua script.
///
/// KEYS[1] = rate limit key
/// ARGV[1] = now_ms (epoch millis)
/// ARGV[2] = window_ms
/// ARGV[3] = limit
/// ARGV[4] = unique request member
/// Returns `{allowed (1|0), remaining, reset_ms}`.
const SLIDING_WINDOW_LUA: &str = r#"
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
local cutoff = now_ms - window_ms

redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local count = redis.call('ZCARD', key)
if count >= limit then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local reset_ms = window_ms
    if oldest[2] then
        local oldest_ms = tonumber(oldest[2])
        reset_ms = math.max(1, (oldest_ms + window_ms) - now_ms)
    end
    return {0, 0, reset_ms}
end

redis.call('ZADD', key, now_ms, member)
redis.call('PEXPIRE', key, window_ms)
local remaining = limit - (count + 1)
return {1, remaining, window_ms}
"#;

struct ConnectionTaskGuard(JoinHandle<()>);

impl Drop for ConnectionTaskGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// RESP-compatible Valkey/Redis cache adapter backed by `fred`.
#[derive(Clone)]
pub struct ValkeyCache {
    client: Client,
    health_timeout: Duration,
    _connection_guard: Arc<ConnectionTaskGuard>,
}

impl ValkeyCache {
    /// Builds a `fred` client from a `redis://` or `rediss://` URL and starts background connection management.
    pub fn connect(valkey_url: &str, command_timeout: Duration) -> Result<Self, CoreError> {
        let mut config = Config::from_url(valkey_url).map_err(|_| {
            CoreError::Cache(
                "invalid valkey connection URL (check scheme, host, and percent-encoded credentials)"
                    .into(),
            )
        })?;
        // Allow ReconnectPolicy to recover from initial boot races or transient network glitches
        // instead of permanently killing the router task.
        config.fail_fast = false;

        let mut builder = Builder::from_config(config);
        builder.with_connection_config(|cfg| {
            cfg.connection_timeout = command_timeout;
            cfg.internal_command_timeout = command_timeout;
            cfg.max_command_attempts = 2;
            cfg.max_command_buffer_len = MAX_VALKEY_COMMAND_BUFFER;
            cfg.unresponsive.max_timeout = Some(command_timeout.saturating_mul(2));
            cfg.unresponsive.interval = Duration::from_secs(1);
        });
        builder.with_performance_config(|cfg| {
            cfg.default_command_timeout = command_timeout;
        });
        builder.set_policy(ReconnectPolicy::new_exponential(0, 100, 5_000, 2));

        let client = builder
            .build()
            .map_err(|_| CoreError::Cache("failed to build valkey client".into()))?;

        let connection_task = client.connect();
        let handle = tokio::spawn(async move {
            match connection_task.await {
                Ok(Ok(())) => tracing::debug!("valkey background connection task stopped cleanly"),
                Ok(Err(err)) => {
                    tracing::error!(error = %err, "valkey background connection task exited with error");
                }
                Err(err) => {
                    tracing::error!(error = %err, "valkey background connection task panicked or cancelled");
                }
            }
        });

        Ok(Self {
            client,
            health_timeout: command_timeout,
            _connection_guard: Arc::new(ConnectionTaskGuard(handle)),
        })
    }

    /// Gracefully closes the Valkey/Redis connection.
    pub async fn quit(&self) {
        if let Err(err) = self.client.quit().await {
            tracing::warn!(error = %err, "valkey client quit returned an error");
        }
    }
}

fn map_fred_error(err: &fred::error::Error, op: &str) -> CoreError {
    tracing::warn!(op = op, kind = ?err.kind(), "valkey command failed");
    CoreError::Cache(format!("valkey {op} failed"))
}

#[async_trait]
impl CacheStore for ValkeyCache {
    async fn get(&self, key: &str) -> Result<Option<String>, CoreError> {
        self.client
            .get(key)
            .await
            .map_err(|err| map_fred_error(&err, "GET"))
    }

    async fn set_ex(&self, key: &str, value: &str, ttl: Duration) -> Result<(), CoreError> {
        if ttl.is_zero() {
            return Err(CoreError::InvalidInput(
                "cache ttl must be greater than zero".into(),
            ));
        }
        let ttl_ms = i64::try_from(ttl.as_millis().max(1))
            .map_err(|_| CoreError::InvalidInput("cache ttl out of range".into()))?;
        self.client
            .set::<(), _, _>(key, value, Some(Expiration::PX(ttl_ms)), None, false)
            .await
            .map_err(|err| map_fred_error(&err, "SET PX"))
    }

    async fn set_nx_ex(&self, key: &str, value: &str, ttl: Duration) -> Result<bool, CoreError> {
        if ttl.is_zero() {
            return Err(CoreError::InvalidInput(
                "cache ttl must be greater than zero".into(),
            ));
        }
        let ttl_ms = i64::try_from(ttl.as_millis().max(1))
            .map_err(|_| CoreError::InvalidInput("cache ttl out of range".into()))?;
        let outcome: Option<String> = self
            .client
            .set(
                key,
                value,
                Some(Expiration::PX(ttl_ms)),
                Some(SetOptions::NX),
                false,
            )
            .await
            .map_err(|err| map_fred_error(&err, "SET PX NX"))?;
        Ok(outcome.is_some())
    }

    async fn compare_and_swap(
        &self,
        key: &str,
        expected: &str,
        new_value: &str,
        ttl: Duration,
    ) -> Result<bool, CoreError> {
        if ttl.is_zero() {
            return Err(CoreError::InvalidInput(
                "cache ttl must be greater than zero".into(),
            ));
        }
        let ttl_ms = i64::try_from(ttl.as_millis().max(1))
            .map_err(|_| CoreError::InvalidInput("cache ttl out of range".into()))?;
        let ttl_ms_str = ttl_ms.to_string();
        let swapped: i64 = self
            .client
            .eval(
                COMPARE_AND_SWAP_LUA,
                vec![key],
                vec![expected, new_value, ttl_ms_str.as_str()],
            )
            .await
            .map_err(|err| map_fred_error(&err, "EVAL compare_and_swap"))?;
        Ok(swapped == 1)
    }

    async fn get_del(&self, key: &str) -> Result<Option<String>, CoreError> {
        self.client
            .getdel(key)
            .await
            .map_err(|err| map_fred_error(&err, "GETDEL"))
    }

    async fn delete(&self, key: &str) -> Result<(), CoreError> {
        self.client
            .del::<(), _>(key)
            .await
            .map_err(|err| map_fred_error(&err, "DEL"))
    }

    async fn check_rate_limit(
        &self,
        key: &str,
        limit: u64,
        window: Duration,
        now: OffsetDateTime,
    ) -> Result<RateLimitOutcome, CoreError> {
        if limit == 0 || window.is_zero() {
            return Err(CoreError::InvalidInput(
                "rate limit and window must be greater than zero".into(),
            ));
        }
        let now_ms = i64::try_from(now.unix_timestamp_nanos() / 1_000_000)
            .map_err(|_| CoreError::InvalidInput("rate limit timestamp out of range".into()))?;
        let window_ms = i64::try_from(window.as_millis().max(1))
            .map_err(|_| CoreError::InvalidInput("rate limit window out of range".into()))?;
        let limit_i64 = i64::try_from(limit)
            .map_err(|_| CoreError::InvalidInput("rate limit out of range".into()))?;
        let member = Uuid::now_v7().to_string();

        let (allowed, remaining, reset_ms): (i64, i64, i64) = self
            .client
            .eval(
                SLIDING_WINDOW_LUA,
                vec![key],
                vec![
                    now_ms.to_string(),
                    window_ms.to_string(),
                    limit_i64.to_string(),
                    member,
                ],
            )
            .await
            .map_err(|err| map_fred_error(&err, "EVAL rate_limit"))?;

        let reset_after_secs = u64::try_from(reset_ms.max(1)).unwrap_or(1).div_ceil(1000);
        Ok(RateLimitOutcome {
            allowed: allowed == 1,
            remaining: u64::try_from(remaining.max(0)).unwrap_or(0),
            reset_after_secs,
        })
    }

    async fn health_check(&self) -> Result<(), CoreError> {
        let ping = self.client.ping::<String>(None);
        tokio::time::timeout(self.health_timeout, ping)
            .await
            .map_err(|_| CoreError::Cache("valkey health check timed out".into()))?
            .map_err(|_| CoreError::Cache("valkey health check ping failed".into()))?;
        Ok(())
    }
}
