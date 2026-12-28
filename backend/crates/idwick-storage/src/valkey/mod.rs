use std::sync::LazyLock;
use std::time::Duration;

use async_trait::async_trait;
use futures_util::StreamExt;
use idwick_core::CoreError;
use idwick_core::events::{
    SESSION_EVENTS_CHANNEL, SessionEventPublisher, SessionInvalidationEvent,
};
use idwick_core::ports::{CacheStore, RateLimitOutcome};
use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use redis::{AsyncCommands, Client, ExistenceCheck, RedisError, Script, SetExpiry, SetOptions};
use time::OffsetDateTime;
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;
use uuid::Uuid;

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

static COMPARE_AND_SWAP_SCRIPT: LazyLock<Script> =
    LazyLock::new(|| Script::new(COMPARE_AND_SWAP_LUA));
static SLIDING_WINDOW_SCRIPT: LazyLock<Script> = LazyLock::new(|| Script::new(SLIDING_WINDOW_LUA));

/// RESP-compatible Valkey/Redis cache adapter backed by `redis` (`redis-rs`).
#[derive(Clone)]
pub struct ValkeyCache {
    client: Client,
    manager: ConnectionManager,
    health_timeout: Duration,
}

impl ValkeyCache {
    /// Connects to a Valkey/Redis instance from a `redis://` or `rediss://` URL using an
    /// auto-reconnecting multiplexed `ConnectionManager`.
    pub async fn connect(valkey_url: &str, command_timeout: Duration) -> Result<Self, CoreError> {
        // Ensure a process-wide rustls CryptoProvider is installed before opening any `rediss://`
        // TLS connection, preventing runtime panics when multiple crypto features exist in the
        // workspace dependency graph.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let client = Client::open(valkey_url).map_err(|_| {
            CoreError::Cache(
                "invalid valkey connection URL (check scheme, host, and percent-encoded credentials)"
                    .into(),
            )
        })?;

        let config = ConnectionManagerConfig::new()
            .set_connection_timeout(Some(command_timeout))
            .set_response_timeout(Some(command_timeout))
            .set_number_of_retries(2)
            .set_max_delay(Duration::from_secs(5));

        let manager = ConnectionManager::new_with_config(client.clone(), config)
            .await
            .map_err(|err| {
                tracing::warn!(kind = ?err.kind(), "valkey connection manager initialization failed");
                CoreError::Cache("failed to connect to valkey".into())
            })?;

        Ok(Self {
            client,
            manager,
            health_timeout: command_timeout,
        })
    }

    /// Spawns a reconnect-resilient background Valkey Pub/Sub subscriber listening on
    /// [`SESSION_EVENTS_CHANNEL`] and forwarding decoded [`SessionInvalidationEvent`] payloads
    /// into the local broadcast channel `tx`.
    ///
    /// Automatically reconnects with bounded exponential backoff (`100ms`..`5s`) on disconnects
    /// and exits cleanly when `shutdown` transitions to `true`.
    #[must_use]
    pub fn spawn_session_events_subscriber(
        &self,
        tx: broadcast::Sender<SessionInvalidationEvent>,
        mut shutdown: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        let client = self.client.clone();
        tokio::spawn(async move {
            let mut backoff = Duration::from_millis(100);
            let max_backoff = Duration::from_secs(5);

            loop {
                if *shutdown.borrow() {
                    break;
                }

                let pubsub_res = tokio::select! {
                    res = client.get_async_pubsub() => res,
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                        continue;
                    }
                };

                let mut pubsub = match pubsub_res {
                    Ok(ps) => ps,
                    Err(err) => {
                        tracing::warn!(
                            kind = ?err.kind(),
                            retry_ms = backoff.as_millis(),
                            "valkey pubsub connection failed; retrying"
                        );
                        tokio::select! {
                            () = tokio::time::sleep(backoff) => {}
                            changed = shutdown.changed() => {
                                if changed.is_err() || *shutdown.borrow() {
                                    break;
                                }
                            }
                        }
                        backoff = (backoff * 2).min(max_backoff);
                        continue;
                    }
                };

                if let Err(err) = pubsub.subscribe(SESSION_EVENTS_CHANNEL).await {
                    tracing::warn!(
                        kind = ?err.kind(),
                        channel = SESSION_EVENTS_CHANNEL,
                        retry_ms = backoff.as_millis(),
                        "valkey pubsub SUBSCRIBE failed; retrying"
                    );
                    tokio::select! {
                        () = tokio::time::sleep(backoff) => {}
                        changed = shutdown.changed() => {
                            if changed.is_err() || *shutdown.borrow() {
                                break;
                            }
                        }
                    }
                    backoff = (backoff * 2).min(max_backoff);
                    continue;
                }

                tracing::debug!(
                    channel = SESSION_EVENTS_CHANNEL,
                    "valkey session invalidation pubsub subscribed"
                );
                backoff = Duration::from_millis(100);

                let mut stream = pubsub.on_message();
                loop {
                    tokio::select! {
                        maybe_msg = stream.next() => {
                            let Some(msg) = maybe_msg else {
                                tracing::warn!(
                                    channel = SESSION_EVENTS_CHANNEL,
                                    "valkey pubsub stream ended; reconnecting"
                                );
                                break;
                            };
                            match msg.get_payload::<String>() {
                                Ok(payload) => {
                                    match serde_json::from_str::<SessionInvalidationEvent>(&payload) {
                                        Ok(event) => {
                                            let _ = tx.send(event);
                                        }
                                        Err(err) => {
                                            tracing::warn!(
                                                error = %err,
                                                "ignoring malformed session invalidation pubsub payload"
                                            );
                                        }
                                    }
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        kind = ?err.kind(),
                                        "failed to decode valkey pubsub message payload"
                                    );
                                }
                            }
                        }
                        changed = shutdown.changed() => {
                            if changed.is_err() || *shutdown.borrow() {
                                tracing::debug!("valkey session invalidation subscriber shutting down");
                                return;
                            }
                        }
                    }
                }
            }
        })
    }

    /// Gracefully closes the Valkey/Redis connection.
    ///
    /// `redis::aio::ConnectionManager` closes its underlying connection cleanly on drop.
    pub async fn quit(&self) {}
}

#[async_trait]
impl SessionEventPublisher for ValkeyCache {
    async fn publish_session_invalidation(
        &self,
        event: &SessionInvalidationEvent,
    ) -> Result<(), CoreError> {
        let payload = serde_json::to_string(event).map_err(|err| {
            CoreError::Internal(format!(
                "failed to serialize session invalidation event: {err}"
            ))
        })?;
        let mut conn = self.manager.clone();
        let _receivers: i64 = conn
            .publish(SESSION_EVENTS_CHANNEL, payload)
            .await
            .map_err(|err| map_redis_error(&err, "PUBLISH"))?;
        Ok(())
    }
}

fn map_redis_error(err: &RedisError, op: &str) -> CoreError {
    tracing::warn!(op = op, kind = ?err.kind(), "valkey command failed");
    CoreError::Cache(format!("valkey {op} failed"))
}

#[async_trait]
impl CacheStore for ValkeyCache {
    async fn get(&self, key: &str) -> Result<Option<String>, CoreError> {
        let mut conn = self.manager.clone();
        conn.get(key)
            .await
            .map_err(|err| map_redis_error(&err, "GET"))
    }

    async fn set_ex(&self, key: &str, value: &str, ttl: Duration) -> Result<(), CoreError> {
        if ttl.is_zero() {
            return Err(CoreError::InvalidInput(
                "cache ttl must be greater than zero".into(),
            ));
        }
        let ttl_ms = u64::try_from(ttl.as_millis().max(1))
            .map_err(|_| CoreError::InvalidInput("cache ttl out of range".into()))?;
        let opts = SetOptions::default().with_expiration(SetExpiry::PX(ttl_ms));
        let mut conn = self.manager.clone();
        conn.set_options::<_, _, ()>(key, value, opts)
            .await
            .map_err(|err| map_redis_error(&err, "SET PX"))
    }

    async fn set_nx_ex(&self, key: &str, value: &str, ttl: Duration) -> Result<bool, CoreError> {
        if ttl.is_zero() {
            return Err(CoreError::InvalidInput(
                "cache ttl must be greater than zero".into(),
            ));
        }
        let ttl_ms = u64::try_from(ttl.as_millis().max(1))
            .map_err(|_| CoreError::InvalidInput("cache ttl out of range".into()))?;
        let opts = SetOptions::default()
            .conditional_set(ExistenceCheck::NX)
            .with_expiration(SetExpiry::PX(ttl_ms));
        let mut conn = self.manager.clone();
        let outcome: Option<String> = conn
            .set_options(key, value, opts)
            .await
            .map_err(|err| map_redis_error(&err, "SET PX NX"))?;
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
        let ttl_ms = u64::try_from(ttl.as_millis().max(1))
            .map_err(|_| CoreError::InvalidInput("cache ttl out of range".into()))?;
        let mut conn = self.manager.clone();
        let swapped: i64 = COMPARE_AND_SWAP_SCRIPT
            .key(key)
            .arg(expected)
            .arg(new_value)
            .arg(ttl_ms)
            .invoke_async(&mut conn)
            .await
            .map_err(|err| map_redis_error(&err, "EVALSHA compare_and_swap"))?;
        Ok(swapped == 1)
    }

    async fn get_del(&self, key: &str) -> Result<Option<String>, CoreError> {
        let mut conn = self.manager.clone();
        conn.get_del(key)
            .await
            .map_err(|err| map_redis_error(&err, "GETDEL"))
    }

    async fn delete(&self, key: &str) -> Result<(), CoreError> {
        let mut conn = self.manager.clone();
        conn.del::<_, ()>(key)
            .await
            .map_err(|err| map_redis_error(&err, "DEL"))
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

        let mut conn = self.manager.clone();
        let (allowed, remaining, reset_ms): (i64, i64, i64) = SLIDING_WINDOW_SCRIPT
            .key(key)
            .arg(now_ms)
            .arg(window_ms)
            .arg(limit_i64)
            .arg(member)
            .invoke_async(&mut conn)
            .await
            .map_err(|err| map_redis_error(&err, "EVALSHA rate_limit"))?;

        let reset_after_secs = u64::try_from(reset_ms.max(1)).unwrap_or(1).div_ceil(1000);
        Ok(RateLimitOutcome {
            allowed: allowed == 1,
            remaining: u64::try_from(remaining.max(0)).unwrap_or(0),
            reset_after_secs,
        })
    }

    async fn health_check(&self) -> Result<(), CoreError> {
        let mut conn = self.manager.clone();
        let ping_cmd = redis::cmd("PING");
        tokio::time::timeout(
            self.health_timeout,
            ping_cmd.query_async::<String>(&mut conn),
        )
        .await
        .map_err(|_| CoreError::Cache("valkey health check timed out".into()))?
        .map_err(|_| CoreError::Cache("valkey health check ping failed".into()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn connect_redacts_credentials_and_installs_rustls_provider() {
        let result = ValkeyCache::connect(
            "not-a-redis-url://secret-user:super-secret-pass@internal.example.com:6379/0",
            Duration::from_secs(1),
        )
        .await;
        assert!(result.is_err());
        if let Err(err) = result {
            let msg = err.to_string();
            assert!(!msg.contains("secret-user"));
            assert!(!msg.contains("super-secret-pass"));
            assert!(!msg.contains("internal.example.com"));
        }
        assert!(rustls::crypto::CryptoProvider::get_default().is_some());
    }
}
