#![allow(clippy::unwrap_used, clippy::expect_used)]

mod contracts;

use std::sync::Arc;
use std::time::Duration;

use idwick_core::clock::{Clock, FakeClock};
#[cfg(any(feature = "postgres", feature = "sqlite"))]
use idwick_core::domain::{DEFAULT_OAUTH_GRANTS, OAuthClient, SigningAlgorithm};
use idwick_core::events::{
    SessionEventPublisher, SessionInvalidationEvent, SessionInvalidationReason,
};
#[cfg(any(feature = "postgres", feature = "sqlite"))]
use idwick_core::ids::ClientId;
use idwick_core::ids::SessionId;
use idwick_core::ports::CacheStore;
#[cfg(any(feature = "postgres", feature = "sqlite"))]
use idwick_core::ports::Storage;
#[cfg(feature = "postgres")]
use idwick_storage::PostgresStorage;
#[cfg(feature = "sqlite")]
use idwick_storage::SqliteStorage;
use idwick_storage::{
    MemoryCache, MemoryStorage, RetentionCleanupConfig, ValkeyCache, spawn_retention_cleanup_task,
};
use time::OffsetDateTime;
use tokio::sync::{broadcast, watch};
#[cfg(any(feature = "postgres", feature = "sqlite"))]
use tokio::task::JoinSet;
use uuid::Uuid;

#[tokio::test]
async fn memory_cache_passes_contract_suite() {
    let cache = Arc::new(MemoryCache::new());
    contracts::cache::run_cache_contract_suite(cache).await;
}

#[tokio::test]
async fn memory_cache_deterministic_clock_ttl_for_get_del() {
    let start = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
    let clock = Arc::new(FakeClock::new(start));
    let cache = MemoryCache::with_clock(clock.clone());

    cache
        .set_ex("auth_code:det", "secret-code", Duration::from_secs(60))
        .await
        .unwrap();

    clock.advance(time::Duration::seconds(61));
    assert_eq!(cache.get_del("auth_code:det").await.unwrap(), None);
}

#[tokio::test]
async fn memory_storage_passes_contract_suite() {
    let storage = Arc::new(MemoryStorage::new());
    contracts::storage::run_storage_contract_suite(storage).await;
}

#[tokio::test]
async fn retention_cleanup_worker_shuts_down_gracefully() {
    let storage = Arc::new(MemoryStorage::new());
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(OffsetDateTime::UNIX_EPOCH));
    let (tx, rx) = watch::channel(false);

    let handle = spawn_retention_cleanup_task(
        storage,
        clock,
        RetentionCleanupConfig::from_days_and_interval(90, Duration::from_secs(60)),
        rx,
    );

    tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("retention worker should stop promptly")
        .unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_VALKEY_URL pointing to a live Valkey/Redis instance"]
async fn valkey_cache_passes_contract_suite() {
    let valkey_url =
        std::env::var("TEST_VALKEY_URL").expect("TEST_VALKEY_URL must be set for Valkey test");
    let cache = Arc::new(
        ValkeyCache::connect(&valkey_url, Duration::from_secs(5))
            .await
            .expect("Valkey should connect"),
    );
    cache
        .health_check()
        .await
        .expect("Valkey should pass health check");

    contracts::cache::run_cache_contract_suite(cache.clone()).await;

    // Verify real TTL expiration on Valkey.
    let ttl_key = format!("contract:ttl:{}", Uuid::now_v7());
    cache
        .set_ex(&ttl_key, "ephemeral", Duration::from_millis(150))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(cache.get(&ttl_key).await.unwrap(), None);

    // Verify real Valkey Pub/Sub fan-out for SessionInvalidationEvent.
    let (event_tx, mut event_rx) = broadcast::channel(16);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let sub_handle = cache.spawn_session_events_subscriber(event_tx, shutdown_rx);
    tokio::time::sleep(Duration::from_millis(150)).await;

    let expected = SessionInvalidationEvent::SessionRevoked {
        session_id: SessionId::new(),
        reason: SessionInvalidationReason::Revoked,
    };
    cache
        .publish_session_invalidation(&expected)
        .await
        .expect("Valkey PUBLISH should succeed");

    let received = tokio::time::timeout(Duration::from_secs(3), event_rx.recv())
        .await
        .expect("Valkey subscriber should receive published event promptly")
        .expect("broadcast channel should remain open");
    assert_eq!(received, expected);

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), sub_handle).await;

    cache.quit().await;
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn sqlite_storage_passes_contract_suite() {
    let temp_dir = std::env::temp_dir().join(format!("idwick-sqlite-test-{}", Uuid::now_v7()));
    let db_path = temp_dir.join("nested").join("idwick.db");
    let db_url = format!("sqlite://{}", db_path.display());

    let storage = Arc::new(
        SqliteStorage::connect(&db_url, 4, Duration::from_secs(5))
            .await
            .expect("sqlite storage should connect and create parent dirs"),
    );

    // Concurrent startup migration simulation.
    let mut migrate_set = JoinSet::new();
    for _ in 0..4 {
        let st = Arc::clone(&storage);
        migrate_set.spawn(async move { st.migrate().await });
    }
    while let Some(res) = migrate_set.join_next().await {
        res.unwrap().unwrap();
    }

    // Concurrent declarative oauth_clients sync under single-writer BEGIN IMMEDIATE discipline.
    let now = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
    let sync_client = OAuthClient {
        client_id: ClientId::new(format!("sqlite-concurrent-sync-{}", Uuid::now_v7())).unwrap(),
        name: "SQLite Concurrent Sync Client".into(),
        client_secret_hash: None,
        redirect_uris: vec!["https://sync.example.com/cb".into()],
        post_logout_redirect_uris: Vec::new(),
        allowed_scopes: vec!["openid".into()],
        allowed_grants: DEFAULT_OAUTH_GRANTS.iter().map(|s| (*s).into()).collect(),
        signing_algorithm: SigningAlgorithm::EdDsa,
        is_public: true,
        backchannel_logout_uri: None,
        backchannel_logout_session_required: false,
        custom_claims_config: None,
        default_max_age_secs: None,
        default_acr_values: Vec::new(),
        require_pushed_authorization_requests: false,
        allow_pat_introspection: false,
        allowed_resources: Vec::new(),
        dynamically_registered: false,
        dcr_expires_at: None,
        created_at: now,
        updated_at: now,
    };
    let mut sync_set = JoinSet::new();
    for _ in 0..4 {
        let st = Arc::clone(&storage);
        let client = sync_client.clone();
        sync_set.spawn(async move { st.sync_oauth_clients(&[client]).await });
    }
    while let Some(res) = sync_set.join_next().await {
        assert_eq!(res.unwrap().unwrap(), 1);
    }

    contracts::storage::run_storage_contract_suite(storage.clone()).await;
    storage.close().await;
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[cfg(feature = "postgres")]
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to a live PostgreSQL 16+ instance"]
async fn postgres_storage_passes_contract_suite_and_advisory_locks() {
    let db_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for PostgreSQL test");
    let storage = Arc::new(
        PostgresStorage::connect(&db_url, 10, Duration::from_secs(5))
            .await
            .unwrap(),
    );

    // Concurrent rolling-deploy simulation: 4 instances running migrate() simultaneously under pg_advisory_lock.
    let mut migrate_set = JoinSet::new();
    for _ in 0..4 {
        let st = Arc::clone(&storage);
        migrate_set.spawn(async move { st.migrate().await });
    }
    while let Some(res) = migrate_set.join_next().await {
        res.unwrap().unwrap();
    }

    // Concurrent declarative oauth_clients sync under pg_advisory_lock.
    let now = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
    let sync_client = OAuthClient {
        client_id: ClientId::new(format!("concurrent-sync-{}", Uuid::now_v7())).unwrap(),
        name: "Concurrent Sync Client".into(),
        client_secret_hash: None,
        redirect_uris: vec!["https://sync.example.com/cb".into()],
        post_logout_redirect_uris: Vec::new(),
        allowed_scopes: vec!["openid".into()],
        allowed_grants: DEFAULT_OAUTH_GRANTS.iter().map(|s| (*s).into()).collect(),
        signing_algorithm: SigningAlgorithm::EdDsa,
        is_public: true,
        backchannel_logout_uri: None,
        backchannel_logout_session_required: false,
        custom_claims_config: None,
        default_max_age_secs: None,
        default_acr_values: Vec::new(),
        require_pushed_authorization_requests: false,
        allow_pat_introspection: false,
        allowed_resources: Vec::new(),
        dynamically_registered: false,
        dcr_expires_at: None,
        created_at: now,
        updated_at: now,
    };
    let mut sync_set = JoinSet::new();
    for _ in 0..4 {
        let st = Arc::clone(&storage);
        let client = sync_client.clone();
        sync_set.spawn(async move { st.sync_oauth_clients(&[client]).await });
    }
    while let Some(res) = sync_set.join_next().await {
        assert_eq!(res.unwrap().unwrap(), 1);
    }

    contracts::storage::run_storage_contract_suite(storage.clone()).await;
    storage.close().await;
}
