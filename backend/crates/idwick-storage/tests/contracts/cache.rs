#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use idwick_core::CoreError;
use idwick_core::ports::CacheStore;
use tokio::task::JoinSet;
use uuid::Uuid;

/// Shared contract test suite for any `CacheStore` implementation (Valkey or in-memory).
pub async fn run_cache_contract_suite(cache: Arc<dyn CacheStore>) {
    // 1. Health check must succeed.
    cache.health_check().await.unwrap();

    // 2. Zero TTL must be rejected.
    let zero_err = cache
        .set_ex("contract:zero", "v", Duration::ZERO)
        .await
        .unwrap_err();
    assert!(matches!(zero_err, CoreError::InvalidInput(_)));

    // 3. Round-trip SET EX -> GET -> DELETE -> GET(None).
    let key = format!("contract:kv:{}", Uuid::now_v7());
    cache
        .set_ex(&key, "hello-world", Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(
        cache.get(&key).await.unwrap().as_deref(),
        Some("hello-world")
    );
    cache.delete(&key).await.unwrap();
    assert_eq!(cache.get(&key).await.unwrap(), None);

    // 4. Single-use atomic GETDEL.
    let code_key = format!("contract:auth_code:{}", Uuid::now_v7());
    cache
        .set_ex(&code_key, "code-payload", Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(
        cache.get_del(&code_key).await.unwrap().as_deref(),
        Some("code-payload")
    );
    assert_eq!(cache.get_del(&code_key).await.unwrap(), None);
    assert_eq!(cache.get(&code_key).await.unwrap(), None);

    // 5. Concurrent atomic GETDEL race: strictly one caller may win.
    let race_key = format!("contract:race:{}", Uuid::now_v7());
    cache
        .set_ex(&race_key, "only-once", Duration::from_secs(30))
        .await
        .unwrap();

    let mut set = JoinSet::new();
    for _ in 0..16 {
        let c = Arc::clone(&cache);
        let k = race_key.clone();
        set.spawn(async move { c.get_del(&k).await.unwrap() });
    }

    let mut winners = 0usize;
    while let Some(res) = set.join_next().await {
        if res.unwrap().as_deref() == Some("only-once") {
            winners += 1;
        }
    }
    assert_eq!(winners, 1, "strictly one concurrent GETDEL call must win");

    // 6. Sliding-window rate limiting: allow up to limit, deny thereafter, recover after window.
    let rl_key = format!("contract:rl:{}", Uuid::now_v7());
    let base_time = time::OffsetDateTime::from_unix_timestamp(1_767_225_600).unwrap();
    let window = Duration::from_secs(60);

    let r1 = cache
        .check_rate_limit(&rl_key, 2, window, base_time)
        .await
        .unwrap();
    assert!(r1.allowed);
    assert_eq!(r1.remaining, 1);

    let r2 = cache
        .check_rate_limit(&rl_key, 2, window, base_time + time::Duration::seconds(10))
        .await
        .unwrap();
    assert!(r2.allowed);
    assert_eq!(r2.remaining, 0);

    let r3 = cache
        .check_rate_limit(&rl_key, 2, window, base_time + time::Duration::seconds(20))
        .await
        .unwrap();
    assert!(!r3.allowed);
    assert_eq!(r3.remaining, 0);
    assert!(r3.reset_after_secs >= 1);

    // After the first entry slides out of the 60s window, a request is allowed again.
    let r4 = cache
        .check_rate_limit(&rl_key, 2, window, base_time + time::Duration::seconds(61))
        .await
        .unwrap();
    assert!(r4.allowed);

    // 7. Atomic set_nx_ex: zero TTL rejected, first insert wins, second loses, post-expiry wins.
    let nx_zero_err = cache
        .set_nx_ex("contract:nx:zero", "v", Duration::ZERO)
        .await
        .unwrap_err();
    assert!(matches!(nx_zero_err, CoreError::InvalidInput(_)));

    let nx_key = format!("contract:nx:{}", Uuid::now_v7());
    assert!(
        cache
            .set_nx_ex(&nx_key, "first", Duration::from_millis(60))
            .await
            .unwrap()
    );
    assert_eq!(cache.get(&nx_key).await.unwrap().as_deref(), Some("first"));
    assert!(
        !cache
            .set_nx_ex(&nx_key, "second", Duration::from_secs(30))
            .await
            .unwrap()
    );
    assert_eq!(cache.get(&nx_key).await.unwrap().as_deref(), Some("first"));

    tokio::time::sleep(Duration::from_millis(90)).await;
    assert!(
        cache
            .set_nx_ex(&nx_key, "after-expiry", Duration::from_secs(30))
            .await
            .unwrap()
    );
    assert_eq!(
        cache.get(&nx_key).await.unwrap().as_deref(),
        Some("after-expiry")
    );

    // 8. Atomic compare_and_swap: zero TTL rejected, missing key fails, match succeeds, mismatch fails.
    let cas_zero_err = cache
        .compare_and_swap("contract:cas:zero", "a", "b", Duration::ZERO)
        .await
        .unwrap_err();
    assert!(matches!(cas_zero_err, CoreError::InvalidInput(_)));

    let cas_key = format!("contract:cas:{}", Uuid::now_v7());
    assert!(
        !cache
            .compare_and_swap(&cas_key, "v1", "v2", Duration::from_secs(30))
            .await
            .unwrap()
    );
    cache
        .set_ex(&cas_key, "v1", Duration::from_secs(30))
        .await
        .unwrap();
    assert!(
        !cache
            .compare_and_swap(&cas_key, "wrong", "v2", Duration::from_secs(30))
            .await
            .unwrap()
    );
    assert_eq!(cache.get(&cas_key).await.unwrap().as_deref(), Some("v1"));
    assert!(
        cache
            .compare_and_swap(&cas_key, "v1", "v2", Duration::from_secs(30))
            .await
            .unwrap()
    );
    assert_eq!(cache.get(&cas_key).await.unwrap().as_deref(), Some("v2"));

    // Concurrent CAS race: strictly one caller may transition v2 -> v3-*.
    let mut cas_set = JoinSet::new();
    for i in 0..16 {
        let c = Arc::clone(&cache);
        let k = cas_key.clone();
        cas_set.spawn(async move {
            c.compare_and_swap(&k, "v2", &format!("v3-{i}"), Duration::from_secs(30))
                .await
                .unwrap()
        });
    }
    let mut cas_winners = 0usize;
    while let Some(res) = cas_set.join_next().await {
        if res.unwrap() {
            cas_winners += 1;
        }
    }
    assert_eq!(
        cas_winners, 1,
        "strictly one concurrent compare_and_swap call must win"
    );
}
