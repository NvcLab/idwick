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
}
