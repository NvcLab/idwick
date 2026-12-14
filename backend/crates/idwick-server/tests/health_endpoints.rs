#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::events::{EventBus, RecordingEventBus};
use idwick_oidc::OidcService;
use idwick_providers::ProviderRegistry;
use idwick_server::build_router;
use idwick_server::state::AppState;
use idwick_storage::{MemoryCache, MemoryStorage};
use tower::ServiceExt;

fn make_test_state() -> (AppState, Arc<MemoryStorage>, Arc<MemoryCache>) {
    let storage = Arc::new(MemoryStorage::new());
    let cache = Arc::new(MemoryCache::new());
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(time::OffsetDateTime::UNIX_EPOCH));
    let events: Arc<dyn EventBus> = Arc::new(RecordingEventBus::new());
    let oidc = Arc::new(OidcService::new(Arc::clone(&clock), Arc::clone(&events)));
    let providers = Arc::new(ProviderRegistry::new());

    let state = AppState {
        storage: storage.clone(),
        cache: cache.clone(),
        clock,
        events,
        oidc,
        providers,
    };

    (state, storage, cache)
}

#[tokio::test]
async fn health_returns_200_ok() {
    let (state, _, _) = make_test_state();
    let app = build_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains_key("x-request-id"));
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["status"], "ok");
}

#[tokio::test]
async fn ready_returns_200_when_dependencies_healthy() {
    let (state, _, _) = make_test_state();
    let app = build_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/ready")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains_key("x-request-id"));
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["status"], "ready");
    assert_eq!(json["checks"]["postgres"], "ok");
    assert_eq!(json["checks"]["valkey"], "ok");
}

#[tokio::test]
async fn ready_returns_503_when_postgres_unhealthy() {
    let (state, storage, _) = make_test_state();
    storage.set_healthy(false);
    let app = build_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/ready")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["status"], "not_ready");
    assert_eq!(json["checks"]["postgres"], "error");
    assert_eq!(json["checks"]["valkey"], "ok");
}

#[tokio::test]
async fn ready_returns_503_when_valkey_unhealthy() {
    let (state, _, cache) = make_test_state();
    cache.set_healthy(false);
    let app = build_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/ready")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["status"], "not_ready");
    assert_eq!(json["checks"]["postgres"], "ok");
    assert_eq!(json["checks"]["valkey"], "error");
}
