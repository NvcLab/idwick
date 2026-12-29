use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, LOCATION};
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{Session, User, UserRole};
use idwick_core::events::RecordingEventBus;
use idwick_core::ids::{SessionId, UserId};
use idwick_core::ports::Storage;
use idwick_core::secrets::SecretString;
use idwick_crypto::{
    AesGcmCipher, KeyManager, KeyRotationPolicy, SigningAlgorithm, generate_master_key, sha256_hex,
};
use idwick_oidc::OidcService;
use idwick_providers::ProviderRegistry;
use idwick_server::build_router;
use idwick_server::config::RuntimeConfig;
use idwick_server::http::rate_limit::HybridRateLimiter;
use idwick_server::routes::v1::forward::{
    HEADER_EMAIL, HEADER_ROLE, HEADER_USER_ID, HEADER_USERNAME,
};
use idwick_server::state::AppState;
use idwick_storage::{MemoryCache, MemoryStorage};
use ipnet::IpNet;
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;
use uuid::Uuid;

use crate::common::TEST_ISSUER;

async fn setup_app(
    allowed_origins: Vec<String>,
    trusted_proxies: Vec<IpNet>,
    internal_api_key: Option<&str>,
) -> (Router, Arc<MemoryStorage>, Arc<FakeClock>) {
    let clock = Arc::new(FakeClock::new(
        OffsetDateTime::from_unix_timestamp(1_750_000_000).unwrap(),
    ));
    let storage = Arc::new(MemoryStorage::new());
    let cache = Arc::new(MemoryCache::new());
    let events = Arc::new(RecordingEventBus::new());
    let kek = generate_master_key(idwick_crypto::KekFormat::Hex).unwrap();
    let cipher = Arc::new(AesGcmCipher::from_single_key(1, &kek).unwrap());
    let policy = KeyRotationPolicy::from_secs(SigningAlgorithm::EdDsa, 3600, 3600, 60).unwrap();
    let key_manager = Arc::new(KeyManager::new(
        storage.clone(),
        cipher,
        clock.clone(),
        policy,
    ));
    key_manager.bootstrap().await.unwrap();

    let mut runtime_cfg = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    runtime_cfg.forward_auth_allowed_origins = allowed_origins;
    runtime_cfg.trusted_proxies = trusted_proxies;
    runtime_cfg.internal_api_key = internal_api_key.map(|k| SecretString::from(k.to_owned()));

    let rate_limiter = Arc::new(HybridRateLimiter::new(&runtime_cfg.rate_limit));
    let oidc = Arc::new(OidcService::new(
        storage.clone(),
        cache.clone(),
        key_manager.clone(),
        clock.clone(),
        events.clone(),
    ));
    let state = AppState {
        storage: storage.clone(),
        cache,
        clock: clock.clone(),
        events,
        key_manager,
        oidc,
        providers: Arc::new(ProviderRegistry::new()),
        geoip: std::sync::Arc::new(idwick_core::NoopGeoIpLookup),
        runtime_config: Arc::new(ArcSwap::from_pointee(runtime_cfg)),
        rate_limiter,
        metrics: Arc::new(idwick_server::observability::Metrics::new()),
        session_events: Arc::new(idwick_server::session_events::SessionEventHub::in_memory()),
        outbox_wake: Arc::new(tokio::sync::Notify::new()),
    };

    (build_router(state), storage, clock)
}

async fn seed_user(
    storage: &MemoryStorage,
    clock: &FakeClock,
    username: Option<&str>,
    email: Option<&str>,
    role: UserRole,
    session_token: Option<&str>,
) -> User {
    let now = clock.now();
    let user = User {
        id: UserId::new_at(now),
        username: username.map(str::to_owned),
        display_name: Some("Display Name".to_owned()),
        avatar_url: Some("https://cdn.example.com/avatar.png".to_owned()),
        email: email.map(str::to_owned),
        email_verified_at: email.map(|_| now),
        role,
        status: idwick_core::domain::UserAccountStatus::Active,
        suspended_until: None,
        suspended_reason: None,
        suspended_reason_public: false,
        suspended_by: None,
        suspended_at: None,
        deletion_requested_at: None,
        scheduled_deletion_at: None,
        locale: Some("en".to_owned()),
        zoneinfo: None,
        preferences: json!({ "theme": "dark" }),
        created_at: now,
        updated_at: now,
    };
    let mut tx = storage.begin().await.unwrap();
    tx.create_user(&user).await.unwrap();
    if let Some(tok) = session_token {
        tx.create_session(&Session {
            id: SessionId::new_at(now),
            user_id: user.id,
            session_hash: SecretString::from(sha256_hex(tok)),
            user_agent: None,
            ip_address: None,
            amr: Vec::new(),
            auth_time: now,
            acr: idwick_core::domain::ACR_AAL1.to_owned(),
            step_up_at: None,
            impersonated_by: None,
            impersonation_reason: None,
            last_seen_at: now,
            expires_at: now + Duration::hours(1),
            revoked_at: None,
            created_at: now,
        })
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    user
}

#[tokio::test]
async fn forward_auth_emits_verified_headers_and_overwrites_absent_fields() {
    let (app, storage, clock) = setup_app(vec![], vec![], None).await;
    let user = seed_user(
        &storage,
        &clock,
        Some("jdoe"),
        None,
        UserRole::Admin,
        Some("valid-forward-session"),
    )
    .await;

    // Even if client attempts to spoof X-Idwick-* headers on incoming request,
    // ForwardAuth emits verified DB state and overwrites absent email with "".
    let req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/auth/forward")
        .header(COOKIE, "idwick_session=valid-forward-session")
        .header(&HEADER_USER_ID, "00000000-0000-0000-0000-000000000000")
        .header(&HEADER_EMAIL, "spoofed@evil.com")
        .header(&HEADER_ROLE, "user")
        .body(Body::empty())
        .unwrap();

    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(&HEADER_USER_ID)
            .unwrap()
            .to_str()
            .unwrap(),
        user.id.as_uuid().to_string()
    );
    assert_eq!(
        resp.headers()
            .get(&HEADER_USERNAME)
            .unwrap()
            .to_str()
            .unwrap(),
        "jdoe"
    );
    assert_eq!(
        resp.headers().get(&HEADER_EMAIL).unwrap().to_str().unwrap(),
        ""
    );
    assert_eq!(
        resp.headers().get(&HEADER_ROLE).unwrap().to_str().unwrap(),
        "admin"
    );
}

#[tokio::test]
async fn forward_auth_unauthenticated_and_open_redirect_protection() {
    let trusted: IpNet = "10.0.0.0/8".parse().unwrap();
    let (app, _storage, _clock) = setup_app(
        vec!["https://app.example.com".to_owned()],
        vec![trusted],
        None,
    )
    .await;

    // Default unauthenticated -> 401 with zero identity headers
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/forward")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(resp.headers().get(&HEADER_USER_ID).is_none());

    // Allowlisted rd -> 302 Found to login URL
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/forward?mode=redirect&rd=https://app.example.com/dashboard")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    let loc = resp.headers().get(LOCATION).unwrap().to_str().unwrap();
    assert!(loc.starts_with(
        "https://auth.example.com/login?return_to=https%3A%2F%2Fapp.example.com%2Fdashboard"
    ));

    // Trusted proxy X-Forwarded-* (including IPv4-mapped IPv6 ::ffff:10.1.2.3) -> 302 Found
    let mut trusted_req = Request::builder()
        .uri("/api/v1/auth/forward?mode=redirect")
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "app.example.com")
        .header("x-forwarded-uri", "/settings")
        .body(Body::empty())
        .unwrap();
    trusted_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(
            IpAddr::V6(Ipv4Addr::new(10, 1, 2, 3).to_ipv6_mapped()),
            44321,
        )));
    let resp = app.clone().oneshot(trusted_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);

    // Duplicate X-Forwarded-Host header from trusted proxy -> fail-closed 400
    let mut dup_host_req = Request::builder()
        .uri("/api/v1/auth/forward?mode=redirect")
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "evil.example.com")
        .header("x-forwarded-host", "app.example.com")
        .header("x-forwarded-uri", "/settings")
        .body(Body::empty())
        .unwrap();
    dup_host_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
            44321,
        )));
    let resp = app.clone().oneshot(dup_host_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Query/fragment smuggling in X-Forwarded-Host -> fail-closed 400
    let mut bad_host_req = Request::builder()
        .uri("/api/v1/auth/forward?mode=redirect")
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "app.example.com?evil=1")
        .header("x-forwarded-uri", "/settings")
        .body(Body::empty())
        .unwrap();
    bad_host_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
            44321,
        )));
    let resp = app.clone().oneshot(bad_host_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Untrusted proxy X-Forwarded-* -> 400 Bad Request
    let mut untrusted_req = Request::builder()
        .uri("/api/v1/auth/forward?mode=redirect")
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "app.example.com")
        .header("x-forwarded-uri", "/settings")
        .body(Body::empty())
        .unwrap();
    untrusted_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
            44321,
        )));
    let resp = app.clone().oneshot(untrusted_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Open-redirect attack vectors -> 400 Bad Request
    let attacks = [
        "https://evil.example.com/phish",
        "https://app.example.com.evil.com/phish",
        "//evil.example.com/phish",
        "javascript:alert(1)",
        "https://app.example.com/../../evil",
    ];
    for attack in attacks {
        let encoded: String = url::form_urlencoded::byte_serialize(attack.as_bytes()).collect();
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/auth/forward?mode=redirect&rd={encoded}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "open redirect attack must be rejected: {attack}"
        );
    }
}

#[tokio::test]
async fn internal_users_batch_auth_limits_and_minimal_fields() {
    // 1. Fail-closed when INTERNAL_API_KEY is unset
    let (app_closed, _, _) = setup_app(vec![], vec![], None).await;
    let resp = app_closed
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/internal/users/batch")
                .header(AUTHORIZATION, "Bearer any-key")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "user_ids": [Uuid::now_v7()] }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Configured internal key
    let secret_key = "super-secret-internal-service-key-2026";
    let (app, storage, clock) = setup_app(vec![], vec![], Some(secret_key)).await;
    let u1 = seed_user(
        &storage,
        &clock,
        Some("alice"),
        Some("alice@private.example.com"),
        UserRole::Admin,
        None,
    )
    .await;

    // Wrong key -> 401
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/internal/users/batch")
                .header(AUTHORIZATION, "Bearer wrong-key")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "user_ids": [u1.id.as_uuid()] }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Empty batch -> 400
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/internal/users/batch")
                .header(AUTHORIZATION, format!("Bearer {secret_key}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "user_ids": [] }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Over 100 UUIDs -> 400
    let too_many: Vec<Uuid> = (0..101).map(|_| Uuid::now_v7()).collect();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/internal/users/batch")
                .header(AUTHORIZATION, format!("Bearer {secret_key}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "user_ids": too_many }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Valid batch -> 200 with ONLY minimal public fields (no email/role/preferences)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/internal/users/batch")
                .header(AUTHORIZATION, format!("Bearer {secret_key}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "user_ids": [u1.id.as_uuid(), u1.id.as_uuid(), Uuid::now_v7()] })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    let users = body["users"].as_array().unwrap();
    assert_eq!(users.len(), 1);
    let entry = users[0].as_object().unwrap();
    assert_eq!(entry["id"], u1.id.as_uuid().to_string());
    assert_eq!(entry["username"], "alice");
    assert_eq!(entry["display_name"], "Display Name");
    assert_eq!(entry["avatar_url"], "https://cdn.example.com/avatar.png");
    assert!(!entry.contains_key("email"));
    assert!(!entry.contains_key("role"));
    assert!(!entry.contains_key("preferences"));
}
