use std::collections::BTreeMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::body::Body;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, ETAG, IF_NONE_MATCH};
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::events::{EventBus, RecordingEventBus};
use idwick_core::ports::KeyCipher;
use idwick_core::secrets::SecretString;
use idwick_crypto::{AesGcmCipher, KeyManager, KeyRotationPolicy, SigningAlgorithm};
use idwick_oidc::OidcService;
use idwick_providers::ProviderRegistry;
use idwick_server::build_router;
use idwick_server::config::{
    AppConfig, CryptoConfig, DatabaseConfig, ObservabilityConfig, OidcServerConfig, ProxyConfig,
    RateLimitConfig, RetentionConfig, RuntimeConfig, ServerConfig, ValkeyConfig,
};
use idwick_server::http::rate_limit::HybridRateLimiter;
use idwick_server::state::AppState;
use idwick_storage::{MemoryCache, MemoryStorage};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;

use crate::common::TEST_KEK_HEX;

async fn make_jwks_test_state() -> (AppState, Arc<FakeClock>, Arc<KeyManager>) {
    let storage = Arc::new(MemoryStorage::new());
    let cache = Arc::new(MemoryCache::new());
    let fake_clock = Arc::new(FakeClock::new(
        OffsetDateTime::from_unix_timestamp(1_767_225_600).unwrap(),
    ));
    let clock: Arc<dyn Clock> = fake_clock.clone();
    let events: Arc<dyn EventBus> = Arc::new(RecordingEventBus::new());
    let cipher: Arc<dyn KeyCipher> =
        Arc::new(AesGcmCipher::from_single_key(1, &SecretString::from(TEST_KEK_HEX)).unwrap());
    let policy = KeyRotationPolicy::from_secs(SigningAlgorithm::EdDsa, 3600, 600, 60).unwrap();
    let key_manager = Arc::new(KeyManager::new(
        storage.clone(),
        cipher,
        Arc::clone(&clock),
        policy,
    ));
    key_manager.bootstrap().await.unwrap();

    let runtime_cfg = RuntimeConfig::for_issuer("https://auth.example.com").unwrap();
    let rate_limiter = Arc::new(HybridRateLimiter::new(&runtime_cfg.rate_limit));
    let runtime_config = Arc::new(ArcSwap::from_pointee(runtime_cfg));
    let oidc = Arc::new(OidcService::new(
        storage.clone(),
        cache.clone(),
        Arc::clone(&key_manager),
        Arc::clone(&clock),
        Arc::clone(&events),
    ));
    let providers = Arc::new(ProviderRegistry::new());

    let state = AppState {
        storage,
        cache,
        clock,
        events,
        key_manager: Arc::clone(&key_manager),
        oidc,
        providers,
        geoip: Arc::new(idwick_core::NoopGeoIpLookup),
        runtime_config,
        rate_limiter,
        metrics: Arc::new(idwick_server::observability::Metrics::new()),
        session_events: Arc::new(idwick_server::session_events::SessionEventHub::in_memory()),
        outbox_wake: Arc::new(tokio::sync::Notify::new()),
    };

    (state, fake_clock, key_manager)
}

#[tokio::test]
async fn jwks_endpoint_serves_rfc7517_keys_with_cache_control_and_etag_304() {
    let (state, fake_clock, key_manager) = make_jwks_test_state().await;
    let app = build_router(state);

    // 1. Initial GET returns 200 OK with Cache-Control, ETag, and 3 public JWKs (EdDSA, ES256, RS256).
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/jwks.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(CONTENT_TYPE).unwrap(),
        "application/json"
    );
    assert_eq!(
        response.headers().get(CACHE_CONTROL).unwrap(),
        "public, max-age=3600"
    );
    let etag = response
        .headers()
        .get(ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(etag.starts_with('"') && etag.ends_with('"'));

    let body = response.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let keys = json["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 3);
    for key in keys {
        assert_eq!(key["use"], "sig");
        assert!(key["kid"].as_str().unwrap().starts_with("idw_"));
        // Private key parameters must NEVER be exposed in JWKS.
        for private_param in ["d", "p", "q", "dp", "dq", "qi"] {
            assert!(
                key.get(private_param).is_none(),
                "JWKS must never expose private parameter `{private_param}`"
            );
        }
    }
    let ed_key = keys.iter().find(|k| k["alg"] == "EdDSA").unwrap();
    assert_eq!(ed_key["kty"], "OKP");
    assert_eq!(ed_key["crv"], "Ed25519");
    assert!(!ed_key["x"].as_str().unwrap().is_empty());

    let es_key = keys.iter().find(|k| k["alg"] == "ES256").unwrap();
    assert_eq!(es_key["kty"], "EC");
    assert_eq!(es_key["crv"], "P-256");
    assert!(!es_key["x"].as_str().unwrap().is_empty());
    assert!(!es_key["y"].as_str().unwrap().is_empty());

    let rs_key = keys.iter().find(|k| k["alg"] == "RS256").unwrap();
    assert_eq!(rs_key["kty"], "RSA");
    assert!(!rs_key["n"].as_str().unwrap().is_empty());
    assert!(!rs_key["e"].as_str().unwrap().is_empty());

    // 2. Conditional GET with matching ETag returns 304 Not Modified with empty body.
    let not_modified = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/jwks.json")
                .header(IF_NONE_MATCH, &etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(not_modified.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(not_modified.headers().get(ETAG).unwrap(), etag.as_str());
    assert_eq!(
        not_modified.headers().get(CACHE_CONTROL).unwrap(),
        "public, max-age=3600"
    );
    let empty_body = not_modified.into_body().collect().await.unwrap().to_bytes();
    assert!(empty_body.is_empty());

    // 3. Weak ETag comparison also returns 304 Not Modified.
    let weak_not_modified = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/jwks.json")
                .header(IF_NONE_MATCH, format!("W/{etag}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(weak_not_modified.status(), StatusCode::NOT_MODIFIED);

    // 4. After rotation, ETag changes and If-None-Match with old ETag returns 200 OK with 4 keys.
    fake_clock.advance(Duration::seconds(10));
    key_manager.rotate().await.unwrap();

    let after_rotate = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/jwks.json")
                .header(IF_NONE_MATCH, &etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_rotate.status(), StatusCode::OK);
    let new_etag = after_rotate
        .headers()
        .get(ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert_ne!(new_etag, etag);
    let rotated_body = after_rotate.into_body().collect().await.unwrap().to_bytes();
    let rotated_json: serde_json::Value = serde_json::from_slice(&rotated_body).unwrap();
    assert_eq!(rotated_json["keys"].as_array().unwrap().len(), 4);

    // 5. After grace period expires and keys retire, JWKS drops the retired key.
    fake_clock.advance(Duration::seconds(4200));
    key_manager.retire_expired_keys().await.unwrap();

    let after_retire = app
        .oneshot(
            Request::builder()
                .uri("/.well-known/jwks.json")
                .header(IF_NONE_MATCH, &new_etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_retire.status(), StatusCode::OK);
    let retired_body = after_retire.into_body().collect().await.unwrap().to_bytes();
    let retired_json: serde_json::Value = serde_json::from_slice(&retired_body).unwrap();
    assert_eq!(retired_json["keys"].as_array().unwrap().len(), 3);
}

#[test]
fn config_fails_fast_when_master_encryption_key_missing_or_invalid() {
    let mut cfg = AppConfig {
        server: ServerConfig {
            host: "0.0.0.0".into(),
            port: 8080,
            serve_ui: false,
            enable_docs: true,
            ui_dir: None,
        },
        database: DatabaseConfig {
            url: SecretString::from("postgres://idwick:pw@localhost:5432/idwick"),
            max_connections: 20,
            connect_timeout_secs: 5,
            run_migrations: true,
        },
        valkey: ValkeyConfig {
            url: SecretString::from("redis://localhost:6379"),
            command_timeout_secs: 3,
        },
        cache: idwick_server::config::CacheConfig::default(),
        crypto: CryptoConfig {
            master_encryption_key: SecretString::from(""),
            kek_version: 1,
            previous_encryption_keys: BTreeMap::new(),
            max_token_ttl_secs: 3600,
            key_rotation_buffer_secs: 3600,
            jwks_cache_ttl_secs: 60,
        },
        oidc: OidcServerConfig {
            issuer: "https://auth.example.com".into(),
            access_token_ttl_secs: 900,
            id_token_ttl_secs: 900,
            refresh_token_ttl_secs: 2_592_000,
            auth_code_ttl_secs: 60,
            device_code_ttl_secs: 600,
            device_poll_interval_secs: 5,
            device_verification_url: None,
            par_ttl_seconds: 60,
            require_pushed_authorization_requests: false,
            session_ttl_secs: 604_800,
            session_cookie_name: "idwick_session".into(),
            csrf_cookie_name: "idwick_csrf".into(),
            login_url: None,
        },
        proxy: ProxyConfig {
            trusted_proxies: Vec::new(),
            client_ip_header: "X-Forwarded-For".into(),
            forward_auth_allowed_origins: Vec::new(),
        },
        rate_limit: RateLimitConfig {
            token_max_requests: 30,
            token_window_secs: 60,
            auth_max_requests: 60,
            auth_window_secs: 60,
        },
        retention: RetentionConfig {
            audit_retention_days: 90,
            cleanup_interval_secs: 3600,
        },
        observability: ObservabilityConfig {
            log_level: "info".into(),
            log_format: "json".into(),
            metrics: Default::default(),
            sentry_dsn: None,
            sentry_environment: None,
            sentry_traces_sample_rate: 0.0,
            otlp_endpoint: None,
            otel_service_name: "idwick".into(),
            otel_traces_sampler_arg: 1.0,
        },
        providers: Default::default(),
        geoip: Default::default(),
        webauthn: Default::default(),
        email: Default::default(),
        password: Default::default(),
        anti_abuse: Default::default(),
        internal: Default::default(),
        branding: Default::default(),
        impersonation: Default::default(),
        registration: Default::default(),
        security: Default::default(),
        security_alerts: Default::default(),
        privacy: Default::default(),
        pat: Default::default(),
        mcp: Default::default(),
        mcp_gateway: Default::default(),
        outbound: Default::default(),
        audit_export: Default::default(),
        oauth_clients: Vec::new(),
        dev_mode: false,
    };

    // Empty MASTER_ENCRYPTION_KEY fails fast.
    assert!(cfg.validate().is_err());

    // Invalid MASTER_ENCRYPTION_KEY fails fast.
    cfg.crypto.master_encryption_key = SecretString::from("not-a-valid-32-byte-key");
    assert!(cfg.validate().is_err());

    // Valid 64-char hex MASTER_ENCRYPTION_KEY succeeds.
    cfg.crypto.master_encryption_key = SecretString::from(TEST_KEK_HEX);
    assert!(cfg.validate().is_ok());

    // Collision between active kek_version and previous_encryption_keys must fail fast.
    cfg.crypto
        .previous_encryption_keys
        .insert(1, SecretString::from(TEST_KEK_HEX));
    assert!(cfg.validate().is_err());

    // Bumping kek_version to 2 resolves collision and builds multi-version cipher cleanly.
    cfg.crypto.kek_version = 2;
    assert!(cfg.validate().is_ok());
    let cipher = cfg.build_key_cipher().unwrap();
    assert_eq!(cipher.active_version(), 2);
}

#[test]
fn config_deserializes_previous_encryption_keys_from_yaml_via_figment() {
    let dir = std::env::temp_dir();
    let cfg_path = dir.join(format!(
        "idwick-test-kek-rotation-{}.yml",
        uuid::Uuid::now_v7()
    ));
    let yaml = format!(
        r#"
database:
  url: "postgres://idwick:pw@localhost:5432/idwick"
valkey:
  url: "redis://localhost:6379"
crypto:
  master_encryption_key: "{TEST_KEK_HEX}"
  kek_version: 2
  previous_encryption_keys:
    1: "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
"#
    );
    std::fs::write(&cfg_path, yaml).unwrap();

    let loaded = AppConfig::load(Some(&cfg_path)).unwrap();
    let _ = std::fs::remove_file(&cfg_path);

    assert_eq!(loaded.crypto.kek_version, 2);
    assert!(loaded.crypto.previous_encryption_keys.contains_key(&1));
    let cipher = loaded.build_key_cipher().unwrap();
    assert_eq!(cipher.active_version(), 2);
}
