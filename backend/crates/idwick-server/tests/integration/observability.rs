use std::net::SocketAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, LOCATION};
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{OAuthClient, Session, User, UserRole};
use idwick_core::events::{EventBus, RecordingEventBus};
use idwick_core::ids::{ClientId, SessionId, UserId};
use idwick_core::ports::{KeyCipher, Storage};
use idwick_core::secrets::SecretString;
use idwick_crypto::{
    AesGcmCipher, KeyManager, KeyRotationPolicy, SigningAlgorithm, compute_pkce_s256_challenge,
    sha256_hex,
};
use idwick_oidc::OidcService;
use idwick_providers::ProviderRegistry;
use idwick_server::build_router;
use idwick_server::config::{MetricsConfig, ObservabilityConfig, RateLimitConfig, RuntimeConfig};
use idwick_server::http::rate_limit::HybridRateLimiter;
use idwick_server::observability::{
    Metrics, MetricsEventBus, REDACTED, build_metrics_router, init_otlp, init_sentry,
    is_sensitive_header_name, sanitize_uri_path, scrub_query_string, scrub_span_attribute,
    scrub_text,
};
use idwick_server::state::AppState;
use idwick_storage::{MemoryCache, MemoryStorage};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;

use crate::common::TEST_KEK_HEX;

const SENTINEL_EMAIL: &str = "sentinel-alice@example.org";
const SENTINEL_CLIENT_ID: &str = "sentinel-client-bomb-9999";
const SENTINEL_IP: &str = "203.0.113.77";
const SENTINEL_SESSION_RAW: &str = "sentinel-raw-session-cookie-value-xyz";
const SENTINEL_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-sentinel";

async fn build_test_state() -> (AppState, UserId) {
    let clock = Arc::new(FakeClock::new(
        OffsetDateTime::UNIX_EPOCH + Duration::days(100),
    ));
    let storage = Arc::new(MemoryStorage::new());
    let cache = Arc::new(MemoryCache::new());

    let kek = SecretString::from(TEST_KEK_HEX.to_owned());
    let cipher: Arc<dyn KeyCipher> =
        Arc::new(AesGcmCipher::from_single_key(1, &kek).expect("valid test KEK"));
    let policy = KeyRotationPolicy::from_secs(SigningAlgorithm::EdDsa, 3600, 3600, 60)
        .expect("valid policy");
    let key_manager = Arc::new(KeyManager::new(
        storage.clone(),
        cipher,
        clock.clone(),
        policy,
    ));
    key_manager
        .bootstrap()
        .await
        .expect("bootstrap signing key");

    let metrics = Arc::new(Metrics::new());
    let inner_events = Arc::new(RecordingEventBus::new());
    let events: Arc<dyn EventBus> = Arc::new(MetricsEventBus::new(inner_events, metrics.clone()));

    let mut runtime_cfg =
        RuntimeConfig::for_issuer("https://auth.example.com").expect("valid runtime config");
    runtime_cfg.rate_limit = RateLimitConfig {
        token_max_requests: 3,
        token_window_secs: 60,
        auth_max_requests: 20,
        auth_window_secs: 60,
    };

    let rate_limiter = Arc::new(HybridRateLimiter::with_metrics(
        &runtime_cfg.rate_limit,
        metrics.clone(),
    ));
    let oidc = Arc::new(OidcService::new(
        storage.clone(),
        cache.clone(),
        key_manager.clone(),
        clock.clone(),
        events.clone(),
    ));

    let now = clock.now();
    let user_id = UserId::new();
    let user = User {
        id: user_id,
        email: Some(SENTINEL_EMAIL.to_owned()),
        email_verified_at: Some(now),
        username: Some("sentinel_alice".to_owned()),
        display_name: Some("Sentinel Alice".to_owned()),
        avatar_url: None,
        locale: None,
        zoneinfo: None,
        role: UserRole::User,
        status: idwick_core::domain::UserAccountStatus::Active,
        suspended_until: None,
        suspended_reason: None,
        suspended_reason_public: false,
        suspended_by: None,
        suspended_at: None,
        deletion_requested_at: None,
        scheduled_deletion_at: None,
        preferences: serde_json::json!({}),
        created_at: now,
        updated_at: now,
    };
    let client = OAuthClient {
        client_id: ClientId::new(SENTINEL_CLIENT_ID).expect("valid client_id"),
        name: "Sentinel Client".to_owned(),
        client_secret_hash: None,
        redirect_uris: vec!["https://app.example.com/callback".to_owned()],
        post_logout_redirect_uris: vec![],
        allowed_scopes: vec![
            "openid".to_owned(),
            "profile".to_owned(),
            "email".to_owned(),
            "offline_access".to_owned(),
        ],
        allowed_grants: idwick_core::domain::DEFAULT_OAUTH_GRANTS
            .iter()
            .map(|g| (*g).to_owned())
            .collect(),
        signing_algorithm: idwick_core::domain::SigningAlgorithm::EdDsa,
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
    let session = Session {
        id: SessionId::new(),
        user_id,
        session_hash: SecretString::from(sha256_hex(SENTINEL_SESSION_RAW)),
        ip_address: Some(SENTINEL_IP.to_owned()),
        user_agent: Some("observability-test".to_owned()),
        created_at: now,
        amr: Vec::new(),
        auth_time: now,
        acr: idwick_core::domain::ACR_AAL1.to_owned(),
        step_up_at: None,
        impersonated_by: None,
        impersonation_reason: None,
        last_seen_at: now,
        expires_at: now + Duration::hours(24),
        revoked_at: None,
    };

    let mut tx = storage.begin().await.expect("begin tx");
    tx.create_user(&user).await.expect("create user");
    tx.create_session(&session).await.expect("create session");
    tx.commit().await.expect("commit tx");
    storage
        .sync_oauth_clients(&[client])
        .await
        .expect("sync client");

    let state = AppState {
        storage,
        cache,
        clock,
        events,
        key_manager,
        oidc,
        providers: Arc::new(ProviderRegistry::new()),
        geoip: std::sync::Arc::new(idwick_core::NoopGeoIpLookup),
        runtime_config: Arc::new(ArcSwap::from_pointee(runtime_cfg)),
        rate_limiter,
        metrics,
        session_events: Arc::new(idwick_server::session_events::SessionEventHub::in_memory()),
        outbox_wake: Arc::new(tokio::sync::Notify::new()),
    };

    (state, user_id)
}

async fn scrape_metrics(state: AppState) -> String {
    let metrics_app = build_metrics_router(state);
    let resp = metrics_app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let content_type = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        content_type.contains("openmetrics-text"),
        "expected OpenMetrics content type, got: {content_type}"
    );
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
async fn metrics_is_not_exposed_on_public_router_and_enforces_zero_pii_labels() {
    let (state, user_id) = build_test_state().await;
    let public_app = build_router(state.clone());

    // 1. /metrics must NEVER be exposed on the public ingress router.
    let public_metrics_resp = public_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(public_metrics_resp.status(), StatusCode::NOT_FOUND);

    // 2. Hit health, ready, and JWKS twice (1 reload + >=1 cache hit).
    for uri in [
        "/health",
        "/ready",
        "/.well-known/jwks.json",
        "/.well-known/jwks.json",
    ] {
        let resp = public_app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "failed GET {uri}");
    }

    // 3. Unauthenticated /oauth/authorize -> LoginRequired metric.
    let challenge = compute_pkce_s256_challenge(SENTINEL_VERIFIER);
    let authz_uri = format!(
        "/oauth/authorize?response_type=code&client_id={SENTINEL_CLIENT_ID}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&scope=openid%20email%20offline_access&state=st1&code_challenge={challenge}&code_challenge_method=S256"
    );
    let peer: SocketAddr = format!("{SENTINEL_IP}:44321").parse().unwrap();
    let mut unauth_req = Request::builder()
        .uri(&authz_uri)
        .body(Body::empty())
        .unwrap();
    unauth_req.extensions_mut().insert(ConnectInfo(peer));
    let unauth_resp = public_app.clone().oneshot(unauth_req).await.unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

    // 4. Authenticated /oauth/authorize -> CodeIssued metric.
    let mut auth_req = Request::builder()
        .uri(&authz_uri)
        .header(COOKIE, format!("idwick_session={SENTINEL_SESSION_RAW}"))
        .body(Body::empty())
        .unwrap();
    auth_req.extensions_mut().insert(ConnectInfo(peer));
    let auth_resp = public_app.clone().oneshot(auth_req).await.unwrap();
    assert_eq!(auth_resp.status(), StatusCode::FOUND);
    let location = auth_resp
        .headers()
        .get(LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let parsed_loc = url::Url::parse(&location).unwrap();
    let code = parsed_loc
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("authorization code in redirect");

    // 5. Exchange code -> Ok token metric, then rotate refresh token, then replay old refresh token -> ReuseDetected.
    let exchange_body = format!(
        "grant_type=authorization_code&client_id={SENTINEL_CLIENT_ID}&code={code}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&code_verifier={SENTINEL_VERIFIER}"
    );
    let mut token_req = Request::builder()
        .method("POST")
        .uri("/oauth/token")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(exchange_body))
        .unwrap();
    token_req.extensions_mut().insert(ConnectInfo(peer));
    let token_resp = public_app.clone().oneshot(token_req).await.unwrap();
    assert_eq!(token_resp.status(), StatusCode::OK);
    let token_json: serde_json::Value =
        serde_json::from_slice(&token_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    let first_refresh = token_json["refresh_token"]
        .as_str()
        .expect("refresh_token issued")
        .to_owned();
    let access_token = token_json["access_token"]
        .as_str()
        .expect("access_token issued")
        .to_owned();

    // Rotate refresh token once (uses token #2 of 3 in rate limit).
    let refresh_body = format!(
        "grant_type=refresh_token&client_id={SENTINEL_CLIENT_ID}&refresh_token={first_refresh}"
    );
    let mut refresh_req = Request::builder()
        .method("POST")
        .uri("/oauth/token")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(refresh_body.clone()))
        .unwrap();
    refresh_req.extensions_mut().insert(ConnectInfo(peer));
    let refresh_resp = public_app.clone().oneshot(refresh_req).await.unwrap();
    assert_eq!(refresh_resp.status(), StatusCode::OK);

    // Replay the already-used refresh token -> triggers RefreshTokenReused (uses token #3 of 3).
    let mut replay_req = Request::builder()
        .method("POST")
        .uri("/oauth/token")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(refresh_body.clone()))
        .unwrap();
    replay_req.extensions_mut().insert(ConnectInfo(peer));
    let replay_resp = public_app.clone().oneshot(replay_req).await.unwrap();
    assert_eq!(replay_resp.status(), StatusCode::BAD_REQUEST);

    // 4th /oauth/token call within window -> triggers 429 rate-limit hit metric!
    let mut rl_req = Request::builder()
        .method("POST")
        .uri("/oauth/token")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(AUTHORIZATION, format!("Bearer {access_token}"))
        .body(Body::from(refresh_body))
        .unwrap();
    rl_req.extensions_mut().insert(ConnectInfo(peer));
    let rl_resp = public_app.clone().oneshot(rl_req).await.unwrap();
    assert_eq!(rl_resp.status(), StatusCode::TOO_MANY_REQUESTS);

    // 6. Scrape internal /metrics and verify exposition + zero-PII invariants.
    let body = scrape_metrics(state).await;

    for required_metric in [
        "idwick_http_requests_total",
        "idwick_http_request_duration_seconds_bucket",
        "idwick_oidc_authorize_total{outcome=\"CodeIssued\"} 1",
        "idwick_oidc_authorize_total{outcome=\"LoginRequired\"} 1",
        "idwick_oidc_token_total{grant_type=\"AuthorizationCode\",outcome=\"Ok\"} 1",
        "idwick_oidc_token_total{grant_type=\"RefreshToken\",outcome=\"Ok\"} 1",
        "idwick_refresh_token_reuse_detected_total 1",
        "idwick_rate_limit_hits_total{bucket=\"Token\",backend=\"Valkey\"} 1",
        "idwick_jwks_reloads_total",
        "idwick_jwks_cache_hits_total",
        "idwick_dependency_healthy{dependency=\"Postgres\"} 1",
        "idwick_dependency_healthy{dependency=\"Valkey\"} 1",
    ] {
        assert!(
            body.contains(required_metric),
            "expected metric line `{required_metric}` in /metrics output:\n{body}"
        );
    }

    // Strictly zero PII values or high-cardinality label keys in /metrics output.
    let user_id_str = user_id.to_string();
    for forbidden_value in [
        SENTINEL_EMAIL,
        SENTINEL_CLIENT_ID,
        SENTINEL_IP,
        SENTINEL_SESSION_RAW,
        SENTINEL_VERIFIER,
        user_id_str.as_str(),
        code.as_str(),
        first_refresh.as_str(),
        access_token.as_str(),
        TEST_KEK_HEX,
    ] {
        assert!(
            !body.contains(forbidden_value),
            "PII/secret `{forbidden_value}` leaked into /metrics output!"
        );
    }

    for forbidden_label in ["user_id=", "email=", "ip=", "token=", "client_id="] {
        assert!(
            !body.contains(forbidden_label),
            "forbidden label `{forbidden_label}` found in /metrics output!"
        );
    }
}

#[test]
fn sentry_is_disabled_by_default_when_dsn_unset_or_blank() {
    let disabled = ObservabilityConfig {
        log_level: "info".to_owned(),
        log_format: "json".to_owned(),
        metrics: MetricsConfig::default(),
        sentry_dsn: None,
        sentry_environment: None,
        sentry_traces_sample_rate: 0.0,
        otlp_endpoint: None,
        otel_service_name: "idwick".to_owned(),
        otel_traces_sampler_arg: 1.0,
    };
    assert!(init_sentry(&disabled).is_none());

    let blank = ObservabilityConfig {
        sentry_dsn: Some(SecretString::from("   ".to_owned())),
        ..disabled
    };
    assert!(init_sentry(&blank).is_none());
}

#[test]
fn otlp_is_disabled_by_default_when_endpoint_unset_or_blank() {
    let disabled = ObservabilityConfig {
        log_level: "info".to_owned(),
        log_format: "json".to_owned(),
        metrics: MetricsConfig::default(),
        sentry_dsn: None,
        sentry_environment: None,
        sentry_traces_sample_rate: 0.0,
        otlp_endpoint: None,
        otel_service_name: "idwick".to_owned(),
        otel_traces_sampler_arg: 1.0,
    };
    assert!(
        init_otlp(&disabled)
            .expect("unset OTLP endpoint must succeed as no-op")
            .is_none()
    );

    let blank = ObservabilityConfig {
        otlp_endpoint: Some("   ".to_owned()),
        ..disabled
    };
    assert!(
        init_otlp(&blank)
            .expect("blank OTLP endpoint must succeed as no-op")
            .is_none()
    );
}

#[test]
fn otlp_span_scrubbing_strips_sensitive_headers_query_params_and_pii() {
    // Sensitive HTTP headers must be classified as sensitive.
    for header in [
        "Authorization",
        "authorization",
        "Cookie",
        "set-cookie",
        "X-Api-Key",
        "X-Csrf-Token",
    ] {
        assert!(
            is_sensitive_header_name(header),
            "header `{header}` must be treated as sensitive"
        );
    }
    assert!(!is_sensitive_header_name("User-Agent"));
    assert!(!is_sensitive_header_name("traceparent"));

    // URI path sanitizer strips query strings completely.
    let uri: axum::http::Uri =
        "/oauth/callback?code=secret_code_123&state=secret_state_456&client_secret=super_secret&token=tok_789"
            .parse()
            .unwrap();
    let sanitized_path = sanitize_uri_path(&uri);
    assert_eq!(sanitized_path, "/oauth/callback");
    for secret in [
        "secret_code_123",
        "secret_state_456",
        "super_secret",
        "tok_789",
    ] {
        assert!(!sanitized_path.contains(secret));
    }

    // Query string scrubber redacts sensitive keys while preserving non-sensitive ones.
    let scrubbed_query = scrub_query_string(
        "response_type=code&code=secret_code_123&token=tok_789&state=st_456&client_secret=cs_999&otp=123456&email=alice@example.org",
    );
    assert!(scrubbed_query.contains("response_type=code"));
    for secret in [
        "secret_code_123",
        "tok_789",
        "st_456",
        "cs_999",
        "123456",
        "alice@example.org",
    ] {
        assert!(
            !scrubbed_query.contains(secret),
            "sensitive query value `{secret}` leaked in `{scrubbed_query}`"
        );
    }

    // Span attribute scrubber redacts sensitive keys and scrubs values.
    assert_eq!(
        scrub_span_attribute("http.request.header.authorization", "Bearer secret-jwt"),
        REDACTED
    );
    assert_eq!(
        scrub_span_attribute("http.request.header.cookie", "idwick_session=raw-cookie"),
        REDACTED
    );
    assert_eq!(scrub_span_attribute("user.email", SENTINEL_EMAIL), REDACTED);
    assert_eq!(scrub_span_attribute("auth.otp_code", "654321"), REDACTED);
    assert_eq!(scrub_span_attribute("crypto.kek", TEST_KEK_HEX), REDACTED);
    assert_eq!(scrub_span_attribute("auth.password", "hunter2"), REDACTED);
    let scrubbed_note = scrub_span_attribute(
        "diagnostic.note",
        &format!("contact {SENTINEL_EMAIL} with Bearer tok_live_123"),
    );
    assert!(!scrubbed_note.contains(SENTINEL_EMAIL));
    assert!(!scrubbed_note.contains("tok_live_123"));
    assert!(scrubbed_note.contains(REDACTED));
}

#[test]
fn scrub_text_redacts_bearer_jwt_kek_query_secrets_and_emails() {
    let fake_jwt = [
        "eyJhbGciOiJFZERTQSJ9",
        "eyJzdWIiOiJ1c2VyLTEyMyJ9",
        "c2lnbmF0dXJlX3NlY3JldA",
    ]
    .join(".");
    let raw = format!(
        "auth failed for {SENTINEL_EMAIL} with Authorization: Bearer super-secret-tok \
         url=https://auth.example.com/oauth/logout?id_token_hint={fake_jwt}&state=st99&code=cd88 \
         kek={TEST_KEK_HEX}"
    );
    let scrubbed = scrub_text(&raw);

    assert!(scrubbed.contains(REDACTED));
    for secret in [
        SENTINEL_EMAIL,
        "super-secret-tok",
        fake_jwt.as_str(),
        "st99",
        "cd88",
        TEST_KEK_HEX,
    ] {
        assert!(
            !scrubbed.contains(secret),
            "secret `{secret}` survived scrub_text: {scrubbed}"
        );
    }
}

#[cfg(feature = "obs-sentry")]
#[test]
fn sentry_before_send_scrubber_strips_cookies_headers_queries_keks_and_pii() {
    use std::collections::BTreeMap;

    use idwick_server::observability::sentry::scrub_event;
    use sentry::protocol::{
        Breadcrumb, Context, Event, Exception, Request as SentryRequest, User as SentryUser, Value,
    };

    let fake_jwt = [
        "eyJhbGciOiJFZERTQSJ9",
        "eyJzdWIiOiJ1c2VyLTQ1NiJ9",
        "c2lnbmF0dXJlX2Zha2U",
    ]
    .join(".");

    let mut headers = BTreeMap::new();
    headers.insert("Authorization".to_owned(), format!("Bearer {fake_jwt}"));
    headers.insert(
        "Cookie".to_owned(),
        format!("idwick_session={SENTINEL_SESSION_RAW}; idwick_csrf=csrf123"),
    );
    headers.insert("X-Forwarded-For".to_owned(), SENTINEL_IP.to_owned());
    headers.insert("User-Agent".to_owned(), "idwick-test-agent/1.0".to_owned());

    let mut env = BTreeMap::new();
    env.insert("REMOTE_ADDR".to_owned(), SENTINEL_IP.to_owned());

    let mut extra = BTreeMap::new();
    extra.insert(
        "master_encryption_key".to_owned(),
        Value::String(TEST_KEK_HEX.to_owned()),
    );
    extra.insert(
        "nested".to_owned(),
        serde_json::json!({
            "email": SENTINEL_EMAIL,
            "note": format!("callback?code=secret_code_1&state=secret_state_2&id_token_hint={fake_jwt}"),
        }),
    );

    let mut tags = BTreeMap::new();
    tags.insert(
        "user_id".to_owned(),
        "01950000-0000-7000-8000-000000000001".to_owned(),
    );
    tags.insert("component".to_owned(), "oidc".to_owned());

    let mut other_ctx = BTreeMap::new();
    other_ctx.insert(
        "client_secret".to_owned(),
        Value::String("super-client-secret".to_owned()),
    );
    let mut contexts = BTreeMap::new();
    contexts.insert("custom".to_owned(), Context::Other(other_ctx));

    let mut bc_data = BTreeMap::new();
    bc_data.insert(
        "refresh_token".to_owned(),
        Value::String("rt_secret_value".to_owned()),
    );

    let event = Event {
        message: Some(format!(
            "OIDC failure for {SENTINEL_EMAIL} with Bearer tok_live_999 and KEK {TEST_KEK_HEX}"
        )),
        user: Some(SentryUser {
            id: Some("01950000-0000-7000-8000-000000000001".to_owned()),
            email: Some(SENTINEL_EMAIL.to_owned()),
            username: Some("sentinel_alice".to_owned()),
            ..Default::default()
        }),
        request: Some(SentryRequest {
            url: Some(
                url::Url::parse(&format!(
                    "https://user:pass@auth.example.com/oauth/authorize?code=abc123&state=xyz789&id_token_hint={fake_jwt}"
                ))
                .unwrap(),
            ),
            query_string: Some(format!("code=abc123&state=xyz789&id_token_hint={fake_jwt}")),
            cookies: Some(format!("idwick_session={SENTINEL_SESSION_RAW}")),
            headers,
            data: Some(format!("client_secret=body_secret&code_verifier={SENTINEL_VERIFIER}")),
            env,
            ..Default::default()
        }),
        exception: vec![Exception {
            ty: "OidcError".to_owned(),
            value: Some(format!("failed to decrypt with KEK {TEST_KEK_HEX}")),
            ..Default::default()
        }]
        .into(),
        tags,
        extra,
        contexts,
        breadcrumbs: vec![Breadcrumb {
            message: Some(format!("GET /oauth/logout?id_token_hint={fake_jwt}")),
            data: bc_data,
            ..Default::default()
        }]
        .into(),
        ..Default::default()
    };

    let scrubbed = scrub_event(event).expect("event should still be sent after scrubbing");
    assert!(scrubbed.user.is_none(), "event.user must be stripped");

    let req = scrubbed
        .request
        .as_ref()
        .expect("request kept without secrets");
    assert!(req.cookies.is_none());
    assert!(req.query_string.is_none());
    assert!(req.data.is_none());
    assert!(req.env.is_empty());
    assert_eq!(
        req.url.as_ref().map(url::Url::as_str),
        Some("https://auth.example.com/oauth/authorize")
    );
    assert_eq!(
        req.headers.get("Authorization").map(String::as_str),
        Some(REDACTED)
    );
    assert_eq!(
        req.headers.get("Cookie").map(String::as_str),
        Some(REDACTED)
    );
    assert_eq!(
        req.headers.get("X-Forwarded-For").map(String::as_str),
        Some(REDACTED)
    );
    assert_eq!(
        req.headers.get("User-Agent").map(String::as_str),
        Some("idwick-test-agent/1.0")
    );
    assert_eq!(
        scrubbed.tags.get("component").map(String::as_str),
        Some("oidc")
    );
    assert_eq!(
        scrubbed.tags.get("user_id").map(String::as_str),
        Some(REDACTED)
    );

    let serialized = serde_json::to_string(&scrubbed).expect("serialize scrubbed event");
    for forbidden in [
        SENTINEL_EMAIL,
        SENTINEL_IP,
        SENTINEL_SESSION_RAW,
        SENTINEL_VERIFIER,
        TEST_KEK_HEX,
        fake_jwt.as_str(),
        "tok_live_999",
        "abc123",
        "xyz789",
        "secret_code_1",
        "secret_state_2",
        "super-client-secret",
        "rt_secret_value",
        "body_secret",
        "01950000-0000-7000-8000-000000000001",
        "csrf123",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "sensitive value `{forbidden}` leaked in scrubbed Sentry event:\n{serialized}"
        );
    }
}
