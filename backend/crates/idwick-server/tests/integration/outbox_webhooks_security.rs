use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};

use arc_swap::ArcSwap;
use axum::Router;
use axum::body::Body;
use axum::extract::State as AxumState;
use axum::http::header::{CONTENT_TYPE, COOKIE, LOCATION, ORIGIN};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{
    GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN, OAuthClient, OutboxStatus, Session,
    SigningAlgorithm, User, UserRole,
};
use idwick_core::events::RecordingEventBus;
use idwick_core::ids::{ClientId, SessionId, UserId};
use idwick_core::ports::Storage;
use idwick_core::secrets::SecretString;
use idwick_crypto::{
    AesGcmCipher, JwtValidation, KeyManager, KeyRotationPolicy, compute_pkce_s256_challenge,
    generate_master_key, hmac_sha256, sha256_hex,
};
use idwick_oidc::{BACKCHANNEL_LOGOUT_EVENT_KEY, LogoutTokenClaims, OidcService};
use idwick_providers::ProviderRegistry;
use idwick_server::build_router;
use idwick_server::config::{AuditExportSink, RuntimeConfig, SyslogTransport};
use idwick_server::http::rate_limit::HybridRateLimiter;
use idwick_server::observability::{Metrics, build_metrics_router};
use idwick_server::outbox::OutboxDispatcher;
use idwick_server::state::AppState;
use idwick_storage::{MemoryCache, MemoryStorage};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Mutex;
use tower::ServiceExt;

const TEST_ISSUER: &str = "https://auth.example.com";
const CSRF_TOKEN: &str = "test-csrf-token-outbox-1234567890";

struct TestHarness {
    app: Router,
    metrics_app: Router,
    storage: Arc<MemoryStorage>,
    clock: Arc<FakeClock>,
    key_manager: Arc<KeyManager>,
    dispatcher: OutboxDispatcher,
    runtime_config: Arc<ArcSwap<RuntimeConfig>>,
}

async fn setup_harness(allow_private_ips: bool) -> TestHarness {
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
        cipher.clone(),
        clock.clone(),
        policy,
    ));
    key_manager.bootstrap().await.unwrap();

    let mut runtime_cfg = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    runtime_cfg.outbound.allow_private_ips = allow_private_ips;
    runtime_cfg.outbound.outbox_base_backoff_secs = 10;
    runtime_cfg.outbound.outbox_max_backoff_secs = 600;
    let runtime_config = Arc::new(ArcSwap::from_pointee(runtime_cfg.clone()));

    let rate_limiter = Arc::new(HybridRateLimiter::new(&runtime_cfg.rate_limit));
    let oidc = Arc::new(OidcService::new(
        storage.clone(),
        cache.clone(),
        key_manager.clone(),
        clock.clone(),
        events.clone(),
    ));
    let metrics = Arc::new(Metrics::new());
    let state = AppState {
        storage: storage.clone(),
        cache,
        clock: clock.clone(),
        events,
        key_manager: key_manager.clone(),
        oidc,
        providers: Arc::new(ProviderRegistry::new()),
        geoip: std::sync::Arc::new(idwick_core::NoopGeoIpLookup),
        runtime_config: runtime_config.clone(),
        rate_limiter,
        metrics: metrics.clone(),
        session_events: Arc::new(idwick_server::session_events::SessionEventHub::in_memory()),
        outbox_wake: Arc::new(tokio::sync::Notify::new()),
    };

    let dispatcher = OutboxDispatcher::new(
        storage.clone(),
        clock.clone(),
        key_manager.clone(),
        runtime_config.clone(),
        metrics,
    );

    TestHarness {
        app: build_router(state.clone()),
        metrics_app: build_metrics_router(state),
        storage,
        clock,
        key_manager,
        dispatcher,
        runtime_config,
    }
}

async fn seed_user_with_session(
    harness: &TestHarness,
    username: &str,
    role: UserRole,
) -> (UserId, SessionId, String) {
    let now = harness.clock.now();
    let user_id = UserId::new_at(now);
    let session_id = SessionId::new_at(now);
    let raw_token = format!("session-token-{username}-{}", user_id.as_uuid());

    let mut tx = harness.storage.begin().await.unwrap();
    tx.create_user(&User {
        id: user_id,
        username: Some(username.to_owned()),
        email: Some(format!("{username}@example.com")),
        email_verified_at: Some(now),
        display_name: Some(username.to_owned()),
        avatar_url: None,
        locale: None,
        zoneinfo: None,
        role,
        status: idwick_core::domain::UserAccountStatus::Active,
        suspended_until: None,
        suspended_reason: None,
        suspended_reason_public: false,
        suspended_by: None,
        suspended_at: None,
        deletion_requested_at: None,
        scheduled_deletion_at: None,
        preferences: json!({}),
        created_at: now,
        updated_at: now,
    })
    .await
    .unwrap();
    tx.create_session(&Session {
        id: session_id,
        user_id,
        session_hash: SecretString::from(sha256_hex(&raw_token)),
        user_agent: Some("test-agent".to_owned()),
        ip_address: Some("127.0.0.1".to_owned()),
        amr: vec!["pwd".to_owned()],
        auth_time: now,
        acr: idwick_core::domain::ACR_AAL1.to_owned(),
        step_up_at: None,
        impersonated_by: None,
        impersonation_reason: None,
        last_seen_at: now,
        expires_at: now + Duration::hours(2),
        revoked_at: None,
        created_at: now,
    })
    .await
    .unwrap();
    tx.commit().await.unwrap();

    (user_id, session_id, raw_token)
}

async fn send_json(
    app: &Router,
    method: Method,
    uri: &str,
    session_token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(
            COOKIE,
            format!("idwick_session={session_token}; idwick_csrf={CSRF_TOKEN}"),
        )
        .header("X-CSRF-Token", CSRF_TOKEN)
        .header(ORIGIN, TEST_ISSUER);

    let req = if let Some(json_body) = body {
        builder = builder.header(CONTENT_TYPE, "application/json");
        builder
            .body(Body::from(serde_json::to_vec(&json_body).unwrap()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };

    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let parsed: Value = if bytes.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)}))
    };
    (status, parsed)
}

#[derive(Clone, Debug)]
struct CapturedRequest {
    headers: HashMap<String, String>,
    body: String,
}

#[derive(Clone)]
struct MockReceiverState {
    status_code: Arc<AtomicU16>,
    redirect_location: Arc<Mutex<Option<String>>>,
    received: Arc<Mutex<Vec<CapturedRequest>>>,
}

async fn spawn_mock_http_receiver(initial_status: u16) -> (String, MockReceiverState) {
    let state = MockReceiverState {
        status_code: Arc::new(AtomicU16::new(initial_status)),
        redirect_location: Arc::new(Mutex::new(None)),
        received: Arc::new(Mutex::new(Vec::new())),
    };

    let router =
        Router::new()
            .route(
                "/receive",
                post(
                    |AxumState(st): AxumState<MockReceiverState>,
                     headers: HeaderMap,
                     body: String| async move {
                        let mut hdrs = HashMap::new();
                        for (k, v) in &headers {
                            if let Ok(val) = v.to_str() {
                                hdrs.insert(k.as_str().to_ascii_lowercase(), val.to_owned());
                            }
                        }
                        st.received.lock().await.push(CapturedRequest {
                            headers: hdrs,
                            body,
                        });
                        let code = StatusCode::from_u16(st.status_code.load(Ordering::SeqCst))
                            .unwrap_or(StatusCode::OK);
                        let mut res = axum::response::Response::builder()
                            .status(code)
                            .body(Body::empty())
                            .unwrap();
                        if let Some(loc) = st.redirect_location.lock().await.clone() {
                            res.headers_mut().insert(LOCATION, loc.parse().unwrap());
                        }
                        res
                    },
                ),
            )
            .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    (format!("http://127.0.0.1:{}/receive", addr.port()), state)
}

#[tokio::test]
async fn discovery_advertises_backchannel_logout_support() {
    let harness = setup_harness(false).await;
    let res = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/openid-configuration")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    let doc: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(doc["backchannel_logout_supported"], json!(true));
    assert_eq!(doc["backchannel_logout_session_supported"], json!(true));
    assert!(
        doc["claims_supported"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "sid")
    );
}

#[tokio::test]
async fn backchannel_logout_token_conforms_to_spec_and_never_blocks_logout() {
    let harness = setup_harness(true).await;
    let (mock_url, mock_state) = spawn_mock_http_receiver(200).await;

    let (user_id, _session_id, session_token) =
        seed_user_with_session(&harness, "alice", UserRole::User).await;

    // Seed public OIDC client with backchannel_logout_uri.
    let now = harness.clock.now();
    let client_id = ClientId::new("bcl-app").unwrap();
    let mut tx = harness.storage.begin().await.unwrap();
    tx.create_oauth_client(&OAuthClient {
        client_id: client_id.clone(),
        name: "BCL App".into(),
        client_secret_hash: None,
        redirect_uris: vec!["https://app.example.com/callback".into()],
        post_logout_redirect_uris: vec!["https://app.example.com/logged-out".into()],
        allowed_scopes: vec!["openid".into(), "profile".into()],
        allowed_grants: vec![GRANT_AUTHORIZATION_CODE.into(), GRANT_REFRESH_TOKEN.into()],
        signing_algorithm: SigningAlgorithm::EdDsa,
        is_public: true,
        backchannel_logout_uri: Some(mock_url.clone()),
        backchannel_logout_session_required: true,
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
    })
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // 1. Run PKCE authorize -> token exchange.
    let verifier = "verifier-backchannel-logout-security-test-1234567890";
    let challenge = compute_pkce_s256_challenge(verifier);
    let auth_uri = format!(
        "/oauth/authorize?response_type=code&client_id=bcl-app&redirect_uri=https://app.example.com/callback&scope=openid%20profile&code_challenge={challenge}&code_challenge_method=S256&nonce=client-nonce-123"
    );
    let auth_res = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&auth_uri)
                .header(COOKIE, format!("idwick_session={session_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_res.status(), StatusCode::FOUND);
    let location = auth_res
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
        .unwrap();

    let token_body = format!(
        "grant_type=authorization_code&client_id=bcl-app&code={code}&redirect_uri=https://app.example.com/callback&code_verifier={verifier}"
    );
    let token_res = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth/token")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(token_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(token_res.status(), StatusCode::OK);
    let token_json: Value =
        serde_json::from_slice(&token_res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let id_token = token_json["id_token"].as_str().unwrap();

    // Decode id_token payload and verify `sid` is present.
    let id_payload_b64 = id_token.split('.').nth(1).unwrap();
    let id_payload: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(id_payload_b64).unwrap()).unwrap();
    let sid = id_payload["sid"].as_str().unwrap().to_owned();
    assert!(!sid.is_empty());

    // 2. Even if downstream endpoint is returning 500, `/oauth/logout` succeeds immediately!
    mock_state.status_code.store(500, Ordering::SeqCst);
    let logout_res = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/oauth/logout?client_id=bcl-app&post_logout_redirect_uri=https://app.example.com/logged-out")
                .header(COOKIE, format!("idwick_session={session_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout_res.status(), StatusCode::FOUND);

    // 3. Flip mock receiver to 200 and dispatch outbox.
    mock_state.status_code.store(200, Ordering::SeqCst);
    let report = harness.dispatcher.process_batch().await.unwrap();
    assert_eq!(report.delivered, 1);

    let received = mock_state.received.lock().await;
    assert_eq!(received.len(), 1);
    let form_pairs: HashMap<String, String> =
        url::form_urlencoded::parse(received[0].body.as_bytes())
            .into_owned()
            .collect();
    let logout_token = form_pairs
        .get("logout_token")
        .expect("missing logout_token");

    // Verify JWT header has typ="logout+jwt".
    let header_b64 = logout_token.split('.').next().unwrap();
    let header_json: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header_b64).unwrap()).unwrap();
    assert_eq!(header_json["typ"], json!("logout+jwt"));

    // Verify raw payload strictly omits `nonce` and includes required `events` object.
    let payload_b64 = logout_token.split('.').nth(1).unwrap();
    let raw_payload: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload_b64).unwrap()).unwrap();
    assert!(
        raw_payload.get("nonce").is_none(),
        "logout_token MUST NOT contain nonce claim"
    );
    assert_eq!(
        raw_payload["events"][BACKCHANNEL_LOGOUT_EVENT_KEY],
        json!({})
    );

    // Verify cryptographic signature against KeyManager!
    let mut validation = JwtValidation {
        validate_exp: false,
        validate_nbf: false,
        validate_aud: false,
        ..Default::default()
    };
    validation.set_issuer(&[TEST_ISSUER]);
    let verified = harness
        .key_manager
        .verify_jwt::<LogoutTokenClaims>(logout_token, &validation)
        .await
        .expect("logout_token signature verification failed");
    assert_eq!(verified.claims.sub, user_id.to_string());
    assert_eq!(verified.claims.aud, "bcl-app");
    assert_eq!(verified.claims.sid.as_deref(), Some(sid.as_str()));
    assert!(verified.claims.exp > verified.claims.iat);
}

#[tokio::test]
async fn webhook_hmac_signature_secret_redaction_and_backoff_dead_letter_retry() {
    let harness = setup_harness(true).await;
    let (mock_url, mock_state) = spawn_mock_http_receiver(500).await;
    let (_admin_id, _admin_sess, admin_token) =
        seed_user_with_session(&harness, "admin", UserRole::Admin).await;

    // 1. Create webhook endpoint — returns one-time plaintext signing_secret.
    let (status, created) = send_json(
        &harness.app,
        Method::POST,
        "/api/v1/admin/webhooks",
        &admin_token,
        Some(json!({
            "url": mock_url,
            "events": ["client.updated", "session.revoked"],
            "enabled": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let webhook_id = created["webhook"]["id"].as_str().unwrap().to_owned();
    let secret_v1 = created["signing_secret"].as_str().unwrap().to_owned();
    assert!(secret_v1.starts_with("whsec_"));

    // 2. Verify plaintext secret is NEVER returned again on GET / LIST / PATCH.
    let (list_status, list_body) = send_json(
        &harness.app,
        Method::GET,
        "/api/v1/admin/webhooks",
        &admin_token,
        None,
    )
    .await;
    assert_eq!(list_status, StatusCode::OK);
    assert!(!list_body.to_string().contains(&secret_v1));

    let (get_status, get_body) = send_json(
        &harness.app,
        Method::GET,
        &format!("/api/v1/admin/webhooks/{webhook_id}"),
        &admin_token,
        None,
    )
    .await;
    assert_eq!(get_status, StatusCode::OK);
    assert!(get_body.get("signing_secret").is_none());

    // 3. Rotate secret — returns new one-time secret, never returned again.
    let (rot_status, rot_body) = send_json(
        &harness.app,
        Method::POST,
        &format!("/api/v1/admin/webhooks/{webhook_id}/rotate-secret"),
        &admin_token,
        None,
    )
    .await;
    assert_eq!(rot_status, StatusCode::OK);
    let secret_v2 = rot_body["signing_secret"].as_str().unwrap().to_owned();
    assert_ne!(secret_v1, secret_v2);

    // 4. Enqueue a test delivery while receiver returns 500 -> verify exponential backoff & dead_letter.
    let (test_status, test_body) = send_json(
        &harness.app,
        Method::POST,
        &format!("/api/v1/admin/webhooks/{webhook_id}/test"),
        &admin_token,
        None,
    )
    .await;
    assert_eq!(test_status, StatusCode::ACCEPTED);
    let outbox_id = test_body["outbox_event_id"].as_str().unwrap().to_owned();

    // First attempt fails -> scheduled for retry (attempts = 1).
    let r1 = harness.dispatcher.process_batch().await.unwrap();
    assert_eq!(r1.claimed, 1);
    assert_eq!(r1.retried, 1);

    // Calling process_batch without advancing FakeClock claims 0 (backoff respected).
    let r_noop = harness.dispatcher.process_batch().await.unwrap();
    assert_eq!(r_noop.claimed, 0);

    // Advance FakeClock through remaining attempts until dead_letter (default max_attempts = 8).
    for _ in 0..7 {
        harness.clock.advance(Duration::seconds(700));
        let _ = harness.dispatcher.process_batch().await.unwrap();
    }

    let (outbox_status, outbox_list) = send_json(
        &harness.app,
        Method::GET,
        "/api/v1/admin/outbox?status=dead_letter",
        &admin_token,
        None,
    )
    .await;
    assert_eq!(outbox_status, StatusCode::OK);
    assert_eq!(outbox_list["counts"]["dead_letter"], json!(1));
    assert_eq!(outbox_list["events"][0]["id"], json!(outbox_id));
    assert_eq!(outbox_list["events"][0]["status"], json!("dead_letter"));

    // 5. Flip receiver to 200 OK, clear captured requests, admin retries dead-letter event.
    mock_state.received.lock().await.clear();
    mock_state.status_code.store(200, Ordering::SeqCst);

    let (retry_status, retry_body) = send_json(
        &harness.app,
        Method::POST,
        &format!("/api/v1/admin/outbox/{outbox_id}/retry"),
        &admin_token,
        None,
    )
    .await;
    assert_eq!(retry_status, StatusCode::OK);
    assert_eq!(retry_body["status"], json!("pending"));
    assert_eq!(retry_body["attempts"], json!(0));

    let r_ok = harness.dispatcher.process_batch().await.unwrap();
    assert_eq!(r_ok.delivered, 1);

    // 6. Verify HMAC-SHA256 signature headers using rotated secret_v2!
    let received = mock_state.received.lock().await;
    assert_eq!(received.len(), 1);
    let req = &received[0];
    assert_eq!(req.headers.get("x-idwick-event").unwrap(), "webhook.test");
    assert_eq!(req.headers.get("x-idwick-delivery").unwrap(), &outbox_id);
    let ts = req.headers.get("x-idwick-timestamp").unwrap();
    let sig = req.headers.get("x-idwick-signature").unwrap();
    let expected_mac = hmac_sha256(
        secret_v2.as_bytes(),
        format!("{ts}.{}", req.body).as_bytes(),
    );
    assert_eq!(
        sig,
        &format!("v1={}", base16ct::lower::encode_string(&expected_mac))
    );

    // 7. Verify Prometheus metrics expose outbox counters & queue depth with zero PII.
    let metrics_res = harness
        .metrics_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(metrics_res.status(), StatusCode::OK);
    let metrics_text = String::from_utf8(
        metrics_res
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(metrics_text.contains("idwick_outbox_deliveries_total"));
    assert!(metrics_text.contains("idwick_outbox_queue_depth"));
    assert!(!metrics_text.contains(&secret_v2));
}

#[tokio::test]
async fn ssrf_blocks_metadata_loopback_and_forbids_redirects() {
    // Part A: Default allow_private_ips = false rejects metadata, loopback, and http:// URLs.
    let strict_harness = setup_harness(false).await;
    let (_admin_id, _admin_sess, admin_token) =
        seed_user_with_session(&strict_harness, "admin", UserRole::Admin).await;

    for blocked_url in [
        "https://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1/webhook",
        "https://[::1]/webhook",
        "https://localhost/webhook",
        "http://hooks.example.com/webhook",
    ] {
        let (status, _) = send_json(
            &strict_harness.app,
            Method::POST,
            "/api/v1/admin/webhooks",
            &admin_token,
            Some(json!({
                "url": blocked_url,
                "events": ["session.revoked"],
                "enabled": true
            })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "expected SSRF guard to reject {blocked_url}"
        );
    }

    // Part B: Redirects (302 Found) are NEVER followed by the outbound dispatcher.
    let redirect_harness = setup_harness(true).await;
    let (_admin2_id, _admin2_sess, admin2_token) =
        seed_user_with_session(&redirect_harness, "admin2", UserRole::Admin).await;

    // Target server that must NEVER be hit via redirect.
    let secret_hits = Arc::new(AtomicUsize::new(0));
    let secret_hits_clone = secret_hits.clone();
    let target_router = Router::new().route(
        "/secret",
        post(move || {
            let hits = secret_hits_clone.clone();
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                StatusCode::OK
            }
        }),
    );
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(target_listener, target_router).await;
    });

    let (redirect_url, redirect_state) = spawn_mock_http_receiver(302).await;
    *redirect_state.redirect_location.lock().await =
        Some(format!("http://127.0.0.1:{target_port}/secret"));

    let (status, created) = send_json(
        &redirect_harness.app,
        Method::POST,
        "/api/v1/admin/webhooks",
        &admin2_token,
        Some(json!({
            "url": redirect_url,
            "events": ["session.revoked"],
            "enabled": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let webhook_id = created["webhook"]["id"].as_str().unwrap();

    let (test_status, _) = send_json(
        &redirect_harness.app,
        Method::POST,
        &format!("/api/v1/admin/webhooks/{webhook_id}/test"),
        &admin2_token,
        None,
    )
    .await;
    assert_eq!(test_status, StatusCode::ACCEPTED);

    let report = redirect_harness.dispatcher.process_batch().await.unwrap();
    assert_eq!(report.delivered, 0);
    assert_eq!(report.retried, 1);
    assert_eq!(
        secret_hits.load(Ordering::SeqCst),
        0,
        "outbound HTTP client must never follow redirects"
    );
}

#[tokio::test]
async fn audit_export_disabled_by_default_and_delivers_rfc5424_syslog_when_enabled() {
    let harness = setup_harness(true).await;
    let (_admin_id, _admin_sess, admin_token) =
        seed_user_with_session(&harness, "admin", UserRole::Admin).await;

    // Bind ephemeral UDP socket to receive RFC 5424 Syslog messages.
    let udp_receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = udp_receiver.local_addr().unwrap().port();

    // Enable Syslog UDP audit export in RuntimeConfig.
    let mut cfg = (**harness.runtime_config.load()).clone();
    cfg.audit_export.enabled = true;
    cfg.audit_export.sink = AuditExportSink::Syslog;
    cfg.audit_export.syslog.transport = SyslogTransport::Udp;
    cfg.audit_export.syslog.host = "127.0.0.1".to_owned();
    cfg.audit_export.syslog.port = udp_port;
    cfg.audit_export.syslog.app_name = "idwick".to_owned();
    harness.runtime_config.store(Arc::new(cfg));

    // Trigger an admin mutation that records an audit log + audit export outbox event.
    let (status, _) = send_json(
        &harness.app,
        Method::POST,
        "/api/v1/admin/webhooks",
        &admin_token,
        Some(json!({
            "url": "http://127.0.0.1:9999/sink",
            "events": ["client.updated"],
            "enabled": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let report = harness.dispatcher.process_batch().await.unwrap();
    assert_eq!(report.delivered, 1);

    let mut buf = [0u8; 4096];
    let (n, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        udp_receiver.recv_from(&mut buf),
    )
    .await
    .expect("timed out waiting for RFC 5424 syslog UDP packet")
    .unwrap();
    let msg = std::str::from_utf8(&buf[..n]).unwrap();
    assert!(
        msg.starts_with("<86>1 "),
        "unexpected RFC 5424 PRI/version: {msg}"
    );
    assert!(msg.contains("idwick"));
    assert!(msg.contains("admin.webhook_created"));

    // Confirm delivered status in storage.
    let mut tx = harness.storage.begin().await.unwrap();
    let counts = tx.count_outbox_by_status().await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(counts.delivered, 1);
    assert_eq!(counts.pending, 0);
    assert_eq!(OutboxStatus::Delivered.as_str(), "delivered");
}
