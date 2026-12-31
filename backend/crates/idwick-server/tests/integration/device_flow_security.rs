use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, ORIGIN, PRAGMA, RETRY_AFTER,
};
use axum::http::{Method, Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{
    GRANT_AUTHORIZATION_CODE, GRANT_CLIENT_CREDENTIALS, GRANT_DEVICE_CODE, GRANT_REFRESH_TOKEN,
    OAuthClient, Session, User, UserRole,
};
use idwick_core::events::{EventBus, RecordingEventBus};
use idwick_core::ids::{ClientId, SessionId, UserId};
use idwick_core::ports::{KeyCipher, NoopAuthPolicy, NoopClaimsEnricher, Storage};
use idwick_core::secrets::SecretString;
use idwick_crypto::{
    AesGcmCipher, JwtValidation, KeyManager, KeyRotationPolicy, SigningAlgorithm,
    hash_client_secret, sha256_hex,
};
use idwick_oidc::{AccessTokenClaims, IdTokenClaims, OidcService};
use idwick_providers::ProviderRegistry;
use idwick_server::build_router;
use idwick_server::config::{AppConfig, RateLimitConfig, RuntimeConfig};
use idwick_server::http::rate_limit::HybridRateLimiter;
use idwick_server::state::AppState;
use idwick_storage::{MemoryCache, MemoryStorage};
use serde_json::json;
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::fmt::MakeWriter;

use crate::common::{TEST_ISSUER, TEST_KEK_HEX, form_request, read_json};

const DEVICE_CLIENT_ID: &str = "cli-device";
const OTHER_DEVICE_CLIENT_ID: &str = "tv-device";
const OTHER_DEVICE_CLIENT_SECRET: &str = "tv-device-secret-2026";
const NO_DEVICE_CLIENT_ID: &str = "spa-no-device";
const SESSION_TOKEN: &str = "raw-browser-session-device-flow-token-987654321";
const CSRF_TOKEN: &str = "device-flow-csrf-token-abcdef0123456789";

struct TestHarness {
    state: AppState,
    clock: Arc<FakeClock>,
    key_manager: Arc<KeyManager>,
    user: User,
}

async fn make_harness(runtime_cfg: RuntimeConfig) -> TestHarness {
    let base_now = OffsetDateTime::from_unix_timestamp(1_767_225_600).unwrap();
    let clock = Arc::new(FakeClock::new(base_now));
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let storage = Arc::new(MemoryStorage::new());
    let cache = Arc::new(MemoryCache::with_clock(Arc::clone(&clock_dyn)));
    let events = Arc::new(RecordingEventBus::new());
    let events_dyn: Arc<dyn EventBus> = events.clone();

    let cipher: Arc<dyn KeyCipher> =
        Arc::new(AesGcmCipher::from_single_key(1, &SecretString::from(TEST_KEK_HEX)).unwrap());
    let key_policy = KeyRotationPolicy::from_secs(SigningAlgorithm::EdDsa, 3600, 600, 60).unwrap();
    let key_manager = Arc::new(KeyManager::new(
        storage.clone(),
        cipher,
        Arc::clone(&clock_dyn),
        key_policy,
    ));
    key_manager.bootstrap().await.unwrap();

    let user = User {
        id: UserId::new_at(base_now),
        username: Some("alice".into()),
        display_name: Some("Alice Device".into()),
        avatar_url: None,
        email: Some("alice@example.com".into()),
        email_verified_at: Some(base_now - Duration::days(1)),
        role: UserRole::User,
        status: idwick_core::domain::UserAccountStatus::Active,
        suspended_until: None,
        suspended_reason: None,
        suspended_reason_public: false,
        suspended_by: None,
        suspended_at: None,
        deletion_requested_at: None,
        scheduled_deletion_at: None,
        locale: Some("en-US".into()),
        zoneinfo: Some("UTC".into()),
        preferences: json!({}),
        created_at: base_now,
        updated_at: base_now,
    };

    let session = Session {
        id: SessionId::new_at(base_now),
        user_id: user.id,
        session_hash: SecretString::from(sha256_hex(SESSION_TOKEN)),
        user_agent: Some("DeviceTestBrowser/1.0".into()),
        ip_address: Some("198.51.100.10".into()),
        amr: vec!["pwd".into(), "otp".into()],
        auth_time: base_now,
        acr: idwick_core::domain::ACR_AAL1.to_owned(),
        step_up_at: None,
        impersonated_by: None,
        impersonation_reason: None,
        last_seen_at: base_now,
        expires_at: base_now + Duration::hours(24),
        revoked_at: None,
        created_at: base_now,
    };

    let device_client = OAuthClient {
        client_id: ClientId::new(DEVICE_CLIENT_ID).unwrap(),
        name: "Idwick CLI".into(),
        client_secret_hash: None,
        redirect_uris: vec![],
        post_logout_redirect_uris: vec![],
        allowed_scopes: vec![
            "openid".into(),
            "profile".into(),
            "email".into(),
            "offline_access".into(),
        ],
        allowed_grants: vec![GRANT_DEVICE_CODE.into(), GRANT_REFRESH_TOKEN.into()],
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
        created_at: base_now,
        updated_at: base_now,
    };

    let other_device_client = OAuthClient {
        client_id: ClientId::new(OTHER_DEVICE_CLIENT_ID).unwrap(),
        name: "Living Room TV".into(),
        client_secret_hash: Some(hash_client_secret(&SecretString::from(
            OTHER_DEVICE_CLIENT_SECRET,
        ))),
        redirect_uris: vec![],
        post_logout_redirect_uris: vec![],
        allowed_scopes: vec!["openid".into(), "profile".into()],
        allowed_grants: vec![GRANT_DEVICE_CODE.into()],
        signing_algorithm: idwick_core::domain::SigningAlgorithm::EdDsa,
        is_public: false,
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
        created_at: base_now,
        updated_at: base_now,
    };

    let no_device_client = OAuthClient {
        client_id: ClientId::new(NO_DEVICE_CLIENT_ID).unwrap(),
        name: "SPA Without Device Grant".into(),
        client_secret_hash: None,
        redirect_uris: vec!["https://app.example.com/callback".into()],
        post_logout_redirect_uris: vec![],
        allowed_scopes: vec!["openid".into(), "profile".into()],
        allowed_grants: vec![GRANT_AUTHORIZATION_CODE.into()],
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
        created_at: base_now,
        updated_at: base_now,
    };

    {
        let mut tx = storage.begin().await.unwrap();
        tx.create_user(&user).await.unwrap();
        tx.create_session(&session).await.unwrap();
        tx.upsert_oauth_client(&device_client).await.unwrap();
        tx.upsert_oauth_client(&other_device_client).await.unwrap();
        tx.upsert_oauth_client(&no_device_client).await.unwrap();
        tx.commit().await.unwrap();
    }

    let rate_limiter = Arc::new(HybridRateLimiter::new(&runtime_cfg.rate_limit));
    let runtime_config = Arc::new(ArcSwap::from_pointee(runtime_cfg));
    let oidc = Arc::new(OidcService::with_hooks(
        storage.clone(),
        cache.clone(),
        Arc::clone(&key_manager),
        Arc::clone(&clock_dyn),
        events_dyn.clone(),
        Arc::new(NoopClaimsEnricher),
        Arc::new(NoopAuthPolicy),
    ));
    let providers = Arc::new(ProviderRegistry::new());

    let state = AppState {
        storage,
        cache,
        clock: clock_dyn,
        events: events_dyn,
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

    TestHarness {
        state,
        clock,
        key_manager,
        user,
    }
}

fn auth_cookie_header() -> String {
    format!("idwick_session={SESSION_TOKEN}; idwick_csrf={CSRF_TOKEN}")
}

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

struct BufWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for BufWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for SharedBuf {
    type Writer = BufWriter;

    fn make_writer(&'a self) -> Self::Writer {
        BufWriter(Arc::clone(&self.0))
    }
}

#[tokio::test]
async fn device_flow_end_to_end_with_slow_down_replay_and_no_secret_logs() {
    let runtime = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    let h = make_harness(runtime).await;
    let app = build_router(h.state.clone());

    let log_buf = SharedBuf::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(log_buf.clone())
        .with_ansi(false)
        .finish();

    let (device_code, user_code) = async {
        // 1. POST /oauth/device_authorization (public client)
        let auth_resp = app
            .clone()
            .oneshot(form_request(
                "/oauth/device_authorization",
                &[
                    ("client_id", DEVICE_CLIENT_ID),
                    ("scope", "openid profile email offline_access"),
                ],
            ))
            .await
            .unwrap();
        assert_eq!(auth_resp.status(), StatusCode::OK);
        assert_eq!(
            auth_resp
                .headers()
                .get(CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            auth_resp
                .headers()
                .get(PRAGMA)
                .and_then(|v| v.to_str().ok()),
            Some("no-cache")
        );
        let auth_body = read_json(auth_resp).await;
        let device_code = auth_body["device_code"].as_str().unwrap().to_owned();
        let user_code = auth_body["user_code"].as_str().unwrap().to_owned();
        assert_eq!(
            auth_body["verification_uri"],
            format!("{TEST_ISSUER}/device")
        );
        assert_eq!(
            auth_body["verification_uri_complete"],
            format!("{TEST_ISSUER}/device?user_code={user_code}")
        );
        assert_eq!(auth_body["expires_in"], 600);
        assert_eq!(auth_body["interval"], 5);

        // 2. First poll before user approval -> 400 authorization_pending
        let poll1 = app
            .clone()
            .oneshot(form_request(
                "/oauth/token",
                &[
                    ("grant_type", GRANT_DEVICE_CODE),
                    ("device_code", &device_code),
                    ("client_id", DEVICE_CLIENT_ID),
                ],
            ))
            .await
            .unwrap();
        assert_eq!(poll1.status(), StatusCode::BAD_REQUEST);
        assert_eq!(read_json(poll1).await["error"], "authorization_pending");

        // 3. Immediate second poll (FakeClock not advanced) -> 400 slow_down (interval becomes 10s)
        let poll2 = app
            .clone()
            .oneshot(form_request(
                "/oauth/token",
                &[
                    ("grant_type", GRANT_DEVICE_CODE),
                    ("device_code", &device_code),
                    ("client_id", DEVICE_CLIENT_ID),
                ],
            ))
            .await
            .unwrap();
        assert_eq!(poll2.status(), StatusCode::BAD_REQUEST);
        assert_eq!(read_json(poll2).await["error"], "slow_down");

        // 4. GET /api/v1/oidc/device without session -> 401
        let unauth_get = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/oidc/device?user_code={user_code}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_get.status(), StatusCode::UNAUTHORIZED);

        // 5. GET /api/v1/oidc/device authenticated with lowercase, no-hyphen user_code -> 200
        let relaxed_code = user_code.replace('-', "").to_ascii_lowercase();
        let get_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/oidc/device?user_code={relaxed_code}"))
                    .header(COOKIE, auth_cookie_header())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_resp.status(), StatusCode::OK);
        assert_eq!(
            get_resp
                .headers()
                .get(CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let info = read_json(get_resp).await;
        assert_eq!(info["client_id"], DEVICE_CLIENT_ID);
        assert_eq!(info["client_name"], "Idwick CLI");
        assert_eq!(info["user_code"], user_code);
        assert_eq!(info["user_email"], "alice@example.com");
        assert_eq!(info["user_display_name"], "Alice Device");
        assert!(info["expires_at"].as_str().is_some());

        // 6. POST /api/v1/oidc/device approve with valid CSRF
        let approve_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/oidc/device")
                    .header(CONTENT_TYPE, "application/json")
                    .header(COOKIE, auth_cookie_header())
                    .header(ORIGIN, TEST_ISSUER)
                    .header("X-CSRF-Token", CSRF_TOKEN)
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "user_code": relaxed_code,
                            "decision": "approve",
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(approve_resp.status(), StatusCode::OK);
        assert_eq!(
            read_json(approve_resp).await,
            json!({ "status": "approved" })
        );

        // 7. Advance FakeClock past increased interval and exchange device_code -> 200 tokens
        h.clock.advance(Duration::seconds(11));
        let token_resp = app
            .clone()
            .oneshot(form_request(
                "/oauth/token",
                &[
                    ("grant_type", GRANT_DEVICE_CODE),
                    ("device_code", &device_code),
                    ("client_id", DEVICE_CLIENT_ID),
                ],
            ))
            .await
            .unwrap();
        assert_eq!(token_resp.status(), StatusCode::OK);
        assert_eq!(
            token_resp
                .headers()
                .get(CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let tokens = read_json(token_resp).await;
        assert_eq!(tokens["token_type"], "Bearer");
        let access_token = tokens["access_token"].as_str().unwrap();
        let id_token = tokens["id_token"].as_str().unwrap();
        assert!(tokens["refresh_token"].as_str().is_some());

        let validation = JwtValidation {
            validate_exp: false,
            validate_aud: false,
            ..Default::default()
        };
        let at_claims = h
            .key_manager
            .verify_jwt::<AccessTokenClaims>(access_token, &validation)
            .await
            .unwrap()
            .claims;
        assert_eq!(at_claims.sub, h.user.id.to_string());
        assert_eq!(at_claims.client_id.as_deref(), Some(DEVICE_CLIENT_ID));

        let id_claims = h
            .key_manager
            .verify_jwt::<IdTokenClaims>(id_token, &validation)
            .await
            .unwrap()
            .claims;
        assert_eq!(id_claims.sub, h.user.id.to_string());
        assert_eq!(
            id_claims.amr,
            Some(vec!["pwd".to_owned(), "otp".to_owned()])
        );

        // 8. Replay device_code -> 400 expired_token (single-use)
        let replay_resp = app
            .clone()
            .oneshot(form_request(
                "/oauth/token",
                &[
                    ("grant_type", GRANT_DEVICE_CODE),
                    ("device_code", &device_code),
                    ("client_id", DEVICE_CLIENT_ID),
                ],
            ))
            .await
            .unwrap();
        assert_eq!(replay_resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(read_json(replay_resp).await["error"], "expired_token");

        (device_code, user_code)
    }
    .with_subscriber(subscriber)
    .await;

    let logs = String::from_utf8(log_buf.0.lock().unwrap().clone()).unwrap();
    assert!(
        !logs.contains(&device_code),
        "raw device_code leaked into logs"
    );
    assert!(!logs.contains(&user_code), "raw user_code leaked into logs");
}

#[tokio::test]
async fn device_flow_denial_and_wrong_client_and_unauthorized_client() {
    let runtime = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    let h = make_harness(runtime).await;
    let app = build_router(h.state.clone());

    // 1. Client without device_code grant is rejected at /oauth/device_authorization.
    let unauth_client_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/device_authorization",
            &[("client_id", NO_DEVICE_CLIENT_ID), ("scope", "openid")],
        ))
        .await
        .unwrap();
    assert_eq!(unauth_client_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        read_json(unauth_client_resp).await["error"],
        "unauthorized_client"
    );

    // 2. Request a valid device authorization for DEVICE_CLIENT_ID.
    let auth_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/device_authorization",
            &[("client_id", DEVICE_CLIENT_ID), ("scope", "openid")],
        ))
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), StatusCode::OK);
    let auth_body = read_json(auth_resp).await;
    let device_code = auth_body["device_code"].as_str().unwrap().to_owned();
    let user_code = auth_body["user_code"].as_str().unwrap().to_owned();

    // 3. Another client attempting to exchange DEVICE_CLIENT_ID's device_code -> 400 invalid_grant.
    let other_basic = BASE64_STANDARD.encode(format!(
        "{OTHER_DEVICE_CLIENT_ID}:{OTHER_DEVICE_CLIENT_SECRET}"
    ));
    let mut wrong_client_req = form_request(
        "/oauth/token",
        &[
            ("grant_type", GRANT_DEVICE_CODE),
            ("device_code", &device_code),
        ],
    );
    wrong_client_req.headers_mut().insert(
        AUTHORIZATION,
        format!("Basic {other_basic}").parse().unwrap(),
    );
    let wrong_client_resp = app.clone().oneshot(wrong_client_req).await.unwrap();
    assert_eq!(wrong_client_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(wrong_client_resp).await["error"], "invalid_grant");

    // Verify original client's pending authorization is still intact.
    let still_pending = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", GRANT_DEVICE_CODE),
                ("device_code", &device_code),
                ("client_id", DEVICE_CLIENT_ID),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(still_pending.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        read_json(still_pending).await["error"],
        "authorization_pending"
    );

    // 4. User denies the device authorization.
    let deny_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/oidc/device")
                .header(CONTENT_TYPE, "application/json")
                .header(COOKIE, auth_cookie_header())
                .header(ORIGIN, TEST_ISSUER)
                .header("X-CSRF-Token", CSRF_TOKEN)
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "user_code": user_code,
                        "decision": "deny",
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(deny_resp.status(), StatusCode::OK);
    assert_eq!(read_json(deny_resp).await, json!({ "status": "denied" }));

    // 5. Device polls -> access_denied, and subsequent poll -> expired_token.
    h.clock.advance(Duration::seconds(6));
    let denied_poll = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", GRANT_DEVICE_CODE),
                ("device_code", &device_code),
                ("client_id", DEVICE_CLIENT_ID),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(denied_poll.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(denied_poll).await["error"], "access_denied");

    let after_denial = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", GRANT_DEVICE_CODE),
                ("device_code", &device_code),
                ("client_id", DEVICE_CLIENT_ID),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(after_denial.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(after_denial).await["error"], "expired_token");
}

#[tokio::test]
async fn device_decision_enforces_csrf_and_validates_decision() {
    let runtime = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    let h = make_harness(runtime).await;
    let app = build_router(h.state.clone());

    let auth_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/device_authorization",
            &[("client_id", DEVICE_CLIENT_ID), ("scope", "openid")],
        ))
        .await
        .unwrap();
    let user_code = read_json(auth_resp).await["user_code"]
        .as_str()
        .unwrap()
        .to_owned();

    // Missing Origin and Sec-Fetch-Site -> 403
    let missing_origin = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/oidc/device")
                .header(CONTENT_TYPE, "application/json")
                .header(COOKIE, auth_cookie_header())
                .header("X-CSRF-Token", CSRF_TOKEN)
                .body(Body::from(
                    serde_json::to_vec(&json!({ "user_code": user_code, "decision": "approve" }))
                        .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_origin.status(), StatusCode::FORBIDDEN);

    // Cross-site Origin -> 403
    let bad_origin = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/oidc/device")
                .header(CONTENT_TYPE, "application/json")
                .header(COOKIE, auth_cookie_header())
                .header(ORIGIN, "https://evil.example.net")
                .header("X-CSRF-Token", CSRF_TOKEN)
                .body(Body::from(
                    serde_json::to_vec(&json!({ "user_code": user_code, "decision": "approve" }))
                        .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

    // Missing X-CSRF-Token header -> 403
    let missing_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/oidc/device")
                .header(CONTENT_TYPE, "application/json")
                .header(COOKIE, auth_cookie_header())
                .header(ORIGIN, TEST_ISSUER)
                .body(Body::from(
                    serde_json::to_vec(&json!({ "user_code": user_code, "decision": "approve" }))
                        .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);

    // Mismatched X-CSRF-Token header -> 403
    let wrong_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/oidc/device")
                .header(CONTENT_TYPE, "application/json")
                .header(COOKIE, auth_cookie_header())
                .header(ORIGIN, TEST_ISSUER)
                .header("X-CSRF-Token", "wrong-csrf-token")
                .body(Body::from(
                    serde_json::to_vec(&json!({ "user_code": user_code, "decision": "approve" }))
                        .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_csrf.status(), StatusCode::FORBIDDEN);

    // Invalid decision value -> 400
    let invalid_decision = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/oidc/device")
                .header(CONTENT_TYPE, "application/json")
                .header(COOKIE, auth_cookie_header())
                .header(ORIGIN, TEST_ISSUER)
                .header("X-CSRF-Token", CSRF_TOKEN)
                .body(Body::from(
                    serde_json::to_vec(&json!({ "user_code": user_code, "decision": "maybe" }))
                        .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invalid_decision.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn device_endpoints_enforce_rate_limiting_and_respect_trusted_proxies() {
    let mut runtime = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    runtime.rate_limit = RateLimitConfig {
        token_max_requests: 2,
        token_window_secs: 60,
        auth_max_requests: 2,
        auth_window_secs: 60,
    };
    runtime.trusted_proxies = vec!["10.0.0.0/8".parse().unwrap()];
    let h = make_harness(runtime).await;
    let app = build_router(h.state.clone());

    let proxy_peer: SocketAddr = "10.0.0.5:45678".parse().unwrap();

    // 1. Rate limit on POST /oauth/device_authorization for client IP 203.0.113.10
    for _ in 0..2 {
        let mut req = form_request(
            "/oauth/device_authorization",
            &[("client_id", DEVICE_CLIENT_ID), ("scope", "openid")],
        );
        req.extensions_mut().insert(ConnectInfo(proxy_peer));
        req.headers_mut()
            .insert("X-Forwarded-For", "203.0.113.10".parse().unwrap());
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    let mut blocked = form_request(
        "/oauth/device_authorization",
        &[("client_id", DEVICE_CLIENT_ID), ("scope", "openid")],
    );
    blocked.extensions_mut().insert(ConnectInfo(proxy_peer));
    blocked
        .headers_mut()
        .insert("X-Forwarded-For", "203.0.113.10".parse().unwrap());
    let blocked_resp = app.clone().oneshot(blocked).await.unwrap();
    assert_eq!(blocked_resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(blocked_resp.headers().contains_key(RETRY_AFTER));
    assert_eq!(
        read_json(blocked_resp).await["error"],
        "temporarily_unavailable"
    );

    // Different forwarded IP via trusted proxy is still allowed.
    let mut other_ip = form_request(
        "/oauth/device_authorization",
        &[("client_id", DEVICE_CLIENT_ID), ("scope", "openid")],
    );
    other_ip.extensions_mut().insert(ConnectInfo(proxy_peer));
    other_ip
        .headers_mut()
        .insert("X-Forwarded-For", "203.0.113.11".parse().unwrap());
    let other_resp = app.clone().oneshot(other_ip).await.unwrap();
    assert_eq!(other_resp.status(), StatusCode::OK);
    let user_code = read_json(other_resp).await["user_code"]
        .as_str()
        .unwrap()
        .to_owned();

    // 2. Rate limit on GET/POST /api/v1/oidc/device for client IP 203.0.113.20
    for _ in 0..2 {
        let mut req = Request::builder()
            .method(Method::GET)
            .uri(format!("/api/v1/oidc/device?user_code={user_code}"))
            .header(COOKIE, auth_cookie_header())
            .header("X-Forwarded-For", "203.0.113.20")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(proxy_peer));
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    let mut blocked_v1 = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/oidc/device")
        .header(CONTENT_TYPE, "application/json")
        .header(COOKIE, auth_cookie_header())
        .header(ORIGIN, TEST_ISSUER)
        .header("X-CSRF-Token", CSRF_TOKEN)
        .header("X-Forwarded-For", "203.0.113.20")
        .body(Body::from(
            serde_json::to_vec(&json!({ "user_code": user_code, "decision": "approve" })).unwrap(),
        ))
        .unwrap();
    blocked_v1.extensions_mut().insert(ConnectInfo(proxy_peer));
    let blocked_v1_resp = app.clone().oneshot(blocked_v1).await.unwrap();
    assert_eq!(blocked_v1_resp.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn discovery_and_openapi_advertise_device_introspection_and_algorithms() {
    let runtime = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    let h = make_harness(runtime).await;
    let app = build_router(h.state.clone());

    let disc_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/.well-known/openid-configuration")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(disc_resp.status(), StatusCode::OK);
    let doc = read_json(disc_resp).await;

    assert_eq!(
        doc["device_authorization_endpoint"],
        format!("{TEST_ISSUER}/oauth/device_authorization")
    );
    assert_eq!(
        doc["introspection_endpoint"],
        format!("{TEST_ISSUER}/oauth/introspect")
    );
    assert_eq!(
        doc["id_token_signing_alg_values_supported"],
        json!(["EdDSA", "ES256", "RS256"])
    );
    assert_eq!(
        doc["grant_types_supported"],
        json!([
            GRANT_AUTHORIZATION_CODE,
            GRANT_REFRESH_TOKEN,
            GRANT_CLIENT_CREDENTIALS,
            GRANT_DEVICE_CODE
        ])
    );

    let openapi_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/openapi.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(openapi_resp.status(), StatusCode::OK);
    let spec = read_json(openapi_resp).await;
    assert!(spec["paths"]["/api/v1/oidc/device"]["get"].is_object());
    assert!(spec["paths"]["/api/v1/oidc/device"]["post"].is_object());
    assert!(spec["components"]["schemas"]["DeviceVerificationInfoResponse"].is_object());
    assert!(spec["components"]["schemas"]["DeviceDecisionRequest"].is_object());
    assert!(spec["components"]["schemas"]["DeviceDecisionResponse"].is_object());
}

#[tokio::test]
async fn custom_device_verification_url_works_with_serve_ui_false() {
    let mut app_cfg = AppConfig::load_for_dev(None).unwrap();
    app_cfg.server.serve_ui = false;
    app_cfg.oidc.issuer = TEST_ISSUER.to_owned();
    app_cfg.oidc.device_code_ttl_secs = 300;
    app_cfg.oidc.device_poll_interval_secs = 10;
    app_cfg.oidc.device_verification_url = Some("https://portal.example.com/activate".to_owned());

    let runtime = app_cfg.runtime_config().unwrap();
    assert!(!runtime.serve_ui);
    assert_eq!(
        runtime.oidc.device_verification_url,
        "https://portal.example.com/activate"
    );
    assert_eq!(runtime.oidc.device_code_ttl, Duration::seconds(300));
    assert_eq!(runtime.oidc.device_poll_interval, Duration::seconds(10));

    let h = make_harness(runtime).await;
    let app = build_router(h.state.clone());

    let resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/device_authorization",
            &[("client_id", DEVICE_CLIENT_ID), ("scope", "openid")],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    let user_code = body["user_code"].as_str().unwrap();
    assert_eq!(
        body["verification_uri"],
        "https://portal.example.com/activate"
    );
    assert_eq!(
        body["verification_uri_complete"],
        format!("https://portal.example.com/activate?user_code={user_code}")
    );
    assert_eq!(body["expires_in"], 300);
    assert_eq!(body["interval"], 10);
}
