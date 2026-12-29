use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use axum::Router;
use axum::body::Body;
use axum::extract::State as AxumState;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
use axum::http::{Method, Request, StatusCode};
use axum::routing::post;
use http_body_util::BodyExt;
use idwick_core::TelegramBotId;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{Session, TelegramBot, User, UserIdentity, UserRole};
use idwick_core::events::RecordingEventBus;
use idwick_core::ids::{IdentityId, SessionId, UserId};
use idwick_core::ports::{KeyCipher, Storage};
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::{
    AesGcmCipher, KeyManager, KeyRotationPolicy, SigningAlgorithm, generate_master_key,
    hmac_sha256, sha256_bytes, sha256_hex,
};
use idwick_oidc::OidcService;
use idwick_providers::{ProviderRegistry, TelegramBotApiClient};
use idwick_server::build_router;
use idwick_server::config::RuntimeConfig;
use idwick_server::http::rate_limit::HybridRateLimiter;
use idwick_server::state::AppState;
use idwick_storage::{MemoryCache, MemoryStorage};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tokio::net::TcpListener;
use tower::ServiceExt;

use crate::common::{LogBuffer, TEST_ISSUER};

const TEST_INTERNAL_KEY: &str = "super-secret-internal-key-1234567890";
const BOT_A_ID: &str = "111111";
const BOT_A_TOKEN: &str = "111111:AAH_super_secret_bot_a_token_never_log";
const BOT_B_ID: &str = "222222";
const BOT_B_TOKEN: &str = "222222:BBH_super_secret_bot_b_token_never_log";

struct TestHarness {
    app: Router,
    storage: Arc<MemoryStorage>,
    clock: Arc<FakeClock>,
    cipher: Arc<AesGcmCipher>,
}

async fn setup_telegram_app(api_base_url: Option<String>, otp_max_requests: u64) -> TestHarness {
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
    runtime_cfg.internal_api_key = Some(SecretString::from(TEST_INTERNAL_KEY));
    runtime_cfg.telegram.enabled = true;
    runtime_cfg.telegram.auth_date_max_age_secs = 300;
    runtime_cfg.telegram.default_widget_bot_id = Some(TelegramBotId::new(BOT_A_ID).unwrap());
    runtime_cfg.telegram.otp_enabled = true;
    runtime_cfg.telegram.otp_ttl_secs = 300;
    runtime_cfg.telegram.otp_max_requests = otp_max_requests;
    runtime_cfg.telegram.otp_window_secs = 300;
    if let Some(base) = api_base_url {
        runtime_cfg.telegram.api_base_url = base.clone();
        runtime_cfg.telegram.bot_api_client = Some(TelegramBotApiClient::new(base).unwrap());
    }

    // Seed two encrypted bots (Bot A enabled, Bot B enabled).
    let now = clock.now();
    let (v_a, ct_a) = cipher.encrypt(BOT_A_TOKEN.as_bytes()).unwrap();
    let (v_b, ct_b) = cipher.encrypt(BOT_B_TOKEN.as_bytes()).unwrap();
    storage
        .sync_telegram_bots(&[
            TelegramBot {
                bot_id: TelegramBotId::new(BOT_A_ID).unwrap(),
                bot_username: "alpha_test_bot".into(),
                kek_version: v_a,
                bot_token_encrypted: ct_a,
                enabled: true,
                created_at: now,
                updated_at: now,
            },
            TelegramBot {
                bot_id: TelegramBotId::new(BOT_B_ID).unwrap(),
                bot_username: "beta_test_bot".into(),
                kek_version: v_b,
                bot_token_encrypted: ct_b,
                enabled: true,
                created_at: now,
                updated_at: now,
            },
        ])
        .await
        .unwrap();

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

    TestHarness {
        app: build_router(state),
        storage,
        clock,
        cipher,
    }
}

fn sign_mini_app(pairs: &[(&str, &str)], bot_token: &str) -> String {
    let mut sorted: BTreeMap<&str, &str> = BTreeMap::new();
    for &(k, v) in pairs {
        sorted.insert(k, v);
    }
    let dcs = sorted
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("\n");
    let secret_key = hmac_sha256(b"WebAppData", bot_token.as_bytes());
    let hash = base16ct::lower::encode_string(&hmac_sha256(&secret_key, dcs.as_bytes()));

    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for &(k, v) in pairs {
        ser.append_pair(k, v);
    }
    ser.append_pair("hash", &hash);
    ser.finish()
}

fn sign_widget_json(
    bot_id: Option<&str>,
    id: i64,
    first_name: &str,
    username: Option<&str>,
    auth_date: i64,
    bot_token: &str,
    return_to: Option<&str>,
) -> Value {
    let mut sorted: BTreeMap<&str, String> = BTreeMap::new();
    sorted.insert("auth_date", auth_date.to_string());
    sorted.insert("first_name", first_name.to_owned());
    sorted.insert("id", id.to_string());
    if let Some(u) = username {
        sorted.insert("username", u.to_owned());
    }
    let dcs = sorted
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("\n");
    let secret_key = sha256_bytes(bot_token.as_bytes());
    let hash = base16ct::lower::encode_string(&hmac_sha256(&secret_key, dcs.as_bytes()));

    json!({
        "bot_id": bot_id,
        "id": id,
        "first_name": first_name,
        "username": username,
        "auth_date": auth_date,
        "hash": hash,
        "return_to": return_to,
    })
}

async fn read_json(resp: axum::response::Response) -> (StatusCode, Value) {
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

async fn seed_user_and_session(
    storage: &MemoryStorage,
    now: OffsetDateTime,
    role: UserRole,
    email: Option<&str>,
) -> (User, String) {
    let user = User {
        id: UserId::new_at(now),
        username: None,
        display_name: Some("Seeded User".into()),
        avatar_url: None,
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
        locale: None,
        zoneinfo: None,
        preferences: json!({}),
        created_at: now,
        updated_at: now,
    };
    let raw_token = format!("session-token-{}", user.id);
    let session = Session {
        id: SessionId::new_at(now),
        user_id: user.id,
        session_hash: SecretString::from(sha256_hex(&raw_token)),
        user_agent: None,
        ip_address: None,
        amr: Vec::new(),
        auth_time: now,
        acr: idwick_core::domain::ACR_AAL1.to_owned(),
        step_up_at: None,
        impersonated_by: None,
        impersonation_reason: None,
        last_seen_at: now,
        expires_at: now + Duration::hours(2),
        revoked_at: None,
        created_at: now,
    };
    let mut tx = storage.begin().await.unwrap();
    tx.create_user(&user).await.unwrap();
    tx.create_session(&session).await.unwrap();
    tx.commit().await.unwrap();
    (user, raw_token)
}

#[tokio::test]
async fn mini_app_exchange_enforces_hmac_freshness_cross_bot_and_identity_isolation() {
    let h = setup_telegram_app(None, 5).await;
    let now = h.clock.now();

    // Seed an existing Google user to verify zero silent account merging.
    let (google_user, _) =
        seed_user_and_session(&h.storage, now, UserRole::User, Some("alice@example.com")).await;
    {
        let mut tx = h.storage.begin().await.unwrap();
        tx.create_identity(&UserIdentity {
            id: IdentityId::new_at(now),
            user_id: google_user.id,
            provider: "google".into(),
            provider_user_id: "google-sub-1".into(),
            metadata: json!({}),
            linked_at: now,
        })
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let auth_date = now.unix_timestamp().to_string();
    let init_data = sign_mini_app(
        &[
            ("auth_date", &auth_date),
            ("signature", "ed25519-third-party-sig"),
            (
                "user",
                r#"{"id":555001,"first_name":"Alice","username":"alice_tg"}"#,
            ),
        ],
        BOT_A_TOKEN,
    );

    // 1. Missing internal API key -> 401.
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/internal/auth/telegram-miniapp")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "bot_id": BOT_A_ID, "init_data": init_data }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Valid Mini App exchange -> 200, JIT provisions distinct Telegram user.
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/internal/auth/telegram-miniapp")
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, format!("Bearer {TEST_INTERNAL_KEY}"))
                .body(Body::from(
                    json!({ "bot_id": BOT_A_ID, "init_data": init_data }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let (status, body) = read_json(resp).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["created"], true);
    assert_ne!(body["user"]["id"], google_user.id.to_string());
    assert!(body["session_token"].as_str().unwrap().len() >= 32);

    // Second exchange resolves the same user with created=false.
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/internal/auth/telegram-miniapp")
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, format!("Bearer {TEST_INTERNAL_KEY}"))
                .body(Body::from(
                    json!({ "bot_id": BOT_A_ID, "init_data": init_data }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let (status, body2) = read_json(resp).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body2["created"], false);
    assert_eq!(body2["user"]["id"], body["user"]["id"]);

    // 3. Cross-bot confusion: payload signed by Bot A sent with bot_id=BOT_B_ID -> 401.
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/internal/auth/telegram-miniapp")
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, format!("Bearer {TEST_INTERNAL_KEY}"))
                .body(Body::from(
                    json!({ "bot_id": BOT_B_ID, "init_data": init_data }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 4. Forged initData -> 401.
    let forged = format!("{}ff", &init_data[..init_data.len() - 2]);
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/internal/auth/telegram-miniapp")
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, format!("Bearer {TEST_INTERNAL_KEY}"))
                .body(Body::from(
                    json!({ "bot_id": BOT_A_ID, "init_data": forged }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 5. Expired auth_date via FakeClock -> 401.
    h.clock.advance(Duration::seconds(301));
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/internal/auth/telegram-miniapp")
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, format!("Bearer {TEST_INTERNAL_KEY}"))
                .body(Body::from(
                    json!({ "bot_id": BOT_A_ID, "init_data": init_data }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn login_widget_issues_sso_cookies_preserves_oidc_return_to_and_rejects_forged_or_expired() {
    let h = setup_telegram_app(None, 5).await;
    let now = h.clock.now();

    let payload = sign_widget_json(
        Some(BOT_A_ID),
        888_123,
        "WidgetUser",
        Some("widget_user"),
        now.unix_timestamp(),
        BOT_A_TOKEN,
        Some("/oauth/authorize?client_id=app1&response_type=code"),
    );

    // Valid Login Widget request sets HttpOnly; Secure; SameSite=Lax session cookie and preserves return_to.
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/telegram/widget")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let cookies: Vec<String> = resp
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect();
    let (status, body) = read_json(resp).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["redirect_to"],
        "/oauth/authorize?client_id=app1&response_type=code"
    );
    assert!(cookies.iter().any(|c| c.starts_with("idwick_session=")
        && c.contains("HttpOnly")
        && c.contains("Secure")
        && c.contains("SameSite=Lax")));

    // Replaying the exact same valid Login Widget payload must fail (401 single-use).
    let replay_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/telegram/widget")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::UNAUTHORIZED);

    // Cross-bot mismatch -> 401.
    let mut wrong_bot = payload.clone();
    wrong_bot["bot_id"] = json!(BOT_B_ID);
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/telegram/widget")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(wrong_bot.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Open redirect in return_to -> 400.
    let mut evil_redirect = payload.clone();
    evil_redirect["return_to"] = json!("https://evil.example/phish");
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/telegram/widget")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(evil_redirect.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Expired auth_date via FakeClock -> 401.
    h.clock.advance(Duration::seconds(301));
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/telegram/widget")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[derive(Clone, Default)]
struct MockBotApiState {
    sent_messages: Arc<Mutex<Vec<(i64, String)>>>,
}

async fn mock_send_message(
    AxumState(state): AxumState<MockBotApiState>,
    axum::Json(body): axum::Json<Value>,
) -> axum::Json<Value> {
    let chat_id = body["chat_id"].as_i64().unwrap();
    let text = body["text"].as_str().unwrap().to_owned();
    state.sent_messages.lock().unwrap().push((chat_id, text));
    axum::Json(json!({ "ok": true, "result": { "message_id": 1 } }))
}

fn extract_6_digit_code(message: &str) -> String {
    message
        .split_whitespace()
        .find(|tok| tok.len() == 6 && tok.bytes().all(|b| b.is_ascii_digit()))
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn telegram_otp_enforces_single_use_getdel_replay_and_rate_limits() {
    let mock_state = MockBotApiState::default();
    let mock_router = Router::new()
        .route(
            &format!("/bot{BOT_A_TOKEN}/sendMessage"),
            post(mock_send_message),
        )
        .with_state(mock_state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_router).await;
    });

    let h = setup_telegram_app(Some(format!("http://{addr}")), 2).await;

    // 1. Start OTP -> sends message via Bot API.
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/telegram/otp/start")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "telegram_user_id": 999_001 }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let (status, start_body) = read_json(resp).await;
    assert_eq!(status, StatusCode::OK);
    let challenge_id = start_body["challenge_id"].as_str().unwrap().to_owned();

    let code = {
        let msgs = mock_state.sent_messages.lock().unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].0, 999_001);
        extract_6_digit_code(&msgs[0].1)
    };

    // 2. Verify OTP succeeds and sets SSO cookie.
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/telegram/otp/verify")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "challenge_id": challenge_id,
                        "code": code,
                        "return_to": "/profile"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let (status, verify_body) = read_json(resp).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(verify_body["created"], true);
    assert_eq!(verify_body["redirect_to"], "/profile");

    // 3. Replaying the exact same OTP must fail (GETDEL single-use).
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/telegram/otp/verify")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "challenge_id": challenge_id, "code": code }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 4. Second OTP start works (limit=2), third hits 429 Too Many Requests.
    let resp2 = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/telegram/otp/start")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "telegram_user_id": 999_001 }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);

    let resp3 = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/telegram/otp/start")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "telegram_user_id": 999_001 }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp3.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn admin_telegram_bots_crud_enforces_rbac_csrf_audit_and_zero_secret_leakage() {
    let h = setup_telegram_app(None, 5).await;
    let now = h.clock.now();

    let (_regular, user_token) = seed_user_and_session(&h.storage, now, UserRole::User, None).await;
    let (admin, admin_token) = seed_user_and_session(&h.storage, now, UserRole::Admin, None).await;
    let csrf = "test-csrf-token-value";
    let admin_cookie = format!("idwick_session={admin_token}; idwick_csrf={csrf}");

    // Non-admin -> 403.
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/telegram-bots")
                .header(COOKIE, format!("idwick_session={user_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Admin POST with valid Origin but missing CSRF header -> 403.
    let new_bot_secret = "333333:CCH_brand_new_secret_token_do_not_leak";
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/telegram-bots")
                .header(CONTENT_TYPE, "application/json")
                .header(ORIGIN, TEST_ISSUER)
                .header(COOKIE, &admin_cookie)
                .body(Body::from(
                    json!({
                        "bot_id": "333333",
                        "bot_username": "@gamma_bot",
                        "bot_token": new_bot_secret,
                        "enabled": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Path-traversal bot_id ("..") and URL-injection bot_token must be rejected (400).
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/telegram-bots")
                .header(CONTENT_TYPE, "application/json")
                .header(ORIGIN, TEST_ISSUER)
                .header(COOKIE, &admin_cookie)
                .header("X-CSRF-Token", csrf)
                .body(Body::from(
                    json!({
                        "bot_id": "..",
                        "bot_username": "gamma_bot",
                        "bot_token": new_bot_secret
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/telegram-bots")
                .header(CONTENT_TYPE, "application/json")
                .header(ORIGIN, TEST_ISSUER)
                .header(COOKIE, &admin_cookie)
                .header("X-CSRF-Token", csrf)
                .body(Body::from(
                    json!({
                        "bot_id": "333333",
                        "bot_username": "gamma_bot",
                        "bot_token": "333333:evil/path?inject=1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Capture logs while performing create, patch, and delete.
    let log_buf = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(log_buf.clone())
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    // Admin POST with Origin + CSRF -> 201, response never contains bot_token.
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/telegram-bots")
                .header(CONTENT_TYPE, "application/json")
                .header(ORIGIN, TEST_ISSUER)
                .header(COOKIE, &admin_cookie)
                .header("X-CSRF-Token", csrf)
                .body(Body::from(
                    json!({
                        "bot_id": "333333",
                        "bot_username": "@gamma_bot",
                        "bot_token": new_bot_secret,
                        "enabled": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let (status, created_body) = read_json(resp).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created_body["bot_id"], "333333");
    assert_eq!(created_body["bot_username"], "gamma_bot");
    assert!(!created_body.to_string().contains(new_bot_secret));

    // Verify encrypted at rest and round-trips through AesGcmCipher.
    {
        let mut tx = h.storage.begin().await.unwrap();
        let stored = tx
            .find_telegram_bot(&TelegramBotId::new("333333").unwrap())
            .await
            .unwrap()
            .unwrap();
        let decrypted = h
            .cipher
            .decrypt(stored.kek_version, &stored.bot_token_encrypted)
            .unwrap();
        assert_eq!(decrypted.expose_secret(), new_bot_secret.as_bytes());
        tx.commit().await.unwrap();
    }

    // Admin PATCH disables bot -> 200.
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/admin/telegram-bots/333333")
                .header(CONTENT_TYPE, "application/json")
                .header(ORIGIN, TEST_ISSUER)
                .header(COOKIE, &admin_cookie)
                .header("X-CSRF-Token", csrf)
                .body(Body::from(json!({ "enabled": false }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let (status, updated_body) = read_json(resp).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated_body["enabled"], false);

    // Admin DELETE -> 200.
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/api/v1/admin/telegram-bots/333333")
                .header(ORIGIN, TEST_ISSUER)
                .header(COOKIE, &admin_cookie)
                .header("X-CSRF-Token", csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Verify transactional audit_logs recorded all three admin mutations.
    {
        let mut tx = h.storage.begin().await.unwrap();
        let logs = tx.list_audit_logs_for_user(admin.id, 10).await.unwrap();
        let types: Vec<&str> = logs.iter().map(|l| l.event_type.as_str()).collect();
        assert!(types.contains(&"admin.telegram_bot.created"));
        assert!(types.contains(&"admin.telegram_bot.updated"));
        assert!(types.contains(&"admin.telegram_bot.deleted"));
        tx.commit().await.unwrap();
    }

    // Public /api/v1/ui/config advertises Telegram capabilities with zero secrets.
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/ui/config")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (status, ui_cfg) = read_json(resp).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ui_cfg["telegram"]["enabled"], true);
    assert_eq!(ui_cfg["telegram"]["widget_bot_id"], BOT_A_ID);
    assert_eq!(ui_cfg["telegram"]["widget_bot_username"], "alpha_test_bot");
    assert_eq!(ui_cfg["telegram"]["otp_enabled"], true);
    assert!(!ui_cfg.to_string().contains(BOT_A_TOKEN));

    // Assert zero secret leakage in captured tracing logs.
    let logs_text = String::from_utf8_lossy(&log_buf.0.lock().unwrap()).into_owned();
    assert!(!logs_text.contains(new_bot_secret));
    assert!(!logs_text.contains(BOT_A_TOKEN));
    assert!(!logs_text.contains(BOT_B_TOKEN));
}
