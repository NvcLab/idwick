//! Security and integration regression tests for Issue #152:
//! - New-device / new-IP detection, baseline suppression on account creation,
//!   version-stable browser fingerprinting, per-user cooldown, encrypted revoke tokens at rest,
//!   and multi-channel outbox delivery (Email + Telegram).
//! - Prefetch-safe one-click session revoke (`POST /api/v1/auth/sessions/revoke-by-token`)
//!   with atomic `GETDEL` replay protection, `revoke_all_other_sessions`, instant SSE kickout,
//!   and Back-Channel Logout outbox enqueueing.
//! - Personal sanitized security activity feed (`GET /api/v1/profile/activity`) enforcing strict
//!   user isolation, category filtering, and allowlisted metadata projection.
//! - User alert preferences (`GET`/`PATCH /api/v1/profile/alerts`) with CSRF & impersonation guards.
//! - Admin governance settings Alerts override & reset (`GET`/`PUT`/`DELETE /api/v1/admin/settings/governance`).

use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use axum::Router;
use axum::body::Body;
use axum::extract::State as AxumState;
use axum::http::header::{CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE, USER_AGENT};
use axum::http::{Method, Request, StatusCode};
use axum::routing::post;
use idwick_core::TelegramBotId;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{
    AuditLogEntry, GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN, OAuthClient,
    OUTBOX_TOPIC_BACKCHANNEL_LOGOUT, OUTBOX_TOPIC_SECURITY_ALERT_NEW_LOGIN, OidcClientSession,
    RefreshToken, Session, SigningAlgorithm, TelegramBot, User, UserAccountStatus, UserIdentity,
    UserRole,
};
use idwick_core::events::{RecordingEventBus, SessionInvalidationEvent, SessionInvalidationReason};
use idwick_core::ids::{
    AuditLogId, ClientId, ClientSessionId, IdentityId, RefreshTokenId, SessionId, TokenFamilyId,
    UserId,
};
use idwick_core::ports::{AuthPolicy, ClaimsEnricher, KeyCipher, OutboxListFilter, Storage};
use idwick_core::secrets::SecretString;
use idwick_crypto::{
    AesGcmCipher, KeyManager, KeyRotationPolicy, generate_master_key, hash_client_secret,
    sha256_hex,
};
use idwick_oidc::{AccountStatusAuthPolicy, OidcService, RbacClaimsEnricher};
use idwick_providers::{MemoryEmailSender, ProviderRegistry, TelegramBotApiClient};
use idwick_server::build_router;
use idwick_server::config::{EmailProviderKind, RuntimeConfig};
use idwick_server::http::rate_limit::HybridRateLimiter;
use idwick_server::observability::Metrics;
use idwick_server::outbox::OutboxDispatcher;
use idwick_server::session_events::SessionEventHub;
use idwick_server::state::AppState;
use idwick_storage::{MemoryCache, MemoryStorage};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tower::ServiceExt;

use crate::common::{TEST_ISSUER, fast_argon2, read_json};

const CSRF_TOKEN: &str = "alerts-csrf-token-1234567890abcdef";
const BOT_ID: &str = "555555";
const BOT_TOKEN: &str = "555555:AAH_alerts_test_bot_token_secret";
const UA_CHROME_132_MAC: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.36";
const UA_CHROME_133_MAC: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.1.0 Safari/537.36";
const UA_FIREFOX_LINUX: &str =
    "Mozilla/5.0 (X11; Linux x86_64; rv:134.0) Gecko/20100101 Firefox/134.0";

struct AlertsHarness {
    app: Router,
    storage: Arc<MemoryStorage>,
    clock: Arc<FakeClock>,
    email_sender: Arc<MemoryEmailSender>,
    telegram_messages: Arc<Mutex<Vec<Value>>>,
    dispatcher: OutboxDispatcher,
    session_events: Arc<SessionEventHub>,
}

async fn start_mock_telegram_server() -> (String, Arc<Mutex<Vec<Value>>>) {
    let captured = Arc::new(Mutex::new(Vec::<Value>::new()));
    let app = Router::new()
        .route(
            "/bot{token}/sendMessage",
            post(
                |AxumState(store): AxumState<Arc<Mutex<Vec<Value>>>>,
                 axum::Json(body): axum::Json<Value>| async move {
                    store.lock().unwrap().push(body);
                    axum::Json(json!({ "ok": true, "result": { "message_id": 42 } }))
                },
            ),
        )
        .with_state(captured.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), captured)
}

async fn setup_harness() -> AlertsHarness {
    let (tg_base_url, telegram_messages) = start_mock_telegram_server().await;

    let clock = Arc::new(FakeClock::new(
        OffsetDateTime::from_unix_timestamp(1_765_000_000).unwrap(),
    ));
    let storage = Arc::new(MemoryStorage::new());
    let cache = Arc::new(MemoryCache::with_clock(clock.clone()));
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

    let email_sender = Arc::new(MemoryEmailSender::new());

    let mut runtime_cfg = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    runtime_cfg.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
    runtime_cfg.password.enabled = true;
    runtime_cfg.password.require_email_verification = false;
    runtime_cfg.password.argon2_params = fast_argon2();
    runtime_cfg.email.provider = EmailProviderKind::DevLog;
    runtime_cfg.email.sender = email_sender.clone();
    runtime_cfg.telegram.enabled = true;
    runtime_cfg.telegram.default_widget_bot_id = Some(TelegramBotId::new(BOT_ID).unwrap());
    runtime_cfg.telegram.api_base_url = tg_base_url.clone();
    runtime_cfg.telegram.bot_api_client = Some(TelegramBotApiClient::new(tg_base_url).unwrap());
    runtime_cfg.security_alerts.enabled = true;
    runtime_cfg.security_alerts.revoke_link_ttl_secs = 86_400;
    runtime_cfg.security_alerts.cooldown_secs = 300;
    runtime_cfg.rate_limit.auth_max_requests = 500;
    runtime_cfg.rate_limit.auth_window_secs = 60;

    let now = clock.now();
    let (kek_ver, ct) = cipher.encrypt(BOT_TOKEN.as_bytes()).unwrap();
    storage
        .sync_telegram_bots(&[TelegramBot {
            bot_id: TelegramBotId::new(BOT_ID).unwrap(),
            bot_username: "alerts_test_bot".to_owned(),
            kek_version: kek_ver,
            bot_token_encrypted: ct,
            enabled: true,
            created_at: now,
            updated_at: now,
        }])
        .await
        .unwrap();

    let runtime_config = Arc::new(ArcSwap::from_pointee(runtime_cfg.clone()));
    let rate_limiter = Arc::new(HybridRateLimiter::new(&runtime_cfg.rate_limit));
    let claims_enricher: Arc<dyn ClaimsEnricher> =
        Arc::new(RbacClaimsEnricher::new(storage.clone()));
    let auth_policy: Arc<dyn AuthPolicy> =
        Arc::new(AccountStatusAuthPolicy::new(storage.clone(), clock.clone()));
    let oidc = Arc::new(OidcService::with_hooks(
        storage.clone(),
        cache.clone(),
        key_manager.clone(),
        clock.clone(),
        events.clone(),
        claims_enricher,
        auth_policy,
    ));
    let metrics = Arc::new(Metrics::new());
    let session_events = Arc::new(SessionEventHub::in_memory());
    let outbox_wake = Arc::new(Notify::new());

    let dispatcher = OutboxDispatcher::new(
        storage.clone(),
        clock.clone(),
        key_manager.clone(),
        runtime_config.clone(),
        metrics.clone(),
    );

    let state = AppState {
        storage: storage.clone(),
        cache,
        clock: clock.clone(),
        events,
        key_manager,
        oidc,
        providers: Arc::new(ProviderRegistry::new()),
        geoip: std::sync::Arc::new(idwick_core::NoopGeoIpLookup),
        runtime_config,
        rate_limiter,
        metrics,
        session_events: session_events.clone(),
        outbox_wake,
    };

    let app = build_router(state);
    AlertsHarness {
        app,
        storage,
        clock,
        email_sender,
        telegram_messages,
        dispatcher,
        session_events,
    }
}

fn extract_session_cookie(headers: &axum::http::HeaderMap) -> String {
    headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|val| val.to_str().ok())
        .find_map(|s| s.strip_prefix("idwick_session="))
        .and_then(|rest| rest.split(';').next())
        .map(str::to_owned)
        .expect("idwick_session Set-Cookie not found")
}

fn extract_revoke_token_from_text(text: &str) -> String {
    let marker = "/security/revoke-session?token=";
    let idx = text
        .find(marker)
        .expect("revoke URL must appear in alert message");
    let rest = &text[idx + marker.len()..];
    rest.split(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == '<')
        .next()
        .unwrap()
        .to_owned()
}

async fn post_json_with_client(
    app: &Router,
    uri: &str,
    body: Value,
    client_ip: &str,
    user_agent: &str,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut req = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(CONTENT_TYPE, "application/json")
        .header("X-Forwarded-For", client_ip)
        .header(USER_AGENT, user_agent)
        .body(Body::from(body.to_string()))
        .unwrap();
    req.extensions_mut().insert(axum::extract::ConnectInfo(
        "127.0.0.1:44444".parse::<std::net::SocketAddr>().unwrap(),
    ));
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let json = read_json(resp).await;
    (status, headers, json)
}

async fn seed_session_cookie(
    storage: &MemoryStorage,
    user_id: UserId,
    now: OffsetDateTime,
    raw_token: &str,
    impersonated_by: Option<UserId>,
) -> SessionId {
    let session_id = SessionId::new_at(now);
    let mut tx = storage.begin().await.unwrap();
    tx.create_session(&Session {
        id: session_id,
        user_id,
        session_hash: SecretString::from(sha256_hex(raw_token)),
        user_agent: Some(UA_CHROME_132_MAC.to_owned()),
        ip_address: Some("198.51.100.10".to_owned()),
        amr: vec!["pwd".to_owned()],
        auth_time: now,
        acr: idwick_core::domain::ACR_AAL1.to_owned(),
        step_up_at: None,
        impersonated_by,
        impersonation_reason: impersonated_by.map(|_| "support test".to_owned()),
        last_seen_at: now,
        expires_at: now + Duration::hours(24),
        revoked_at: None,
        created_at: now,
    })
    .await
    .unwrap();
    tx.commit().await.unwrap();
    session_id
}

#[tokio::test]
async fn new_device_detection_multi_channel_delivery_encryption_cooldown_and_toggles() {
    let h = setup_harness().await;

    // 1. Register new account from Chrome 132 on macOS, 198.51.100.10 -> baseline established, NO alert!
    let (status, headers, reg_body) = post_json_with_client(
        &h.app,
        "/api/v1/auth/password/register",
        json!({
            "email": "alice@example.com",
            "password": "SuperStrongPassword!2026",
            "display_name": "Alice"
        }),
        "198.51.100.10",
        UA_CHROME_132_MAC,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "register failed: {reg_body}");
    let session_cookie = extract_session_cookie(&headers);
    let user_id = UserId::from_uuid(reg_body["user"]["id"].as_str().unwrap().parse().unwrap());

    // Mark email verified and link Telegram identity so both channels are eligible.
    {
        let now = h.clock.now();
        let mut tx = h.storage.begin().await.unwrap();
        let mut user = tx.find_user_by_id(user_id).await.unwrap().unwrap();
        user.email_verified_at = Some(now);
        tx.update_user(&user).await.unwrap();
        tx.create_identity(&UserIdentity {
            id: IdentityId::new_at(now),
            user_id,
            provider: "telegram".to_owned(),
            provider_user_id: "999888777".to_owned(),
            metadata: json!({ "display_name": "Alice TG" }),
            linked_at: now,
        })
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // Registration itself emitted zero login alerts (only an optional verification email).
    let report = h.dispatcher.process_batch().await.unwrap();
    assert_eq!(report.claimed, 0);
    assert!(
        h.email_sender
            .sent_messages()
            .iter()
            .all(|m| !m.text_body.contains("/security/revoke-session"))
    );
    h.email_sender.clear();
    assert!(h.telegram_messages.lock().unwrap().is_empty());

    // 2. Repeat login from same (Chrome 133 major-version bump on macOS, same 198.51.100.0/24) -> NO alert!
    let (status, _, _) = post_json_with_client(
        &h.app,
        "/api/v1/auth/password/login",
        json!({
            "email": "alice@example.com",
            "password": "SuperStrongPassword!2026"
        }),
        "198.51.100.200",
        UA_CHROME_133_MAC,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let report = h.dispatcher.process_batch().await.unwrap();
    assert_eq!(report.claimed, 0);
    assert!(h.email_sender.sent_messages().is_empty());
    assert!(h.telegram_messages.lock().unwrap().is_empty());

    // 3. Login from NEW browser (Firefox on Linux) and NEW /24 subnet (203.0.113.50) -> alerts enqueued!
    let (status, _, _) = post_json_with_client(
        &h.app,
        "/api/v1/auth/password/login",
        json!({
            "email": "alice@example.com",
            "password": "SuperStrongPassword!2026"
        }),
        "203.0.113.50",
        UA_FIREFOX_LINUX,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Inspect pending outbox events before dispatch to assert encrypted revoke token at rest.
    let outbox_before = {
        let mut tx = h.storage.begin().await.unwrap();
        let page = tx
            .list_outbox_events(&OutboxListFilter {
                topic: Some(OUTBOX_TOPIC_SECURITY_ALERT_NEW_LOGIN.to_owned()),
                status: None,
                limit: 20,
                offset: 0,
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
        page.items
    };
    assert_eq!(
        outbox_before.len(),
        2,
        "expected email + telegram outbox events"
    );

    // Dispatch outbox -> BOTH Email and Telegram receive the alert!
    let report = h.dispatcher.process_batch().await.unwrap();
    assert_eq!(report.delivered, 2);

    let emails = h.email_sender.sent_messages();
    h.email_sender.clear();
    assert_eq!(emails.len(), 1);
    assert_eq!(emails[0].to, "alice@example.com");
    assert!(emails[0].text_body.contains("Firefox 134 on Linux"));
    assert!(emails[0].text_body.contains("203.0.113.50"));
    let email_token = extract_revoke_token_from_text(&emails[0].text_body);

    let tg_msgs: Vec<Value> = h.telegram_messages.lock().unwrap().drain(..).collect();
    assert_eq!(tg_msgs.len(), 1);
    assert_eq!(tg_msgs[0]["chat_id"], 999888777);
    let tg_text = tg_msgs[0]["text"].as_str().unwrap();
    assert!(tg_text.contains("Firefox 134 on Linux"));
    assert!(tg_text.contains("203.0.113.50"));
    let tg_token = extract_revoke_token_from_text(tg_text);
    assert_eq!(email_token, tg_token);
    // Inline keyboard button present for https:// issuer!
    assert!(
        tg_msgs[0]["reply_markup"]["inline_keyboard"][0][0]["url"]
            .as_str()
            .unwrap()
            .contains(&tg_token)
    );

    // Security invariant: raw revoke token NEVER stored in plaintext in outbox_events!
    for ev in &outbox_before {
        let serialized = ev.payload.to_string();
        assert!(
            !serialized.contains(&email_token),
            "plaintext revoke token must NEVER appear in outbox_events payload"
        );
        assert!(ev.payload["revoke_token_encrypted"].as_str().is_some());
    }

    // 4. Cooldown check: another unseen IP (192.0.2.10) within 300s is throttled!
    let (status, _, _) = post_json_with_client(
        &h.app,
        "/api/v1/auth/password/login",
        json!({
            "email": "alice@example.com",
            "password": "SuperStrongPassword!2026"
        }),
        "192.0.2.10",
        UA_FIREFOX_LINUX,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let report = h.dispatcher.process_batch().await.unwrap();
    assert_eq!(report.claimed, 0);

    // 5. Advance past cooldown, disable Telegram alerts via PATCH /api/v1/profile/alerts -> Email only!
    h.clock.advance(Duration::seconds(305));
    let patch_req = Request::builder()
        .method(Method::PATCH)
        .uri("/api/v1/profile/alerts")
        .header(CONTENT_TYPE, "application/json")
        .header(ORIGIN, TEST_ISSUER)
        .header("X-CSRF-Token", CSRF_TOKEN)
        .header(
            COOKIE,
            format!("idwick_session={session_cookie}; idwick_csrf={CSRF_TOKEN}"),
        )
        .body(Body::from(
            json!({ "new_login_telegram": false }).to_string(),
        ))
        .unwrap();
    let patch_resp = h.app.clone().oneshot(patch_req).await.unwrap();
    assert_eq!(patch_resp.status(), StatusCode::OK);
    let prefs_body = read_json(patch_resp).await;
    assert_eq!(prefs_body["new_login_email"], true);
    assert_eq!(prefs_body["new_login_telegram"], false);
    assert_eq!(prefs_body["has_verified_email"], true);
    assert_eq!(prefs_body["has_telegram_identity"], true);

    let (status, _, _) = post_json_with_client(
        &h.app,
        "/api/v1/auth/password/login",
        json!({
            "email": "alice@example.com",
            "password": "SuperStrongPassword!2026"
        }),
        "198.18.0.5",
        UA_FIREFOX_LINUX,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let report = h.dispatcher.process_batch().await.unwrap();
    assert_eq!(report.delivered, 1);
    assert_eq!(h.email_sender.sent_messages().len(), 1);
    h.email_sender.clear();
    assert!(h.telegram_messages.lock().unwrap().is_empty());
}

#[tokio::test]
async fn one_click_revoke_is_prefetch_safe_triggers_sse_and_bcl_and_blocks_replay() {
    let h = setup_harness().await;

    // Seed OIDC client with backchannel_logout_uri.
    let client_id = ClientId::new("alerts-bcl-client").unwrap();
    let now = h.clock.now();
    {
        let mut tx = h.storage.begin().await.unwrap();
        tx.create_oauth_client(&OAuthClient {
            client_id: client_id.clone(),
            name: "BCL Client".to_owned(),
            client_secret_hash: Some(hash_client_secret(&SecretString::from("secret-1234567890"))),
            redirect_uris: vec!["https://rp.example.com/cb".to_owned()],
            post_logout_redirect_uris: vec![],
            allowed_scopes: vec!["openid".to_owned()],
            allowed_grants: vec![
                GRANT_AUTHORIZATION_CODE.to_owned(),
                GRANT_REFRESH_TOKEN.to_owned(),
            ],
            signing_algorithm: SigningAlgorithm::EdDsa,
            is_public: false,
            backchannel_logout_uri: Some("https://rp.example.com/bcl".to_owned()),
            backchannel_logout_session_required: true,
            custom_claims_config: None,
            default_max_age_secs: None,
            default_acr_values: vec![],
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
    }

    // Register baseline user + verify email.
    let (status, headers, reg_body) = post_json_with_client(
        &h.app,
        "/api/v1/auth/password/register",
        json!({
            "email": "bob@example.com",
            "password": "SuperStrongPassword!2026",
            "display_name": "Bob"
        }),
        "198.51.100.10",
        UA_CHROME_132_MAC,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let baseline_cookie = extract_session_cookie(&headers);
    let user_id = UserId::from_uuid(reg_body["user"]["id"].as_str().unwrap().parse().unwrap());
    {
        let mut tx = h.storage.begin().await.unwrap();
        let mut user = tx.find_user_by_id(user_id).await.unwrap().unwrap();
        user.email_verified_at = Some(now);
        tx.update_user(&user).await.unwrap();
        tx.commit().await.unwrap();
    }
    h.email_sender.clear();

    // Suspicious login from Firefox/Linux -> new session + alert!
    let (status, sus_headers, _) = post_json_with_client(
        &h.app,
        "/api/v1/auth/password/login",
        json!({
            "email": "bob@example.com",
            "password": "SuperStrongPassword!2026"
        }),
        "203.0.113.77",
        UA_FIREFOX_LINUX,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sus_cookie = extract_session_cookie(&sus_headers);

    // Find suspicious session ID and attach an OidcClientSession + SSE subscriber.
    let (sus_session_id, baseline_session_id) = {
        let mut tx = h.storage.begin().await.unwrap();
        let sus_s = tx
            .find_session_by_hash(&sha256_hex(&sus_cookie))
            .await
            .unwrap()
            .unwrap();
        let base_s = tx
            .find_session_by_hash(&sha256_hex(&baseline_cookie))
            .await
            .unwrap()
            .unwrap();
        tx.create_client_session(&OidcClientSession {
            sid: ClientSessionId::new_at(now),
            session_id: sus_s.id,
            user_id,
            client_id: client_id.clone(),
            created_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
        tx.commit().await.unwrap();
        (sus_s.id, base_s.id)
    };

    let mut sse_rx = h.session_events.subscribe();

    // Dispatch alert email and extract raw revoke token.
    h.dispatcher.process_batch().await.unwrap();
    let emails = h.email_sender.sent_messages();
    h.email_sender.clear();
    assert_eq!(emails.len(), 1);
    let revoke_token = extract_revoke_token_from_text(&emails[0].text_body);

    // GET must NOT be accepted on the revoke endpoint (prefetch-safe!).
    let get_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/auth/sessions/revoke-by-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::METHOD_NOT_ALLOWED);

    // POST revokes ONLY the target session, triggers SSE kickout + Back-Channel Logout!
    let (status, _, body) = post_json_with_client(
        &h.app,
        "/api/v1/auth/sessions/revoke-by-token",
        json!({ "token": revoke_token, "revoke_all_other_sessions": false }),
        "198.51.100.10",
        UA_CHROME_132_MAC,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "revoke failed: {body}");
    assert_eq!(body["revoked"], true);
    assert_eq!(body["revoked_sessions_count"], 1);

    // Verify SSE event delivered.
    let sse_evt = sse_rx.try_recv().expect("SSE invalidation event expected");
    assert_eq!(
        sse_evt,
        SessionInvalidationEvent::SessionRevoked {
            session_id: sus_session_id,
            reason: SessionInvalidationReason::Revoked,
        }
    );

    // Verify target session revoked, baseline session still active, and BCL outbox enqueued!
    {
        let mut tx = h.storage.begin().await.unwrap();
        assert!(
            tx.find_session_by_id(sus_session_id)
                .await
                .unwrap()
                .unwrap()
                .revoked_at
                .is_some()
        );
        assert!(
            tx.find_session_by_id(baseline_session_id)
                .await
                .unwrap()
                .unwrap()
                .revoked_at
                .is_none()
        );
        let bcl = tx
            .list_outbox_events(&OutboxListFilter {
                topic: Some(OUTBOX_TOPIC_BACKCHANNEL_LOGOUT.to_owned()),
                status: None,
                limit: 10,
                offset: 0,
            })
            .await
            .unwrap();
        assert_eq!(bcl.total, 1);
        tx.commit().await.unwrap();
    }

    // Replay of the SAME token must return 404!
    let (replay_status, _, replay_body) = post_json_with_client(
        &h.app,
        "/api/v1/auth/sessions/revoke-by-token",
        json!({ "token": revoke_token }),
        "198.51.100.10",
        UA_CHROME_132_MAC,
    )
    .await;
    assert_eq!(replay_status, StatusCode::NOT_FOUND);
    assert_eq!(replay_body["code"], "invalid_or_expired_revoke_token");

    // Now test `revoke_all_other_sessions: true` revoking ALL sessions + refresh tokens!
    h.clock.advance(Duration::seconds(310));
    let rt_id = RefreshTokenId::new_at(h.clock.now());
    {
        let mut tx = h.storage.begin().await.unwrap();
        tx.create_refresh_token(&RefreshToken {
            id: rt_id,
            family_id: TokenFamilyId::new_at(h.clock.now()),
            user_id,
            client_id: client_id.clone(),
            token_hash: SecretString::from(sha256_hex("rt-test-123")),
            scopes: vec!["openid".to_owned(), "offline_access".to_owned()],
            resource: None,
            expires_at: h.clock.now() + Duration::days(7),
            used_at: None,
            revoked_at: None,
            created_at: h.clock.now(),
        })
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let (status, _, _) = post_json_with_client(
        &h.app,
        "/api/v1/auth/password/login",
        json!({
            "email": "bob@example.com",
            "password": "SuperStrongPassword!2026"
        }),
        "192.0.2.88",
        UA_FIREFOX_LINUX,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    h.dispatcher.process_batch().await.unwrap();
    let emails = h.email_sender.sent_messages();
    h.email_sender.clear();
    assert_eq!(emails.len(), 1);
    let revoke_all_token = extract_revoke_token_from_text(&emails[0].text_body);

    let (status, _, body) = post_json_with_client(
        &h.app,
        "/api/v1/auth/sessions/revoke-by-token",
        json!({ "token": revoke_all_token, "revoke_all_other_sessions": true }),
        "198.51.100.10",
        UA_CHROME_132_MAC,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["revoked"], true);
    assert_eq!(body["revoked_sessions_count"], 2);

    let sse_evt2 = sse_rx.try_recv().expect("UserSessionsRevoked expected");
    assert_eq!(
        sse_evt2,
        SessionInvalidationEvent::UserSessionsRevoked {
            user_id,
            except_session_id: None,
            reason: SessionInvalidationReason::Revoked,
        }
    );

    // Verify baseline session AND refresh token are both revoked!
    {
        let mut tx = h.storage.begin().await.unwrap();
        assert!(
            tx.find_session_by_id(baseline_session_id)
                .await
                .unwrap()
                .unwrap()
                .revoked_at
                .is_some()
        );
        let rt = tx
            .find_refresh_token_by_hash(&sha256_hex("rt-test-123"))
            .await
            .unwrap()
            .unwrap();
        assert!(rt.revoked_at.is_some());
        tx.commit().await.unwrap();
    }
}

#[tokio::test]
async fn profile_activity_enforces_user_isolation_category_filter_and_metadata_allowlist() {
    let h = setup_harness().await;
    let now = h.clock.now();

    let user_a = User {
        id: UserId::new_at(now),
        username: Some("alice_act".to_owned()),
        email: Some("alice_act@example.com".to_owned()),
        email_verified_at: Some(now),
        display_name: Some("Alice".to_owned()),
        avatar_url: None,
        locale: Some("en".to_owned()),
        zoneinfo: None,
        preferences: json!({}),
        role: UserRole::User,
        status: UserAccountStatus::Active,
        suspended_until: None,
        suspended_reason: None,
        suspended_reason_public: false,
        suspended_by: None,
        suspended_at: None,
        deletion_requested_at: None,
        scheduled_deletion_at: None,
        created_at: now,
        updated_at: now,
    };
    let user_b = User {
        id: UserId::new_at(now + Duration::seconds(1)),
        username: Some("bob_act".to_owned()),
        email: Some("bob_act@example.com".to_owned()),
        ..user_a.clone()
    };

    {
        let mut tx = h.storage.begin().await.unwrap();
        tx.create_user(&user_a).await.unwrap();
        tx.create_user(&user_b).await.unwrap();

        // Auth event for User A with extra internal/secret metadata that must be stripped.
        tx.insert_audit_log(&AuditLogEntry {
            id: AuditLogId::new_at(now + Duration::seconds(2)),
            user_id: Some(user_a.id),
            event_type: "auth.login.succeeded".to_owned(),
            ip_address: Some("198.51.100.12".to_owned()),
            user_agent: Some(UA_CHROME_132_MAC.to_owned()),
            metadata: json!({
                "provider": "google",
                "method": "oidc",
                "internal_secret": "NEVER_EXPOSE_THIS",
                "admin_note": "private internal comment"
            }),
            created_at: now + Duration::seconds(2),
        })
        .await
        .unwrap();

        // Security event for User A.
        tx.insert_audit_log(&AuditLogEntry {
            id: AuditLogId::new_at(now + Duration::seconds(3)),
            user_id: Some(user_a.id),
            event_type: "mfa.totp.enabled".to_owned(),
            ip_address: Some("198.51.100.12".to_owned()),
            user_agent: Some(UA_FIREFOX_LINUX.to_owned()),
            metadata: json!({}),
            created_at: now + Duration::seconds(3),
        })
        .await
        .unwrap();

        // Admin-only event with user_a.id must NOT appear in personal activity feed!
        tx.insert_audit_log(&AuditLogEntry {
            id: AuditLogId::new_at(now + Duration::seconds(4)),
            user_id: Some(user_a.id),
            event_type: "admin.client_created".to_owned(),
            ip_address: Some("10.0.0.1".to_owned()),
            user_agent: None,
            metadata: json!({ "client_id": "internal-secret-client" }),
            created_at: now + Duration::seconds(4),
        })
        .await
        .unwrap();

        // User B event must NEVER appear in User A's activity feed!
        tx.insert_audit_log(&AuditLogEntry {
            id: AuditLogId::new_at(now + Duration::seconds(5)),
            user_id: Some(user_b.id),
            event_type: "auth.login.succeeded".to_owned(),
            ip_address: Some("203.0.113.99".to_owned()),
            user_agent: Some(UA_FIREFOX_LINUX.to_owned()),
            metadata: json!({ "provider": "github" }),
            created_at: now + Duration::seconds(5),
        })
        .await
        .unwrap();

        tx.commit().await.unwrap();
    }

    let cookie_a = "user-a-activity-session-token";
    seed_session_cookie(&h.storage, user_a.id, now, cookie_a, None).await;

    // Fetch all activity for User A.
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/profile/activity?limit=20&offset=0")
                .header(COOKIE, format!("idwick_session={cookie_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert_eq!(body["total"], 2);
    let body_str = body.to_string();
    assert!(!body_str.contains("NEVER_EXPOSE_THIS"));
    assert!(!body_str.contains("private internal comment"));
    assert!(!body_str.contains("admin.client_created"));
    assert!(!body_str.contains("203.0.113.99"));
    assert_eq!(body["items"][0]["event_type"], "mfa.totp.enabled");
    assert_eq!(body["items"][0]["category"], "security");
    assert_eq!(body["items"][0]["device_summary"], "Firefox 134 on Linux");
    assert_eq!(body["items"][1]["event_type"], "auth.login.succeeded");
    assert_eq!(body["items"][1]["category"], "auth");
    assert_eq!(body["items"][1]["provider"], "google");
    assert_eq!(body["items"][1]["method"], "oidc");

    // Category filter: auth only.
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/profile/activity?category=auth")
                .header(COOKIE, format!("idwick_session={cookie_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let auth_body = read_json(resp).await;
    assert_eq!(auth_body["total"], 1);
    assert_eq!(auth_body["items"][0]["event_type"], "auth.login.succeeded");

    // Invalid category rejected with 400.
    let bad_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/profile/activity?category=invalid_cat")
                .header(COOKIE, format!("idwick_session={cookie_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn profile_alerts_guards_and_admin_governance_settings_override_reset() {
    let h = setup_harness().await;
    let now = h.clock.now();

    let admin_user = User {
        id: UserId::new_at(now),
        username: Some("admin_alerts".to_owned()),
        email: Some("admin_alerts@example.com".to_owned()),
        email_verified_at: Some(now),
        display_name: Some("Admin".to_owned()),
        avatar_url: None,
        locale: Some("en".to_owned()),
        zoneinfo: None,
        preferences: json!({}),
        role: UserRole::Admin,
        status: UserAccountStatus::Active,
        suspended_until: None,
        suspended_reason: None,
        suspended_reason_public: false,
        suspended_by: None,
        suspended_at: None,
        deletion_requested_at: None,
        scheduled_deletion_at: None,
        created_at: now,
        updated_at: now,
    };
    let regular_user = User {
        id: UserId::new_at(now + Duration::seconds(1)),
        username: Some("reg_alerts".to_owned()),
        email: Some("reg_alerts@example.com".to_owned()),
        role: UserRole::User,
        ..admin_user.clone()
    };

    {
        let mut tx = h.storage.begin().await.unwrap();
        tx.create_user(&admin_user).await.unwrap();
        tx.create_user(&regular_user).await.unwrap();
        tx.commit().await.unwrap();
    }

    let admin_cookie = "admin-alerts-session-token";
    let imp_cookie = "impersonated-alerts-session-token";
    seed_session_cookie(&h.storage, admin_user.id, now, admin_cookie, None).await;
    seed_session_cookie(
        &h.storage,
        regular_user.id,
        now,
        imp_cookie,
        Some(admin_user.id),
    )
    .await;

    // PATCH /api/v1/profile/alerts without CSRF -> 403.
    let no_csrf = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/profile/alerts")
                .header(CONTENT_TYPE, "application/json")
                .header(COOKIE, format!("idwick_session={admin_cookie}"))
                .body(Body::from(json!({ "new_login_email": false }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    // PATCH /api/v1/profile/alerts while impersonated -> 403.
    let imp_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/profile/alerts")
                .header(CONTENT_TYPE, "application/json")
                .header(ORIGIN, TEST_ISSUER)
                .header("X-CSRF-Token", CSRF_TOKEN)
                .header(
                    COOKIE,
                    format!("idwick_session={imp_cookie}; idwick_csrf={CSRF_TOKEN}"),
                )
                .body(Body::from(json!({ "new_login_email": false }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(imp_resp.status(), StatusCode::FORBIDDEN);

    // Admin governance settings: default config -> PUT override -> DELETE reset!
    let get_cfg = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/settings/governance")
                .header(COOKIE, format!("idwick_session={admin_cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_cfg.status(), StatusCode::OK);
    let cfg_body = read_json(get_cfg).await;
    assert_eq!(cfg_body["source"], "config");
    assert_eq!(cfg_body["security_alerts_enabled"], true);
    assert_eq!(cfg_body["security_alerts_revoke_link_ttl_secs"], 86_400);
    assert_eq!(cfg_body["security_alerts_cooldown_secs"], 300);

    // PUT override with updated alerts settings.
    let put_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/admin/settings/governance")
                .header(CONTENT_TYPE, "application/json")
                .header(ORIGIN, TEST_ISSUER)
                .header("X-CSRF-Token", CSRF_TOKEN)
                .header(
                    COOKIE,
                    format!("idwick_session={admin_cookie}; idwick_csrf={CSRF_TOKEN}"),
                )
                .body(Body::from(
                    json!({
                        "registration_mode": "open",
                        "allowed_email_domains": [],
                        "allow_existing_users_outside_domains": true,
                        "security_alerts_enabled": false,
                        "security_alerts_revoke_link_ttl_secs": 3600,
                        "security_alerts_cooldown_secs": 120
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_resp.status(), StatusCode::OK);
    let put_body = read_json(put_resp).await;
    assert_eq!(put_body["source"], "database");
    assert_eq!(put_body["security_alerts_enabled"], false);
    assert_eq!(put_body["security_alerts_revoke_link_ttl_secs"], 3600);
    assert_eq!(put_body["security_alerts_cooldown_secs"], 120);

    // Invalid TTL rejected with 400.
    let bad_put = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/admin/settings/governance")
                .header(CONTENT_TYPE, "application/json")
                .header(ORIGIN, TEST_ISSUER)
                .header("X-CSRF-Token", CSRF_TOKEN)
                .header(
                    COOKIE,
                    format!("idwick_session={admin_cookie}; idwick_csrf={CSRF_TOKEN}"),
                )
                .body(Body::from(
                    json!({
                        "registration_mode": "open",
                        "security_alerts_revoke_link_ttl_secs": 30
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_put.status(), StatusCode::BAD_REQUEST);

    // DELETE resets cleanly back to config defaults.
    let del_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/api/v1/admin/settings/governance")
                .header(ORIGIN, TEST_ISSUER)
                .header("X-CSRF-Token", CSRF_TOKEN)
                .header(
                    COOKIE,
                    format!("idwick_session={admin_cookie}; idwick_csrf={CSRF_TOKEN}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::OK);
    let del_body = read_json(del_resp).await;
    assert_eq!(del_body["source"], "config");
    assert_eq!(del_body["security_alerts_enabled"], true);
    assert_eq!(del_body["security_alerts_revoke_link_ttl_secs"], 86_400);
    assert_eq!(del_body["security_alerts_cooldown_secs"], 300);
}
