//! Deterministic unit and integration regression tests for Issue #164:
//! Optional offline MaxMind `.mmdb` GeoIP enrichment for sessions, admin user inspection,
//! personal activity feed, GDPR export, login security alerts (Email + Telegram), and `doctor`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use axum::Router;
use axum::body::Body;
use axum::extract::State as AxumState;
use axum::http::header::{ACCEPT_LANGUAGE, CONTENT_TYPE, COOKIE};
use axum::http::{Request, StatusCode};
use axum::routing::post;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{
    AuditLogEntry, DEFAULT_OUTBOX_MAX_ATTEMPTS, OUTBOX_TOPIC_SECURITY_ALERT_NEW_LOGIN, OutboxEvent,
    OutboxStatus, Session, TelegramBot, User, UserAccountStatus, UserIdentity, UserRole,
};
use idwick_core::events::RecordingEventBus;
use idwick_core::ids::{AuditLogId, IdentityId, OutboxEventId, SessionId, UserId};
use idwick_core::ports::{KeyCipher, Storage};
use idwick_core::secrets::SecretString;
use idwick_core::{GeoIpLookup, NoopGeoIpLookup, TelegramBotId};
use idwick_crypto::{AesGcmCipher, KeyManager, KeyRotationPolicy, SigningAlgorithm, sha256_hex};
use idwick_oidc::{AccountStatusAuthPolicy, OidcService, RbacClaimsEnricher};
use idwick_providers::{
    EmailLocale, MemoryEmailSender, ProviderRegistry, TelegramBotApiClient, render_new_login_alert,
};
use idwick_server::build_router;
use idwick_server::config::{EmailProviderKind, RuntimeConfig};
use idwick_server::geoip::{build_geoip_lookup, canonicalize_public_ip, normalize_locale_tag};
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

use crate::common::{TEST_ISSUER, read_json};

const TEST_SESSION_TOKEN: &str = "geoip-test-session-token-0123456789abcdef";
const TEST_ADMIN_TOKEN: &str = "geoip-test-admin-token-0123456789abcdef";
const TEST_CSRF_TOKEN: &str = "geoip-test-csrf-token-0123456789abcdef";
const BOT_ID: &str = "777777";
const BOT_TOKEN: &str = "777777:geoip_test_bot_token_placeholder";

fn fixture_mmdb_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/geoip-test.mmdb")
}

fn test_kek() -> SecretString {
    SecretString::from("a".repeat(64))
}

#[test]
fn canonicalize_public_ip_unwraps_mapped_v6_and_filters_private_ranges() {
    assert_eq!(
        canonicalize_public_ip(IpAddr::V4(Ipv4Addr::new(81, 2, 69, 160))),
        Some(IpAddr::V4(Ipv4Addr::new(81, 2, 69, 160)))
    );
    assert_eq!(
        canonicalize_public_ip("2a02:d500::1".parse().unwrap()),
        Some("2a02:d500::1".parse().unwrap())
    );
    assert_eq!(
        canonicalize_public_ip("::ffff:81.2.69.160".parse().unwrap()),
        Some(IpAddr::V4(Ipv4Addr::new(81, 2, 69, 160)))
    );
    assert_eq!(
        canonicalize_public_ip("::ffff:192.168.1.1".parse().unwrap()),
        None
    );

    let blocked = [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.10",
        "169.254.1.1",
        "100.64.0.1",
        "100.127.255.254",
        "0.0.0.0",
        "255.255.255.255",
        "224.0.0.1",
        "::1",
        "::",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "ff02::1",
    ];
    for raw in blocked {
        let ip: IpAddr = raw.parse().unwrap();
        assert_eq!(
            canonicalize_public_ip(ip),
            None,
            "expected {raw} to be skipped"
        );
    }

    assert_eq!(
        normalize_locale_tag(Some("ru-RU,ru;q=0.9")),
        Some("ru".to_owned())
    );
    assert_eq!(
        normalize_locale_tag(Some("en_US;q=0.8")),
        Some("en".to_owned())
    );
    assert_eq!(normalize_locale_tag(Some("*")), None);
    assert_eq!(normalize_locale_tag(None), None);
}

#[test]
fn noop_geoip_returns_none() {
    let lookup = NoopGeoIpLookup;
    assert_eq!(
        lookup.lookup("81.2.69.160".parse().unwrap(), Some("en")),
        None
    );
    assert_eq!(lookup.metadata(), None);
}

#[cfg(feature = "geoip")]
#[test]
fn mmdb_adapter_resolves_city_country_ipv6_mapped_and_skips_private() {
    let path = fixture_mmdb_path();
    let geoip = build_geoip_lookup(Some(&path)).expect("valid test mmdb must load");

    let meta = geoip.metadata().expect("metadata must be present");
    assert_eq!(meta.database_type, "GeoLite2-City-Test");
    assert_eq!(meta.build_epoch, 1_735_689_600);
    assert_eq!(meta.ip_version, 6);

    let berlin_en = geoip
        .lookup("81.2.69.160".parse().unwrap(), Some("en-US"))
        .unwrap();
    assert_eq!(berlin_en.display_label().as_deref(), Some("Berlin, DE"));

    let berlin_ru = geoip
        .lookup("81.2.69.160".parse().unwrap(), Some("ru-RU"))
        .unwrap();
    assert_eq!(berlin_ru.display_label().as_deref(), Some("Берлин, DE"));

    let berlin_fr_fallback = geoip
        .lookup("81.2.69.160".parse().unwrap(), Some("fr-FR"))
        .unwrap();
    assert_eq!(
        berlin_fr_fallback.display_label().as_deref(),
        Some("Berlin, DE")
    );

    let mapped = geoip
        .lookup("::ffff:81.2.69.160".parse().unwrap(), Some("en"))
        .unwrap();
    assert_eq!(mapped.display_label().as_deref(), Some("Berlin, DE"));

    let country_en = geoip
        .lookup("93.184.216.34".parse().unwrap(), Some("en"))
        .unwrap();
    assert_eq!(country_en.city, None);
    assert_eq!(country_en.display_label().as_deref(), Some("Germany"));

    let country_ru = geoip
        .lookup("93.184.216.34".parse().unwrap(), Some("ru"))
        .unwrap();
    assert_eq!(country_ru.display_label().as_deref(), Some("Германия"));

    let ams_en = geoip
        .lookup(
            IpAddr::V6("2a02:d500::1".parse::<Ipv6Addr>().unwrap()),
            Some("en"),
        )
        .unwrap();
    assert_eq!(ams_en.display_label().as_deref(), Some("Amsterdam, NL"));

    let ams_ru = geoip
        .lookup(
            IpAddr::V6("2a02:d500::1".parse::<Ipv6Addr>().unwrap()),
            Some("ru"),
        )
        .unwrap();
    assert_eq!(ams_ru.display_label().as_deref(), Some("Амстердам, NL"));

    // Private / CGNAT / ULA entries exist in fixture itself and MUST still be skipped before lookup
    assert_eq!(geoip.lookup("10.0.0.1".parse().unwrap(), Some("en")), None);
    assert_eq!(
        geoip.lookup("100.64.0.1".parse().unwrap(), Some("en")),
        None
    );
    assert_eq!(geoip.lookup("fc00::1".parse().unwrap(), Some("en")), None);
    assert_eq!(
        geoip.lookup("::ffff:192.168.1.1".parse().unwrap(), Some("en")),
        None
    );
}

#[cfg(feature = "geoip")]
#[test]
fn mmdb_adapter_fails_fast_on_missing_and_corrupt_files() {
    let missing =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/does-not-exist.mmdb");
    let err_missing = build_geoip_lookup(Some(&missing))
        .err()
        .expect("missing file must fail");
    assert!(
        err_missing.to_string().contains("GEOIP_MMDB_PATH"),
        "unexpected error: {err_missing}"
    );

    let corrupt_path =
        std::env::temp_dir().join(format!("idwick-corrupt-{}.mmdb", uuid::Uuid::now_v7()));
    std::fs::write(&corrupt_path, b"definitely-not-a-valid-mmdb-database").unwrap();
    let res = build_geoip_lookup(Some(&corrupt_path));
    let _ = std::fs::remove_file(&corrupt_path);
    assert!(res.is_err(), "corrupt .mmdb file must fail fast");
}

#[test]
fn email_template_includes_location_only_when_present() {
    let with_loc_en = render_new_login_alert(
        EmailLocale::En,
        "idwick",
        "Firefox on Linux",
        "81.2.69.160",
        Some("Berlin, DE"),
        "2026-01-01 12:00 UTC",
        "password",
        "https://auth.example.test/revoke?token=abc",
    );
    assert!(with_loc_en.text_body.contains("Location: Berlin, DE"));
    assert!(with_loc_en.html_body.contains("Berlin, DE"));

    let without_loc_en = render_new_login_alert(
        EmailLocale::En,
        "idwick",
        "Firefox on Linux",
        "10.0.0.1",
        None,
        "2026-01-01 12:00 UTC",
        "password",
        "https://auth.example.test/revoke?token=abc",
    );
    assert!(!without_loc_en.text_body.contains("Location:"));
    assert!(
        !without_loc_en
            .html_body
            .contains("<strong>Location:</strong>")
    );
    assert!(!without_loc_en.text_body.contains("Unknown"));

    let with_loc_ru = render_new_login_alert(
        EmailLocale::Ru,
        "idwick",
        "Firefox on Linux",
        "81.2.69.160",
        Some("Берлин, DE"),
        "2026-01-01 12:00 UTC",
        "password",
        "https://auth.example.test/revoke?token=abc",
    );
    assert!(with_loc_ru.text_body.contains("Местоположение: Берлин, DE"));
    assert!(with_loc_ru.html_body.contains("Берлин, DE"));

    let without_loc_ru = render_new_login_alert(
        EmailLocale::Ru,
        "idwick",
        "Firefox on Linux",
        "10.0.0.1",
        None,
        "2026-01-01 12:00 UTC",
        "password",
        "https://auth.example.test/revoke?token=abc",
    );
    assert!(!without_loc_ru.text_body.contains("Местоположение:"));
    assert!(
        !without_loc_ru
            .html_body
            .contains("<strong>Местоположение:</strong>")
    );
}

#[cfg(all(feature = "geoip", feature = "provider-telegram"))]
async fn start_mock_telegram_server() -> (String, Arc<Mutex<Vec<Value>>>) {
    let captured = Arc::new(Mutex::new(Vec::<Value>::new()));
    let app = Router::new()
        .route(
            "/bot{token}/sendMessage",
            post(
                |AxumState(store): AxumState<Arc<Mutex<Vec<Value>>>>,
                 axum::Json(body): axum::Json<Value>| async move {
                    store.lock().unwrap().push(body);
                    axum::Json(json!({ "ok": true, "result": { "message_id": 99 } }))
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

#[cfg(all(feature = "geoip", feature = "provider-telegram"))]
struct GeoIpHarness {
    app: Router,
    storage: Arc<MemoryStorage>,
    clock: Arc<FakeClock>,
    cipher: Arc<AesGcmCipher>,
    email_sender: Arc<MemoryEmailSender>,
    telegram_messages: Arc<Mutex<Vec<Value>>>,
    dispatcher: OutboxDispatcher,
    user_id: UserId,
}

#[cfg(all(feature = "geoip", feature = "provider-telegram"))]
async fn setup_geoip_harness(geoip: Arc<dyn GeoIpLookup>) -> GeoIpHarness {
    let (tg_base_url, telegram_messages) = start_mock_telegram_server().await;
    let clock = Arc::new(FakeClock::new(
        OffsetDateTime::from_unix_timestamp(1_765_000_000).unwrap(),
    ));
    let now = clock.now();
    let storage = Arc::new(MemoryStorage::new());
    let cache = Arc::new(MemoryCache::with_clock(clock.clone()));
    let events = Arc::new(RecordingEventBus::new());
    let cipher = Arc::new(AesGcmCipher::from_single_key(1, &test_kek()).unwrap());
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
    runtime_cfg.email.provider = EmailProviderKind::DevLog;
    runtime_cfg.email.sender = email_sender.clone();
    runtime_cfg.telegram.enabled = true;
    runtime_cfg.telegram.default_widget_bot_id = Some(TelegramBotId::new(BOT_ID).unwrap());
    runtime_cfg.telegram.api_base_url = tg_base_url.clone();
    runtime_cfg.telegram.bot_api_client = Some(TelegramBotApiClient::new(tg_base_url).unwrap());
    runtime_cfg.security_alerts.enabled = true;
    runtime_cfg.rate_limit.auth_max_requests = 500;
    runtime_cfg.rate_limit.auth_window_secs = 60;

    let (kek_ver, ct) = cipher.encrypt(BOT_TOKEN.as_bytes()).unwrap();
    storage
        .sync_telegram_bots(&[TelegramBot {
            bot_id: TelegramBotId::new(BOT_ID).unwrap(),
            bot_username: "geoip_test_bot".to_owned(),
            kek_version: kek_ver,
            bot_token_encrypted: ct,
            enabled: true,
            created_at: now,
            updated_at: now,
        }])
        .await
        .unwrap();

    let user_id = UserId::new_at(now);
    let admin_id = UserId::new_at(now);
    let mut tx = storage.begin().await.unwrap();
    tx.create_user(&User {
        id: user_id,
        username: Some("alice".to_owned()),
        display_name: Some("Alice".to_owned()),
        avatar_url: None,
        email: Some("alice@example.test".to_owned()),
        email_verified_at: Some(now),
        role: UserRole::User,
        status: UserAccountStatus::Active,
        suspended_until: None,
        suspended_reason: None,
        suspended_reason_public: false,
        suspended_by: None,
        suspended_at: None,
        deletion_requested_at: None,
        scheduled_deletion_at: None,
        locale: Some("en".to_owned()),
        zoneinfo: None,
        preferences: json!({}),
        created_at: now,
        updated_at: now,
    })
    .await
    .unwrap();
    tx.create_identity(&UserIdentity {
        id: IdentityId::new_at(now),
        user_id,
        provider: "telegram".to_owned(),
        provider_user_id: "12345678".to_owned(),
        metadata: json!({}),
        linked_at: now,
    })
    .await
    .unwrap();
    tx.create_user(&User {
        id: admin_id,
        username: Some("admin".to_owned()),
        display_name: Some("Admin".to_owned()),
        avatar_url: None,
        email: Some("admin@example.test".to_owned()),
        email_verified_at: Some(now),
        role: UserRole::Admin,
        status: UserAccountStatus::Active,
        suspended_until: None,
        suspended_reason: None,
        suspended_reason_public: false,
        suspended_by: None,
        suspended_at: None,
        deletion_requested_at: None,
        scheduled_deletion_at: None,
        locale: Some("en".to_owned()),
        zoneinfo: None,
        preferences: json!({}),
        created_at: now,
        updated_at: now,
    })
    .await
    .unwrap();

    tx.create_session(&Session {
        id: SessionId::new_at(now),
        user_id,
        session_hash: sha256_hex(TEST_SESSION_TOKEN).into(),
        user_agent: Some("Mozilla/5.0 (X11; Linux x86_64) Firefox/134.0".to_owned()),
        ip_address: Some("81.2.69.160".to_owned()),
        amr: vec!["pwd".to_owned()],
        acr: "urn:idwick:aal:1".to_owned(),
        auth_time: now,
        step_up_at: Some(now),
        impersonated_by: None,
        impersonation_reason: None,
        created_at: now,
        last_seen_at: now,
        expires_at: now + Duration::days(7),
        revoked_at: None,
    })
    .await
    .unwrap();

    tx.create_session(&Session {
        id: SessionId::new_at(now),
        user_id,
        session_hash: sha256_hex("geoip-private-session-token-012345").into(),
        user_agent: Some("Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/133.0".to_owned()),
        ip_address: Some("10.0.0.1".to_owned()),
        amr: vec!["pwd".to_owned()],
        acr: "urn:idwick:aal:1".to_owned(),
        auth_time: now,
        step_up_at: None,
        impersonated_by: None,
        impersonation_reason: None,
        created_at: now,
        last_seen_at: now,
        expires_at: now + Duration::days(7),
        revoked_at: None,
    })
    .await
    .unwrap();

    tx.create_session(&Session {
        id: SessionId::new_at(now),
        user_id: admin_id,
        session_hash: sha256_hex(TEST_ADMIN_TOKEN).into(),
        user_agent: Some("Mozilla/5.0 (X11; Linux x86_64) Firefox/134.0".to_owned()),
        ip_address: Some("127.0.0.1".to_owned()),
        amr: vec!["pwd".to_owned()],
        acr: "urn:idwick:aal:1".to_owned(),
        auth_time: now,
        step_up_at: Some(now),
        impersonated_by: None,
        impersonation_reason: None,
        created_at: now,
        last_seen_at: now,
        expires_at: now + Duration::days(7),
        revoked_at: None,
    })
    .await
    .unwrap();

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(user_id),
        event_type: "password.login.succeeded".to_owned(),
        ip_address: Some("2a02:d500::1".to_owned()),
        user_agent: Some("Mozilla/5.0 (X11; Linux x86_64) Firefox/134.0".to_owned()),
        metadata: json!({ "method": "password" }),
        created_at: now,
    })
    .await
    .unwrap();
    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(user_id),
        event_type: "profile.updated".to_owned(),
        ip_address: Some("10.0.0.1".to_owned()),
        user_agent: Some("Mozilla/5.0 (X11; Linux x86_64) Firefox/134.0".to_owned()),
        metadata: json!({}),
        created_at: now - Duration::seconds(10),
    })
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let runtime_config = Arc::new(ArcSwap::from_pointee(runtime_cfg.clone()));
    let rate_limiter = Arc::new(HybridRateLimiter::new(&runtime_cfg.rate_limit));
    let oidc = Arc::new(OidcService::with_hooks(
        storage.clone(),
        cache.clone(),
        key_manager.clone(),
        clock.clone(),
        events.clone(),
        Arc::new(RbacClaimsEnricher::new(storage.clone())),
        Arc::new(AccountStatusAuthPolicy::new(storage.clone(), clock.clone())),
    ));
    let metrics = Arc::new(Metrics::new());
    let dispatcher = OutboxDispatcher::new(
        storage.clone(),
        clock.clone(),
        key_manager.clone(),
        runtime_config.clone(),
        metrics.clone(),
    )
    .with_geoip(geoip.clone());

    let state = AppState {
        storage: storage.clone(),
        cache,
        clock: clock.clone(),
        events,
        key_manager,
        oidc,
        providers: Arc::new(ProviderRegistry::new()),
        geoip,
        runtime_config,
        rate_limiter,
        metrics,
        session_events: Arc::new(SessionEventHub::in_memory()),
        outbox_wake: Arc::new(Notify::new()),
    };

    GeoIpHarness {
        app: build_router(state),
        storage,
        clock,
        cipher,
        email_sender,
        telegram_messages,
        dispatcher,
        user_id,
    }
}

#[cfg(all(feature = "geoip", feature = "provider-telegram"))]
#[tokio::test]
async fn api_endpoints_enrich_locations_with_accept_language_and_omit_private() {
    let geoip = build_geoip_lookup(Some(&fixture_mmdb_path())).unwrap();
    let h = setup_geoip_harness(geoip).await;
    let user_cookie = format!("idwick_session={TEST_SESSION_TOKEN}; idwick_csrf={TEST_CSRF_TOKEN}");
    let admin_cookie = format!("idwick_session={TEST_ADMIN_TOKEN}; idwick_csrf={TEST_CSRF_TOKEN}");

    let res_en = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/sessions")
                .header(COOKIE, &user_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_en.status(), StatusCode::OK);
    let body_en = read_json(res_en).await;
    let sessions_en = body_en["sessions"].as_array().unwrap();
    let pub_en = sessions_en
        .iter()
        .find(|s| s["ip_address"] == "81.2.69.160")
        .unwrap();
    let priv_en = sessions_en
        .iter()
        .find(|s| s["ip_address"] == "10.0.0.1")
        .unwrap();
    assert_eq!(pub_en["location"], "Berlin, DE");
    assert!(priv_en.get("location").is_none());

    let res_ru = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/sessions")
                .header(COOKIE, &user_cookie)
                .header(ACCEPT_LANGUAGE, "ru-RU,ru;q=0.9,en;q=0.8")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_ru.status(), StatusCode::OK);
    let body_ru = read_json(res_ru).await;
    let pub_ru = body_ru["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["ip_address"] == "81.2.69.160")
        .unwrap();
    assert_eq!(pub_ru["location"], "Берлин, DE");

    let res_admin = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/admin/users/{}", h.user_id.as_uuid()))
                .header(COOKIE, &admin_cookie)
                .header(ACCEPT_LANGUAGE, "ru")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_admin.status(), StatusCode::OK);
    let body_admin = read_json(res_admin).await;
    let admin_pub = body_admin["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["ip_address"] == "81.2.69.160")
        .unwrap();
    let admin_priv = body_admin["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["ip_address"] == "10.0.0.1")
        .unwrap();
    assert_eq!(admin_pub["location"], "Берлин, DE");
    assert!(admin_priv.get("location").is_none());

    let res_act = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/profile/activity")
                .header(COOKIE, &user_cookie)
                .header(ACCEPT_LANGUAGE, "ru-RU")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_act.status(), StatusCode::OK);
    let body_act = read_json(res_act).await;
    let act_pub = body_act["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["ip_address"] == "2a02:d500::1")
        .unwrap();
    let act_priv = body_act["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["ip_address"] == "10.0.0.1")
        .unwrap();
    assert_eq!(act_pub["location"], "Амстердам, NL");
    assert!(act_priv.get("location").is_none());

    let res_export = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/profile/export")
                .header(COOKIE, &user_cookie)
                .header(ACCEPT_LANGUAGE, "en-US")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_export.status(), StatusCode::OK);
    let body_export = read_json(res_export).await;
    let exp_sess_pub = body_export["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["ip_address"] == "81.2.69.160")
        .unwrap();
    let exp_sess_priv = body_export["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["ip_address"] == "10.0.0.1")
        .unwrap();
    assert_eq!(exp_sess_pub["location"], "Berlin, DE");
    assert!(exp_sess_priv.get("location").is_none());
    let exp_act_pub = body_export["activity"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["ip_address"] == "2a02:d500::1")
        .unwrap();
    assert_eq!(exp_act_pub["location"], "Amsterdam, NL");

    let now = h.clock.now();
    let (kek_ver, tok_ct) = h
        .cipher
        .encrypt(b"revoke-token-geoip-test-1234567890")
        .unwrap();
    let tok_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &tok_ct);
    let mut tx = h.storage.begin().await.unwrap();
    tx.enqueue_outbox_event(&OutboxEvent {
        id: OutboxEventId::new_at(now),
        topic: OUTBOX_TOPIC_SECURITY_ALERT_NEW_LOGIN.to_owned(),
        payload: json!({
            "user_id": h.user_id.as_uuid(),
            "device_summary": "Firefox on Linux",
            "ip_address": "81.2.69.160",
            "sign_in_method": "password",
            "occurred_at": "2025-12-06T12:00:00Z",
            "locale": "ru",
            "revoke_token_encrypted": tok_b64,
            "kek_version": kek_ver,
        }),
        status: OutboxStatus::Pending,
        attempts: 0,
        max_attempts: DEFAULT_OUTBOX_MAX_ATTEMPTS,
        next_attempt_at: now,
        last_error: None,
        created_at: now,
        delivered_at: None,
    })
    .await
    .unwrap();
    tx.enqueue_outbox_event(&OutboxEvent {
        id: OutboxEventId::new_at(now),
        topic: OUTBOX_TOPIC_SECURITY_ALERT_NEW_LOGIN.to_owned(),
        payload: json!({
            "user_id": h.user_id.as_uuid(),
            "device_summary": "Chrome on macOS",
            "ip_address": "10.0.0.1",
            "sign_in_method": "password",
            "occurred_at": "2025-12-06T12:05:00Z",
            "locale": "en",
            "revoke_token_encrypted": tok_b64,
            "kek_version": kek_ver,
        }),
        status: OutboxStatus::Pending,
        attempts: 0,
        max_attempts: DEFAULT_OUTBOX_MAX_ATTEMPTS,
        next_attempt_at: now,
        last_error: None,
        created_at: now,
        delivered_at: None,
    })
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let report = h.dispatcher.process_batch().await.unwrap();
    assert_eq!(report.delivered, 2);

    let sent_emails = h.email_sender.sent_messages();
    assert_eq!(sent_emails.len(), 2);
    let ru_email = sent_emails
        .iter()
        .find(|m| m.text_body.contains("81.2.69.160"))
        .unwrap();
    assert!(ru_email.text_body.contains("Местоположение: Берлин, DE"));
    assert!(
        ru_email
            .html_body
            .as_deref()
            .unwrap()
            .contains("Берлин, DE")
    );
    let priv_email = sent_emails
        .iter()
        .find(|m| m.text_body.contains("10.0.0.1"))
        .unwrap();
    assert!(!priv_email.text_body.contains("Location:"));
    assert!(!priv_email.text_body.contains("Unknown"));

    let tg_msgs = h.telegram_messages.lock().unwrap().clone();
    assert_eq!(tg_msgs.len(), 2);
    let ru_tg = tg_msgs
        .iter()
        .find(|m| m["text"].as_str().unwrap_or("").contains("81.2.69.160"))
        .unwrap();
    assert!(
        ru_tg["text"]
            .as_str()
            .unwrap()
            .contains("Местоположение: Берлин, DE")
    );
    let priv_tg = tg_msgs
        .iter()
        .find(|m| m["text"].as_str().unwrap_or("").contains("10.0.0.1"))
        .unwrap();
    assert!(!priv_tg["text"].as_str().unwrap().contains("Location:"));
}

#[cfg(all(feature = "geoip", feature = "provider-telegram"))]
#[tokio::test]
async fn sessions_omit_location_when_geoip_disabled() {
    let h = setup_geoip_harness(Arc::new(NoopGeoIpLookup)).await;
    let user_cookie = format!("idwick_session={TEST_SESSION_TOKEN}; idwick_csrf={TEST_CSRF_TOKEN}");
    let res = h
        .app
        .oneshot(
            Request::builder()
                .uri("/api/v1/sessions")
                .header(COOKIE, &user_cookie)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = read_json(res).await;
    for s in body["sessions"].as_array().unwrap() {
        assert!(s.get("location").is_none());
    }
}

#[cfg(all(feature = "geoip", feature = "sqlite"))]
#[test]
fn cli_doctor_validates_geoip_mmdb_path_and_prints_metadata() {
    let bin = env!("CARGO_BIN_EXE_idwick");
    let db_path =
        std::env::temp_dir().join(format!("idwick-doctor-geoip-{}.db", uuid::Uuid::now_v7()));
    let db_url = format!("sqlite://{}", db_path.display());

    let out_ok = Command::new(bin)
        .arg("doctor")
        .env_clear()
        .env("DATABASE_URL", &db_url)
        .env("MASTER_ENCRYPTION_KEY", "a".repeat(64))
        .env("GEOIP_MMDB_PATH", fixture_mmdb_path())
        .output()
        .unwrap();
    let stdout_ok = String::from_utf8_lossy(&out_ok.stdout);
    assert!(
        out_ok.status.success(),
        "stdout={stdout_ok}\nstderr={}",
        String::from_utf8_lossy(&out_ok.stderr)
    );
    assert!(
        stdout_ok.contains("GeoLite2-City-Test"),
        "stdout={stdout_ok}"
    );
    assert!(stdout_ok.contains("1735689600"), "stdout={stdout_ok}");

    let out_disabled = Command::new(bin)
        .arg("doctor")
        .env_clear()
        .env("DATABASE_URL", &db_url)
        .env("MASTER_ENCRYPTION_KEY", "a".repeat(64))
        .output()
        .unwrap();
    let stdout_dis = String::from_utf8_lossy(&out_disabled.stdout);
    assert!(out_disabled.status.success(), "stdout={stdout_dis}");
    assert!(stdout_dis.contains("GeoIP disabled"), "stdout={stdout_dis}");

    let missing =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/missing-geoip.mmdb");
    let out_fail = Command::new(bin)
        .arg("doctor")
        .env_clear()
        .env("DATABASE_URL", &db_url)
        .env("MASTER_ENCRYPTION_KEY", "a".repeat(64))
        .env("GEOIP_MMDB_PATH", &missing)
        .output()
        .unwrap();
    assert!(
        !out_fail.status.success(),
        "doctor must fail on missing GEOIP_MMDB_PATH"
    );
    let stderr_fail = String::from_utf8_lossy(&out_fail.stderr);
    assert!(
        stderr_fail.contains("GeoIP database validation failed"),
        "stderr={stderr_fail}"
    );

    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
    let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
}
