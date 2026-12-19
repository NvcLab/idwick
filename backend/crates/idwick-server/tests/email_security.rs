#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::Router;
use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{
    Session, SmtpTlsMode, StoredEmailSmtpConfig, User, UserIdentity, UserRole,
};
use idwick_core::events::RecordingEventBus;
use idwick_core::ids::{IdentityId, SessionId, UserId};
use idwick_core::ports::{AuditLogFilter, EmailMessage, Storage};
use idwick_core::secrets::SecretString;
use idwick_crypto::{
    AesGcmCipher, KeyManager, KeyRotationPolicy, SigningAlgorithm, generate_master_key, sha256_hex,
};
use idwick_oidc::OidcService;
use idwick_providers::{MemoryEmailSender, ProviderRegistry};
use idwick_server::build_router;
use idwick_server::config::{
    EmailProviderKind, EmailServerConfig, RuntimeConfig, validate_email_config,
};
use idwick_server::http::rate_limit::HybridRateLimiter;
use idwick_server::observability::Metrics;
use idwick_server::routes::v1::dto::{
    EmailMagicLinkVerifyRequest, EmailOtpVerifyRequest, UpsertAdminEmailSmtpRequest,
};
use idwick_server::state::AppState;
use idwick_storage::{MemoryCache, MemoryStorage};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;

const TEST_ISSUER: &str = "https://auth.example.com";

struct EmailTestHarness {
    app: Router,
    storage: Arc<MemoryStorage>,
    clock: Arc<FakeClock>,
    email_sender: MemoryEmailSender,
}

async fn setup_email_app(enabled: bool, max_requests: u64) -> EmailTestHarness {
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

    let email_sender = MemoryEmailSender::new();
    let mut runtime_cfg = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    runtime_cfg.email.rate_limit_max_requests = max_requests;
    runtime_cfg.email.rate_limit_window_secs = 300;
    runtime_cfg.email.magic_link_ttl_secs = 600;
    runtime_cfg.email.otp_ttl_secs = 600;
    runtime_cfg.email.otp_max_attempts = 5;
    runtime_cfg.email.verification_ttl_secs = 3600;
    if enabled {
        runtime_cfg.email.provider = EmailProviderKind::Smtp;
        runtime_cfg.email.magic_link_enabled = true;
        runtime_cfg.email.otp_enabled = true;
        runtime_cfg.email.sender = Arc::new(email_sender.clone());
    }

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
        runtime_config: Arc::new(ArcSwap::from_pointee(runtime_cfg)),
        rate_limiter,
        metrics: Arc::new(Metrics::new()),
    };

    EmailTestHarness {
        app: build_router(state),
        storage,
        clock,
        email_sender,
    }
}

async fn send_json(
    app: &Router,
    method: Method,
    uri: &str,
    body: Value,
    cookie: Option<&str>,
    csrf: Option<&str>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(CONTENT_TYPE, "application/json")
        .header(ORIGIN, TEST_ISSUER);
    if let Some(c) = cookie {
        builder = builder.header(COOKIE, c);
    }
    if let Some(t) = csrf {
        builder = builder.header("x-csrf-token", t);
    }
    let req = builder.body(Body::from(body.to_string())).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (status, headers, json)
}

async fn create_authenticated_user(
    storage: &MemoryStorage,
    clock: &FakeClock,
    email: Option<&str>,
    email_verified: bool,
    role: UserRole,
) -> (User, String, String) {
    let now = clock.now();
    let user_id = UserId::new_at(now);
    let raw_session = format!("sess_{}", user_id.as_uuid());
    let csrf_token = "csrf_test_token_value".to_owned();
    let user = User {
        id: user_id,
        username: None,
        display_name: Some("Test User".into()),
        avatar_url: None,
        email: email.map(str::to_owned),
        email_verified_at: email_verified.then_some(now),
        role,
        locale: Some("en".into()),
        zoneinfo: None,
        preferences: json!({}),
        created_at: now,
        updated_at: now,
    };
    let mut tx = storage.begin().await.unwrap();
    tx.create_user(&user).await.unwrap();
    tx.create_session(&Session {
        id: SessionId::new_at(now),
        user_id,
        session_hash: SecretString::from(sha256_hex(&raw_session)),
        user_agent: None,
        ip_address: None,
        amr: Vec::new(),
        impersonated_by: None,
        impersonation_reason: None,
        last_seen_at: now,
        expires_at: now + Duration::hours(24),
        revoked_at: None,
        created_at: now,
    })
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let cookie = format!("idwick_session={raw_session}; idwick_csrf={csrf_token}");
    (user, cookie, csrf_token)
}

fn extract_token_from_email(text_body: &str) -> String {
    text_body
        .split("?token=")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned()
}

fn extract_6digit_otp(text_body: &str) -> String {
    text_body
        .split_whitespace()
        .map(|w| w.trim_matches(|c: char| !c.is_ascii_digit()))
        .find(|w| w.len() == 6 && w.bytes().all(|b| b.is_ascii_digit()))
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn magic_link_single_use_getdel_and_return_to_continuation() {
    let h = setup_email_app(true, 10).await;

    // Reject open redirect in return_to.
    let (status, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/email/magic-link/start",
        json!({ "email": "alice@example.com", "return_to": "https://evil.example/steal" }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Valid Magic Link start with OIDC return_to.
    let return_to = "/oauth/authorize?client_id=app&response_type=code";
    let (status, _, body) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/email/magic-link/start",
        json!({ "email": "Alice@Example.com", "return_to": return_to }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(body["status"], "accepted");

    let msg = h.email_sender.last_message().unwrap();
    assert_eq!(msg.to, "alice@example.com");
    let token = extract_token_from_email(&msg.text_body);

    // First verify succeeds, issues SSO session cookies, and preserves return_to.
    let (status, headers, body) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/email/magic-link/verify",
        json!({ "token": token }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["redirect_to"], return_to);
    assert_eq!(body["user"]["email"], "alice@example.com");
    assert_eq!(body["user"]["email_verified"], true);
    let set_cookies: Vec<&str> = headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert!(set_cookies.iter().any(|c| c.starts_with("idwick_session=")));
    assert!(set_cookies.iter().any(|c| c.starts_with("idwick_csrf=")));

    // Replay of the same token is rejected (atomic GETDEL).
    let (replay_status, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/email/magic-link/verify",
        json!({ "token": token }),
        None,
        None,
    )
    .await;
    assert_eq!(replay_status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn magic_link_expired_token_rejected_via_fake_clock() {
    let h = setup_email_app(true, 10).await;

    let (status, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/email/magic-link/start",
        json!({ "email": "bob@example.com" }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let token = extract_token_from_email(&h.email_sender.last_message().unwrap().text_body);

    // Advance clock beyond 600s TTL.
    h.clock.advance(Duration::seconds(601));

    let (status, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/email/magic-link/verify",
        json!({ "token": token }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn email_otp_single_use_expiry_and_brute_force_limit() {
    let h = setup_email_app(true, 20).await;

    // 1. Brute-force cap: 5 wrong guesses burn the OTP.
    let (status, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/email/otp/start",
        json!({ "email": "carol@example.com" }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let valid_code = extract_6digit_otp(&h.email_sender.last_message().unwrap().text_body);
    let wrong_code = if valid_code == "000000" {
        "111111"
    } else {
        "000000"
    };

    for _ in 0..5 {
        let (st, _, _) = send_json(
            &h.app,
            Method::POST,
            "/api/v1/auth/email/otp/verify",
            json!({ "email": "carol@example.com", "code": wrong_code }),
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }

    // Even the valid code must now fail because the 5th wrong guess burned the OTP.
    let (burned_status, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/email/otp/verify",
        json!({ "email": "carol@example.com", "code": valid_code }),
        None,
        None,
    )
    .await;
    assert_eq!(burned_status, StatusCode::UNAUTHORIZED);

    // 2. Fresh OTP succeeds once, then replay fails.
    let (status, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/email/otp/start",
        json!({ "email": "dave@example.com", "locale": "ru" }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let msg = h.email_sender.last_message().unwrap();
    assert!(msg.subject.contains("Код входа"));
    let code = extract_6digit_otp(&msg.text_body);

    let (status, _, body) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/email/otp/verify",
        json!({ "email": "dave@example.com", "code": code }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user"]["email"], "dave@example.com");

    let (replay_status, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/email/otp/verify",
        json!({ "email": "dave@example.com", "code": code }),
        None,
        None,
    )
    .await;
    assert_eq!(replay_status, StatusCode::UNAUTHORIZED);

    // 3. Expired OTP via FakeClock is rejected.
    let (status, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/email/otp/start",
        json!({ "email": "erin@example.com" }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let expired_code = extract_6digit_otp(&h.email_sender.last_message().unwrap().text_body);
    h.clock.advance(Duration::seconds(601));

    let (status, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/email/otp/verify",
        json!({ "email": "erin@example.com", "code": expired_code }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn start_endpoints_anti_enumeration_and_rate_limiting() {
    let h = setup_email_app(true, 2).await;

    let (_, _, _) = create_authenticated_user(
        &h.storage,
        &h.clock,
        Some("known@example.com"),
        true,
        UserRole::User,
    )
    .await;

    // Both existing and unknown emails return identical 202 Accepted shape.
    let (s1, _, b1) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/email/magic-link/start",
        json!({ "email": "known@example.com" }),
        None,
        None,
    )
    .await;
    let (s2, _, b2) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/email/magic-link/start",
        json!({ "email": "unknown@example.com" }),
        None,
        None,
    )
    .await;
    assert_eq!(s1, StatusCode::ACCEPTED);
    assert_eq!(s2, StatusCode::ACCEPTED);
    assert_eq!(b1, b2);

    // 3rd request from same IP hits rate limit (max 2).
    let (s3, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/email/magic-link/start",
        json!({ "email": "third@example.com" }),
        None,
        None,
    )
    .await;
    assert_eq!(s3, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn no_silent_account_merging_with_existing_oauth_user() {
    let h = setup_email_app(true, 10).await;

    // Seed an existing Google OAuth user with email `alice@example.com` (NO `("email", ...)` identity).
    let now = h.clock.now();
    let oauth_user_id = UserId::new_at(now);
    let mut tx = h.storage.begin().await.unwrap();
    tx.create_user(&User {
        id: oauth_user_id,
        username: None,
        display_name: Some("OAuth Alice".into()),
        avatar_url: None,
        email: Some("alice@example.com".into()),
        email_verified_at: None,
        role: UserRole::User,
        locale: None,
        zoneinfo: None,
        preferences: json!({}),
        created_at: now,
        updated_at: now,
    })
    .await
    .unwrap();
    tx.create_identity(&UserIdentity {
        id: IdentityId::new_at(now),
        user_id: oauth_user_id,
        provider: "google".into(),
        provider_user_id: "google-sub-123".into(),
        metadata: json!({}),
        linked_at: now,
    })
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // Sign in via Magic Link with `alice@example.com`.
    let (s, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/email/magic-link/start",
        json!({ "email": "alice@example.com" }),
        None,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let token = extract_token_from_email(&h.email_sender.last_message().unwrap().text_body);

    let (status, _, body) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/email/magic-link/verify",
        json!({ "token": token }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["created"], true);
    assert_ne!(
        body["user"]["id"].as_str().unwrap(),
        oauth_user_id.as_uuid().to_string(),
        "Magic Link MUST NOT silently merge into an unverified OAuth account"
    );
}

#[tokio::test]
async fn verified_oauth_user_signs_in_via_email_otp_without_duplicate_account() {
    let h = setup_email_app(true, 10).await;

    // Seed an existing Google OAuth user whose email IS ALREADY verified.
    let now = h.clock.now();
    let oauth_user_id = UserId::new_at(now);
    let mut tx = h.storage.begin().await.unwrap();
    tx.create_user(&User {
        id: oauth_user_id,
        username: Some("verified_alice".into()),
        display_name: Some("Verified OAuth Alice".into()),
        avatar_url: None,
        email: Some("verified.alice@example.com".into()),
        email_verified_at: Some(now),
        role: UserRole::Admin,
        locale: Some("ru".into()),
        zoneinfo: None,
        preferences: json!({}),
        created_at: now,
        updated_at: now,
    })
    .await
    .unwrap();
    tx.create_identity(&UserIdentity {
        id: IdentityId::new_at(now),
        user_id: oauth_user_id,
        provider: "google".into(),
        provider_user_id: "google-sub-verified-123".into(),
        metadata: json!({}),
        linked_at: now,
    })
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // Sign in via Email OTP for the same verified email.
    let (s, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/email/otp/start",
        json!({ "email": "Verified.Alice@Example.com" }),
        None,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let code = extract_6digit_otp(&h.email_sender.last_message().unwrap().text_body);

    let (status, _, body) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/email/otp/verify",
        json!({ "email": "verified.alice@example.com", "code": code }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["created"], false);
    assert_eq!(
        body["user"]["id"].as_str().unwrap(),
        oauth_user_id.as_uuid().to_string(),
        "Verified email OTP sign-in should resolve into the unique verified existing account"
    );
    assert_eq!(body["user"]["role"], "admin");
    let providers: Vec<&str> = body["user"]["identities"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["provider"].as_str())
        .collect();
    assert!(providers.contains(&"google"));
    assert!(providers.contains(&"email"));
}

#[tokio::test]
async fn profile_email_verification_flow_sets_verified_at_and_audit_log() {
    let h = setup_email_app(true, 10).await;
    let (user, cookie, csrf) = create_authenticated_user(
        &h.storage,
        &h.clock,
        Some("unverified@example.com"),
        false,
        UserRole::User,
    )
    .await;

    // Missing CSRF header is rejected.
    let (status, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/profile/email/verify/start",
        json!({}),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Valid start dispatches verification email.
    let (status, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/profile/email/verify/start",
        json!({}),
        Some(&cookie),
        Some(&csrf),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let token = extract_token_from_email(&h.email_sender.last_message().unwrap().text_body);

    // Confirm sets email_verified_at and writes transactional audit_log.
    let (status, _, body) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/email/verify/confirm",
        json!({ "token": token }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["verified"], true);
    assert_eq!(body["email"], "unverified@example.com");

    let mut tx = h.storage.begin().await.unwrap();
    let updated = tx.find_user_by_id(user.id).await.unwrap().unwrap();
    assert!(updated.email_verified_at.is_some());
    let logs = tx
        .list_audit_logs(&AuditLogFilter {
            user_id: Some(user.id),
            event_type: Some("user.email_verified".into()),
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(logs.total, 1);
    tx.commit().await.unwrap();

    // Replay of verification token is rejected.
    let (replay, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/email/verify/confirm",
        json!({ "token": token }),
        None,
        None,
    )
    .await;
    assert_eq!(replay, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn admin_smtp_crud_encryption_ui_config_and_rbac() {
    let h = setup_email_app(false, 10).await;
    let (_, user_cookie, user_csrf) =
        create_authenticated_user(&h.storage, &h.clock, None, false, UserRole::User).await;
    let (_, admin_cookie, admin_csrf) =
        create_authenticated_user(&h.storage, &h.clock, None, false, UserRole::Admin).await;

    // Non-admin receives 403.
    let (status, _, _) = send_json(
        &h.app,
        Method::GET,
        "/api/v1/admin/email/smtp",
        json!({}),
        Some(&user_cookie),
        Some(&user_csrf),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Initially /api/v1/ui/config reports all email flags false.
    let (status, _, ui_before) = send_json(
        &h.app,
        Method::GET,
        "/api/v1/ui/config",
        json!({}),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ui_before["email_magic_link_enabled"], false);
    assert_eq!(ui_before["email_otp_enabled"], false);
    assert_eq!(ui_before["email_verification_enabled"], false);

    // Admin saves SMTP config with password (encrypted via KEK, never returned in response).
    let (status, _, saved) = send_json(
        &h.app,
        Method::PUT,
        "/api/v1/admin/email/smtp",
        json!({
            "enabled": true,
            "host": "127.0.0.1",
            "port": 1025,
            "username": "resend",
            "password": "super-secret-smtp-password",
            "tls_mode": "none",
            "from_address": "noreply@example.com",
            "from_name": "idwick",
            "magic_link_enabled": true,
            "otp_enabled": false
        }),
        Some(&admin_cookie),
        Some(&admin_csrf),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(saved["source"], "database");
    assert_eq!(saved["has_password"], true);
    assert!(!saved.to_string().contains("super-secret-smtp-password"));

    // Verify stored ciphertext is NOT plaintext.
    let mut tx = h.storage.begin().await.unwrap();
    let stored = tx.get_email_smtp_config().await.unwrap().unwrap();
    assert_ne!(
        stored.password_encrypted.as_deref().unwrap(),
        b"super-secret-smtp-password"
    );
    tx.commit().await.unwrap();

    // /api/v1/ui/config immediately reflects DB override without restart.
    let (status, _, ui_after) = send_json(
        &h.app,
        Method::GET,
        "/api/v1/ui/config",
        json!({}),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ui_after["email_magic_link_enabled"], true);
    assert_eq!(ui_after["email_otp_enabled"], false);
    assert_eq!(ui_after["email_verification_enabled"], true);

    // Delete DB override -> falls back to disabled env default.
    let (status, _, del) = send_json(
        &h.app,
        Method::DELETE,
        "/api/v1/admin/email/smtp",
        json!({}),
        Some(&admin_cookie),
        Some(&admin_csrf),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(del["deleted"], true);

    let (_, _, ui_reset) = send_json(
        &h.app,
        Method::GET,
        "/api/v1/ui/config",
        json!({}),
        None,
        None,
    )
    .await;
    assert_eq!(ui_reset["email_magic_link_enabled"], false);
}

#[test]
fn dev_log_provider_rejected_outside_dev_mode() {
    let cfg = EmailServerConfig {
        provider: EmailProviderKind::DevLog,
        ..Default::default()
    };
    assert!(validate_email_config(&cfg, false).is_err());
    assert!(validate_email_config(&cfg, true).is_ok());
}

#[test]
fn zero_secret_leakage_in_debug_outputs() {
    let msg = EmailMessage {
        to: "user@example.com".into(),
        subject: "Sign in".into(),
        text_body: "https://auth.example.com/login/magic-link?token=secret-token-xyz".into(),
        html_body: Some("<p>654321</p>".into()),
    };
    let msg_dbg = format!("{msg:?}");
    assert!(!msg_dbg.contains("secret-token-xyz"));
    assert!(!msg_dbg.contains("654321"));

    let ml_req = EmailMagicLinkVerifyRequest {
        token: "raw-magic-token-999".into(),
        return_to: None,
    };
    assert!(!format!("{ml_req:?}").contains("raw-magic-token-999"));

    let otp_req = EmailOtpVerifyRequest {
        email: "user@example.com".into(),
        code: "987654".into(),
        return_to: None,
    };
    assert!(!format!("{otp_req:?}").contains("987654"));

    let smtp_req = UpsertAdminEmailSmtpRequest {
        enabled: true,
        host: "smtp.example.com".into(),
        port: 587,
        username: Some("resend".into()),
        password: Some("raw-smtp-pass-123".into()),
        clear_password: false,
        tls_mode: "starttls".into(),
        from_address: "noreply@example.com".into(),
        from_name: None,
        timeout_secs: Some(10),
        magic_link_enabled: Some(true),
        otp_enabled: Some(true),
    };
    assert!(!format!("{smtp_req:?}").contains("raw-smtp-pass-123"));

    let stored = StoredEmailSmtpConfig {
        enabled: true,
        host: "smtp.example.com".into(),
        port: 587,
        username: None,
        kek_version: Some(1),
        password_encrypted: Some(b"ciphertext-bytes".to_vec()),
        tls_mode: SmtpTlsMode::Starttls,
        from_address: "noreply@example.com".into(),
        from_name: None,
        timeout_secs: 10,
        magic_link_enabled: true,
        otp_enabled: true,
        updated_at: OffsetDateTime::UNIX_EPOCH,
    };
    assert!(!format!("{stored:?}").contains("ciphertext-bytes"));
}
