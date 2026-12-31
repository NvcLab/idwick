use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use axum::Router;
use axum::body::Body;
use axum::extract::Path as AxumPath;
use axum::http::header::{COOKIE, ORIGIN, SET_COOKIE};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::routing::{get, post};
use http_body_util::BodyExt;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{
    CREDENTIAL_KIND_PASSWORD, OAuthClient, OUTBOX_TOPIC_BACKCHANNEL_LOGOUT, OidcClientSession,
    RefreshToken, Session, User, UserIdentity, UserRole,
};
use idwick_core::events::RecordingEventBus;
use idwick_core::ids::{
    ClientId, ClientSessionId, IdentityId, RefreshTokenId, SessionId, TokenFamilyId, UserId,
};
use idwick_core::ports::{AuditLogFilter, Storage};
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::{
    AesGcmCipher, KeyManager, KeyRotationPolicy, SigningAlgorithm, generate_dummy_password_hash,
    generate_master_key, sha1_hex_upper, sha256_hex, verify_pow_solution,
};
use idwick_oidc::OidcService;
use idwick_providers::{HibpClient, HibpConfig, MemoryEmailSender, ProviderRegistry};
use idwick_server::build_router;
use idwick_server::config::{
    AntiAbuseProviderKind, AntiAbuseServerConfig, EmailProviderKind, RuntimeConfig,
    validate_anti_abuse_config,
};
use idwick_server::http::anti_abuse::{HCaptchaGuard, TurnstileGuard};
use idwick_server::http::rate_limit::HybridRateLimiter;
use idwick_server::observability::Metrics;
#[cfg(feature = "bundled-ui")]
use idwick_server::routes::ui::build_ui_csp_header;
use idwick_server::routes::v1::dto::{
    PasswordLoginRequest, PasswordRegisterRequest, PasswordResetFinishRequest,
    ProfilePasswordDeleteRequest, ProfilePasswordRequest,
};
use idwick_server::state::AppState;
use idwick_storage::{MemoryCache, MemoryStorage};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tokio::net::TcpListener;
use tower::ServiceExt;

use crate::common::{TEST_ISSUER, fast_argon2, send_json_with_headers as send_json};

struct PasswordTestHarness {
    app: Router,
    storage: Arc<MemoryStorage>,
    clock: Arc<FakeClock>,
    email_sender: MemoryEmailSender,
}

async fn setup_app_with(
    configure: impl FnOnce(&mut RuntimeConfig, MemoryEmailSender),
) -> PasswordTestHarness {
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
    runtime_cfg.password.argon2_params = fast_argon2();
    runtime_cfg.password.dummy_password_hash =
        Some(generate_dummy_password_hash(fast_argon2()).unwrap());
    runtime_cfg.password.hibp = Some(
        HibpClient::new(HibpConfig {
            enabled: false,
            ..HibpConfig::default()
        })
        .unwrap(),
    );
    configure(&mut runtime_cfg, email_sender.clone());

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
        metrics: Arc::new(Metrics::new()),
        session_events: Arc::new(idwick_server::session_events::SessionEventHub::in_memory()),
        outbox_wake: Arc::new(tokio::sync::Notify::new()),
    };

    PasswordTestHarness {
        app: build_router(state),
        storage,
        clock,
        email_sender,
    }
}

fn extract_cookies(headers: &HeaderMap) -> (String, String) {
    let mut session = String::new();
    let mut csrf = String::new();
    for val in headers.get_all(SET_COOKIE) {
        let s = val.to_str().unwrap();
        let pair = s.split(';').next().unwrap();
        if let Some(v) = pair.strip_prefix("idwick_session=") {
            session = v.to_owned();
        } else if let Some(v) = pair.strip_prefix("idwick_csrf=") {
            csrf = v.to_owned();
        }
    }
    (
        format!("idwick_session={session}; idwick_csrf={csrf}"),
        csrf,
    )
}

#[tokio::test]
async fn password_disabled_by_default_returns_404_and_ui_config_hides_secrets() {
    let h = setup_app_with(|cfg, _| {
        cfg.password.enabled = false;
    })
    .await;

    let (status, _, body) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/login",
        json!({ "email": "alice@example.com", "password": "correct horse battery staple" }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["code"], "password_auth_disabled");

    let req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/ui/config")
        .body(Body::empty())
        .unwrap();
    let resp = h.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let ui_cfg: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(ui_cfg["password_enabled"], false);
    assert_eq!(ui_cfg["anti_abuse"]["provider"], "none");
    assert!(ui_cfg["anti_abuse"].get("secret_key").is_none());
}

#[tokio::test]
async fn password_register_login_length_bounds_and_unknown_email_parity() {
    let h = setup_app_with(|cfg, _| {
        cfg.password.enabled = true;
    })
    .await;

    // Too short (< 12 chars) rejected.
    let (status, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/register",
        json!({ "email": "alice@example.com", "password": "short12345" }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Too long (> 128 chars) rejected.
    let (status, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/register",
        json!({ "email": "alice@example.com", "password": "a".repeat(129) }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Valid registration succeeds and stores PHC hash in user_credentials.
    let strong_pw = "correct horse battery staple 42";
    let (status, headers, reg_body) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/register",
        json!({ "email": "Alice@Example.com", "password": strong_pw, "display_name": "Alice" }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(reg_body["status"], "authenticated");
    assert_eq!(reg_body["user"]["has_password"], true);
    assert_eq!(reg_body["user"]["email"], "alice@example.com");

    let (cookie, _) = extract_cookies(&headers);
    assert!(cookie.contains("idwick_session="));

    // Verify stored credential is Argon2id PHC string (never plaintext).
    {
        let mut tx = h.storage.begin().await.unwrap();
        let cred = tx
            .find_credential_by_external_id(CREDENTIAL_KIND_PASSWORD, "alice@example.com")
            .await
            .unwrap()
            .unwrap();
        let phc = std::str::from_utf8(cred.secret_data.expose_secret()).unwrap();
        assert!(phc.starts_with("$argon2id$v=19$"));
        assert!(!phc.contains(strong_pw));
        tx.commit().await.unwrap();
    }

    // Wrong password for existing user vs unknown user produce identical error_code & detail.
    let (s_wrong, _, body_wrong) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/login",
        json!({ "email": "alice@example.com", "password": "wrong password 12345" }),
        None,
        None,
    )
    .await;
    let (s_unknown, _, body_unknown) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/login",
        json!({ "email": "nobody@example.com", "password": "wrong password 12345" }),
        None,
        None,
    )
    .await;
    assert_eq!(s_wrong, StatusCode::UNAUTHORIZED);
    assert_eq!(s_unknown, StatusCode::UNAUTHORIZED);
    assert_eq!(body_wrong["code"], body_unknown["code"]);
    assert_eq!(body_wrong["detail"], body_unknown["detail"]);

    // Valid login succeeds.
    let (s_ok, _, login_body) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/login",
        json!({ "email": "ALICE@example.com", "password": strong_pw }),
        None,
        None,
    )
    .await;
    assert_eq!(s_ok, StatusCode::OK);
    assert_eq!(login_body["user"]["has_password"], true);
}

#[tokio::test]
async fn password_login_exponential_backoff_triggers_429() {
    let h = setup_app_with(|cfg, _| {
        cfg.password.enabled = true;
        cfg.password.login_max_failures = 2;
        cfg.password.login_backoff_base_secs = 10;
    })
    .await;

    for _ in 0..2 {
        let (status, _, _) = send_json(
            &h.app,
            Method::POST,
            "/api/v1/auth/password/login",
            json!({ "email": "target@example.com", "password": "wrong-password-12345" }),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    // 3rd attempt within backoff window must return 429 Too Many Requests.
    let (status, headers, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/login",
        json!({ "email": "target@example.com", "password": "wrong-password-12345" }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(headers.get("retry-after").is_some());

    // Advancing clock past backoff allows attempts again.
    h.clock.advance(Duration::seconds(15));
    let (status, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/login",
        json!({ "email": "target@example.com", "password": "wrong-password-12345" }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn hibp_k_anonymity_sends_only_5_char_prefix_and_rejects_breached_password() {
    let breached_pw = "breached-password-123456";
    let sha1 = sha1_hex_upper(breached_pw.as_bytes());
    let expected_prefix = sha1[..5].to_owned();
    let expected_suffix = sha1[5..].to_owned();

    type ObservedHibpRequests = Arc<Mutex<Vec<(String, Option<String>)>>>;
    let observed_requests: ObservedHibpRequests = Arc::new(Mutex::new(Vec::new()));
    let obs_clone = observed_requests.clone();
    let suffix_clone = expected_suffix.clone();

    let mock_hibp = Router::new().route(
        "/range/{prefix}",
        get(
            move |AxumPath(prefix): AxumPath<String>, headers: HeaderMap| {
                let obs = obs_clone.clone();
                let suf = suffix_clone.clone();
                async move {
                    let padding = headers
                        .get("add-padding")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    obs.lock().unwrap().push((prefix, padding));
                    format!("00000000000000000000000000000000000:0\r\n{suf}:42\r\n")
                }
            },
        ),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_hibp).await;
    });

    let h = setup_app_with(|cfg, _| {
        cfg.password.enabled = true;
        cfg.password.hibp = Some(
            HibpClient::new(HibpConfig {
                enabled: true,
                api_base_url: format!("http://{addr}/range"),
                timeout_secs: 3,
                fail_open: false,
            })
            .unwrap(),
        );
    })
    .await;

    // Breached password must be rejected.
    let (status, _, body) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/register",
        json!({ "email": "hibp@example.com", "password": breached_pw }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "password_breached");

    let recorded = observed_requests.lock().unwrap().clone();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].0, expected_prefix);
    assert_eq!(recorded[0].0.len(), 5);
    assert_eq!(recorded[0].1.as_deref(), Some("true"));

    // Clean password must succeed.
    let clean_pw = "aaaaabbbbbcccc12";
    let (status, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/register",
        json!({ "email": "hibp@example.com", "password": clean_pw }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    server_handle.abort();
}

#[tokio::test]
async fn anti_abuse_pow_single_use_getdel_and_replay_rejected() {
    let h = setup_app_with(|cfg, _| {
        cfg.password.enabled = true;
        cfg.anti_abuse.provider = AntiAbuseProviderKind::Pow;
        cfg.anti_abuse.pow_difficulty_bits = 6;
    })
    .await;

    // Missing PoW proof is rejected.
    let (status, _, body) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/register",
        json!({ "email": "pow@example.com", "password": "aaaaabbbbbcccc11" }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "anti_abuse_failed");

    // Request a PoW challenge and solve it.
    let (status, _, challenge_body) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/anti-abuse/pow/challenge",
        json!({}),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let challenge = challenge_body["challenge"].as_str().unwrap().to_owned();
    let difficulty = u8::try_from(challenge_body["difficulty_bits"].as_u64().unwrap()).unwrap();
    let nonce = (0u64..100_000)
        .map(|n| n.to_string())
        .find(|cand| verify_pow_solution(&challenge, cand, difficulty))
        .expect("must find PoW nonce");

    // First use succeeds.
    let (status, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/register",
        json!({
            "email": "pow1@example.com",
            "password": "aaaaabbbbbcccc11",
            "anti_abuse": { "pow_challenge": challenge, "pow_nonce": nonce }
        }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Replay of the same PoW challenge must be rejected (consumed via GETDEL).
    let (status, _, body) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/register",
        json!({
            "email": "pow2@example.com",
            "password": "aaaaabbbbbcccc11",
            "anti_abuse": { "pow_challenge": challenge, "pow_nonce": nonce }
        }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "anti_abuse_failed");
}

#[tokio::test]
async fn anti_abuse_turnstile_and_hcaptcha_mock_verification() {
    let mock_captcha = Router::new().route(
        "/siteverify",
        post(|body: String| async move {
            let ok = body.contains("secret=test-secret-key")
                && body.contains("response=valid-captcha-token");
            axum::Json(json!({ "success": ok }))
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_captcha).await;
    });

    for provider in [
        AntiAbuseProviderKind::Turnstile,
        AntiAbuseProviderKind::Hcaptcha,
    ] {
        let runtime_aa = validate_anti_abuse_config(
            &AntiAbuseServerConfig {
                provider,
                site_key: Some("public-site-key".into()),
                secret_key: Some(SecretString::from("test-secret-key".to_owned())),
                verify_url: Some(format!("http://{addr}/siteverify")),
                timeout_secs: 3,
                ..AntiAbuseServerConfig::default()
            },
            true,
        )
        .unwrap();

        let h = setup_app_with(|cfg, _| {
            cfg.password.enabled = true;
            cfg.anti_abuse = runtime_aa;
        })
        .await;

        // Invalid token rejected.
        let (status, _, body) = send_json(
            &h.app,
            Method::POST,
            "/api/v1/auth/password/register",
            json!({
                "email": "cap@example.com",
                "password": "aaaaabbbbbcccc11",
                "anti_abuse": { "token": "bad-token" }
            }),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["code"], "anti_abuse_failed");

        // Valid token accepted.
        let (status, _, _) = send_json(
            &h.app,
            Method::POST,
            "/api/v1/auth/password/register",
            json!({
                "email": "cap@example.com",
                "password": "aaaaabbbbbcccc11",
                "anti_abuse": { "token": "valid-captcha-token" }
            }),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
    }

    handle.abort();
}

#[tokio::test]
async fn disposable_email_blocking_rejects_on_password_and_email_endpoints() {
    let h = setup_app_with(|cfg, sender| {
        cfg.password.enabled = true;
        cfg.email.provider = EmailProviderKind::Smtp;
        cfg.email.magic_link_enabled = true;
        cfg.email.otp_enabled = true;
        cfg.email.sender = Arc::new(sender);
        cfg.anti_abuse.disposable_email_blocking = true;
        cfg.anti_abuse.disposable_email_domains = vec!["custom-burner.test".to_owned()];
    })
    .await;

    for (path, payload) in [
        (
            "/api/v1/auth/password/register",
            json!({ "email": "user@mailinator.com", "password": "aaaaabbbbbcccc11" }),
        ),
        (
            "/api/v1/auth/password/register",
            json!({ "email": "user@sub.custom-burner.test", "password": "aaaaabbbbbcccc11" }),
        ),
        (
            "/api/v1/auth/email/magic-link/start",
            json!({ "email": "user@yopmail.com" }),
        ),
        (
            "/api/v1/auth/email/otp/start",
            json!({ "email": "user@custom-burner.test" }),
        ),
    ] {
        let (status, _, body) = send_json(&h.app, Method::POST, path, payload, None, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "path={path}");
        assert_eq!(body["code"], "disposable_email_blocked", "path={path}");
    }
}

#[tokio::test]
async fn password_reset_getdel_replay_rejected_and_revokes_all_sessions_and_refresh_tokens() {
    let h = setup_app_with(|cfg, sender| {
        cfg.password.enabled = true;
        cfg.email.provider = EmailProviderKind::Smtp;
        cfg.email.sender = Arc::new(sender);
    })
    .await;

    let (status, headers, reg_body) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/register",
        json!({ "email": "reset@example.com", "password": "original-passphrase-12345" }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let user_id =
        UserId::from_uuid(uuid::Uuid::parse_str(reg_body["user"]["id"].as_str().unwrap()).unwrap());
    let (session_cookie, _) = extract_cookies(&headers);

    // Seed an OAuth client + 2 refresh tokens across 2 families for this user.
    let now = h.clock.now();
    let client_id = ClientId::new("reset-test-client").unwrap();
    let rt1_id = RefreshTokenId::new_at(now);
    let rt2_id = RefreshTokenId::new_at(now + Duration::milliseconds(5));
    {
        let mut tx = h.storage.begin().await.unwrap();
        tx.create_oauth_client(&OAuthClient {
            client_id: client_id.clone(),
            name: "Reset Test".into(),
            client_secret_hash: None,
            redirect_uris: vec!["https://app.example.com/cb".into()],
            post_logout_redirect_uris: vec![],
            allowed_scopes: vec!["openid".into()],
            allowed_grants: idwick_core::domain::DEFAULT_OAUTH_GRANTS
                .iter()
                .map(|g| (*g).to_owned())
                .collect(),
            signing_algorithm: idwick_core::domain::SigningAlgorithm::EdDsa,
            is_public: true,
            backchannel_logout_uri: Some("https://rp.example.com/backchannel-logout".into()),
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
        let active_sessions: Vec<_> = tx
            .list_sessions_for_user(user_id)
            .await
            .unwrap()
            .into_iter()
            .filter(|s| s.revoked_at.is_none())
            .collect();
        tx.create_client_session(&OidcClientSession {
            sid: ClientSessionId::new_at(now),
            session_id: active_sessions[0].id,
            user_id,
            client_id: client_id.clone(),
            created_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
        for (rt_id, hash) in [(rt1_id, "rt-hash-1"), (rt2_id, "rt-hash-2")] {
            tx.create_refresh_token(&RefreshToken {
                id: rt_id,
                family_id: TokenFamilyId::new_at(now),
                user_id,
                client_id: client_id.clone(),
                token_hash: SecretString::from(hash.to_owned()),
                scopes: vec!["openid".into()],
                resource: None,
                expires_at: now + Duration::hours(1),
                used_at: None,
                revoked_at: None,
                created_at: now,
            })
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    h.email_sender.clear();

    // Unknown email still returns 202 Accepted without sending email.
    let (status, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/reset/start",
        json!({ "email": "ghost@example.com" }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert!(h.email_sender.sent_messages().is_empty());

    // Known email returns 202 Accepted and sends reset link.
    let (status, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/reset/start",
        json!({ "email": "reset@example.com" }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let msgs = h.email_sender.sent_messages();
    assert_eq!(msgs.len(), 1);
    let token = msgs[0]
        .text_body
        .split("?token=")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned();

    // Finish reset.
    let new_pw = "brand-new-strong-passphrase-99";
    let (status, _, body) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/reset/finish",
        json!({ "token": token, "new_password": new_pw }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["reset"], true);

    // Replay of the same token must be rejected (consumed via GETDEL).
    let (status, _, body) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/reset/finish",
        json!({ "token": token, "new_password": "another-passphrase-123456" }),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "invalid_reset_token");

    // Previous session cookie must now be rejected (401).
    let req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/profile")
        .header(COOKIE, &session_cookie)
        .body(Body::empty())
        .unwrap();
    let resp = h.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // All refresh tokens across all families must be revoked, and audit log recorded.
    {
        let mut tx = h.storage.begin().await.unwrap();
        assert!(
            tx.consume_refresh_token(rt1_id, now + Duration::seconds(1))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            tx.consume_refresh_token(rt2_id, now + Duration::seconds(1))
                .await
                .unwrap()
                .is_none()
        );
        let logs = tx
            .list_audit_logs(&AuditLogFilter {
                user_id: Some(user_id),
                event_type: Some("password.reset.completed".into()),
                from: None,
                to: None,
                limit: 10,
                offset: 0,
            })
            .await
            .unwrap();
        assert_eq!(logs.total, 1);
        tx.commit().await.unwrap();
    }

    // Old password fails, new password succeeds.
    let (s_old, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/login",
        json!({ "email": "reset@example.com", "password": "original-passphrase-12345" }),
        None,
        None,
    )
    .await;
    assert_eq!(s_old, StatusCode::UNAUTHORIZED);

    let (s_new, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/login",
        json!({ "email": "reset@example.com", "password": new_pw }),
        None,
        None,
    )
    .await;
    assert_eq!(s_new, StatusCode::OK);
}

#[tokio::test]
async fn profile_password_set_change_delete_and_lockout_protection() {
    let h = setup_app_with(|cfg, _| {
        cfg.password.enabled = true;
    })
    .await;

    let now = h.clock.now();
    let user_id = UserId::new_at(now);
    let sess1_token = "sess-token-1-for-profile-pw";
    let sess2_token = "sess-token-2-for-profile-pw";
    let csrf_token = "csrf-token-for-profile-pw";
    let identity_id = IdentityId::new_at(now);

    {
        let mut tx = h.storage.begin().await.unwrap();
        tx.create_user(&User {
            id: user_id,
            username: Some("oauthuser".into()),
            display_name: Some("OAuth User".into()),
            avatar_url: None,
            email: Some("oauth@example.com".into()),
            email_verified_at: Some(now),
            role: UserRole::User,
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
        })
        .await
        .unwrap();
        tx.create_identity(&UserIdentity {
            id: identity_id,
            user_id,
            provider: "github".into(),
            provider_user_id: "gh-123".into(),
            metadata: json!({}),
            linked_at: now,
        })
        .await
        .unwrap();
        for tok in [sess1_token, sess2_token] {
            tx.create_session(&Session {
                id: SessionId::new_at(now),
                user_id,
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
    }

    let cookie = format!("idwick_session={sess1_token}; idwick_csrf={csrf_token}");

    // Missing CSRF rejected with 403.
    let (status, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/profile/password",
        json!({ "new_password": "my-first-strong-password-123" }),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Setting password succeeds and revokes the other session.
    let (status, _, body) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/profile/password",
        json!({ "new_password": "my-first-strong-password-123" }),
        Some(&cookie),
        Some(csrf_token),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["has_password"], true);
    assert_eq!(body["revoked_other_sessions"], 1);

    // Because password is now set, unlinking the sole OAuth identity is allowed!
    let req = Request::builder()
        .method(Method::DELETE)
        .uri(format!(
            "/api/v1/profile/identities/{}",
            identity_id.as_uuid()
        ))
        .header(COOKIE, &cookie)
        .header("x-csrf-token", csrf_token)
        .header(ORIGIN, TEST_ISSUER)
        .body(Body::empty())
        .unwrap();
    let resp = h.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Now password is the ONLY remaining login method -> deleting it must fail with 409 last_login_method!
    let (status, _, body) = send_json(
        &h.app,
        Method::DELETE,
        "/api/v1/profile/password",
        json!({ "current_password": "my-first-strong-password-123" }),
        Some(&cookie),
        Some(csrf_token),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "last_login_method");
}

#[tokio::test]
async fn password_reset_and_change_revoke_refresh_tokens_and_enqueue_backchannel_logout() {
    let h = setup_app_with(|cfg, sender| {
        cfg.password.enabled = true;
        cfg.email.provider = EmailProviderKind::Smtp;
        cfg.email.sender = Arc::new(sender);
    })
    .await;

    // 1. Register user and establish a second SSO session + refresh token + OIDC client sessions.
    let (st_reg, headers_reg, reg_body) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/register",
        json!({ "email": "bcl-pw@example.com", "password": "initial-strong-password-123" }),
        None,
        None,
    )
    .await;
    assert_eq!(st_reg, StatusCode::CREATED);
    let user_id =
        UserId::from_uuid(uuid::Uuid::parse_str(reg_body["user"]["id"].as_str().unwrap()).unwrap());
    let (cookie_1, csrf_1) = extract_cookies(&headers_reg);

    let now = h.clock.now();
    let other_sso_id = SessionId::new_at(now + Duration::milliseconds(10));
    let client_id = ClientId::new("pw-bcl-client").unwrap();
    {
        let mut tx = h.storage.begin().await.unwrap();
        tx.create_oauth_client(&OAuthClient {
            client_id: client_id.clone(),
            name: "Password BCL Client".into(),
            client_secret_hash: None,
            redirect_uris: vec!["https://rp.example.com/cb".into()],
            post_logout_redirect_uris: vec![],
            allowed_scopes: vec!["openid".into()],
            allowed_grants: idwick_core::domain::DEFAULT_OAUTH_GRANTS
                .iter()
                .map(|g| (*g).to_owned())
                .collect(),
            signing_algorithm: idwick_core::domain::SigningAlgorithm::EdDsa,
            is_public: true,
            backchannel_logout_uri: Some("https://rp.example.com/bcl".into()),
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
        tx.create_session(&Session {
            id: other_sso_id,
            user_id,
            session_hash: SecretString::from(sha256_hex("pw-other-sso-token")),
            user_agent: None,
            ip_address: None,
            amr: vec!["pwd".into()],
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
        tx.create_client_session(&OidcClientSession {
            sid: ClientSessionId::new_at(now + Duration::milliseconds(11)),
            session_id: other_sso_id,
            user_id,
            client_id: client_id.clone(),
            created_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
        tx.create_refresh_token(&RefreshToken {
            id: RefreshTokenId::new_at(now + Duration::milliseconds(12)),
            family_id: TokenFamilyId::new_at(now),
            user_id,
            client_id: client_id.clone(),
            token_hash: SecretString::from("pw-change-rt-hash".to_owned()),
            scopes: vec!["openid".into()],
            resource: None,
            expires_at: now + Duration::hours(1),
            used_at: None,
            revoked_at: None,
            created_at: now,
        })
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // 2. Change password -> must revoke refresh token + other OIDC client session + enqueue BCL outbox event.
    let (st_chg, _, chg_body) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/profile/password",
        json!({
            "current_password": "initial-strong-password-123",
            "new_password": "rotated-strong-password-456"
        }),
        Some(&cookie_1),
        Some(&csrf_1),
    )
    .await;
    assert_eq!(st_chg, StatusCode::OK);
    assert_eq!(chg_body["revoked_other_sessions"], 1);

    {
        let mut tx = h.storage.begin().await.unwrap();
        let rt = tx
            .find_refresh_token_by_hash("pw-change-rt-hash")
            .await
            .unwrap()
            .unwrap();
        assert!(
            rt.revoked_at.is_some(),
            "password change must revoke all user refresh tokens"
        );
        let events = tx
            .claim_due_outbox_events(now + Duration::seconds(1), 10)
            .await
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].topic, OUTBOX_TOPIC_BACKCHANNEL_LOGOUT);
        assert_eq!(events[0].payload["client_id"], "pw-bcl-client");
        tx.mark_outbox_delivered(events[0].id, now + Duration::seconds(1))
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    // 3. Bind an OIDC client session to the remaining active SSO session and finish password reset ->
    //    must revoke it and enqueue a BCL outbox event.
    {
        let mut tx = h.storage.begin().await.unwrap();
        let active: Vec<_> = tx
            .list_sessions_for_user(user_id)
            .await
            .unwrap()
            .into_iter()
            .filter(|s| s.revoked_at.is_none())
            .collect();
        assert_eq!(active.len(), 1);
        tx.create_client_session(&OidcClientSession {
            sid: ClientSessionId::new_at(now + Duration::milliseconds(20)),
            session_id: active[0].id,
            user_id,
            client_id: client_id.clone(),
            created_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    h.email_sender.clear();
    let (st_rs, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/reset/start",
        json!({ "email": "bcl-pw@example.com" }),
        None,
        None,
    )
    .await;
    assert_eq!(st_rs, StatusCode::ACCEPTED);
    let token = h.email_sender.sent_messages()[0]
        .text_body
        .split("?token=")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned();

    let (st_rf, _, _) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/reset/finish",
        json!({ "token": token, "new_password": "final-strong-password-789" }),
        None,
        None,
    )
    .await;
    assert_eq!(st_rf, StatusCode::OK);

    {
        let mut tx = h.storage.begin().await.unwrap();
        let events = tx
            .claim_due_outbox_events(now + Duration::seconds(5), 10)
            .await
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].topic, OUTBOX_TOPIC_BACKCHANNEL_LOGOUT);
        assert_eq!(events[0].payload["client_id"], "pw-bcl-client");
        tx.commit().await.unwrap();
    }
}

#[tokio::test]
async fn password_registration_verification_required_has_no_existence_oracle() {
    let h = setup_app_with(|cfg, sender| {
        cfg.password.enabled = true;
        cfg.password.require_email_verification = true;
        cfg.email.provider = EmailProviderKind::Smtp;
        cfg.email.sender = Arc::new(sender);
    })
    .await;

    // 1. Register a brand-new email -> 202 Accepted with email_verification_sent: true.
    let (st_new, _, body_new) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/register",
        json!({ "email": "oracle@example.com", "password": "correct horse battery staple 1" }),
        None,
        None,
    )
    .await;
    assert_eq!(st_new, StatusCode::ACCEPTED);
    assert_eq!(body_new["status"], "verification_required");
    assert_eq!(body_new["email_verification_sent"], true);

    // 2. Register the SAME already-existing email -> MUST return an identical 202 Accepted body
    //    (zero account-existence oracle!).
    let (st_dup, _, body_dup) = send_json(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/register",
        json!({ "email": "oracle@example.com", "password": "correct horse battery staple 2" }),
        None,
        None,
    )
    .await;
    assert_eq!(st_dup, StatusCode::ACCEPTED);
    assert_eq!(body_dup, body_new);
}

#[test]
fn zero_secret_leakage_in_debug_and_dynamic_csp() {
    let sentinel_pw = "SUPER_SECRET_PASSWORD_SENTINEL_999";
    let sentinel_secret = "SUPER_SECRET_CAPTCHA_KEY_999";

    let reg = PasswordRegisterRequest {
        email: "secret@example.com".into(),
        password: sentinel_pw.into(),
        display_name: None,
        return_to: None,
        locale: None,
        anti_abuse: None,
        invite_code: None,
    };
    let login = PasswordLoginRequest {
        email: "secret@example.com".into(),
        password: sentinel_pw.into(),
        return_to: None,
    };
    let reset = PasswordResetFinishRequest {
        token: sentinel_secret.into(),
        new_password: sentinel_pw.into(),
    };
    let change = ProfilePasswordRequest {
        current_password: Some(sentinel_pw.into()),
        new_password: sentinel_pw.into(),
    };
    let del = ProfilePasswordDeleteRequest {
        current_password: sentinel_pw.into(),
    };
    let turnstile =
        TurnstileGuard::new(SecretString::from(sentinel_secret.to_owned()), None, 5).unwrap();
    let hcaptcha = HCaptchaGuard::new(
        SecretString::from(sentinel_secret.to_owned()),
        None,
        None,
        5,
    )
    .unwrap();

    for dbg in [
        format!("{reg:?}"),
        format!("{login:?}"),
        format!("{reset:?}"),
        format!("{change:?}"),
        format!("{del:?}"),
        format!("{turnstile:?}"),
        format!("{hcaptcha:?}"),
    ] {
        assert!(
            !dbg.contains(sentinel_pw),
            "password leaked in Debug: {dbg}"
        );
        assert!(
            !dbg.contains(sentinel_secret),
            "secret leaked in Debug: {dbg}"
        );
    }

    #[cfg(feature = "bundled-ui")]
    {
        // Dynamic CSP checks.
        let mut rt = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
        rt.anti_abuse.provider = AntiAbuseProviderKind::Pow;
        let csp_pow = build_ui_csp_header(&rt);
        assert!(csp_pow.contains("script-src 'self';"));
        assert!(!csp_pow.contains("challenges.cloudflare.com"));

        rt.anti_abuse.provider = AntiAbuseProviderKind::Turnstile;
        let csp_ts = build_ui_csp_header(&rt);
        assert!(csp_ts.contains("https://challenges.cloudflare.com"));

        rt.anti_abuse.provider = AntiAbuseProviderKind::Hcaptcha;
        let csp_hc = build_ui_csp_header(&rt);
        assert!(csp_hc.contains("https://js.hcaptcha.com"));
    }
}
