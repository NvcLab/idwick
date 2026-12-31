//! Security and integration regression tests for Issue #149:
//! - Real-time SSE endpoint (`GET /api/v1/auth/session/events`) auth, headers, push delivery,
//!   and per-session anti-DoS connection limits with RAII cleanup.
//! - `sid`-aware `POST /oauth/introspect` per-device revocation isolation vs M2M tokens.
//! - Immediate `tokio::sync::Notify` wake-up on the transactional outbox dispatcher for
//!   sub-second OIDC Back-Channel Logout delivery.

use std::sync::Arc;
use std::time::{Duration as StdDuration, Instant};

use arc_swap::ArcSwap;
use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, LOCATION, ORIGIN};
use axum::http::{Method, Request, StatusCode};
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use http_body_util::BodyExt;
use idwick_core::clock::{Clock, FakeClock};
#[cfg(feature = "provider-password")]
use idwick_core::domain::{CREDENTIAL_KIND_PASSWORD, UserCredential};
use idwick_core::domain::{
    GRANT_AUTHORIZATION_CODE, GRANT_CLIENT_CREDENTIALS, GRANT_REFRESH_TOKEN, OAuthClient, Session,
    SigningAlgorithm, User, UserAccountStatus, UserRole,
};
use idwick_core::events::RecordingEventBus;
#[cfg(feature = "provider-password")]
use idwick_core::ids::CredentialId;
use idwick_core::ids::{ClientId, SessionId, UserId};
use idwick_core::ports::{AuthPolicy, ClaimsEnricher, Storage};
use idwick_core::secrets::SecretString;
#[cfg(feature = "provider-password")]
use idwick_core::secrets::{ExposeSecret, SecretBox};
#[cfg(feature = "provider-password")]
use idwick_crypto::hash_password;
use idwick_crypto::{
    AesGcmCipher, KeyManager, KeyRotationPolicy, compute_pkce_s256_challenge, generate_master_key,
    hash_client_secret, sha256_hex,
};
use idwick_oidc::{AccountStatusAuthPolicy, OidcService, RbacClaimsEnricher};
use idwick_providers::ProviderRegistry;
use idwick_server::build_router;
use idwick_server::config::RuntimeConfig;
use idwick_server::http::rate_limit::HybridRateLimiter;
use idwick_server::observability::Metrics;
use idwick_server::outbox::{OutboxDispatcher, spawn_outbox_dispatcher_task};
use idwick_server::session_events::{MAX_SSE_PER_SESSION, SessionEventHub};
use idwick_server::state::AppState;
use idwick_storage::{MemoryCache, MemoryStorage};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc, watch};
use tower::ServiceExt;

use crate::common::{TEST_ISSUER, fast_argon2, form_request, read_json, send_json_with_headers};

const CSRF_TOKEN: &str = "kickout-csrf-token-1234567890";
const CLIENT_ID: &str = "kickout-confidential-client";
const CLIENT_SECRET: &str = "kickout-client-secret-super-strong-0123456789";
const REDIRECT_URI: &str = "https://rp.example.com/callback";

struct KickoutHarness {
    app: Router,
    state: AppState,
    storage: Arc<MemoryStorage>,
    clock: Arc<FakeClock>,
    session_events: Arc<SessionEventHub>,
    outbox_wake: Arc<Notify>,
}

async fn setup_harness(backchannel_logout_uri: Option<String>) -> KickoutHarness {
    let clock = Arc::new(FakeClock::new(
        OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap(),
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
    runtime_cfg.password.enabled = true;
    runtime_cfg.password.require_email_verification = false;
    runtime_cfg.password.argon2_params = fast_argon2();
    runtime_cfg.outbound.allow_private_ips = backchannel_logout_uri.is_some();
    runtime_cfg.forward_auth_allowed_origins = vec!["https://app.example.com".to_owned()];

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
        outbox_wake: outbox_wake.clone(),
    };

    let now = clock.now();
    let secret_hash = hash_client_secret(&SecretString::from(CLIENT_SECRET));
    let mut tx = storage.begin().await.unwrap();
    tx.create_oauth_client(&OAuthClient {
        client_id: ClientId::new(CLIENT_ID).unwrap(),
        name: "Kickout RP".to_owned(),
        client_secret_hash: Some(secret_hash),
        redirect_uris: vec![REDIRECT_URI.to_owned()],
        post_logout_redirect_uris: vec![],
        allowed_scopes: vec![
            "openid".to_owned(),
            "profile".to_owned(),
            "email".to_owned(),
            "offline_access".to_owned(),
            "api:read".to_owned(),
        ],
        allowed_grants: vec![
            GRANT_AUTHORIZATION_CODE.to_owned(),
            GRANT_REFRESH_TOKEN.to_owned(),
            GRANT_CLIENT_CREDENTIALS.to_owned(),
        ],
        signing_algorithm: SigningAlgorithm::EdDsa,
        is_public: false,
        backchannel_logout_uri,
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

    let app = build_router(state.clone());
    KickoutHarness {
        app,
        state,
        storage,
        clock,
        session_events,
        outbox_wake,
    }
}

async fn seed_user(h: &KickoutHarness, username: &str, role: UserRole) -> User {
    let now = h.clock.now();
    let user = User {
        id: UserId::new_at(now),
        username: Some(username.to_owned()),
        email: Some(format!("{username}@example.com")),
        email_verified_at: Some(now),
        display_name: Some(username.to_owned()),
        avatar_url: None,
        locale: Some("en".to_owned()),
        zoneinfo: None,
        preferences: json!({}),
        role,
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
    let mut tx = h.storage.begin().await.unwrap();
    tx.create_user(&user).await.unwrap();
    tx.commit().await.unwrap();
    user
}

async fn seed_session(
    h: &KickoutHarness,
    user_id: UserId,
    raw_token: &str,
    impersonated_by: Option<UserId>,
) -> Session {
    let now = h.clock.now();
    let session = Session {
        id: SessionId::new_at(now),
        user_id,
        session_hash: SecretString::from(sha256_hex(raw_token)),
        amr: vec!["pwd".to_owned()],
        auth_time: now,
        acr: idwick_core::domain::ACR_AAL1.to_owned(),
        step_up_at: None,
        impersonated_by,
        impersonation_reason: impersonated_by.map(|_| "support ticket".to_owned()),
        ip_address: Some("203.0.113.10".to_owned()),
        user_agent: Some("TestBrowser/1.0".to_owned()),
        last_seen_at: now,
        expires_at: now + Duration::hours(12),
        revoked_at: None,
        created_at: now,
    };
    let mut tx = h.storage.begin().await.unwrap();
    tx.create_session(&session).await.unwrap();
    tx.commit().await.unwrap();
    session
}

fn cookie_header(raw_token: &str) -> String {
    format!("idwick_session={raw_token}; idwick_csrf={CSRF_TOKEN}")
}

fn basic_auth_header(client_id: &str, client_secret: &str) -> String {
    let encoded = BASE64_STANDARD.encode(format!("{client_id}:{client_secret}"));
    format!("Basic {encoded}")
}

async fn open_sse(app: &Router, raw_token: &str) -> axum::response::Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/auth/session/events")
                .header(COOKIE, cookie_header(raw_token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn next_sse_chunk(body: &mut Body, timeout_ms: u64) -> Option<String> {
    let frame_opt = tokio::time::timeout(StdDuration::from_millis(timeout_ms), body.frame())
        .await
        .ok()?;
    let frame = frame_opt?.ok()?;
    let bytes = frame.into_data().ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

async fn issue_oidc_access_token(h: &KickoutHarness, session_token: &str) -> String {
    let verifier = "pkce-verifier-for-kickout-test-0123456789abcdefghijklmnopqrstuvwxyz";
    let challenge = compute_pkce_s256_challenge(verifier);
    let auth_url = format!(
        "/oauth/authorize?response_type=code&client_id={CLIENT_ID}&redirect_uri={}&scope=openid%20profile&state=st1&code_challenge={challenge}&code_challenge_method=S256",
        url::form_urlencoded::byte_serialize(REDIRECT_URI.as_bytes()).collect::<String>()
    );
    let auth_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(auth_url)
                .header(COOKIE, cookie_header(session_token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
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
        .expect("authorization redirect must include code");

    let mut token_req = form_request(
        "/oauth/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", verifier),
        ],
    );
    token_req.headers_mut().insert(
        AUTHORIZATION,
        basic_auth_header(CLIENT_ID, CLIENT_SECRET).parse().unwrap(),
    );
    let token_resp = h.app.clone().oneshot(token_req).await.unwrap();
    assert_eq!(token_resp.status(), StatusCode::OK);
    let body = read_json(token_resp).await;
    body["access_token"].as_str().unwrap().to_owned()
}

fn decode_jwt_payload(jwt: &str) -> Value {
    let payload_b64 = jwt.split('.').nth(1).unwrap();
    let raw = URL_SAFE_NO_PAD.decode(payload_b64).unwrap();
    serde_json::from_slice(&raw).unwrap()
}

#[tokio::test]
async fn sse_endpoint_rejects_unauthenticated_revoked_and_moderated_sessions() {
    let h = setup_harness(None).await;
    let user = seed_user(&h, "sse-auth-user", UserRole::User).await;

    // 1. Unauthenticated -> 401
    let unauth = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/auth/session/events")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 2. Active session -> 200 text/event-stream with required proxy-safe headers + ready event
    let sess = seed_session(&h, user.id, "sse-active-token", None).await;
    let mut ok_resp = open_sse(&h.app, "sse-active-token").await;
    assert_eq!(ok_resp.status(), StatusCode::OK);
    assert!(
        ok_resp
            .headers()
            .get(CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("text/event-stream")
    );
    assert_eq!(
        ok_resp
            .headers()
            .get(CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap(),
        "no-store"
    );
    assert_eq!(
        ok_resp
            .headers()
            .get("x-accel-buffering")
            .unwrap()
            .to_str()
            .unwrap(),
        "no"
    );
    let ready_frame = next_sse_chunk(ok_resp.body_mut(), 500)
        .await
        .expect("should receive initial ready frame");
    assert!(ready_frame.contains("event: ready"));
    assert!(ready_frame.contains(&sess.id.to_string()));
    drop(ok_resp);

    // 3. Revoked session -> 401
    let mut tx = h.storage.begin().await.unwrap();
    tx.revoke_session(sess.id, h.clock.now()).await.unwrap();
    tx.commit().await.unwrap();
    let revoked_resp = open_sse(&h.app, "sse-active-token").await;
    assert_eq!(revoked_resp.status(), StatusCode::UNAUTHORIZED);

    // 4. Suspended user -> 403 account_suspended
    let _sess2 = seed_session(&h, user.id, "sse-suspended-token", None).await;
    let mut tx = h.storage.begin().await.unwrap();
    tx.suspend_user(user.id, None, None, false, None, h.clock.now())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let susp_resp = open_sse(&h.app, "sse-suspended-token").await;
    assert_eq!(susp_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(read_json(susp_resp).await["code"], "account_suspended");

    // 5. Banned user -> 403 account_banned
    let mut tx = h.storage.begin().await.unwrap();
    tx.ban_user(user.id, None, false, None, h.clock.now())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let ban_resp = open_sse(&h.app, "sse-suspended-token").await;
    assert_eq!(ban_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(read_json(ban_resp).await["code"], "account_banned");
}

#[tokio::test]
async fn sse_push_delivers_instant_kickout_for_session_revocations_and_admin_actions() {
    let h = setup_harness(None).await;
    let admin = seed_user(&h, "kick-admin", UserRole::Admin).await;
    let user = seed_user(&h, "kick-user", UserRole::User).await;

    let _admin_sess = seed_session(&h, admin.id, "admin-tok", None).await;
    let _sess_a = seed_session(&h, user.id, "dev-a-tok", None).await;
    let sess_b = seed_session(&h, user.id, "dev-b-tok", None).await;
    let _sess_c = seed_session(&h, user.id, "dev-c-tok", None).await;

    let mut sse_a = open_sse(&h.app, "dev-a-tok").await;
    let mut sse_b = open_sse(&h.app, "dev-b-tok").await;
    let mut sse_c = open_sse(&h.app, "dev-c-tok").await;
    assert!(
        next_sse_chunk(sse_a.body_mut(), 500)
            .await
            .unwrap()
            .contains("event: ready")
    );
    assert!(
        next_sse_chunk(sse_b.body_mut(), 500)
            .await
            .unwrap()
            .contains("event: ready")
    );
    assert!(
        next_sse_chunk(sse_c.body_mut(), 500)
            .await
            .unwrap()
            .contains("event: ready")
    );

    // 1. Device A revokes Device B -> Device B kicked out in <500ms; Device A & C untouched.
    let revoke_b = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/sessions/{}", sess_b.id))
                .header(COOKIE, cookie_header("dev-a-tok"))
                .header("X-CSRF-Token", CSRF_TOKEN)
                .header(ORIGIN, TEST_ISSUER)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoke_b.status(), StatusCode::OK);

    let b_frame = next_sse_chunk(sse_b.body_mut(), 500)
        .await
        .expect("Device B must receive session_revoked within 500ms");
    assert!(b_frame.contains("event: session_revoked"));
    assert!(b_frame.contains(r#""reason":"revoked""#));
    assert!(
        next_sse_chunk(sse_b.body_mut(), 200).await.is_none(),
        "Device B stream must close immediately after session_revoked"
    );

    // 2. Device A revokes all other sessions -> Device C kicked out; Device A stays alive.
    let revoke_others = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/api/v1/sessions/others")
                .header(COOKIE, cookie_header("dev-a-tok"))
                .header("X-CSRF-Token", CSRF_TOKEN)
                .header(ORIGIN, TEST_ISSUER)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoke_others.status(), StatusCode::OK);

    let c_frame = next_sse_chunk(sse_c.body_mut(), 500)
        .await
        .expect("Device C must receive session_revoked within 500ms");
    assert!(c_frame.contains("event: session_revoked"));
    assert!(c_frame.contains(r#""reason":"revoked""#));

    // 3. Admin force-revokes all user sessions -> Device A kicked out in <500ms.
    let admin_revoke = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/users/{}/revoke-sessions", user.id))
                .header(COOKIE, cookie_header("admin-tok"))
                .header("X-CSRF-Token", CSRF_TOKEN)
                .header(ORIGIN, TEST_ISSUER)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(admin_revoke.status(), StatusCode::OK);

    let a_frame = next_sse_chunk(sse_a.body_mut(), 500)
        .await
        .expect("Device A must receive session_revoked after admin revoke");
    assert!(a_frame.contains("event: session_revoked"));
    assert!(a_frame.contains(r#""reason":"revoked""#));
}

#[tokio::test]
async fn sse_push_delivers_suspend_ban_and_impersonation_end_reasons() {
    let h = setup_harness(None).await;
    let admin = seed_user(&h, "mod-admin", UserRole::Admin).await;
    let user_susp = seed_user(&h, "mod-susp", UserRole::User).await;
    let user_ban = seed_user(&h, "mod-ban", UserRole::User).await;

    let _admin_sess = seed_session(&h, admin.id, "mod-admin-tok", None).await;
    let _susp_sess = seed_session(&h, user_susp.id, "mod-susp-tok", None).await;
    let _ban_sess = seed_session(&h, user_ban.id, "mod-ban-tok", None).await;
    let _imp_sess = seed_session(&h, user_susp.id, "mod-imp-tok", Some(admin.id)).await;

    let mut sse_susp = open_sse(&h.app, "mod-susp-tok").await;
    let mut sse_ban = open_sse(&h.app, "mod-ban-tok").await;
    let mut sse_imp = open_sse(&h.app, "mod-imp-tok").await;
    assert!(
        next_sse_chunk(sse_susp.body_mut(), 500)
            .await
            .unwrap()
            .contains("event: ready")
    );
    assert!(
        next_sse_chunk(sse_ban.body_mut(), 500)
            .await
            .unwrap()
            .contains("event: ready")
    );
    assert!(
        next_sse_chunk(sse_imp.body_mut(), 500)
            .await
            .unwrap()
            .contains("event: ready")
    );

    // 1. Stop impersonation -> impersonated SSE stream gets `impersonation_ended`.
    let stop_imp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/impersonation/stop")
                .header(COOKIE, cookie_header("mod-imp-tok"))
                .header("X-CSRF-Token", CSRF_TOKEN)
                .header(ORIGIN, TEST_ISSUER)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stop_imp.status(), StatusCode::OK);
    let imp_frame = next_sse_chunk(sse_imp.body_mut(), 500)
        .await
        .expect("impersonated tab must receive impersonation_ended");
    assert!(imp_frame.contains(r#""reason":"impersonation_ended""#));

    // 2. Suspend user -> SSE stream gets `suspended`.
    let (susp_status, _, _) = send_json_with_headers(
        &h.app,
        Method::POST,
        &format!("/api/v1/admin/users/{}/suspend", user_susp.id),
        json!({ "permanent": false, "duration_seconds": 3600 }),
        Some(&cookie_header("mod-admin-tok")),
        Some(CSRF_TOKEN),
    )
    .await;
    assert_eq!(susp_status, StatusCode::OK);
    let susp_frame = next_sse_chunk(sse_susp.body_mut(), 500)
        .await
        .expect("suspended user tab must receive suspended reason");
    assert!(susp_frame.contains(r#""reason":"suspended""#));

    // 3. Ban user -> SSE stream gets `banned`.
    let (ban_status, _, _) = send_json_with_headers(
        &h.app,
        Method::POST,
        &format!("/api/v1/admin/users/{}/suspend", user_ban.id),
        json!({ "permanent": true }),
        Some(&cookie_header("mod-admin-tok")),
        Some(CSRF_TOKEN),
    )
    .await;
    assert_eq!(ban_status, StatusCode::OK);
    let ban_frame = next_sse_chunk(sse_ban.body_mut(), 500)
        .await
        .expect("banned user tab must receive banned reason");
    assert!(ban_frame.contains(r#""reason":"banned""#));
}

#[cfg(feature = "provider-password")]
#[tokio::test]
async fn sse_push_delivers_password_changed_to_other_devices() {
    let h = setup_harness(None).await;
    let user = seed_user(&h, "pw-user", UserRole::User).await;
    let now = h.clock.now();
    let old_hash = hash_password(SecretString::from("Old-Password-123456!"), fast_argon2())
        .await
        .unwrap();
    let mut tx = h.storage.begin().await.unwrap();
    tx.create_credential(&UserCredential {
        id: CredentialId::new_at(now),
        user_id: user.id,
        kind: CREDENTIAL_KIND_PASSWORD.to_owned(),
        external_id: user.email.clone(),
        label: None,
        transports: Vec::new(),
        backup_eligible: None,
        backup_state: None,
        secret_data: SecretBox::new(
            old_hash
                .expose_secret()
                .as_bytes()
                .to_vec()
                .into_boxed_slice(),
        ),
        created_at: now,
        last_used_at: None,
    })
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let _sess_a = seed_session(&h, user.id, "pw-dev-a", None).await;
    let _sess_b = seed_session(&h, user.id, "pw-dev-b", None).await;
    let mut sse_b = open_sse(&h.app, "pw-dev-b").await;
    assert!(
        next_sse_chunk(sse_b.body_mut(), 500)
            .await
            .unwrap()
            .contains("event: ready")
    );

    let (change_status, _, _) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/profile/password",
        json!({
            "current_password": "Old-Password-123456!",
            "new_password": "New-Super-Secure-Password-789!"
        }),
        Some(&cookie_header("pw-dev-a")),
        Some(CSRF_TOKEN),
    )
    .await;
    assert_eq!(change_status, StatusCode::OK);

    let b_frame = next_sse_chunk(sse_b.body_mut(), 500)
        .await
        .expect("other device must receive password_changed");
    assert!(b_frame.contains(r#""reason":"password_changed""#));
}

#[tokio::test]
async fn sse_enforces_per_session_connection_cap_and_releases_on_drop() {
    let h = setup_harness(None).await;
    let user = seed_user(&h, "cap-user", UserRole::User).await;
    let sess = seed_session(&h, user.id, "cap-token", None).await;

    let mut open_streams = Vec::new();
    for _ in 0..MAX_SSE_PER_SESSION {
        let mut resp = open_sse(&h.app, "cap-token").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let ready = next_sse_chunk(resp.body_mut(), 500).await.unwrap();
        assert!(ready.contains("event: ready"));
        open_streams.push(resp);
    }
    assert_eq!(
        h.session_events.active_connections_for_session(sess.id),
        MAX_SSE_PER_SESSION
    );

    // (MAX_SSE_PER_SESSION + 1)th concurrent stream -> 429 sse_connection_limit_exceeded.
    let overflow = open_sse(&h.app, "cap-token").await;
    assert_eq!(overflow.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        read_json(overflow).await["code"],
        "sse_connection_limit_exceeded"
    );

    // Dropping one open stream synchronously releases its slot via RAII guard.
    open_streams.pop();
    assert_eq!(
        h.session_events.active_connections_for_session(sess.id),
        MAX_SSE_PER_SESSION - 1
    );

    let replacement = open_sse(&h.app, "cap-token").await;
    assert_eq!(replacement.status(), StatusCode::OK);
    drop(replacement);
    drop(open_streams);
    assert_eq!(h.session_events.active_connections_for_session(sess.id), 0);
}

#[tokio::test]
async fn sid_aware_introspect_revokes_only_target_device_and_preserves_m2m() {
    let h = setup_harness(None).await;
    let user = seed_user(&h, "sid-user", UserRole::User).await;
    let _sess_a = seed_session(&h, user.id, "sid-dev-a", None).await;
    let sess_b = seed_session(&h, user.id, "sid-dev-b", None).await;

    let access_a = issue_oidc_access_token(&h, "sid-dev-a").await;
    let access_b = issue_oidc_access_token(&h, "sid-dev-b").await;
    let claims_a = decode_jwt_payload(&access_a);
    let claims_b = decode_jwt_payload(&access_b);
    assert!(claims_a["sid"].is_string());
    assert!(claims_b["sid"].is_string());
    assert_ne!(claims_a["sid"], claims_b["sid"]);

    // Issue M2M client_credentials token (must omit `sid`).
    let mut m2m_req = form_request(
        "/oauth/token",
        &[("grant_type", "client_credentials"), ("scope", "api:read")],
    );
    m2m_req.headers_mut().insert(
        AUTHORIZATION,
        basic_auth_header(CLIENT_ID, CLIENT_SECRET).parse().unwrap(),
    );
    let m2m_resp = h.app.clone().oneshot(m2m_req).await.unwrap();
    assert_eq!(m2m_resp.status(), StatusCode::OK);
    let m2m_token = read_json(m2m_resp).await["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(decode_jwt_payload(&m2m_token).get("sid").is_none());

    let introspect = |token: String| {
        let app = h.app.clone();
        async move {
            let mut req = form_request("/oauth/introspect", &[("token", &token)]);
            req.headers_mut().insert(
                AUTHORIZATION,
                basic_auth_header(CLIENT_ID, CLIENT_SECRET).parse().unwrap(),
            );
            let resp = app.oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            read_json(resp).await
        }
    };

    // Before revocation: all three tokens are active.
    assert_eq!(introspect(access_a.clone()).await["active"], true);
    assert_eq!(introspect(access_b.clone()).await["active"], true);
    assert_eq!(introspect(m2m_token.clone()).await["active"], true);

    // Revoke ONLY Device B's SSO session from Device A.
    let revoke_b = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/sessions/{}", sess_b.id))
                .header(COOKIE, cookie_header("sid-dev-a"))
                .header("X-CSRF-Token", CSRF_TOKEN)
                .header(ORIGIN, TEST_ISSUER)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoke_b.status(), StatusCode::OK);

    // Device B access token immediately becomes inactive; Device A & M2M stay active!
    assert_eq!(introspect(access_b).await["active"], false);
    assert_eq!(introspect(access_a).await["active"], true);
    assert_eq!(introspect(m2m_token).await["active"], true);

    // ForwardAuth also immediately rejects Device B while allowing Device A.
    let fwd_b = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/auth/forward")
                .header(COOKIE, cookie_header("sid-dev-b"))
                .header("X-Forwarded-Proto", "https")
                .header("X-Forwarded-Host", "app.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fwd_b.status(), StatusCode::UNAUTHORIZED);

    let fwd_a = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/auth/forward")
                .header(COOKIE, cookie_header("sid-dev-a"))
                .header("X-Forwarded-Proto", "https")
                .header("X-Forwarded-Host", "app.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fwd_a.status(), StatusCode::OK);
}

#[tokio::test]
async fn outbox_dispatcher_wakes_immediately_on_notify_for_backchannel_logout() {
    let (bcl_tx, mut bcl_rx) = mpsc::channel::<String>(4);
    let rp_app = Router::new().route(
        "/bcl",
        post(move |body: String| {
            let tx = bcl_tx.clone();
            async move {
                let _ = tx.send(body).await;
                StatusCode::OK
            }
        }),
    );
    let rp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rp_addr = rp_listener.local_addr().unwrap();
    let rp_task = tokio::spawn(async move {
        let _ = axum::serve(rp_listener, rp_app).await;
    });

    let bcl_uri = format!("http://{rp_addr}/bcl");
    let h = setup_harness(Some(bcl_uri)).await;
    let user = seed_user(&h, "bcl-wake-user", UserRole::User).await;
    let _sess = seed_session(&h, user.id, "bcl-wake-tok", None).await;
    let _access_token = issue_oidc_access_token(&h, "bcl-wake-tok").await;

    // Spawn dispatcher with a 60-second poll interval so ONLY `Notify` can deliver in <1s.
    let dispatcher = OutboxDispatcher::new(
        h.storage.clone(),
        h.clock.clone(),
        h.state.key_manager.clone(),
        h.state.runtime_config.clone(),
        h.state.metrics.clone(),
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let dispatcher_handle = spawn_outbox_dispatcher_task(
        dispatcher,
        StdDuration::from_secs(60),
        h.outbox_wake.clone(),
        shutdown_rx,
    );
    // Allow initial immediate interval tick to settle before triggering logout.
    tokio::time::sleep(StdDuration::from_millis(40)).await;

    let started = Instant::now();
    let logout_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/logout")
                .header(COOKIE, cookie_header("bcl-wake-tok"))
                .header("X-CSRF-Token", CSRF_TOKEN)
                .header(ORIGIN, TEST_ISSUER)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout_resp.status(), StatusCode::OK);

    let received_body = tokio::time::timeout(StdDuration::from_secs(2), bcl_rx.recv())
        .await
        .expect("outbox dispatcher must wake immediately on Notify without waiting 60s")
        .expect("RP backchannel logout handler should receive form payload");
    assert!(received_body.starts_with("logout_token="));
    assert!(
        started.elapsed() < StdDuration::from_secs(2),
        "BCL dispatch took {:?}, expected sub-second wake-up",
        started.elapsed()
    );

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(StdDuration::from_secs(2), dispatcher_handle).await;
    rp_task.abort();
}
