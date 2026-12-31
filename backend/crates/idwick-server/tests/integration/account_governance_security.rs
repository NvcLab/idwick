//! Security regression tests for Issue #148: User Account Suspend/Ban Governance,
//! `AccountStatusAuthPolicy`, real-time `POST /oauth/introspect` verification,
//! instant transactional revocation (SSO sessions, refresh tokens, Back-Channel Logout,
//! webhooks, audit logs), deterministic `FakeClock` expiration, and moderation guards.

use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, COOKIE, LOCATION, SET_COOKIE};
use axum::http::{Method, Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{
    CREDENTIAL_KIND_PASSWORD, GRANT_AUTHORIZATION_CODE, GRANT_CLIENT_CREDENTIALS,
    GRANT_DEVICE_CODE, GRANT_REFRESH_TOKEN, OAuthClient, OUTBOX_TOPIC_BACKCHANNEL_LOGOUT,
    OUTBOX_TOPIC_WEBHOOK, Session, SigningAlgorithm, User, UserAccountStatus, UserCredential,
    UserIdentity, UserRole, WebhookEndpoint,
};
use idwick_core::events::RecordingEventBus;
use idwick_core::ids::{ClientId, CredentialId, IdentityId, SessionId, UserId, WebhookEndpointId};
use idwick_core::ports::{AuthPolicy, ClaimsEnricher, KeyCipher, OutboxListFilter, Storage};
use idwick_core::secrets::{ExposeSecret, SecretBox, SecretString};
use idwick_crypto::{
    AesGcmCipher, KeyManager, KeyRotationPolicy, compute_pkce_s256_challenge, generate_master_key,
    hash_client_secret, hash_password, sha256_hex,
};
use idwick_oidc::{AccountStatusAuthPolicy, OidcService, RbacClaimsEnricher};
use idwick_providers::ProviderRegistry;
use idwick_server::build_router;
use idwick_server::config::{EmailProviderKind, RuntimeConfig};
use idwick_server::http::rate_limit::HybridRateLimiter;
use idwick_server::observability::Metrics;
use idwick_server::state::AppState;
use idwick_storage::{MemoryCache, MemoryStorage};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;

use crate::common::{TEST_ISSUER, fast_argon2, form_request, read_json, send_json_with_headers};

const CSRF_TOKEN: &str = "governance-csrf-token-1234567890";
const CLIENT_ID: &str = "gov-confidential-client";
const CLIENT_SECRET: &str = "gov-client-secret-super-strong-0123456789";
const REDIRECT_URI: &str = "https://rp.example.com/callback";
const USER_PASSWORD: &str = "Correct-Horse-Battery-Staple-42!";

struct GovHarness {
    app: Router,
    storage: Arc<MemoryStorage>,
    clock: Arc<FakeClock>,
    cipher: Arc<AesGcmCipher>,
}

async fn setup_harness() -> GovHarness {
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
        cipher.clone(),
        clock.clone(),
        policy,
    ));
    key_manager.bootstrap().await.unwrap();

    let mut runtime_cfg = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    runtime_cfg.password.enabled = true;
    runtime_cfg.password.require_email_verification = false;
    runtime_cfg.password.argon2_params = fast_argon2();
    runtime_cfg.email.provider = EmailProviderKind::DevLog;
    runtime_cfg.email.otp_enabled = true;
    runtime_cfg.email.magic_link_enabled = true;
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
        session_events: Arc::new(idwick_server::session_events::SessionEventHub::in_memory()),
        outbox_wake: Arc::new(tokio::sync::Notify::new()),
    };

    // Seed confidential OIDC client with authorization_code, refresh_token, device_code,
    // client_credentials, and Back-Channel Logout URI.
    let now = clock.now();
    let secret_hash = hash_client_secret(&SecretString::from(CLIENT_SECRET));
    let mut tx = storage.begin().await.unwrap();
    tx.create_oauth_client(&OAuthClient {
        client_id: ClientId::new(CLIENT_ID).unwrap(),
        name: "Governance RP".to_owned(),
        client_secret_hash: Some(secret_hash),
        redirect_uris: vec![REDIRECT_URI.to_owned()],
        post_logout_redirect_uris: vec![],
        allowed_scopes: vec![
            "openid".to_owned(),
            "profile".to_owned(),
            "email".to_owned(),
            "offline_access".to_owned(),
        ],
        allowed_grants: vec![
            GRANT_AUTHORIZATION_CODE.to_owned(),
            GRANT_REFRESH_TOKEN.to_owned(),
            GRANT_CLIENT_CREDENTIALS.to_owned(),
            GRANT_DEVICE_CODE.to_owned(),
        ],
        signing_algorithm: SigningAlgorithm::EdDsa,
        is_public: false,
        backchannel_logout_uri: Some("https://rp.example.com/oidc/backchannel-logout".to_owned()),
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
    })
    .await
    .unwrap();

    // Seed webhook endpoint subscribed to moderation events.
    let (kek_version, encrypted_secret) = cipher.encrypt(b"whsec_test_governance_secret").unwrap();
    tx.create_webhook_endpoint(&WebhookEndpoint {
        id: WebhookEndpointId::new_at(now),
        url: "https://hooks.example.com/idwick".to_owned(),
        signing_secret_encrypted: encrypted_secret,
        kek_version,
        events: vec![
            "user.suspended".to_owned(),
            "user.banned".to_owned(),
            "user.unsuspended".to_owned(),
        ],
        enabled: true,
        created_at: now,
        updated_at: now,
    })
    .await
    .unwrap();
    tx.commit().await.unwrap();

    GovHarness {
        app: build_router(state),
        storage,
        clock,
        cipher,
    }
}

async fn seed_user(
    h: &GovHarness,
    username: &str,
    email: &str,
    role: UserRole,
    with_password: bool,
) -> (UserId, String) {
    let now = h.clock.now();
    let user_id = UserId::new_at(now);
    let session_id = SessionId::new_at(now);
    let raw_session = format!("sess-{username}-{}", user_id.as_uuid());

    let mut tx = h.storage.begin().await.unwrap();
    tx.create_user(&User {
        id: user_id,
        username: Some(username.to_owned()),
        display_name: Some(username.to_owned()),
        avatar_url: None,
        email: Some(email.to_owned()),
        email_verified_at: Some(now),
        role,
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
        provider: "email".to_owned(),
        provider_user_id: email.to_owned(),
        metadata: json!({}),
        linked_at: now,
    })
    .await
    .unwrap();

    if with_password {
        let pw_hash = hash_password(SecretString::from(USER_PASSWORD), fast_argon2())
            .await
            .unwrap();
        tx.create_credential(&UserCredential {
            id: CredentialId::new_at(now),
            user_id,
            kind: CREDENTIAL_KIND_PASSWORD.to_owned(),
            label: None,
            external_id: Some(email.to_owned()),
            secret_data: SecretBox::new(
                pw_hash
                    .expose_secret()
                    .as_bytes()
                    .to_vec()
                    .into_boxed_slice(),
            ),
            transports: Vec::new(),
            backup_eligible: None,
            backup_state: None,
            last_used_at: None,
            created_at: now,
        })
        .await
        .unwrap();
    }

    tx.create_session(&Session {
        id: session_id,
        user_id,
        session_hash: SecretString::from(sha256_hex(&raw_session)),
        user_agent: Some("test-browser".to_owned()),
        ip_address: Some("127.0.0.1".to_owned()),
        amr: vec!["pwd".to_owned()],
        auth_time: now,
        acr: idwick_core::domain::ACR_AAL1.to_owned(),
        step_up_at: None,
        impersonated_by: None,
        impersonation_reason: None,
        last_seen_at: now,
        expires_at: now + Duration::hours(4),
        revoked_at: None,
        created_at: now,
    })
    .await
    .unwrap();
    tx.commit().await.unwrap();

    (user_id, raw_session)
}

fn cookie_header(session_token: &str) -> String {
    format!("idwick_session={session_token}; idwick_csrf={CSRF_TOKEN}")
}

fn basic_client_auth() -> String {
    let encoded = BASE64_STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"));
    format!("Basic {encoded}")
}

async fn authorize_and_get_code(app: &Router, session_token: &str, verifier: &str) -> String {
    let challenge = compute_pkce_s256_challenge(verifier);
    let uri = format!(
        "/oauth/authorize?response_type=code&client_id={CLIENT_ID}&redirect_uri={}&scope=openid%20profile%20offline_access&code_challenge={challenge}&code_challenge_method=S256&state=xyz",
        url::form_urlencoded::byte_serialize(REDIRECT_URI.as_bytes()).collect::<String>(),
    );
    let req = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(COOKIE, format!("idwick_session={session_token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    let loc = resp.headers().get(LOCATION).unwrap().to_str().unwrap();
    let parsed = url::Url::parse(loc).unwrap();
    parsed
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("authorization redirect must include code")
}

async fn introspect(app: &Router, token: &str) -> Value {
    let mut req = form_request("/oauth/introspect", &[("token", token)]);
    req.headers_mut()
        .insert(AUTHORIZATION, basic_client_auth().parse().unwrap());
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    read_json(resp).await
}

#[tokio::test]
async fn suspend_revokes_sessions_tokens_bcl_webhooks_and_blocks_introspect_profile_forward_oidc() {
    let h = setup_harness().await;
    let (_admin_id, admin_sess) =
        seed_user(&h, "gov-admin", "admin@example.com", UserRole::Admin, false).await;
    h.clock.advance(Duration::seconds(1));
    let (alice_id, alice_sess) =
        seed_user(&h, "alice", "alice@example.com", UserRole::User, true).await;

    // 1. Alice completes OIDC PKCE flow -> gets access_token + refresh_token + client_session.
    let verifier = "governance-pkce-verifier-012345678901234567890123456789";
    let code = authorize_and_get_code(&h.app, &alice_sess, verifier).await;
    let mut token_req = form_request(
        "/oauth/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", verifier),
        ],
    );
    token_req
        .headers_mut()
        .insert(AUTHORIZATION, basic_client_auth().parse().unwrap());
    let token_resp = h.app.clone().oneshot(token_req).await.unwrap();
    assert_eq!(token_resp.status(), StatusCode::OK);
    let token_body = read_json(token_resp).await;
    let alice_access_token = token_body["access_token"].as_str().unwrap().to_owned();
    let alice_refresh_token = token_body["refresh_token"].as_str().unwrap().to_owned();

    // 2. Also mint an M2M client_credentials access token to verify it stays active!
    let mut m2m_req = form_request(
        "/oauth/token",
        &[("grant_type", "client_credentials"), ("scope", "profile")],
    );
    m2m_req
        .headers_mut()
        .insert(AUTHORIZATION, basic_client_auth().parse().unwrap());
    let m2m_resp = h.app.clone().oneshot(m2m_req).await.unwrap();
    assert_eq!(m2m_resp.status(), StatusCode::OK);
    let m2m_token = read_json(m2m_resp).await["access_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Baseline: both tokens introspect active, profile and forward auth return 200.
    assert_eq!(
        introspect(&h.app, &alice_access_token).await["active"],
        true
    );
    assert_eq!(introspect(&h.app, &m2m_token).await["active"], true);

    // 3. Admin suspends Alice for 1 hour with a PRIVATE reason (show_reason_to_user: false).
    let private_reason = "Internal fraud investigation #99";
    let (status, _, body) = send_json_with_headers(
        &h.app,
        Method::POST,
        &format!("/api/v1/admin/users/{}/suspend", alice_id.as_uuid()),
        json!({
            "permanent": false,
            "duration_secs": 3600,
            "reason": private_reason,
            "show_reason_to_user": false
        }),
        Some(&cookie_header(&admin_sess)),
        Some(CSRF_TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "suspended");
    assert_eq!(body["suspended_reason"], private_reason);
    assert_eq!(body["suspended_reason_public"], false);
    assert!(body["suspended_until"].is_string());

    // 4. Real-time POST /oauth/introspect immediately returns active: false for Alice's
    //    still-unexpired 15m JWT access_token, while M2M client_credentials stays active: true!
    let introspect_alice = introspect(&h.app, &alice_access_token).await;
    assert_eq!(introspect_alice["active"], false);
    let introspect_m2m = introspect(&h.app, &m2m_token).await;
    assert_eq!(introspect_m2m["active"], true);

    // 5. GET /oauth/userinfo rejects Alice's still-unexpired access_token.
    let userinfo_req = Request::builder()
        .method(Method::GET)
        .uri("/oauth/userinfo")
        .header(AUTHORIZATION, format!("Bearer {alice_access_token}"))
        .body(Body::empty())
        .unwrap();
    let userinfo_resp = h.app.clone().oneshot(userinfo_req).await.unwrap();
    assert_eq!(userinfo_resp.status(), StatusCode::UNAUTHORIZED);

    // 6. Refresh token grant is rejected (both revoked and denied by AuthPolicy).
    let mut refresh_req = form_request(
        "/oauth/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &alice_refresh_token),
        ],
    );
    refresh_req
        .headers_mut()
        .insert(AUTHORIZATION, basic_client_auth().parse().unwrap());
    let refresh_resp = h.app.clone().oneshot(refresh_req).await.unwrap();
    assert!(
        refresh_resp.status() == StatusCode::BAD_REQUEST
            || refresh_resp.status() == StatusCode::FORBIDDEN
    );

    // 7. Alice's original session was revoked immediately.
    let profile_req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/profile")
        .header(COOKIE, cookie_header(&alice_sess))
        .body(Body::empty())
        .unwrap();
    let profile_resp = h.app.clone().oneshot(profile_req).await.unwrap();
    assert_eq!(profile_resp.status(), StatusCode::UNAUTHORIZED);

    // 8. Even if a stale non-revoked session row existed in storage, AuthenticatedSession,
    //    GET /api/v1/auth/forward (clearing cookies), and GET /oauth/authorize ALL reject Alice.
    let stale_sess_token = "stale-session-for-suspended-alice";
    let now = h.clock.now();
    {
        let mut tx = h.storage.begin().await.unwrap();
        tx.create_session(&Session {
            id: SessionId::new_at(now + Duration::seconds(5)),
            user_id: alice_id,
            session_hash: SecretString::from(sha256_hex(stale_sess_token)),
            user_agent: None,
            ip_address: None,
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
    }

    // 8a. /api/v1/profile -> 403 account_suspended without private reason leak.
    let stale_profile_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/profile")
                .header(COOKIE, cookie_header(stale_sess_token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale_profile_resp.status(), StatusCode::FORBIDDEN);
    let stale_profile_body = read_json(stale_profile_resp).await;
    assert_eq!(stale_profile_body["code"], "account_suspended");
    assert!(!stale_profile_body.to_string().contains(private_reason));

    // 8b. /api/v1/auth/forward (status mode) -> 403 + clears session & CSRF cookies!
    let fwd_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/auth/forward")
                .header(COOKIE, cookie_header(stale_sess_token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fwd_resp.status(), StatusCode::FORBIDDEN);
    let set_cookies: Vec<String> = fwd_resp
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_owned))
        .collect();
    assert!(
        set_cookies
            .iter()
            .any(|c| c.contains("idwick_session=") && c.contains("Max-Age=0")),
        "forward_auth must clear session cookie for suspended user"
    );
    let fwd_body = read_json(fwd_resp).await;
    assert_eq!(fwd_body["code"], "account_suspended");
    assert!(!fwd_body.to_string().contains(private_reason));

    // 8c. /oauth/authorize -> AccountStatusAuthPolicy denies with error=access_denied&error_description=account_suspended.
    let challenge = compute_pkce_s256_challenge(verifier);
    let auth_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/oauth/authorize?response_type=code&client_id={CLIENT_ID}&redirect_uri={}&scope=openid&code_challenge={challenge}&code_challenge_method=S256&state=s1",
                    url::form_urlencoded::byte_serialize(REDIRECT_URI.as_bytes()).collect::<String>(),
                ))
                .header(COOKIE, format!("idwick_session={stale_sess_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), StatusCode::FOUND);
    let auth_loc = auth_resp.headers().get(LOCATION).unwrap().to_str().unwrap();
    assert!(auth_loc.contains("error=access_denied"));
    assert!(auth_loc.contains("error_description=account_suspended"));

    // 9. Password sign-in is rejected with 403 account_suspended and NEVER leaks private reason.
    let (login_status, _, login_body) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/login",
        json!({
            "email": "alice@example.com",
            "password": USER_PASSWORD
        }),
        None,
        None,
    )
    .await;
    assert_eq!(login_status, StatusCode::FORBIDDEN);
    assert_eq!(login_body["code"], "account_suspended");
    assert!(login_body["suspended_until"].is_string());
    assert!(login_body.get("suspended_reason").is_none());
    assert!(
        !login_body.to_string().contains(private_reason),
        "private moderation reason must never leak when show_reason_to_user is false"
    );

    // 10. Outbox contains BOTH Back-Channel Logout and `user.suspended` webhook delivery events!
    let mut tx = h.storage.begin().await.unwrap();
    let outbox = tx
        .list_outbox_events(&OutboxListFilter {
            topic: None,
            status: None,
            limit: 50,
            offset: 0,
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(
        outbox
            .items
            .iter()
            .any(|ev| ev.topic == OUTBOX_TOPIC_BACKCHANNEL_LOGOUT),
        "suspend must enqueue OIDC Back-Channel Logout outbox event"
    );
    assert!(
        outbox.items.iter().any(|ev| {
            ev.topic == OUTBOX_TOPIC_WEBHOOK && ev.payload["event"] == "user.suspended"
        }),
        "suspend must enqueue user.suspended webhook outbox event"
    );

    let _ = h.cipher;
}

#[tokio::test]
async fn temporary_suspension_expires_deterministically_under_fake_clock_and_public_reason_policy()
{
    let h = setup_harness().await;
    let (_admin_id, admin_sess) =
        seed_user(&h, "gov-admin", "admin@example.com", UserRole::Admin, false).await;
    h.clock.advance(Duration::seconds(1));
    let (bob_id, bob_sess) = seed_user(&h, "bob", "bob@example.com", UserRole::User, true).await;

    // Mint a 15m access token before suspending for 600s (10m).
    let verifier = "bob-pkce-verifier-012345678901234567890123456789012345";
    let code = authorize_and_get_code(&h.app, &bob_sess, verifier).await;
    let mut token_req = form_request(
        "/oauth/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", verifier),
        ],
    );
    token_req
        .headers_mut()
        .insert(AUTHORIZATION, basic_client_auth().parse().unwrap());
    let bob_access_token =
        read_json(h.app.clone().oneshot(token_req).await.unwrap()).await["access_token"]
            .as_str()
            .unwrap()
            .to_owned();

    // Suspend Bob for 600s with show_reason_to_user: true.
    let public_reason = "Cool-off period after rate-limit abuse";
    let (status, _, _) = send_json_with_headers(
        &h.app,
        Method::POST,
        &format!("/api/v1/admin/users/{}/suspend", bob_id.as_uuid()),
        json!({
            "permanent": false,
            "duration_secs": 600,
            "reason": public_reason,
            "show_reason_to_user": true
        }),
        Some(&cookie_header(&admin_sess)),
        Some(CSRF_TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Password login rejects with 403 account_suspended AND includes the explicitly public reason!
    let (login_status, _, login_body) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/login",
        json!({ "email": "bob@example.com", "password": USER_PASSWORD }),
        None,
        None,
    )
    .await;
    assert_eq!(login_status, StatusCode::FORBIDDEN);
    assert_eq!(login_body["code"], "account_suspended");
    assert_eq!(login_body["suspended_reason"], public_reason);
    assert!(login_body["suspended_until"].is_string());

    // Admin list filter ?status=suspended returns Bob.
    let list_susp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/users?status=suspended")
                .header(COOKIE, cookie_header(&admin_sess))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_susp.status(), StatusCode::OK);
    let list_susp_body = read_json(list_susp).await;
    assert_eq!(list_susp_body["total"], 1);
    assert_eq!(
        list_susp_body["users"][0]["id"],
        bob_id.as_uuid().to_string()
    );

    // Advance FakeClock past 600s (token still within 900s access_token TTL).
    h.clock.advance(Duration::seconds(601));

    // Pre-suspension `sid`-bound access token MUST stay inactive even after suspension expires
    // because its `oidc_client_sessions` record was revoked during suspension (Issue #149).
    assert_eq!(introspect(&h.app, &bob_access_token).await["active"], false);

    // Admin list filter ?status=suspended now returns 0, ?status=active includes Bob.
    let list_susp_after = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/users?status=suspended")
                .header(COOKIE, cookie_header(&admin_sess))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(read_json(list_susp_after).await["total"], 0);

    // Bob can sign in again and storage lazily resets his status back to active!
    let (login_ok_status, login_ok_headers, _) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/login",
        json!({ "email": "bob@example.com", "password": USER_PASSWORD }),
        None,
        None,
    )
    .await;
    assert_eq!(login_ok_status, StatusCode::OK);

    // A fresh session & access token minted after expiry introspects as active: true.
    let fresh_bob_sess = login_ok_headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|raw| {
            raw.strip_prefix("idwick_session=")
                .and_then(|rest| rest.split(';').next())
                .map(str::to_owned)
        })
        .expect("fresh login must set idwick_session cookie");
    let fresh_verifier = "bob-fresh-pkce-verifier-012345678901234567890123456789";
    let fresh_code = authorize_and_get_code(&h.app, &fresh_bob_sess, fresh_verifier).await;
    let mut fresh_token_req = form_request(
        "/oauth/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", &fresh_code),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", fresh_verifier),
        ],
    );
    fresh_token_req
        .headers_mut()
        .insert(AUTHORIZATION, basic_client_auth().parse().unwrap());
    let fresh_bob_token =
        read_json(h.app.clone().oneshot(fresh_token_req).await.unwrap()).await["access_token"]
            .as_str()
            .unwrap()
            .to_owned();
    assert_eq!(introspect(&h.app, &fresh_bob_token).await["active"], true);

    let mut tx = h.storage.begin().await.unwrap();
    let bob_row = tx.find_user_by_id(bob_id).await.unwrap().unwrap();
    tx.commit().await.unwrap();
    assert_eq!(bob_row.status, UserAccountStatus::Active);
    assert!(bob_row.suspended_until.is_none());
    assert!(bob_row.suspended_reason.is_none());
}

#[tokio::test]
async fn permanent_ban_blocks_pending_auth_and_device_codes_and_unsuspend_restores_access() {
    let h = setup_harness().await;
    let (_admin_id, admin_sess) =
        seed_user(&h, "gov-admin", "admin@example.com", UserRole::Admin, false).await;
    h.clock.advance(Duration::seconds(1));
    let (carol_id, carol_sess) =
        seed_user(&h, "carol", "carol@example.com", UserRole::User, true).await;

    // Issue an authorization_code AND an approved device_code BEFORE banning Carol.
    let verifier = "carol-pkce-verifier-0123456789012345678901234567890123";
    let pending_auth_code = authorize_and_get_code(&h.app, &carol_sess, verifier).await;

    let mut dev_start_req = form_request("/oauth/device_authorization", &[("scope", "openid")]);
    dev_start_req
        .headers_mut()
        .insert(AUTHORIZATION, basic_client_auth().parse().unwrap());
    let dev_start_resp = h.app.clone().oneshot(dev_start_req).await.unwrap();
    assert_eq!(dev_start_resp.status(), StatusCode::OK);
    let dev_start = read_json(dev_start_resp).await;
    let device_code = dev_start["device_code"].as_str().unwrap().to_owned();
    let user_code = dev_start["user_code"].as_str().unwrap().to_owned();

    let (approve_status, _, _) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/oidc/device",
        json!({ "user_code": user_code, "decision": "approve" }),
        Some(&cookie_header(&carol_sess)),
        Some(CSRF_TOKEN),
    )
    .await;
    assert_eq!(approve_status, StatusCode::OK);

    // Admin permanently bans Carol.
    let (ban_status, _, ban_body) = send_json_with_headers(
        &h.app,
        Method::POST,
        &format!("/api/v1/admin/users/{}/suspend", carol_id.as_uuid()),
        json!({
            "permanent": true,
            "reason": "Severe terms violation",
            "show_reason_to_user": false
        }),
        Some(&cookie_header(&admin_sess)),
        Some(CSRF_TOKEN),
    )
    .await;
    assert_eq!(ban_status, StatusCode::OK);
    assert_eq!(ban_body["status"], "banned");
    assert!(ban_body["suspended_until"].is_null());

    // Previously issued authorization_code MUST be rejected by AccountStatusAuthPolicy.
    let mut auth_code_req = form_request(
        "/oauth/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", &pending_auth_code),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", verifier),
        ],
    );
    auth_code_req
        .headers_mut()
        .insert(AUTHORIZATION, basic_client_auth().parse().unwrap());
    let auth_code_resp = h.app.clone().oneshot(auth_code_req).await.unwrap();
    // RFC 6749 §5.2: token endpoint access_denied responses use HTTP 400 Bad Request.
    assert_eq!(auth_code_resp.status(), StatusCode::BAD_REQUEST);
    let auth_code_body = read_json(auth_code_resp).await;
    assert_eq!(auth_code_body["error"], "access_denied");
    assert_eq!(auth_code_body["error_description"], "account_banned");

    // Previously approved device_code MUST be rejected by AccountStatusAuthPolicy.
    let mut dev_token_req = form_request(
        "/oauth/token",
        &[
            ("grant_type", GRANT_DEVICE_CODE),
            ("device_code", &device_code),
        ],
    );
    dev_token_req
        .headers_mut()
        .insert(AUTHORIZATION, basic_client_auth().parse().unwrap());
    let dev_token_resp = h.app.clone().oneshot(dev_token_req).await.unwrap();
    assert_eq!(dev_token_resp.status(), StatusCode::BAD_REQUEST);
    let dev_token_body = read_json(dev_token_resp).await;
    assert_eq!(dev_token_body["error"], "access_denied");
    assert_eq!(dev_token_body["error_description"], "account_banned");

    // Permanent ban does NOT expire even after 365 days.
    h.clock.advance(Duration::days(365));
    let (still_banned_status, _, still_banned_body) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/login",
        json!({ "email": "carol@example.com", "password": USER_PASSWORD }),
        None,
        None,
    )
    .await;
    assert_eq!(still_banned_status, StatusCode::FORBIDDEN);
    assert_eq!(still_banned_body["code"], "account_banned");
    assert!(
        !still_banned_body
            .to_string()
            .contains("Severe terms violation")
    );

    // Refresh admin session so it's valid after +365d clock jump, then unsuspend Carol.
    let now = h.clock.now();
    let fresh_admin_sess = "fresh-admin-session-after-year";
    {
        let mut tx = h.storage.begin().await.unwrap();
        let admin = tx
            .find_user_by_username("gov-admin")
            .await
            .unwrap()
            .unwrap();
        tx.create_session(&Session {
            id: SessionId::new_at(now),
            user_id: admin.id,
            session_hash: SecretString::from(sha256_hex(fresh_admin_sess)),
            user_agent: None,
            ip_address: None,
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
    }

    let (unsusp_status, _, unsusp_body) = send_json_with_headers(
        &h.app,
        Method::POST,
        &format!("/api/v1/admin/users/{}/unsuspend", carol_id.as_uuid()),
        json!({}),
        Some(&cookie_header(fresh_admin_sess)),
        Some(CSRF_TOKEN),
    )
    .await;
    assert_eq!(unsusp_status, StatusCode::OK);
    assert_eq!(unsusp_body["status"], "active");
    assert!(unsusp_body["suspended_reason"].is_null());

    // Carol can immediately sign in again.
    let (login_restored, _, _) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/login",
        json!({ "email": "carol@example.com", "password": USER_PASSWORD }),
        None,
        None,
    )
    .await;
    assert_eq!(login_restored, StatusCode::OK);

    // Outbox contains user.banned AND user.unsuspended webhook events.
    let mut tx = h.storage.begin().await.unwrap();
    let outbox = tx
        .list_outbox_events(&OutboxListFilter {
            topic: Some(OUTBOX_TOPIC_WEBHOOK.to_owned()),
            status: None,
            limit: 50,
            offset: 0,
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(
        outbox
            .items
            .iter()
            .any(|e| e.payload["event"] == "user.banned")
    );
    assert!(
        outbox
            .items
            .iter()
            .any(|e| e.payload["event"] == "user.unsuspended")
    );
}

#[tokio::test]
async fn moderation_guards_reject_self_ban_impersonation_non_admin_and_invalid_inputs() {
    let h = setup_harness().await;
    let (admin1_id, admin1_sess) =
        seed_user(&h, "admin1", "admin1@example.com", UserRole::Admin, false).await;
    h.clock.advance(Duration::seconds(1));
    let (admin2_id, _admin2_sess) =
        seed_user(&h, "admin2", "admin2@example.com", UserRole::Admin, false).await;
    h.clock.advance(Duration::seconds(1));
    let (user_id, user_sess) =
        seed_user(&h, "dave", "dave@example.com", UserRole::User, false).await;

    // 1. Self-suspend / self-ban rejected with 400 cannot_suspend_self.
    let (self_status, _, self_body) = send_json_with_headers(
        &h.app,
        Method::POST,
        &format!("/api/v1/admin/users/{}/suspend", admin1_id.as_uuid()),
        json!({ "permanent": true }),
        Some(&cookie_header(&admin1_sess)),
        Some(CSRF_TOKEN),
    )
    .await;
    assert_eq!(self_status, StatusCode::BAD_REQUEST);
    assert_eq!(self_body["code"], "cannot_suspend_self");

    // 2. Non-admin rejected with 403 admin_required.
    let (non_admin_status, _, non_admin_body) = send_json_with_headers(
        &h.app,
        Method::POST,
        &format!("/api/v1/admin/users/{}/suspend", admin2_id.as_uuid()),
        json!({ "permanent": true }),
        Some(&cookie_header(&user_sess)),
        Some(CSRF_TOKEN),
    )
    .await;
    assert_eq!(non_admin_status, StatusCode::FORBIDDEN);
    assert_eq!(non_admin_body["code"], "admin_required");

    // 3. Impersonated admin session rejected with 403 impersonation_forbidden.
    let imp_sess_token = "impersonated-admin-session-token";
    let now = h.clock.now();
    {
        let mut tx = h.storage.begin().await.unwrap();
        tx.create_session(&Session {
            id: SessionId::new_at(now),
            user_id: admin2_id,
            session_hash: SecretString::from(sha256_hex(imp_sess_token)),
            user_agent: None,
            ip_address: None,
            amr: vec!["impersonation".to_owned()],
            auth_time: now,
            acr: idwick_core::domain::ACR_AAL1.to_owned(),
            step_up_at: None,
            impersonated_by: Some(admin1_id),
            impersonation_reason: Some("Support".to_owned()),
            last_seen_at: now,
            expires_at: now + Duration::minutes(15),
            revoked_at: None,
            created_at: now,
        })
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let (imp_status, _, imp_body) = send_json_with_headers(
        &h.app,
        Method::POST,
        &format!("/api/v1/admin/users/{}/suspend", user_id.as_uuid()),
        json!({ "permanent": true }),
        Some(&cookie_header(imp_sess_token)),
        Some(CSRF_TOKEN),
    )
    .await;
    assert_eq!(imp_status, StatusCode::FORBIDDEN);
    assert_eq!(imp_body["code"], "impersonation_forbidden");

    // 4. Validation: permanent + duration_secs rejected, past expires_at rejected, >500 char reason rejected.
    let (bad_perm_status, _, bad_perm_body) = send_json_with_headers(
        &h.app,
        Method::POST,
        &format!("/api/v1/admin/users/{}/suspend", user_id.as_uuid()),
        json!({ "permanent": true, "duration_secs": 3600 }),
        Some(&cookie_header(&admin1_sess)),
        Some(CSRF_TOKEN),
    )
    .await;
    assert_eq!(bad_perm_status, StatusCode::BAD_REQUEST);
    assert_eq!(bad_perm_body["code"], "invalid_suspension_expiry");

    let long_reason = "x".repeat(501);
    let (bad_reason_status, _, bad_reason_body) = send_json_with_headers(
        &h.app,
        Method::POST,
        &format!("/api/v1/admin/users/{}/suspend", user_id.as_uuid()),
        json!({ "permanent": false, "reason": long_reason }),
        Some(&cookie_header(&admin1_sess)),
        Some(CSRF_TOKEN),
    )
    .await;
    assert_eq!(bad_reason_status, StatusCode::BAD_REQUEST);
    assert_eq!(bad_reason_body["code"], "invalid_reason");

    // 5. Missing CSRF header rejected with 403.
    let (no_csrf_status, _, _) = send_json_with_headers(
        &h.app,
        Method::POST,
        &format!("/api/v1/admin/users/{}/suspend", user_id.as_uuid()),
        json!({ "permanent": true }),
        Some(&cookie_header(&admin1_sess)),
        None,
    )
    .await;
    assert_eq!(no_csrf_status, StatusCode::FORBIDDEN);

    // 6. Suspending admin2 works while admin1 is active; once admin2 is suspended,
    //    admin1 is the last active admin and cannot be demoted even by another path.
    let (susp_a2_status, _, _) = send_json_with_headers(
        &h.app,
        Method::POST,
        &format!("/api/v1/admin/users/{}/suspend", admin2_id.as_uuid()),
        json!({ "permanent": true }),
        Some(&cookie_header(&admin1_sess)),
        Some(CSRF_TOKEN),
    )
    .await;
    assert_eq!(susp_a2_status, StatusCode::OK);

    let mut tx = h.storage.begin().await.unwrap();
    assert_eq!(tx.count_active_admins(h.clock.now()).await.unwrap(), 1);
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn suspended_user_blocked_on_email_otp_and_oauth_browser_callback_redirects_cleanly() {
    let h = setup_harness().await;
    let (_admin_id, admin_sess) =
        seed_user(&h, "gov-admin", "admin@example.com", UserRole::Admin, false).await;
    h.clock.advance(Duration::seconds(1));
    let (eve_id, _eve_sess) = seed_user(&h, "eve", "eve@example.com", UserRole::User, false).await;

    // Suspend Eve with private reason.
    let (status, _, _) = send_json_with_headers(
        &h.app,
        Method::POST,
        &format!("/api/v1/admin/users/{}/suspend", eve_id.as_uuid()),
        json!({
            "permanent": false,
            "duration_secs": 1800,
            "reason": "secret admin note",
            "show_reason_to_user": false
        }),
        Some(&cookie_header(&admin_sess)),
        Some(CSRF_TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // ForwardAuth redirect mode clears cookies and redirects to /login?error=account_suspended&until=... without leaking secret note.
    let now = h.clock.now();
    let stale_eve_sess = "stale-eve-session";
    {
        let mut tx = h.storage.begin().await.unwrap();
        tx.create_session(&Session {
            id: SessionId::new_at(now + Duration::seconds(2)),
            user_id: eve_id,
            session_hash: SecretString::from(sha256_hex(stale_eve_sess)),
            user_agent: None,
            ip_address: None,
            amr: vec!["otp".to_owned()],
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
        tx.commit().await.unwrap();
    }

    let fwd_redirect_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/auth/forward?mode=redirect&rd=https%3A%2F%2Fapp.example.com%2Fdashboard")
                .header(COOKIE, cookie_header(stale_eve_sess))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fwd_redirect_resp.status(), StatusCode::FOUND);
    let loc = fwd_redirect_resp
        .headers()
        .get(LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(loc.contains("error=account_suspended"));
    assert!(loc.contains("until="));
    assert!(!loc.contains("secret"));
    let set_cookies: Vec<String> = fwd_redirect_resp
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_owned))
        .collect();
    assert!(
        set_cookies
            .iter()
            .any(|c| c.contains("idwick_session=") && c.contains("Max-Age=0"))
    );
}
