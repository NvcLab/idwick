use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, COOKIE, LOCATION, PRAGMA, RETRY_AFTER, SET_COOKIE,
};
use axum::http::{Method, Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use idwick_core::CoreError;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{OAuthClient, Session, User, UserRole};
use idwick_core::events::{DomainEvent, EventBus, RecordingEventBus};
use idwick_core::ids::{ClientId, SessionId, UserId};
use idwick_core::ports::{
    AuthPolicy, AuthPolicyContext, AuthPolicyDecision, ClaimsContext, ClaimsEnricher, KeyCipher,
    NoopAuthPolicy, NoopClaimsEnricher, Storage,
};
use idwick_core::secrets::SecretString;
use idwick_crypto::{
    AesGcmCipher, JwtValidation, KeyManager, KeyRotationPolicy, SigningAlgorithm,
    compute_pkce_s256_challenge, hash_client_secret, sha256_hex,
};
use idwick_oidc::{AccessTokenClaims, IdTokenClaims, OidcService};
use idwick_providers::ProviderRegistry;
use idwick_server::build_router;
use idwick_server::config::RuntimeConfig;
use idwick_server::http::rate_limit::HybridRateLimiter;
use idwick_server::state::AppState;
use idwick_storage::{MemoryCache, MemoryStorage};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tokio::task::JoinSet;
use tower::ServiceExt;
use tracing::instrument::WithSubscriber;
use url::Url;

use crate::common::{LogBuffer, TEST_ISSUER, TEST_KEK_HEX, form_request, read_json};

const PUBLIC_CLIENT_ID: &str = "spa-app";
const CONF_CLIENT_ID: &str = "web-backend";
const CONF_CLIENT_SECRET: &str = "super-secret-confidential-client-key-2026";
const REDIRECT_URI: &str = "https://app.example.com/callback";
const LOGOUT_URI: &str = "https://app.example.com/logged-out";
const SESSION_TOKEN: &str = "raw-browser-session-secret-token-xyz987654321";
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

struct TestHarness {
    state: AppState,
    storage: Arc<MemoryStorage>,
    cache: Arc<MemoryCache>,
    clock: Arc<FakeClock>,
    events: Arc<RecordingEventBus>,
    key_manager: Arc<KeyManager>,
    user: User,
}

async fn make_harness_with_hooks(
    runtime_cfg: RuntimeConfig,
    enricher: Arc<dyn ClaimsEnricher>,
    policy: Arc<dyn AuthPolicy>,
) -> TestHarness {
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

    // Seed user, active session, public client, and confidential client.
    let user = User {
        id: UserId::new_at(base_now),
        username: Some("alice".into()),
        display_name: Some("Alice Example".into()),
        avatar_url: Some("https://cdn.example.com/alice.png".into()),
        email: Some("alice@example.com".into()),
        email_verified_at: Some(base_now - Duration::days(1)),
        role: UserRole::Admin,
        status: idwick_core::domain::UserAccountStatus::Active,
        suspended_until: None,
        suspended_reason: None,
        suspended_reason_public: false,
        suspended_by: None,
        suspended_at: None,
        deletion_requested_at: None,
        scheduled_deletion_at: None,
        locale: Some("en-US".into()),
        zoneinfo: Some("Europe/Berlin".into()),
        preferences: json!({}),
        created_at: base_now,
        updated_at: base_now,
    };

    let session = Session {
        id: SessionId::new_at(base_now),
        user_id: user.id,
        session_hash: SecretString::from(sha256_hex(SESSION_TOKEN)),
        user_agent: Some("TestBrowser/1.0".into()),
        ip_address: Some("198.51.100.10".into()),
        amr: Vec::new(),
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

    let public_client = OAuthClient {
        client_id: ClientId::new(PUBLIC_CLIENT_ID).unwrap(),
        name: "SPA App".into(),
        client_secret_hash: None,
        redirect_uris: vec![REDIRECT_URI.into()],
        post_logout_redirect_uris: vec![LOGOUT_URI.into()],
        allowed_scopes: vec![
            "openid".into(),
            "profile".into(),
            "email".into(),
            "offline_access".into(),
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
        created_at: base_now,
        updated_at: base_now,
    };

    let conf_client = OAuthClient {
        client_id: ClientId::new(CONF_CLIENT_ID).unwrap(),
        name: "Confidential Web Backend".into(),
        client_secret_hash: Some(hash_client_secret(&SecretString::from(CONF_CLIENT_SECRET))),
        redirect_uris: vec![REDIRECT_URI.into()],
        post_logout_redirect_uris: vec![LOGOUT_URI.into()],
        allowed_scopes: vec![
            "openid".into(),
            "profile".into(),
            "email".into(),
            "offline_access".into(),
        ],
        allowed_grants: idwick_core::domain::DEFAULT_OAUTH_GRANTS
            .iter()
            .map(|g| (*g).to_owned())
            .collect(),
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

    {
        let mut tx = storage.begin().await.unwrap();
        tx.create_user(&user).await.unwrap();
        tx.create_session(&session).await.unwrap();
        tx.upsert_oauth_client(&public_client).await.unwrap();
        tx.upsert_oauth_client(&conf_client).await.unwrap();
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
        enricher,
        policy,
    ));
    let providers = Arc::new(ProviderRegistry::new());

    let state = AppState {
        storage: storage.clone(),
        cache: cache.clone(),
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
        storage,
        cache,
        clock,
        events,
        key_manager,
        user,
    }
}

async fn make_harness() -> TestHarness {
    let runtime = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    make_harness_with_hooks(
        runtime,
        Arc::new(NoopClaimsEnricher),
        Arc::new(NoopAuthPolicy),
    )
    .await
}

fn authorize_uri(
    client_id: &str,
    redirect_uri: &str,
    scope: &str,
    state: Option<&str>,
    nonce: Option<&str>,
    code_challenge: Option<&str>,
    code_challenge_method: Option<&str>,
) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", scope);
    if let Some(s) = state {
        ser.append_pair("state", s);
    }
    if let Some(n) = nonce {
        ser.append_pair("nonce", n);
    }
    if let Some(cc) = code_challenge {
        ser.append_pair("code_challenge", cc);
    }
    if let Some(ccm) = code_challenge_method {
        ser.append_pair("code_challenge_method", ccm);
    }
    format!("/oauth/authorize?{}", ser.finish())
}

fn extract_query_param(location: &str, key: &str) -> Option<String> {
    let parsed = Url::parse(location).unwrap();
    parsed
        .query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

async fn obtain_auth_code(app: &axum::Router, client_id: &str, state: &str, nonce: &str) -> String {
    let challenge = compute_pkce_s256_challenge(PKCE_VERIFIER);
    let uri = authorize_uri(
        client_id,
        REDIRECT_URI,
        "openid profile email offline_access",
        Some(state),
        Some(nonce),
        Some(&challenge),
        Some("S256"),
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&uri)
                .header(COOKIE, format!("idwick_session={SESSION_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    let location = resp.headers().get(LOCATION).unwrap().to_str().unwrap();
    assert_eq!(
        extract_query_param(location, "state").as_deref(),
        Some(state)
    );
    extract_query_param(location, "code").unwrap()
}

#[tokio::test]
async fn end_to_end_oidc_authorization_code_pkce_userinfo_refresh_revoke_and_logout() {
    let h = make_harness().await;
    let app = build_router(h.state.clone());

    // 1. OIDC Discovery document.
    let disc_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/openid-configuration")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(disc_resp.status(), StatusCode::OK);
    let disc = read_json(disc_resp).await;
    assert_eq!(disc["issuer"], TEST_ISSUER);
    assert_eq!(
        disc["authorization_endpoint"],
        format!("{TEST_ISSUER}/oauth/authorize")
    );
    assert_eq!(disc["token_endpoint"], format!("{TEST_ISSUER}/oauth/token"));
    assert_eq!(
        disc["userinfo_endpoint"],
        format!("{TEST_ISSUER}/oauth/userinfo")
    );
    assert_eq!(
        disc["jwks_uri"],
        format!("{TEST_ISSUER}/.well-known/jwks.json")
    );
    assert_eq!(
        disc["revocation_endpoint"],
        format!("{TEST_ISSUER}/oauth/revoke")
    );
    assert_eq!(
        disc["end_session_endpoint"],
        format!("{TEST_ISSUER}/oauth/logout")
    );
    assert_eq!(disc["code_challenge_methods_supported"], json!(["S256"]));

    // 2. Unauthenticated /oauth/authorize in headless mode returns 401 login_required.
    let challenge = compute_pkce_s256_challenge(PKCE_VERIFIER);
    let unauth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(authorize_uri(
                    CONF_CLIENT_ID,
                    REDIRECT_URI,
                    "openid profile email",
                    Some("st-unauth"),
                    Some("nonce-1"),
                    Some(&challenge),
                    Some("S256"),
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(read_json(unauth_resp).await["error"], "login_required");

    // 3. Authenticated /oauth/authorize issues single-use auth_code preserving state & nonce.
    let code = obtain_auth_code(&app, CONF_CLIENT_ID, "csrf-state-123", "oidc-nonce-456").await;

    // 4. Exchange auth_code at /oauth/token using client_secret_basic.
    let basic = BASE64_STANDARD.encode(format!("{CONF_CLIENT_ID}:{CONF_CLIENT_SECRET}"));
    let mut tok_req = form_request(
        "/oauth/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", PKCE_VERIFIER),
        ],
    );
    tok_req
        .headers_mut()
        .insert(AUTHORIZATION, format!("Basic {basic}").parse().unwrap());

    let tok_resp = app.clone().oneshot(tok_req).await.unwrap();
    assert_eq!(tok_resp.status(), StatusCode::OK);
    assert_eq!(tok_resp.headers().get(CACHE_CONTROL).unwrap(), "no-store");
    let tokens = read_json(tok_resp).await;
    let access_token = tokens["access_token"].as_str().unwrap().to_owned();
    let id_token = tokens["id_token"].as_str().unwrap().to_owned();
    let refresh_token_1 = tokens["refresh_token"].as_str().unwrap().to_owned();
    assert_eq!(tokens["token_type"], "Bearer");
    assert_eq!(tokens["expires_in"], 900);

    // Verify id_token signature, nonce, issuer, and subject via KeyManager.
    let id_val = JwtValidation {
        validate_exp: false,
        validate_aud: false,
        ..Default::default()
    };
    let decoded_id = h
        .key_manager
        .verify_jwt::<IdTokenClaims>(&id_token, &id_val)
        .await
        .unwrap();
    assert_eq!(decoded_id.claims.iss, TEST_ISSUER);
    assert_eq!(decoded_id.claims.sub, h.user.id.to_string());
    assert_eq!(decoded_id.claims.aud, CONF_CLIENT_ID);
    assert_eq!(decoded_id.claims.nonce.as_deref(), Some("oidc-nonce-456"));
    assert!(decoded_id.claims.at_hash.is_some());

    // 5. GET /oauth/userinfo returns standard OIDC claims.
    let ui_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/oauth/userinfo")
                .header(AUTHORIZATION, format!("Bearer {access_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ui_resp.status(), StatusCode::OK);
    let ui_json = read_json(ui_resp).await;
    assert_eq!(ui_json["sub"], h.user.id.to_string());
    assert_eq!(ui_json["preferred_username"], "alice");
    assert_eq!(ui_json["name"], "Alice Example");
    assert_eq!(ui_json["picture"], "https://cdn.example.com/alice.png");
    assert_eq!(ui_json["email"], "alice@example.com");
    assert_eq!(ui_json["email_verified"], true);
    assert_eq!(ui_json["locale"], "en-US");
    assert_eq!(ui_json["zoneinfo"], "Europe/Berlin");
    assert_eq!(ui_json["role"], "admin");

    // 6. Access token expiration via FakeClock -> 401 invalid_token.
    h.clock.advance(Duration::seconds(901));
    let expired_ui = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/oauth/userinfo")
                .header(AUTHORIZATION, format!("Bearer {access_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(expired_ui.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(read_json(expired_ui).await["error"], "invalid_token");

    // 7. Refresh token rotation works and returns a new refresh_token.
    let mut ref_req = form_request(
        "/oauth/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh_token_1),
        ],
    );
    ref_req
        .headers_mut()
        .insert(AUTHORIZATION, format!("Basic {basic}").parse().unwrap());
    let ref_resp = app.clone().oneshot(ref_req).await.unwrap();
    assert_eq!(ref_resp.status(), StatusCode::OK);
    let ref_tokens = read_json(ref_resp).await;
    let refresh_token_2 = ref_tokens["refresh_token"].as_str().unwrap().to_owned();
    assert_ne!(refresh_token_1, refresh_token_2);

    // 8. POST /oauth/revoke revokes refresh_token_2; subsequent refresh fails.
    let mut rev_req = form_request("/oauth/revoke", &[("token", &refresh_token_2)]);
    rev_req
        .headers_mut()
        .insert(AUTHORIZATION, format!("Basic {basic}").parse().unwrap());
    let rev_resp = app.clone().oneshot(rev_req).await.unwrap();
    assert_eq!(rev_resp.status(), StatusCode::OK);

    let mut post_rev_ref = form_request(
        "/oauth/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh_token_2),
        ],
    );
    post_rev_ref
        .headers_mut()
        .insert(AUTHORIZATION, format!("Basic {basic}").parse().unwrap());
    let post_rev_resp = app.clone().oneshot(post_rev_ref).await.unwrap();
    assert_eq!(post_rev_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(post_rev_resp).await["error"], "invalid_grant");

    // 9. GET /oauth/logout (RP-Initiated Logout) revokes session, clears cookie, redirects with state.
    let logout_query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("id_token_hint", &id_token)
        .append_pair("post_logout_redirect_uri", LOGOUT_URI)
        .append_pair("state", "logout-state-99")
        .finish();
    let logout_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/oauth/logout?{logout_query}"))
                .header(COOKIE, format!("idwick_session={SESSION_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout_resp.status(), StatusCode::FOUND);
    let loc = logout_resp
        .headers()
        .get(LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(loc, format!("{LOGOUT_URI}?state=logout-state-99"));
    let set_cookie = logout_resp
        .headers()
        .get(SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(set_cookie.contains("idwick_session=;"));
    assert!(set_cookie.contains("Max-Age=0"));
    assert!(h.events.snapshot().iter().any(
        |e| matches!(e, DomainEvent::SessionRevoked { user_id, .. } if *user_id == h.user.id)
    ));
}

#[tokio::test]
async fn open_redirect_attacks_rejected_without_redirecting() {
    let h = make_harness().await;
    let app = build_router(h.state.clone());
    let challenge = compute_pkce_s256_challenge(PKCE_VERIFIER);

    let attacks = [
        "https://evil.example.com/callback",
        "https://app.example.com.evil.com/callback",
        "https://app.example.com/callback/../evil",
        "https://app.example.com/callback/%2e%2e/evil",
        "https://app.example.com/callback?extra=1",
        "https://app.example.com/callback#frag",
        "javascript:alert(1)",
        "//evil.com/callback",
        "/callback",
    ];

    for bad_uri in attacks {
        // Test /oauth/authorize
        let auth_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(authorize_uri(
                        PUBLIC_CLIENT_ID,
                        bad_uri,
                        "openid",
                        Some("st"),
                        None,
                        Some(&challenge),
                        Some("S256"),
                    ))
                    .header(COOKIE, format!("idwick_session={SESSION_TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            auth_resp.status(),
            StatusCode::BAD_REQUEST,
            "authorize must return 400 for {bad_uri}"
        );
        assert!(
            auth_resp.headers().get(LOCATION).is_none(),
            "authorize must NEVER redirect for {bad_uri}"
        );
        assert_eq!(read_json(auth_resp).await["error"], "invalid_request");

        // Test /oauth/logout
        let logout_q = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", PUBLIC_CLIENT_ID)
            .append_pair("post_logout_redirect_uri", bad_uri)
            .finish();
        let logout_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/oauth/logout?{logout_q}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            logout_resp.status(),
            StatusCode::BAD_REQUEST,
            "logout must return 400 for {bad_uri}"
        );
        assert!(
            logout_resp.headers().get(LOCATION).is_none(),
            "logout must NEVER redirect for {bad_uri}"
        );
        assert_eq!(read_json(logout_resp).await["error"], "invalid_request");
    }
}

#[tokio::test]
async fn pkce_missing_plain_and_wrong_verifier_are_rejected() {
    let h = make_harness().await;
    let app = build_router(h.state.clone());

    // 1. Missing code_challenge redirects with invalid_request.
    let no_pkce = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(authorize_uri(
                    PUBLIC_CLIENT_ID,
                    REDIRECT_URI,
                    "openid",
                    Some("s1"),
                    None,
                    None,
                    None,
                ))
                .header(COOKIE, format!("idwick_session={SESSION_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_pkce.status(), StatusCode::FOUND);
    let loc = no_pkce.headers().get(LOCATION).unwrap().to_str().unwrap();
    assert_eq!(
        extract_query_param(loc, "error").as_deref(),
        Some("invalid_request")
    );
    assert_eq!(extract_query_param(loc, "state").as_deref(), Some("s1"));

    // 2. code_challenge_method=plain is rejected.
    let plain_pkce = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(authorize_uri(
                    PUBLIC_CLIENT_ID,
                    REDIRECT_URI,
                    "openid",
                    Some("s2"),
                    None,
                    Some(PKCE_VERIFIER),
                    Some("plain"),
                ))
                .header(COOKIE, format!("idwick_session={SESSION_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(plain_pkce.status(), StatusCode::FOUND);
    let loc2 = plain_pkce
        .headers()
        .get(LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(
        extract_query_param(loc2, "error").as_deref(),
        Some("invalid_request")
    );

    // 3. Wrong code_verifier at /oauth/token is rejected.
    let code = obtain_auth_code(&app, PUBLIC_CLIENT_ID, "s3", "n3").await;
    let bad_exchange = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("client_id", PUBLIC_CLIENT_ID),
                ("code", &code),
                ("redirect_uri", REDIRECT_URI),
                (
                    "code_verifier",
                    "wrong-verifier-with-valid-length-43-characters-0000",
                ),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(bad_exchange.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(bad_exchange).await["error"], "invalid_grant");
}

#[tokio::test]
async fn auth_code_concurrent_replay_and_fake_clock_expiration() {
    let h = make_harness().await;
    let app = build_router(h.state.clone());

    // 1. Concurrent replay race: strictly 1 of 12 callers wins via atomic GETDEL.
    let code = obtain_auth_code(&app, PUBLIC_CLIENT_ID, "race", "n-race").await;
    let mut set = JoinSet::new();
    for _ in 0..12 {
        let router = app.clone();
        let c = code.clone();
        set.spawn(async move {
            let resp = router
                .oneshot(form_request(
                    "/oauth/token",
                    &[
                        ("grant_type", "authorization_code"),
                        ("client_id", PUBLIC_CLIENT_ID),
                        ("code", &c),
                        ("redirect_uri", REDIRECT_URI),
                        ("code_verifier", PKCE_VERIFIER),
                    ],
                ))
                .await
                .unwrap();
            resp.status()
        });
    }

    let mut ok_count = 0usize;
    let mut bad_count = 0usize;
    while let Some(res) = set.join_next().await {
        let status = res.unwrap();
        assert!(
            status == StatusCode::OK || status == StatusCode::BAD_REQUEST,
            "unexpected status in auth_code race: {status}"
        );
        if status == StatusCode::OK {
            ok_count += 1;
        } else {
            bad_count += 1;
        }
    }
    assert_eq!(
        ok_count, 1,
        "strictly one concurrent auth_code exchange must succeed"
    );
    assert_eq!(bad_count, 11);

    // 2. Deterministic expiration via FakeClock (60s TTL -> advance 61s).
    let expiring_code = obtain_auth_code(&app, PUBLIC_CLIENT_ID, "exp", "n-exp").await;
    h.clock.advance(Duration::seconds(61));

    let exp_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("client_id", PUBLIC_CLIENT_ID),
                ("code", &expiring_code),
                ("redirect_uri", REDIRECT_URI),
                ("code_verifier", PKCE_VERIFIER),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(exp_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(exp_resp).await["error"], "invalid_grant");
}

#[tokio::test]
async fn refresh_token_reuse_revokes_entire_family_audits_and_emits_event() {
    let h = make_harness().await;
    let app = build_router(h.state.clone());

    let code = obtain_auth_code(&app, PUBLIC_CLIENT_ID, "rt-st", "rt-nonce").await;
    let tok_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("client_id", PUBLIC_CLIENT_ID),
                ("code", &code),
                ("redirect_uri", REDIRECT_URI),
                ("code_verifier", PKCE_VERIFIER),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(tok_resp.status(), StatusCode::OK);
    let rt1 = read_json(tok_resp).await["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Legitimate rotation: rt1 -> rt2.
    let rot_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("client_id", PUBLIC_CLIENT_ID),
                ("refresh_token", &rt1),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(rot_resp.status(), StatusCode::OK);
    let rt2 = read_json(rot_resp).await["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Attacker replays spent rt1 -> triggers family-wide revocation!
    let replay_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("client_id", PUBLIC_CLIENT_ID),
                ("refresh_token", &rt1),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(replay_resp).await["error"], "invalid_grant");

    // Newly rotated rt2 must ALSO be blocked now because the entire family was revoked.
    let blocked_rt2 = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("client_id", PUBLIC_CLIENT_ID),
                ("refresh_token", &rt2),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(blocked_rt2.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(blocked_rt2).await["error"], "invalid_grant");

    // Verify synchronous audit_logs entry and DomainEvent::RefreshTokenReused.
    let mut tx = h.storage.begin().await.unwrap();
    let logs = tx.list_audit_logs_for_user(h.user.id, 20).await.unwrap();
    tx.commit().await.unwrap();
    assert!(
        logs.iter()
            .any(|l| l.event_type == "oidc.refresh_token_reused"),
        "expected synchronous oidc.refresh_token_reused audit log"
    );
    assert!(
        h.events
            .snapshot()
            .iter()
            .any(|e| matches!(e, DomainEvent::RefreshTokenReused { user_id, .. } if *user_id == h.user.id)),
        "expected DomainEvent::RefreshTokenReused"
    );
}

#[tokio::test]
async fn rate_limiting_blocks_spoofed_xff_and_falls_back_when_valkey_down() {
    let mut runtime = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    runtime.trusted_proxies = vec!["10.0.0.0/8".parse().unwrap()];
    runtime.rate_limit.token_max_requests = 2;
    runtime.rate_limit.token_window_secs = 60;

    let h = make_harness_with_hooks(
        runtime,
        Arc::new(NoopClaimsEnricher),
        Arc::new(NoopAuthPolicy),
    )
    .await;
    let app = build_router(h.state.clone());

    // 1. Untrusted peer tries to spoof X-Forwarded-For on every request -> still hits 429 on 3rd.
    let untrusted_peer: SocketAddr = "203.0.113.50:40000".parse().unwrap();
    for i in 1..=3 {
        let mut req = form_request("/oauth/token", &[("grant_type", "unknown")]);
        req.extensions_mut().insert(ConnectInfo(untrusted_peer));
        req.headers_mut().insert(
            "x-forwarded-for",
            format!("198.51.100.{i}").parse().unwrap(),
        );
        let resp = app.clone().oneshot(req).await.unwrap();
        if i <= 2 {
            assert_ne!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        } else {
            assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
            assert!(resp.headers().contains_key(RETRY_AFTER));
            assert_eq!(read_json(resp).await["error"], "temporarily_unavailable");
        }
    }

    // 2. Trusted proxy forwarding distinct client IPs gets separate buckets.
    let trusted_peer: SocketAddr = "10.0.0.2:40001".parse().unwrap();
    for client_octet in 1..=3 {
        let mut req = form_request("/oauth/token", &[("grant_type", "unknown")]);
        req.extensions_mut().insert(ConnectInfo(trusted_peer));
        req.headers_mut().insert(
            "x-forwarded-for",
            format!("198.51.100.{client_octet}").parse().unwrap(),
        );
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_ne!(
            resp.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "distinct client IPs behind trusted proxy must not share a bucket"
        );
    }

    // 3. Valkey unavailable -> automatic fallback to local in-memory governor still enforces 429!
    h.cache.set_healthy(false);
    let fallback_peer: SocketAddr = "198.51.100.200:50000".parse().unwrap();
    let mut hit_429 = false;
    for _ in 0..5 {
        let mut req = form_request("/oauth/token", &[("grant_type", "unknown")]);
        req.extensions_mut().insert(ConnectInfo(fallback_peer));
        let resp = app.clone().oneshot(req).await.unwrap();
        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            hit_429 = true;
            break;
        }
    }
    assert!(
        hit_429,
        "local in-memory governor fallback must enforce 429 when Valkey is down"
    );
}

struct CustomClaimsEnricher;

#[async_trait]
impl ClaimsEnricher for CustomClaimsEnricher {
    async fn enrich(
        &self,
        _ctx: &ClaimsContext,
    ) -> Result<idwick_core::ports::EnrichedClaims, CoreError> {
        let mut map = BTreeMap::new();
        map.insert("org_id".into(), json!("acme-corp"));
        // Attempt to overwrite reserved claim must be ignored.
        map.insert("sub".into(), json!("attacker-override"));
        Ok(idwick_core::ports::EnrichedClaims {
            access_token: map.clone(),
            id_token: map.clone(),
            userinfo: map,
        })
    }
}

struct DenyPolicy;

#[async_trait]
impl AuthPolicy for DenyPolicy {
    async fn evaluate(&self, _ctx: &AuthPolicyContext) -> Result<AuthPolicyDecision, CoreError> {
        Ok(AuthPolicyDecision::Deny {
            reason: "blocked by policy".into(),
        })
    }
}

#[tokio::test]
async fn claims_enricher_and_auth_policy_hooks_are_enforced() {
    // 1. ClaimsEnricher adds custom claims and cannot overwrite reserved claims.
    let runtime = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    let h = make_harness_with_hooks(
        runtime,
        Arc::new(CustomClaimsEnricher),
        Arc::new(NoopAuthPolicy),
    )
    .await;
    let app = build_router(h.state.clone());

    let code = obtain_auth_code(&app, PUBLIC_CLIENT_ID, "hook-st", "hook-n").await;
    let tok_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("client_id", PUBLIC_CLIENT_ID),
                ("code", &code),
                ("redirect_uri", REDIRECT_URI),
                ("code_verifier", PKCE_VERIFIER),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(tok_resp.status(), StatusCode::OK);
    let access_token = read_json(tok_resp).await["access_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let val = JwtValidation {
        validate_exp: false,
        validate_aud: false,
        ..Default::default()
    };
    let decoded = h
        .key_manager
        .verify_jwt::<AccessTokenClaims>(&access_token, &val)
        .await
        .unwrap();
    assert_eq!(decoded.claims.sub, h.user.id.to_string());
    assert_eq!(
        decoded.claims.extra.get("org_id"),
        Some(&json!("acme-corp"))
    );

    // 2. AuthPolicy::Deny rejects /oauth/authorize with access_denied redirect.
    let runtime2 = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    let h2 =
        make_harness_with_hooks(runtime2, Arc::new(NoopClaimsEnricher), Arc::new(DenyPolicy)).await;
    let app2 = build_router(h2.state.clone());
    let challenge = compute_pkce_s256_challenge(PKCE_VERIFIER);
    let resp = app2
        .oneshot(
            Request::builder()
                .uri(authorize_uri(
                    PUBLIC_CLIENT_ID,
                    REDIRECT_URI,
                    "openid",
                    Some("deny-st"),
                    None,
                    Some(&challenge),
                    Some("S256"),
                ))
                .header(COOKIE, format!("idwick_session={SESSION_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    let loc = resp.headers().get(LOCATION).unwrap().to_str().unwrap();
    assert_eq!(
        extract_query_param(loc, "error").as_deref(),
        Some("access_denied")
    );
}

#[tokio::test]
async fn zero_tokens_secrets_or_codes_leak_into_logs() {
    let buffer = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(buffer.clone())
        .with_ansi(false)
        .finish();

    let (code, access_token, id_token, rt1, rt2) = async {
        let h = make_harness().await;
        let app = build_router(h.state.clone());

        let code = obtain_auth_code(&app, CONF_CLIENT_ID, "log-st", "log-nonce").await;
        let basic = BASE64_STANDARD.encode(format!("{CONF_CLIENT_ID}:{CONF_CLIENT_SECRET}"));
        let mut tok_req = form_request(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", REDIRECT_URI),
                ("code_verifier", PKCE_VERIFIER),
            ],
        );
        tok_req
            .headers_mut()
            .insert(AUTHORIZATION, format!("Basic {basic}").parse().unwrap());
        let tok_json = read_json(app.clone().oneshot(tok_req).await.unwrap()).await;
        let access_token = tok_json["access_token"].as_str().unwrap().to_owned();
        let id_token = tok_json["id_token"].as_str().unwrap().to_owned();
        let rt1 = tok_json["refresh_token"].as_str().unwrap().to_owned();

        // UserInfo
        let _ = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/oauth/userinfo")
                    .header(AUTHORIZATION, format!("Bearer {access_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        // Refresh rotation
        let mut ref_req = form_request(
            "/oauth/token",
            &[("grant_type", "refresh_token"), ("refresh_token", &rt1)],
        );
        ref_req
            .headers_mut()
            .insert(AUTHORIZATION, format!("Basic {basic}").parse().unwrap());
        let rt2 = read_json(app.clone().oneshot(ref_req).await.unwrap()).await["refresh_token"]
            .as_str()
            .unwrap()
            .to_owned();

        // Trigger reuse detection log path
        let mut replay_req = form_request(
            "/oauth/token",
            &[("grant_type", "refresh_token"), ("refresh_token", &rt1)],
        );
        replay_req
            .headers_mut()
            .insert(AUTHORIZATION, format!("Basic {basic}").parse().unwrap());
        let _ = app.clone().oneshot(replay_req).await.unwrap();

        // Revoke via client_secret_post
        let _ = app
            .clone()
            .oneshot(form_request(
                "/oauth/revoke",
                &[
                    ("client_id", CONF_CLIENT_ID),
                    ("client_secret", CONF_CLIENT_SECRET),
                    ("token", &rt2),
                ],
            ))
            .await
            .unwrap();

        // Logout WITH id_token_hint in query string (must never leak into TraceLayer spans!)
        let logout_q = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("id_token_hint", &id_token)
            .append_pair("post_logout_redirect_uri", LOGOUT_URI)
            .append_pair("state", "log-out-st")
            .finish();
        let _ = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/oauth/logout?{logout_q}"))
                    .header(COOKIE, format!("idwick_session={SESSION_TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        (code, access_token, id_token, rt1, rt2)
    }
    .with_subscriber(subscriber)
    .await;

    let captured = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
    let forbidden_secrets = [
        ("auth_code", code.as_str()),
        ("code_verifier", PKCE_VERIFIER),
        ("client_secret", CONF_CLIENT_SECRET),
        ("access_token", access_token.as_str()),
        ("id_token", id_token.as_str()),
        ("refresh_token_1", rt1.as_str()),
        ("refresh_token_2", rt2.as_str()),
        ("session_token", SESSION_TOKEN),
        ("kek_hex", TEST_KEK_HEX),
    ];

    for (label, secret) in forbidden_secrets {
        assert!(
            !captured.contains(secret),
            "SECURITY REGRESSION: {label} leaked into tracing logs!"
        );
    }
}

#[tokio::test]
async fn client_auth_basic_preserves_equals_and_ampersand_and_rejects_ambiguous_auth() {
    let h = make_harness().await;
    let special_secret = "b64secret+part/123==&extra=val";
    let special_client_id = "conf-special";
    let now = h.clock.now();
    {
        let mut tx = h.storage.begin().await.unwrap();
        tx.upsert_oauth_client(&OAuthClient {
            client_id: ClientId::new(special_client_id).unwrap(),
            name: "Special Secret Client".into(),
            client_secret_hash: Some(hash_client_secret(&SecretString::from(special_secret))),
            redirect_uris: vec![REDIRECT_URI.into()],
            post_logout_redirect_uris: vec![LOGOUT_URI.into()],
            allowed_scopes: vec![
                "openid".into(),
                "profile".into(),
                "email".into(),
                "offline_access".into(),
            ],
            allowed_grants: idwick_core::domain::DEFAULT_OAUTH_GRANTS
                .iter()
                .map(|g| (*g).to_owned())
                .collect(),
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
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let app = build_router(h.state.clone());

    // 1. Wrong secret sharing the same prefix before '=' must be rejected (no truncation!).
    let code1 = obtain_auth_code(&app, special_client_id, "s1", "n1").await;
    let wrong_basic = BASE64_STANDARD.encode(format!(
        "{special_client_id}:b64secret%2Bpart%2F123==&WRONG=val"
    ));
    let mut bad_req = form_request(
        "/oauth/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", &code1),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", PKCE_VERIFIER),
        ],
    );
    bad_req.headers_mut().insert(
        AUTHORIZATION,
        format!("Basic {wrong_basic}").parse().unwrap(),
    );
    let bad_resp = app.clone().oneshot(bad_req).await.unwrap();
    assert_eq!(bad_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(read_json(bad_resp).await["error"], "invalid_client");

    // 2. Exact secret with '=' and '&' succeeds (percent-encoded '+' as %2B).
    let code2 = obtain_auth_code(&app, special_client_id, "s2", "n2").await;
    let good_basic = BASE64_STANDARD.encode(format!(
        "{special_client_id}:b64secret%2Bpart%2F123==&extra=val"
    ));
    let mut ok_req = form_request(
        "/oauth/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", &code2),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", PKCE_VERIFIER),
        ],
    );
    ok_req.headers_mut().insert(
        AUTHORIZATION,
        format!("Basic {good_basic}").parse().unwrap(),
    );
    let ok_resp = app.clone().oneshot(ok_req).await.unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);

    // 3. Public client sending client_secret is rejected.
    let pub_secret_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("client_id", PUBLIC_CLIENT_ID),
                ("client_secret", "unexpected"),
                ("refresh_token", "dummy"),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(pub_secret_resp.status(), StatusCode::UNAUTHORIZED);

    // 4. Dual auth methods (Basic + body client_secret) rejected with 400 invalid_request.
    let mut dual_req = form_request(
        "/oauth/token",
        &[
            ("grant_type", "refresh_token"),
            ("client_id", special_client_id),
            ("client_secret", special_secret),
            ("refresh_token", "dummy"),
        ],
    );
    dual_req.headers_mut().insert(
        AUTHORIZATION,
        format!("Basic {good_basic}").parse().unwrap(),
    );
    let dual_resp = app.clone().oneshot(dual_req).await.unwrap();
    assert_eq!(dual_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(dual_resp).await["error"], "invalid_request");
}

#[tokio::test]
async fn concurrent_refresh_token_race_allows_only_one_and_revokes_family() {
    let h = make_harness().await;
    let app = build_router(h.state.clone());

    let code = obtain_auth_code(&app, PUBLIC_CLIENT_ID, "r-race", "r-n").await;
    let tok_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("client_id", PUBLIC_CLIENT_ID),
                ("code", &code),
                ("redirect_uri", REDIRECT_URI),
                ("code_verifier", PKCE_VERIFIER),
            ],
        ))
        .await
        .unwrap();
    let rt1 = read_json(tok_resp).await["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let mut set = JoinSet::new();
    for _ in 0..8 {
        let router = app.clone();
        let rt = rt1.clone();
        set.spawn(async move {
            let resp = router
                .oneshot(form_request(
                    "/oauth/token",
                    &[
                        ("grant_type", "refresh_token"),
                        ("client_id", PUBLIC_CLIENT_ID),
                        ("refresh_token", &rt),
                    ],
                ))
                .await
                .unwrap();
            let status = resp.status();
            let body = read_json(resp).await;
            (status, body)
        });
    }

    let mut winners = Vec::new();
    let mut losers = 0usize;
    while let Some(res) = set.join_next().await {
        let (status, body) = res.unwrap();
        if status == StatusCode::OK {
            winners.push(body["refresh_token"].as_str().unwrap().to_owned());
        } else {
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(body["error"], "invalid_grant");
            losers += 1;
        }
    }
    assert_eq!(winners.len(), 1, "strictly one concurrent refresh may win");
    assert_eq!(losers, 7);

    // Because concurrent losers detected reuse, even the winner's new refresh_token is now revoked.
    let followup = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("client_id", PUBLIC_CLIENT_ID),
                ("refresh_token", &winners[0]),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(followup.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(followup).await["error"], "invalid_grant");
}

#[tokio::test]
async fn refresh_token_scope_downgrade_escalation_and_auth_time_omitted() {
    let h = make_harness().await;
    let app = build_router(h.state.clone());

    let code = obtain_auth_code(&app, PUBLIC_CLIENT_ID, "sc-st", "sc-n").await;
    let tok_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("client_id", PUBLIC_CLIENT_ID),
                ("code", &code),
                ("redirect_uri", REDIRECT_URI),
                ("code_verifier", PKCE_VERIFIER),
            ],
        ))
        .await
        .unwrap();
    let initial = read_json(tok_resp).await;
    let rt1 = initial["refresh_token"].as_str().unwrap().to_owned();

    // 1. Escalating to an ungranted scope fails with invalid_scope.
    let esc_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("client_id", PUBLIC_CLIENT_ID),
                ("refresh_token", &rt1),
                ("scope", "openid admin"),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(esc_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(esc_resp).await["error"], "invalid_scope");

    // 2. Dropping 'openid' fails with invalid_scope.
    let drop_openid = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("client_id", PUBLIC_CLIENT_ID),
                ("refresh_token", &rt1),
                ("scope", "profile"),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(drop_openid.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(drop_openid).await["error"], "invalid_scope");

    // 3. Valid scope downgrade keeping 'openid' succeeds and omits auth_time on refreshed id_token.
    let down_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("client_id", PUBLIC_CLIENT_ID),
                ("refresh_token", &rt1),
                ("scope", "openid profile"),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(down_resp.status(), StatusCode::OK);
    let refreshed = read_json(down_resp).await;
    assert_eq!(refreshed["scope"], "openid profile");

    let val = JwtValidation {
        validate_exp: false,
        validate_aud: false,
        ..Default::default()
    };
    let id_claims = h
        .key_manager
        .verify_jwt::<IdTokenClaims>(refreshed["id_token"].as_str().unwrap(), &val)
        .await
        .unwrap()
        .claims;
    assert!(
        id_claims.auth_time.is_none(),
        "refresh must not falsely reset auth_time to now"
    );
}

#[tokio::test]
async fn prompt_login_forces_reauth_and_conflicting_prompt_rejected() {
    let h = make_harness().await;
    let app = build_router(h.state.clone());
    let challenge = compute_pkce_s256_challenge(PKCE_VERIFIER);

    // 1. prompt=login with an active session cookie still returns 401 login_required (headless).
    let login_uri = format!(
        "{}&prompt=login",
        authorize_uri(
            PUBLIC_CLIENT_ID,
            REDIRECT_URI,
            "openid",
            Some("p1"),
            None,
            Some(&challenge),
            Some("S256"),
        )
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&login_uri)
                .header(COOKIE, format!("idwick_session={SESSION_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(read_json(resp).await["error"], "login_required");

    // 2. Conflicting prompt="none login" redirects with error=invalid_request.
    let conflict_uri = format!(
        "{}&prompt=none+login",
        authorize_uri(
            PUBLIC_CLIENT_ID,
            REDIRECT_URI,
            "openid",
            Some("p2"),
            None,
            Some(&challenge),
            Some("S256"),
        )
    );
    let resp2 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&conflict_uri)
                .header(COOKIE, format!("idwick_session={SESSION_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::FOUND);
    let loc = resp2.headers().get(LOCATION).unwrap().to_str().unwrap();
    assert_eq!(
        extract_query_param(loc, "error").as_deref(),
        Some("invalid_request")
    );
}

#[tokio::test]
async fn userinfo_enforces_rate_limit() {
    let mut runtime = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    runtime.rate_limit.auth_max_requests = 2;
    runtime.rate_limit.auth_window_secs = 60;

    let h = make_harness_with_hooks(
        runtime,
        Arc::new(NoopClaimsEnricher),
        Arc::new(NoopAuthPolicy),
    )
    .await;
    let app = build_router(h.state.clone());

    let peer: SocketAddr = "203.0.113.88:44444".parse().unwrap();
    for i in 1..=3 {
        let mut req = Request::builder()
            .uri("/oauth/userinfo")
            .header(AUTHORIZATION, "Bearer invalid.jwt.token")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(peer));
        let resp = app.clone().oneshot(req).await.unwrap();
        if i <= 2 {
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        } else {
            assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        }
    }
}

#[tokio::test]
async fn logout_rejects_access_token_hint_supports_post_and_preserves_mismatched_session() {
    let h = make_harness().await;
    let app = build_router(h.state.clone());

    // Obtain tokens for Alice.
    let code = obtain_auth_code(&app, PUBLIC_CLIENT_ID, "lo-st", "lo-n").await;
    let tok_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("client_id", PUBLIC_CLIENT_ID),
                ("code", &code),
                ("redirect_uri", REDIRECT_URI),
                ("code_verifier", PKCE_VERIFIER),
            ],
        ))
        .await
        .unwrap();
    let tokens = read_json(tok_resp).await;
    let access_token = tokens["access_token"].as_str().unwrap().to_owned();
    let id_token = tokens["id_token"].as_str().unwrap().to_owned();

    // 1. Passing access_token as id_token_hint must be rejected (no JWT type confusion).
    let bad_hint_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/logout",
            &[
                ("id_token_hint", &access_token),
                ("post_logout_redirect_uri", LOGOUT_URI),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(bad_hint_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(bad_hint_resp).await["error"], "invalid_request");

    // 2. Mismatched id_token_hint (Alice's id_token) while Bob's session cookie is active
    //    must NEITHER revoke Bob's DB session NOR emit Set-Cookie clearing Bob's cookie.
    let now = h.clock.now();
    let bob_session_token = "bob-separate-session-token-99999";
    let bob = User {
        id: UserId::new_at(now + Duration::seconds(1)),
        username: Some("bob".into()),
        display_name: Some("Bob".into()),
        avatar_url: None,
        email: Some("bob@example.com".into()),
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
    };
    let bob_session = Session {
        id: SessionId::new_at(now + Duration::seconds(1)),
        user_id: bob.id,
        session_hash: SecretString::from(sha256_hex(bob_session_token)),
        user_agent: None,
        ip_address: None,
        amr: Vec::new(),
        auth_time: now,
        acr: idwick_core::domain::ACR_AAL1.to_owned(),
        step_up_at: None,
        impersonated_by: None,
        impersonation_reason: None,
        last_seen_at: now,
        expires_at: now + Duration::hours(24),
        revoked_at: None,
        created_at: now,
    };
    {
        let mut tx = h.storage.begin().await.unwrap();
        tx.create_user(&bob).await.unwrap();
        tx.create_session(&bob_session).await.unwrap();
        tx.commit().await.unwrap();
    }

    let mut mismatch_req = form_request(
        "/oauth/logout",
        &[
            ("id_token_hint", &id_token),
            ("post_logout_redirect_uri", LOGOUT_URI),
            ("state", "post-st"),
        ],
    );
    mismatch_req.headers_mut().insert(
        COOKIE,
        format!("idwick_session={bob_session_token}")
            .parse()
            .unwrap(),
    );
    let mismatch_resp = app.clone().oneshot(mismatch_req).await.unwrap();
    assert_eq!(mismatch_resp.status(), StatusCode::FOUND);
    assert!(
        mismatch_resp.headers().get(SET_COOKIE).is_none(),
        "mismatched id_token_hint must NOT clear Bob's session cookie"
    );
    {
        let mut tx = h.storage.begin().await.unwrap();
        let stored_bob_sess = tx
            .find_session_by_hash(&sha256_hex(bob_session_token))
            .await
            .unwrap()
            .unwrap();
        assert!(
            stored_bob_sess.revoked_at.is_none(),
            "Bob's DB session must remain active"
        );
        tx.commit().await.unwrap();
    }

    // 3. POST /oauth/logout with matching Alice session cookie revokes session & clears cookie.
    let mut post_logout = form_request(
        "/oauth/logout",
        &[
            ("id_token_hint", &id_token),
            ("post_logout_redirect_uri", LOGOUT_URI),
            ("state", "post-ok"),
        ],
    );
    post_logout.headers_mut().insert(
        COOKIE,
        format!("idwick_session={SESSION_TOKEN}").parse().unwrap(),
    );
    let ok_resp = app.clone().oneshot(post_logout).await.unwrap();
    assert_eq!(ok_resp.status(), StatusCode::FOUND);
    assert_eq!(
        ok_resp.headers().get(LOCATION).unwrap().to_str().unwrap(),
        format!("{LOGOUT_URI}?state=post-ok")
    );
    assert!(ok_resp.headers().get(SET_COOKIE).is_some());
}

#[tokio::test]
async fn userinfo_supports_post_and_refresh_respects_narrowed_client_scopes() {
    let h = make_harness().await;
    let app = build_router(h.state.clone());

    let code = obtain_auth_code(&app, PUBLIC_CLIENT_ID, "post-ui", "n-ui").await;
    let tok_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("client_id", PUBLIC_CLIENT_ID),
                ("code", &code),
                ("redirect_uri", REDIRECT_URI),
                ("code_verifier", PKCE_VERIFIER),
            ],
        ))
        .await
        .unwrap();
    let tokens = read_json(tok_resp).await;
    let access_token = tokens["access_token"].as_str().unwrap().to_owned();
    let rt1 = tokens["refresh_token"].as_str().unwrap().to_owned();

    // 1. POST /oauth/userinfo works per OIDC Core §5.3.1.
    let post_ui = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth/userinfo")
                .header(AUTHORIZATION, format!("Bearer {access_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_ui.status(), StatusCode::OK);
    assert_eq!(read_json(post_ui).await["sub"], h.user.id.to_string());

    // 2. Narrow client.allowed_scopes to remove 'email' -> refreshing with old token's full scopes fails.
    {
        let mut tx = h.storage.begin().await.unwrap();
        let mut client = tx
            .find_oauth_client(&ClientId::new(PUBLIC_CLIENT_ID).unwrap())
            .await
            .unwrap()
            .unwrap();
        client.allowed_scopes = vec!["openid".into(), "profile".into()];
        tx.upsert_oauth_client(&client).await.unwrap();
        tx.commit().await.unwrap();
    }

    let narrowed_fail = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("client_id", PUBLIC_CLIENT_ID),
                ("refresh_token", &rt1),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(narrowed_fail.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(narrowed_fail).await["error"], "invalid_scope");
}

#[tokio::test]
async fn cross_client_isolation_expired_refresh_and_unauthenticated_prompt_none() {
    let h = make_harness().await;
    let app = build_router(h.state.clone());

    // 1. Cross-client auth_code theft: code issued to PUBLIC_CLIENT_ID cannot be exchanged by CONF_CLIENT_ID.
    let stolen_code = obtain_auth_code(&app, PUBLIC_CLIENT_ID, "iso-1", "n-1").await;
    let basic_conf = BASE64_STANDARD.encode(format!("{CONF_CLIENT_ID}:{CONF_CLIENT_SECRET}"));
    let mut steal_code_req = form_request(
        "/oauth/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", &stolen_code),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", PKCE_VERIFIER),
        ],
    );
    steal_code_req.headers_mut().insert(
        AUTHORIZATION,
        format!("Basic {basic_conf}").parse().unwrap(),
    );
    let steal_code_resp = app.clone().oneshot(steal_code_req).await.unwrap();
    assert_eq!(steal_code_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(steal_code_resp).await["error"], "invalid_grant");

    // 2. Confidential client omitting client_secret -> 401 invalid_client.
    let no_secret_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("client_id", CONF_CLIENT_ID),
                ("refresh_token", "dummy"),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(no_secret_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(read_json(no_secret_resp).await["error"], "invalid_client");

    // 3. Cross-client refresh & revoke isolation: CONF_CLIENT_ID cannot refresh or revoke PUBLIC_CLIENT_ID's token.
    let pub_code = obtain_auth_code(&app, PUBLIC_CLIENT_ID, "iso-2", "n-2").await;
    let pub_tok = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("client_id", PUBLIC_CLIENT_ID),
                ("code", &pub_code),
                ("redirect_uri", REDIRECT_URI),
                ("code_verifier", PKCE_VERIFIER),
            ],
        ))
        .await
        .unwrap();
    let pub_rt = read_json(pub_tok).await["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // CONF_CLIENT_ID attempts to refresh PUBLIC_CLIENT_ID's token -> rejected, does NOT revoke PUBLIC_CLIENT_ID's family.
    let mut cross_ref = form_request(
        "/oauth/token",
        &[("grant_type", "refresh_token"), ("refresh_token", &pub_rt)],
    );
    cross_ref.headers_mut().insert(
        AUTHORIZATION,
        format!("Basic {basic_conf}").parse().unwrap(),
    );
    let cross_ref_resp = app.clone().oneshot(cross_ref).await.unwrap();
    assert_eq!(cross_ref_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(cross_ref_resp).await["error"], "invalid_grant");

    // CONF_CLIENT_ID attempts to revoke PUBLIC_CLIENT_ID's token -> 200 OK (RFC 7009) but does NOT revoke it.
    let mut cross_rev = form_request("/oauth/revoke", &[("token", &pub_rt)]);
    cross_rev.headers_mut().insert(
        AUTHORIZATION,
        format!("Basic {basic_conf}").parse().unwrap(),
    );
    let cross_rev_resp = app.clone().oneshot(cross_rev).await.unwrap();
    assert_eq!(cross_rev_resp.status(), StatusCode::OK);

    // PUBLIC_CLIENT_ID can still legitimately rotate its refresh token!
    let legit_rot = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("client_id", PUBLIC_CLIENT_ID),
                ("refresh_token", &pub_rt),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(legit_rot.status(), StatusCode::OK);
    let pub_rt2 = read_json(legit_rot).await["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // 4. Expired refresh_token returns invalid_grant WITHOUT firing RefreshTokenReused.
    h.clock.advance(Duration::days(31));
    let expired_ref = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("client_id", PUBLIC_CLIENT_ID),
                ("refresh_token", &pub_rt2),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(expired_ref.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(expired_ref).await["error"], "invalid_grant");
    assert!(
        !h.events
            .snapshot()
            .iter()
            .any(|e| matches!(e, DomainEvent::RefreshTokenReused { .. })),
        "expired refresh token must NOT emit RefreshTokenReused"
    );

    // 5. Unauthenticated prompt=none redirects with error=login_required & preserves state.
    let challenge = compute_pkce_s256_challenge(PKCE_VERIFIER);
    let prompt_none_uri = format!(
        "{}&prompt=none",
        authorize_uri(
            PUBLIC_CLIENT_ID,
            REDIRECT_URI,
            "openid",
            Some("none-st"),
            None,
            Some(&challenge),
            Some("S256"),
        )
    );
    let pn_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&prompt_none_uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pn_resp.status(), StatusCode::FOUND);
    let loc = pn_resp.headers().get(LOCATION).unwrap().to_str().unwrap();
    assert_eq!(
        extract_query_param(loc, "error").as_deref(),
        Some("login_required")
    );
    assert_eq!(
        extract_query_param(loc, "state").as_deref(),
        Some("none-st")
    );
}

async fn seed_m2m_client(
    h: &TestHarness,
    client_id: &str,
    secret: &str,
    alg: SigningAlgorithm,
    allowed_scopes: Vec<String>,
) {
    let now = h.clock.now();
    let client = OAuthClient {
        client_id: ClientId::new(client_id).unwrap(),
        name: format!("M2M Client {client_id}"),
        client_secret_hash: Some(hash_client_secret(&SecretString::from(secret))),
        redirect_uris: vec![],
        post_logout_redirect_uris: vec![],
        allowed_scopes,
        allowed_grants: vec!["client_credentials".into()],
        signing_algorithm: alg,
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
        created_at: now,
        updated_at: now,
    };
    let mut tx = h.storage.begin().await.unwrap();
    tx.upsert_oauth_client(&client).await.unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn client_credentials_flow_end_to_end_and_rejects_public_client() {
    let h = make_harness().await;
    // Ensure ES256 and RS256 active keys exist alongside the bootstrapped EdDSA key.
    h.key_manager
        .rotate_for(SigningAlgorithm::Es256)
        .await
        .unwrap();
    h.key_manager
        .rotate_for(SigningAlgorithm::Rs256)
        .await
        .unwrap();

    let scopes = vec!["api:read".to_owned(), "api:write".to_owned()];
    seed_m2m_client(
        &h,
        "m2m-eddsa",
        "m2m-secret-eddsa",
        SigningAlgorithm::EdDsa,
        scopes.clone(),
    )
    .await;
    seed_m2m_client(
        &h,
        "m2m-es256",
        "m2m-secret-es256",
        SigningAlgorithm::Es256,
        scopes.clone(),
    )
    .await;
    seed_m2m_client(
        &h,
        "m2m-rs256",
        "m2m-secret-rs256",
        SigningAlgorithm::Rs256,
        scopes,
    )
    .await;

    let app = build_router(h.state.clone());

    for (cid, secret, expected_alg) in [
        ("m2m-eddsa", "m2m-secret-eddsa", "EdDSA"),
        ("m2m-es256", "m2m-secret-es256", "ES256"),
        ("m2m-rs256", "m2m-secret-rs256", "RS256"),
    ] {
        let basic = BASE64_STANDARD.encode(format!("{cid}:{secret}"));
        let mut req = form_request(
            "/oauth/token",
            &[("grant_type", "client_credentials"), ("scope", "api:read")],
        );
        req.headers_mut()
            .insert(AUTHORIZATION, format!("Basic {basic}").parse().unwrap());
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "failed for {expected_alg}");
        assert_eq!(
            resp.headers()
                .get(CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            resp.headers().get(PRAGMA).and_then(|v| v.to_str().ok()),
            Some("no-cache")
        );

        let body = read_json(resp).await;
        assert_eq!(body["token_type"], "Bearer");
        assert_eq!(body["scope"], "api:read");
        assert!(body.get("refresh_token").is_none());
        assert!(body.get("id_token").is_none());
        let access_token = body["access_token"].as_str().unwrap();

        // Decode header to verify per-client signing algorithm.
        let header_b64 = access_token.split('.').next().unwrap();
        let header_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(header_b64)
            .unwrap();
        let header_json: Value = serde_json::from_slice(&header_bytes).unwrap();
        assert_eq!(header_json["alg"], expected_alg);

        // Verify signature & claims via KeyManager.
        let mut validation = JwtValidation {
            validate_exp: false,
            validate_nbf: false,
            validate_aud: false,
            ..Default::default()
        };
        validation.set_issuer(&[TEST_ISSUER]);
        let decoded = h
            .key_manager
            .verify_jwt::<AccessTokenClaims>(access_token, &validation)
            .await
            .unwrap();
        assert_eq!(decoded.claims.sub, cid);
        assert_eq!(decoded.claims.client_id.as_deref(), Some(cid));
        assert_eq!(decoded.claims.scope, "api:read");
        assert!(decoded.claims.nbf.is_some());
    }

    // Public client MUST be rejected with 401 invalid_client.
    let pub_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "client_credentials"),
                ("client_id", PUBLIC_CLIENT_ID),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(pub_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(read_json(pub_resp).await["error"], "invalid_client");

    // Confidential client without client_credentials in allowed_grants -> 400 unauthorized_client.
    let basic_conf = BASE64_STANDARD.encode(format!("{CONF_CLIENT_ID}:{CONF_CLIENT_SECRET}"));
    let mut unauth_grant_req =
        form_request("/oauth/token", &[("grant_type", "client_credentials")]);
    unauth_grant_req.headers_mut().insert(
        AUTHORIZATION,
        format!("Basic {basic_conf}").parse().unwrap(),
    );
    let unauth_grant_resp = app.clone().oneshot(unauth_grant_req).await.unwrap();
    assert_eq!(unauth_grant_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        read_json(unauth_grant_resp).await["error"],
        "unauthorized_client"
    );
}

#[tokio::test]
async fn introspect_rejects_unauthenticated_and_public_client() {
    let mut runtime = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    runtime.internal_api_key = None; // Explicitly unset to test fail-closed behavior.
    let h = make_harness_with_hooks(
        runtime,
        Arc::new(NoopClaimsEnricher),
        Arc::new(NoopAuthPolicy),
    )
    .await;
    let app = build_router(h.state.clone());

    // 1. Completely unauthenticated caller -> 401 invalid_client.
    let unauth = app
        .clone()
        .oneshot(form_request(
            "/oauth/introspect",
            &[("token", "some-token")],
        ))
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(read_json(unauth).await["error"], "invalid_client");

    // 2. Public client -> 401 invalid_client.
    let pub_req = app
        .clone()
        .oneshot(form_request(
            "/oauth/introspect",
            &[("token", "some-token"), ("client_id", PUBLIC_CLIENT_ID)],
        ))
        .await
        .unwrap();
    assert_eq!(pub_req.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(read_json(pub_req).await["error"], "invalid_client");

    // 3. Wrong confidential client secret -> 401 invalid_client.
    let bad_basic = BASE64_STANDARD.encode(format!("{CONF_CLIENT_ID}:wrong-secret"));
    let mut bad_secret_req = form_request("/oauth/introspect", &[("token", "some-token")]);
    bad_secret_req
        .headers_mut()
        .insert(AUTHORIZATION, format!("Basic {bad_basic}").parse().unwrap());
    let bad_secret_resp = app.clone().oneshot(bad_secret_req).await.unwrap();
    assert_eq!(bad_secret_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(read_json(bad_secret_resp).await["error"], "invalid_client");

    // 4. Bearer token when INTERNAL_API_KEY is unset -> fail-closed 401 invalid_client.
    let mut bearer_unset = form_request("/oauth/introspect", &[("token", "some-token")]);
    bearer_unset
        .headers_mut()
        .insert(AUTHORIZATION, "Bearer any-key".parse().unwrap());
    let bearer_unset_resp = app.clone().oneshot(bearer_unset).await.unwrap();
    assert_eq!(bearer_unset_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        read_json(bearer_unset_resp).await["error"],
        "invalid_client"
    );

    // 5. Wrong Bearer token when INTERNAL_API_KEY is configured -> 401 invalid_client.
    let mut runtime_with_key = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    runtime_with_key.internal_api_key = Some(SecretString::from("correct-internal-api-key-2026"));
    let h2 = make_harness_with_hooks(
        runtime_with_key,
        Arc::new(NoopClaimsEnricher),
        Arc::new(NoopAuthPolicy),
    )
    .await;
    let app2 = build_router(h2.state.clone());
    let mut wrong_bearer = form_request("/oauth/introspect", &[("token", "some-token")]);
    wrong_bearer
        .headers_mut()
        .insert(AUTHORIZATION, "Bearer wrong-internal-key".parse().unwrap());
    let wrong_bearer_resp = app2.clone().oneshot(wrong_bearer).await.unwrap();
    assert_eq!(wrong_bearer_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        read_json(wrong_bearer_resp).await["error"],
        "invalid_client"
    );
}

#[tokio::test]
async fn introspect_validates_jwt_and_refresh_tokens_with_confidential_client_and_internal_key() {
    const INTERNAL_KEY: &str = "internal-rs-introspect-secret-key-2026";
    let mut runtime = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    runtime.internal_api_key = Some(SecretString::from(INTERNAL_KEY));
    let h = make_harness_with_hooks(
        runtime,
        Arc::new(NoopClaimsEnricher),
        Arc::new(NoopAuthPolicy),
    )
    .await;

    h.key_manager
        .rotate_for(SigningAlgorithm::Es256)
        .await
        .unwrap();
    h.key_manager
        .rotate_for(SigningAlgorithm::Rs256)
        .await
        .unwrap();

    let scopes = vec!["api:read".to_owned()];
    seed_m2m_client(
        &h,
        "m2m-eddsa",
        "secret-eddsa",
        SigningAlgorithm::EdDsa,
        scopes.clone(),
    )
    .await;
    seed_m2m_client(
        &h,
        "m2m-es256",
        "secret-es256",
        SigningAlgorithm::Es256,
        scopes.clone(),
    )
    .await;
    seed_m2m_client(
        &h,
        "m2m-rs256",
        "secret-rs256",
        SigningAlgorithm::Rs256,
        scopes,
    )
    .await;
    // Another confidential client acting as an independent resource server (Variant A).
    seed_m2m_client(
        &h,
        "resource-server",
        "rs-secret-2026",
        SigningAlgorithm::EdDsa,
        vec!["api:read".to_owned()],
    )
    .await;

    let app = build_router(h.state.clone());
    let rs_basic = BASE64_STANDARD.encode("resource-server:rs-secret-2026");

    // 1. Active JWTs across EdDSA, ES256, and RS256:
    //    - Cross-client confidential client (`resource-server`) MUST get `active: false`.
    //    - Same-client confidential client (`cid`) MUST get `active: true`.
    //    - Internal service (`INTERNAL_API_KEY`) MUST get `active: true`.
    let mut eddsa_token = String::new();
    for (cid, secret) in [
        ("m2m-eddsa", "secret-eddsa"),
        ("m2m-es256", "secret-es256"),
        ("m2m-rs256", "secret-rs256"),
    ] {
        let basic = BASE64_STANDARD.encode(format!("{cid}:{secret}"));
        let mut tok_req = form_request(
            "/oauth/token",
            &[("grant_type", "client_credentials"), ("scope", "api:read")],
        );
        tok_req
            .headers_mut()
            .insert(AUTHORIZATION, format!("Basic {basic}").parse().unwrap());
        let tok_resp = app.clone().oneshot(tok_req).await.unwrap();
        assert_eq!(tok_resp.status(), StatusCode::OK);
        let token = read_json(tok_resp).await["access_token"]
            .as_str()
            .unwrap()
            .to_owned();
        if cid == "m2m-eddsa" {
            eddsa_token = token.clone();
        }

        // Cross-client introspection via another confidential client MUST return active: false.
        let mut cross_req = form_request(
            "/oauth/introspect",
            &[("token", &token), ("token_type_hint", "access_token")],
        );
        cross_req
            .headers_mut()
            .insert(AUTHORIZATION, format!("Basic {rs_basic}").parse().unwrap());
        let cross_resp = app.clone().oneshot(cross_req).await.unwrap();
        assert_eq!(cross_resp.status(), StatusCode::OK);
        assert_eq!(read_json(cross_resp).await, json!({"active": false}));

        // Same-client introspection via owning confidential client (Basic) succeeds.
        let mut intr_req = form_request(
            "/oauth/introspect",
            &[("token", &token), ("token_type_hint", "access_token")],
        );
        intr_req
            .headers_mut()
            .insert(AUTHORIZATION, format!("Basic {basic}").parse().unwrap());
        let intr_resp = app.clone().oneshot(intr_req).await.unwrap();
        assert_eq!(intr_resp.status(), StatusCode::OK);
        assert_eq!(
            intr_resp
                .headers()
                .get(CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            intr_resp
                .headers()
                .get(PRAGMA)
                .and_then(|v| v.to_str().ok()),
            Some("no-cache")
        );
        let body = read_json(intr_resp).await;
        assert_eq!(body["active"], true);
        assert_eq!(body["sub"], cid);
        assert_eq!(body["client_id"], cid);
        assert_eq!(body["scope"], "api:read");
        assert_eq!(body["token_type"], "Bearer");
        assert_eq!(body["iss"], TEST_ISSUER);
        assert!(body["exp"].as_i64().is_some());
        assert!(body["iat"].as_i64().is_some());
        assert!(body["nbf"].as_i64().is_some());
        assert!(body["jti"].as_str().is_some());

        // Introspection via Bearer INTERNAL_API_KEY succeeds across all clients.
        let mut internal_req = form_request("/oauth/introspect", &[("token", &token)]);
        internal_req.headers_mut().insert(
            AUTHORIZATION,
            format!("Bearer {INTERNAL_KEY}").parse().unwrap(),
        );
        let internal_resp = app.clone().oneshot(internal_req).await.unwrap();
        assert_eq!(internal_resp.status(), StatusCode::OK);
        let internal_body = read_json(internal_resp).await;
        assert_eq!(internal_body["active"], true);
        assert_eq!(internal_body["sub"], cid);
    }

    // 2. Future nbf JWT -> HTTP 200 {"active": false} with no error fields.
    let now_ts = h.clock.now().unix_timestamp();
    let future_nbf_claims = AccessTokenClaims {
        iss: TEST_ISSUER.to_owned(),
        sub: "m2m-eddsa".to_owned(),
        aud: "m2m-eddsa".to_owned(),
        exp: now_ts + 3600,
        iat: now_ts,
        nbf: Some(now_ts + 300),
        jti: "future-nbf-jti".to_owned(),
        client_id: Some("m2m-eddsa".to_owned()),
        sid: None,
        acr: None,
        scope: "api:read".to_owned(),
        token_use: "access".to_owned(),
        act: None,
        extra: BTreeMap::new(),
    };
    let future_nbf_jwt = h
        .key_manager
        .sign_jwt_for(SigningAlgorithm::EdDsa, &future_nbf_claims)
        .await
        .unwrap();
    let mut nbf_req = form_request("/oauth/introspect", &[("token", &future_nbf_jwt)]);
    nbf_req
        .headers_mut()
        .insert(AUTHORIZATION, format!("Basic {rs_basic}").parse().unwrap());
    let nbf_resp = app.clone().oneshot(nbf_req).await.unwrap();
    assert_eq!(nbf_resp.status(), StatusCode::OK);
    assert_eq!(
        nbf_resp
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        nbf_resp.headers().get(PRAGMA).and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    assert_eq!(read_json(nbf_resp).await, json!({"active": false}));

    // 3. Malformed / garbage token -> HTTP 200 {"active": false} with zero error fields.
    let garbage_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/introspect",
            &[
                ("token", "not.a.valid.jwt.or.refresh.token!!!"),
                ("client_id", "resource-server"),
                ("client_secret", "rs-secret-2026"),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(garbage_resp.status(), StatusCode::OK);
    assert_eq!(read_json(garbage_resp).await, json!({"active": false}));

    // 4. Active refresh token -> 200 { active: true, token_type: "refresh_token", ... }.
    let code = obtain_auth_code(&app, CONF_CLIENT_ID, "st-introspect", "nonce-introspect").await;
    let basic_conf = BASE64_STANDARD.encode(format!("{CONF_CLIENT_ID}:{CONF_CLIENT_SECRET}"));
    let mut exch_req = form_request(
        "/oauth/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", PKCE_VERIFIER),
        ],
    );
    exch_req.headers_mut().insert(
        AUTHORIZATION,
        format!("Basic {basic_conf}").parse().unwrap(),
    );
    let exch_resp = app.clone().oneshot(exch_req).await.unwrap();
    assert_eq!(exch_resp.status(), StatusCode::OK);
    let rt1 = read_json(exch_resp).await["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Cross-client introspection of CONF_CLIENT_ID's active refresh token MUST return active: false.
    let mut rt_cross_req = form_request(
        "/oauth/introspect",
        &[("token", &rt1), ("token_type_hint", "refresh_token")],
    );
    rt_cross_req
        .headers_mut()
        .insert(AUTHORIZATION, format!("Basic {rs_basic}").parse().unwrap());
    let rt_cross_resp = app.clone().oneshot(rt_cross_req).await.unwrap();
    assert_eq!(rt_cross_resp.status(), StatusCode::OK);
    assert_eq!(read_json(rt_cross_resp).await, json!({"active": false}));

    // Same-client introspection of CONF_CLIENT_ID's own active refresh token succeeds.
    let mut rt_owner_req = form_request(
        "/oauth/introspect",
        &[("token", &rt1), ("token_type_hint", "refresh_token")],
    );
    rt_owner_req.headers_mut().insert(
        AUTHORIZATION,
        format!("Basic {basic_conf}").parse().unwrap(),
    );
    let rt_owner_resp = app.clone().oneshot(rt_owner_req).await.unwrap();
    assert_eq!(rt_owner_resp.status(), StatusCode::OK);
    assert_eq!(read_json(rt_owner_resp).await["active"], true);

    // Introspect active refresh token via Bearer INTERNAL_API_KEY and hint.
    let mut rt_intr = form_request(
        "/oauth/introspect",
        &[("token", &rt1), ("token_type_hint", "refresh_token")],
    );
    rt_intr.headers_mut().insert(
        AUTHORIZATION,
        format!("Bearer {INTERNAL_KEY}").parse().unwrap(),
    );
    let rt_intr_resp = app.clone().oneshot(rt_intr).await.unwrap();
    assert_eq!(rt_intr_resp.status(), StatusCode::OK);
    let rt_body = read_json(rt_intr_resp).await;
    assert_eq!(rt_body["active"], true);
    assert_eq!(rt_body["token_type"], "refresh_token");
    assert_eq!(rt_body["client_id"], CONF_CLIENT_ID);
    assert_eq!(rt_body["sub"], h.user.id.to_string());
    assert_eq!(rt_body["iss"], TEST_ISSUER);
    assert!(
        rt_body["scope"]
            .as_str()
            .unwrap()
            .contains("offline_access")
    );

    // 5. Rotate rt1 -> rt2; rt1 (used) must introspect as inactive, rt2 as active.
    let mut rot_req = form_request(
        "/oauth/token",
        &[("grant_type", "refresh_token"), ("refresh_token", &rt1)],
    );
    rot_req.headers_mut().insert(
        AUTHORIZATION,
        format!("Basic {basic_conf}").parse().unwrap(),
    );
    let rot_resp = app.clone().oneshot(rot_req).await.unwrap();
    assert_eq!(rot_resp.status(), StatusCode::OK);
    let rt2 = read_json(rot_resp).await["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let mut used_rt_req = form_request("/oauth/introspect", &[("token", &rt1)]);
    used_rt_req
        .headers_mut()
        .insert(AUTHORIZATION, format!("Basic {rs_basic}").parse().unwrap());
    let used_rt_resp = app.clone().oneshot(used_rt_req).await.unwrap();
    assert_eq!(used_rt_resp.status(), StatusCode::OK);
    assert_eq!(read_json(used_rt_resp).await, json!({"active": false}));

    // 6. Revoke rt2 -> must introspect as inactive.
    let mut rev_req = form_request("/oauth/revoke", &[("token", &rt2)]);
    rev_req.headers_mut().insert(
        AUTHORIZATION,
        format!("Basic {basic_conf}").parse().unwrap(),
    );
    let rev_resp = app.clone().oneshot(rev_req).await.unwrap();
    assert_eq!(rev_resp.status(), StatusCode::OK);

    let mut rev_rt_req = form_request("/oauth/introspect", &[("token", &rt2)]);
    rev_rt_req
        .headers_mut()
        .insert(AUTHORIZATION, format!("Basic {rs_basic}").parse().unwrap());
    let rev_rt_resp = app.clone().oneshot(rev_rt_req).await.unwrap();
    assert_eq!(rev_rt_resp.status(), StatusCode::OK);
    assert_eq!(read_json(rev_rt_resp).await, json!({"active": false}));

    // 7. Expired JWT (advance FakeClock beyond access token TTL) -> 200 {"active": false}.
    h.clock.advance(Duration::hours(2));
    let mut exp_req = form_request("/oauth/introspect", &[("token", &eddsa_token)]);
    exp_req
        .headers_mut()
        .insert(AUTHORIZATION, format!("Basic {rs_basic}").parse().unwrap());
    let exp_resp = app.clone().oneshot(exp_req).await.unwrap();
    assert_eq!(exp_resp.status(), StatusCode::OK);
    assert_eq!(read_json(exp_resp).await, json!({"active": false}));
}
