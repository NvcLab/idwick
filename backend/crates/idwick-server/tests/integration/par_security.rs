use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::body::Body;
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, COOKIE, ETAG, IF_NONE_MATCH, LOCATION, PRAGMA,
};
use axum::http::{Method, Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{
    DEFAULT_OAUTH_GRANTS, GRANT_CLIENT_CREDENTIALS, OAuthClient, Session, User, UserRole,
};
use idwick_core::events::{EventBus, RecordingEventBus};
use idwick_core::ids::{ClientId, SessionId, UserId};
use idwick_core::ports::{KeyCipher, Storage};
use idwick_core::secrets::SecretString;
use idwick_crypto::{
    AesGcmCipher, KeyManager, KeyRotationPolicy, SigningAlgorithm, compute_pkce_s256_challenge,
    hash_client_secret, sha256_hex,
};
use idwick_oidc::{OidcConfig, OidcService, PAR_REQUEST_URI_PREFIX};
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
use url::Url;

use crate::common::{TEST_ISSUER, TEST_KEK_HEX, form_request, read_json};

const PUBLIC_CLIENT_ID: &str = "par-spa";
const CONF_CLIENT_ID: &str = "par-backend";
const CONF_CLIENT_SECRET: &str = "par-confidential-secret-value-2026";
const PAR_REQUIRED_CLIENT_ID: &str = "par-strict";
const M2M_CLIENT_ID: &str = "par-m2m";
const M2M_CLIENT_SECRET: &str = "par-m2m-secret-value-2026";
const REDIRECT_URI: &str = "https://app.example.com/callback";
const SESSION_TOKEN: &str = "par-test-browser-session-token-123456";
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

struct ParTestHarness {
    state: AppState,
    storage: Arc<MemoryStorage>,
    clock: Arc<FakeClock>,
    session_id: SessionId,
    user_id: UserId,
}

async fn make_par_harness(global_require_par: bool, par_ttl_secs: i64) -> ParTestHarness {
    let base_now = OffsetDateTime::from_unix_timestamp(1_767_225_600).unwrap();
    let clock = Arc::new(FakeClock::new(base_now));
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let storage = Arc::new(MemoryStorage::new());
    let cache = Arc::new(MemoryCache::with_clock(Arc::clone(&clock_dyn)));
    let events: Arc<dyn EventBus> = Arc::new(RecordingEventBus::new());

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
        username: Some("par_alice".into()),
        display_name: Some("Alice PAR".into()),
        avatar_url: None,
        email: Some("par_alice@example.com".into()),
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
        zoneinfo: None,
        preferences: json!({}),
        created_at: base_now,
        updated_at: base_now,
    };

    let session_id = SessionId::new_at(base_now);
    let session = Session {
        id: session_id,
        user_id: user.id,
        session_hash: SecretString::from(sha256_hex(SESSION_TOKEN)),
        user_agent: Some("ParTestBrowser/1.0".into()),
        ip_address: Some("198.51.100.20".into()),
        amr: vec!["pwd".into()],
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

    let grants: Vec<String> = DEFAULT_OAUTH_GRANTS
        .iter()
        .map(|g| (*g).to_owned())
        .collect();
    let scopes = vec![
        "openid".into(),
        "profile".into(),
        "email".into(),
        "offline_access".into(),
    ];

    let public_client = OAuthClient {
        client_id: ClientId::new(PUBLIC_CLIENT_ID).unwrap(),
        name: "PAR SPA".into(),
        client_secret_hash: None,
        redirect_uris: vec![REDIRECT_URI.into()],
        post_logout_redirect_uris: Vec::new(),
        allowed_scopes: scopes.clone(),
        allowed_grants: grants.clone(),
        signing_algorithm: SigningAlgorithm::EdDsa,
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
        name: "PAR Backend".into(),
        client_secret_hash: Some(hash_client_secret(&SecretString::from(CONF_CLIENT_SECRET))),
        redirect_uris: vec![REDIRECT_URI.into()],
        post_logout_redirect_uris: Vec::new(),
        allowed_scopes: scopes.clone(),
        allowed_grants: grants.clone(),
        signing_algorithm: SigningAlgorithm::EdDsa,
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

    let strict_client = OAuthClient {
        client_id: ClientId::new(PAR_REQUIRED_CLIENT_ID).unwrap(),
        name: "PAR Strict Client".into(),
        client_secret_hash: None,
        redirect_uris: vec![REDIRECT_URI.into()],
        post_logout_redirect_uris: Vec::new(),
        allowed_scopes: scopes.clone(),
        allowed_grants: grants,
        signing_algorithm: SigningAlgorithm::EdDsa,
        is_public: true,
        backchannel_logout_uri: None,
        backchannel_logout_session_required: false,
        custom_claims_config: None,
        default_max_age_secs: None,
        default_acr_values: Vec::new(),
        require_pushed_authorization_requests: true,
        allow_pat_introspection: false,
        allowed_resources: Vec::new(),
        dynamically_registered: false,
        dcr_expires_at: None,
        created_at: base_now,
        updated_at: base_now,
    };

    let m2m_client = OAuthClient {
        client_id: ClientId::new(M2M_CLIENT_ID).unwrap(),
        name: "PAR M2M".into(),
        client_secret_hash: Some(hash_client_secret(&SecretString::from(M2M_CLIENT_SECRET))),
        redirect_uris: vec![REDIRECT_URI.into()],
        post_logout_redirect_uris: Vec::new(),
        allowed_scopes: scopes,
        allowed_grants: vec![GRANT_CLIENT_CREDENTIALS.into()],
        signing_algorithm: SigningAlgorithm::EdDsa,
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

    storage
        .sync_oauth_clients(&[public_client, conf_client, strict_client, m2m_client])
        .await
        .unwrap();
    let mut tx = storage.begin().await.unwrap();
    tx.create_user(&user).await.unwrap();
    tx.create_session(&session).await.unwrap();
    tx.commit().await.unwrap();

    let mut runtime = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    runtime.serve_ui = false;
    runtime.oidc = runtime
        .oidc
        .with_par_config(Duration::seconds(par_ttl_secs), global_require_par)
        .unwrap();

    let rate_limiter = Arc::new(HybridRateLimiter::new(&runtime.rate_limit));
    let runtime_config = Arc::new(ArcSwap::from_pointee(runtime));
    let oidc = Arc::new(OidcService::new(
        storage.clone(),
        cache.clone(),
        key_manager.clone(),
        Arc::clone(&clock_dyn),
        events.clone(),
    ));
    let state = AppState {
        storage: storage.clone(),
        cache,
        clock: clock_dyn,
        events,
        key_manager,
        oidc,
        providers: Arc::new(ProviderRegistry::new()),
        geoip: Arc::new(idwick_core::NoopGeoIpLookup),
        runtime_config,
        rate_limiter,
        metrics: Arc::new(idwick_server::observability::Metrics::new()),
        session_events: Arc::new(idwick_server::session_events::SessionEventHub::in_memory()),
        outbox_wake: Arc::new(tokio::sync::Notify::new()),
    };

    ParTestHarness {
        state,
        storage,
        clock,
        session_id,
        user_id: user.id,
    }
}

fn basic_auth_header(client_id: &str, client_secret: &str) -> String {
    let encoded = BASE64_STANDARD.encode(format!("{client_id}:{client_secret}"));
    format!("Basic {encoded}")
}

fn extract_query_param(location: &str, key: &str) -> Option<String> {
    let parsed = Url::parse(location)
        .or_else(|_| Url::parse(&format!("https://dummy.local{location}")))
        .ok()?;
    parsed
        .query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

#[tokio::test]
async fn par_e2e_public_and_confidential_clients_with_pkce() {
    let h = make_par_harness(false, 60).await;
    let app = build_router(h.state.clone());
    let challenge = compute_pkce_s256_challenge(PKCE_VERIFIER);

    // 1. Public client PAR -> Authorize -> Token
    let par_req = form_request(
        "/oauth/par",
        &[
            ("client_id", PUBLIC_CLIENT_ID),
            ("response_type", "code"),
            ("redirect_uri", REDIRECT_URI),
            ("scope", "openid profile"),
            ("state", "st-public-1"),
            ("nonce", "nonce-public-1"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ],
    );
    let par_resp = app.clone().oneshot(par_req).await.unwrap();
    assert_eq!(par_resp.status(), StatusCode::CREATED);
    assert_eq!(par_resp.headers().get(CACHE_CONTROL).unwrap(), "no-store");
    assert_eq!(par_resp.headers().get(PRAGMA).unwrap(), "no-cache");
    let par_body = read_json(par_resp).await;
    let request_uri = par_body["request_uri"].as_str().unwrap().to_owned();
    assert!(request_uri.starts_with(PAR_REQUEST_URI_PREFIX));
    assert_eq!(par_body["expires_in"].as_i64(), Some(60));

    let auth_uri = format!(
        "/oauth/authorize?client_id={}&request_uri={}",
        PUBLIC_CLIENT_ID,
        url::form_urlencoded::byte_serialize(request_uri.as_bytes()).collect::<String>()
    );
    let auth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&auth_uri)
                .header(COOKIE, format!("idwick_session={SESSION_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), StatusCode::FOUND);
    let location = auth_resp.headers().get(LOCATION).unwrap().to_str().unwrap();
    let code = extract_query_param(location, "code").expect("code in redirect");
    assert_eq!(
        extract_query_param(location, "state").as_deref(),
        Some("st-public-1")
    );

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
    let tok_json = read_json(tok_resp).await;
    assert!(tok_json["access_token"].as_str().is_some());
    assert!(tok_json["id_token"].as_str().is_some());

    // 2. Confidential client via HTTP Basic Auth
    let mut conf_par_req = form_request(
        "/oauth/par",
        &[
            ("response_type", "code"),
            ("redirect_uri", REDIRECT_URI),
            ("scope", "openid email"),
            ("state", "st-conf-basic"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ],
    );
    conf_par_req.headers_mut().insert(
        AUTHORIZATION,
        basic_auth_header(CONF_CLIENT_ID, CONF_CLIENT_SECRET)
            .parse()
            .unwrap(),
    );
    let conf_par_resp = app.clone().oneshot(conf_par_req).await.unwrap();
    assert_eq!(conf_par_resp.status(), StatusCode::CREATED);
    let conf_par_body = read_json(conf_par_resp).await;
    let conf_request_uri = conf_par_body["request_uri"].as_str().unwrap();

    let conf_auth_uri = format!(
        "/oauth/authorize?client_id={}&request_uri={}",
        CONF_CLIENT_ID,
        url::form_urlencoded::byte_serialize(conf_request_uri.as_bytes()).collect::<String>()
    );
    let conf_auth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&conf_auth_uri)
                .header(COOKIE, format!("idwick_session={SESSION_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conf_auth_resp.status(), StatusCode::FOUND);
    let conf_code = extract_query_param(
        conf_auth_resp
            .headers()
            .get(LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "code",
    )
    .expect("conf code");

    let mut conf_tok_req = form_request(
        "/oauth/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", &conf_code),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", PKCE_VERIFIER),
        ],
    );
    conf_tok_req.headers_mut().insert(
        AUTHORIZATION,
        basic_auth_header(CONF_CLIENT_ID, CONF_CLIENT_SECRET)
            .parse()
            .unwrap(),
    );
    let conf_tok_resp = app.clone().oneshot(conf_tok_req).await.unwrap();
    assert_eq!(conf_tok_resp.status(), StatusCode::OK);

    // 3. Confidential client via client_secret form param
    let conf_post_resp = app
        .oneshot(form_request(
            "/oauth/par",
            &[
                ("client_id", CONF_CLIENT_ID),
                ("client_secret", CONF_CLIENT_SECRET),
                ("response_type", "code"),
                ("redirect_uri", REDIRECT_URI),
                ("scope", "openid"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(conf_post_resp.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn par_e2e_with_step_up_acr_and_max_age() {
    let h = make_par_harness(false, 60).await;
    let app = build_router(h.state.clone());
    let challenge = compute_pkce_s256_challenge(PKCE_VERIFIER);

    let par_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/par",
            &[
                ("client_id", PUBLIC_CLIENT_ID),
                ("response_type", "code"),
                ("redirect_uri", REDIRECT_URI),
                ("scope", "openid"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
                ("acr_values", "urn:idwick:aal:2"),
                ("max_age", "0"),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(par_resp.status(), StatusCode::CREATED);
    let par_body = read_json(par_resp).await;
    let request_uri = par_body["request_uri"].as_str().unwrap().to_owned();

    let auth_uri = format!(
        "/oauth/authorize?client_id={}&request_uri={}",
        PUBLIC_CLIENT_ID,
        url::form_urlencoded::byte_serialize(request_uri.as_bytes()).collect::<String>()
    );

    // AAL1 session must be redirected to /step-up without burning the request_uri.
    let step_up_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&auth_uri)
                .header(COOKIE, format!("idwick_session={SESSION_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(step_up_resp.status(), StatusCode::FOUND);
    let loc = step_up_resp
        .headers()
        .get(LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        loc.starts_with("/step-up?"),
        "expected /step-up redirect, got {loc}"
    );
    assert_eq!(
        extract_query_param(loc, "required_acr").as_deref(),
        Some("urn:idwick:aal:2")
    );
    assert_eq!(extract_query_param(loc, "max_age").as_deref(), Some("0"));

    // Simulate completing step-up authentication on the session.
    let now = h.clock.now();
    let stepped_up_token = "par-test-browser-session-stepped-up-987654";
    {
        let mut tx = h.storage.begin().await.unwrap();
        tx.rotate_session_step_up(
            h.session_id,
            &sha256_hex(stepped_up_token),
            now,
            now,
            idwick_core::domain::ACR_AAL2,
            &["pwd".into(), "otp".into()],
        )
        .await
        .unwrap()
        .expect("active session rotated");
        tx.commit().await.unwrap();
    }

    // Returning to /oauth/authorize with the same request_uri now succeeds and consumes it.
    let ok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&auth_uri)
                .header(COOKIE, format!("idwick_session={stepped_up_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::FOUND);
    let ok_loc = ok_resp.headers().get(LOCATION).unwrap().to_str().unwrap();
    assert!(extract_query_param(ok_loc, "code").is_some());

    // Replaying the consumed request_uri must be rejected.
    let replay_resp = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&auth_uri)
                .header(COOKIE, format!("idwick_session={stepped_up_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::BAD_REQUEST);
    let replay_json = read_json(replay_resp).await;
    assert_eq!(replay_json["error"], "invalid_request");
    let _ = h.user_id;
}

#[tokio::test]
async fn par_single_use_replay_and_concurrent_consumption_rejected() {
    let h = make_par_harness(false, 60).await;
    let app = build_router(h.state.clone());
    let challenge = compute_pkce_s256_challenge(PKCE_VERIFIER);

    let par_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/par",
            &[
                ("client_id", PUBLIC_CLIENT_ID),
                ("response_type", "code"),
                ("redirect_uri", REDIRECT_URI),
                ("scope", "openid"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(par_resp.status(), StatusCode::CREATED);
    let request_uri = read_json(par_resp).await["request_uri"]
        .as_str()
        .unwrap()
        .to_owned();
    let auth_uri = format!(
        "/oauth/authorize?client_id={}&request_uri={}",
        PUBLIC_CLIENT_ID,
        url::form_urlencoded::byte_serialize(request_uri.as_bytes()).collect::<String>()
    );

    let mut set = JoinSet::new();
    for _ in 0..8 {
        let app_clone = app.clone();
        let uri_clone = auth_uri.clone();
        set.spawn(async move {
            app_clone
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri(&uri_clone)
                        .header(COOKIE, format!("idwick_session={SESSION_TOKEN}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
        });
    }

    let mut succeeded = 0usize;
    let mut rejected = 0usize;
    while let Some(res) = set.join_next().await {
        let status = res.unwrap();
        assert!(
            matches!(status, StatusCode::FOUND | StatusCode::BAD_REQUEST),
            "unexpected status in concurrent PAR race: {status}"
        );
        if status == StatusCode::FOUND {
            succeeded += 1;
        } else {
            rejected += 1;
        }
    }
    assert_eq!(
        succeeded, 1,
        "exactly one concurrent request may consume a PAR request_uri"
    );
    assert_eq!(rejected, 7);
}

#[tokio::test]
async fn par_cross_client_theft_and_expiry_rejected() {
    let h = make_par_harness(false, 60).await;
    let app = build_router(h.state.clone());
    let challenge = compute_pkce_s256_challenge(PKCE_VERIFIER);

    // Push as PUBLIC_CLIENT_ID
    let par_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/par",
            &[
                ("client_id", PUBLIC_CLIENT_ID),
                ("response_type", "code"),
                ("redirect_uri", REDIRECT_URI),
                ("scope", "openid"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(par_resp.status(), StatusCode::CREATED);
    let request_uri = read_json(par_resp).await["request_uri"]
        .as_str()
        .unwrap()
        .to_owned();
    let encoded_uri: String =
        url::form_urlencoded::byte_serialize(request_uri.as_bytes()).collect();

    // Cross-client theft: CONF_CLIENT_ID tries to redeem PUBLIC_CLIENT_ID's request_uri
    let theft_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/oauth/authorize?client_id={CONF_CLIENT_ID}&request_uri={encoded_uri}"
                ))
                .header(COOKIE, format!("idwick_session={SESSION_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(theft_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(theft_resp).await["error"], "invalid_request");

    // Advance clock past 60s TTL -> expired request_uri must be rejected
    h.clock.advance(Duration::seconds(61));
    let expired_resp = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/oauth/authorize?client_id={PUBLIC_CLIENT_ID}&request_uri={encoded_uri}"
                ))
                .header(COOKIE, format!("idwick_session={SESSION_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(expired_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(expired_resp).await["error"], "invalid_request");
}

#[tokio::test]
async fn par_parameter_smuggling_alongside_request_uri_rejected() {
    let h = make_par_harness(false, 60).await;
    let app = build_router(h.state.clone());
    let challenge = compute_pkce_s256_challenge(PKCE_VERIFIER);

    let par_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/par",
            &[
                ("client_id", PUBLIC_CLIENT_ID),
                ("response_type", "code"),
                ("redirect_uri", REDIRECT_URI),
                ("scope", "openid"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(par_resp.status(), StatusCode::CREATED);
    let request_uri = read_json(par_resp).await["request_uri"]
        .as_str()
        .unwrap()
        .to_owned();
    let encoded_uri: String =
        url::form_urlencoded::byte_serialize(request_uri.as_bytes()).collect();

    let smuggled_params = [
        ("redirect_uri", "https://evil.example.com/cb"),
        ("scope", "openid profile email"),
        ("state", "smuggled-state"),
        ("nonce", "smuggled-nonce"),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
        ("response_type", "code"),
        ("acr_values", "urn:idwick:aal:1"),
        ("max_age", "3600"),
        ("prompt", "none"),
        ("resource", "https://api.example.com"),
    ];

    for (key, val) in smuggled_params {
        let encoded_val: String = url::form_urlencoded::byte_serialize(val.as_bytes()).collect();
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/oauth/authorize?client_id={PUBLIC_CLIENT_ID}&request_uri={encoded_uri}&{key}={encoded_val}"
                    ))
                    .header(COOKIE, format!("idwick_session={SESSION_TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "smuggled parameter '{key}' must be rejected"
        );
        let body = read_json(resp).await;
        assert_eq!(body["error"], "invalid_request");
    }
}

#[tokio::test]
async fn par_rejects_unauthenticated_confidential_client_and_invalid_payloads() {
    let h = make_par_harness(false, 60).await;
    let app = build_router(h.state.clone());
    let challenge = compute_pkce_s256_challenge(PKCE_VERIFIER);

    // 1. Unauthenticated confidential client
    let resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/par",
            &[
                ("client_id", CONF_CLIENT_ID),
                ("response_type", "code"),
                ("redirect_uri", REDIRECT_URI),
                ("scope", "openid"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(read_json(resp).await["error"], "invalid_client");

    // 2. Wrong secret for confidential client
    let resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/par",
            &[
                ("client_id", CONF_CLIENT_ID),
                ("client_secret", "wrong-secret"),
                ("response_type", "code"),
                ("redirect_uri", REDIRECT_URI),
                ("scope", "openid"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(read_json(resp).await["error"], "invalid_client");

    // 3. Nested request_uri inside PAR payload (RFC 9126 §2.1)
    let resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/par",
            &[
                ("client_id", PUBLIC_CLIENT_ID),
                ("response_type", "code"),
                ("redirect_uri", REDIRECT_URI),
                ("scope", "openid"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
                ("request_uri", "urn:ietf:params:oauth:request_uri:nested"),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(resp).await["error"], "invalid_request");

    // 4. Unregistered redirect_uri
    let resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/par",
            &[
                ("client_id", PUBLIC_CLIENT_ID),
                ("response_type", "code"),
                ("redirect_uri", "https://evil.example.com/cb"),
                ("scope", "openid"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(resp).await["error"], "invalid_request");

    // 5. Unsupported response_type
    let resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/par",
            &[
                ("client_id", PUBLIC_CLIENT_ID),
                ("response_type", "token"),
                ("redirect_uri", REDIRECT_URI),
                ("scope", "openid"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(resp).await["error"], "unsupported_response_type");

    // 6. Missing / plain PKCE
    let resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/par",
            &[
                ("client_id", PUBLIC_CLIENT_ID),
                ("response_type", "code"),
                ("redirect_uri", REDIRECT_URI),
                ("scope", "openid"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "plain"),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(resp).await["error"], "invalid_request");

    // 7. Invalid scope
    let resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/par",
            &[
                ("client_id", PUBLIC_CLIENT_ID),
                ("response_type", "code"),
                ("redirect_uri", REDIRECT_URI),
                ("scope", "openid admin:everything"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(resp).await["error"], "invalid_scope");

    // 8. Malformed max_age
    let resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/par",
            &[
                ("client_id", PUBLIC_CLIENT_ID),
                ("response_type", "code"),
                ("redirect_uri", REDIRECT_URI),
                ("scope", "openid"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
                ("max_age", "-10"),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(resp).await["error"], "invalid_request");

    // 9. Disallowed grant (M2M-only client cannot use PAR for authorization_code)
    let resp = app
        .oneshot(form_request(
            "/oauth/par",
            &[
                ("client_id", M2M_CLIENT_ID),
                ("client_secret", M2M_CLIENT_SECRET),
                ("response_type", "code"),
                ("redirect_uri", REDIRECT_URI),
                ("scope", "openid"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(resp).await["error"], "unauthorized_client");
}

#[tokio::test]
async fn par_enforcement_per_client_and_global() {
    let challenge = compute_pkce_s256_challenge(PKCE_VERIFIER);
    let direct_qs = format!(
        "response_type=code&redirect_uri={}&scope=openid&code_challenge={challenge}&code_challenge_method=S256",
        url::form_urlencoded::byte_serialize(REDIRECT_URI.as_bytes()).collect::<String>()
    );

    // 1. Per-client enforcement (global=false, client.require_pushed_authorization_requests=true)
    let h_per_client = make_par_harness(false, 60).await;
    let app_per_client = build_router(h_per_client.state.clone());

    let blocked = app_per_client
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/oauth/authorize?client_id={PAR_REQUIRED_CLIENT_ID}&{direct_qs}"
                ))
                .header(COOKIE, format!("idwick_session={SESSION_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(blocked).await["error"], "invalid_request");

    // Non-strict client still works directly when global=false
    let allowed = app_per_client
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/oauth/authorize?client_id={PUBLIC_CLIENT_ID}&{direct_qs}"
                ))
                .header(COOKIE, format!("idwick_session={SESSION_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(allowed.status(), StatusCode::FOUND);

    // 2. Global enforcement (global=true) blocks even clients with require_par=false
    let h_global = make_par_harness(true, 90).await;
    let app_global = build_router(h_global.state.clone());

    let global_blocked = app_global
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/oauth/authorize?client_id={PUBLIC_CLIENT_ID}&{direct_qs}"
                ))
                .header(COOKIE, format!("idwick_session={SESSION_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(global_blocked.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(global_blocked).await["error"], "invalid_request");

    // PAR flow succeeds under global enforcement and respects custom 90s TTL
    let par_resp = app_global
        .clone()
        .oneshot(form_request(
            "/oauth/par",
            &[
                ("client_id", PUBLIC_CLIENT_ID),
                ("response_type", "code"),
                ("redirect_uri", REDIRECT_URI),
                ("scope", "openid"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(par_resp.status(), StatusCode::CREATED);
    let par_body = read_json(par_resp).await;
    assert_eq!(par_body["expires_in"].as_i64(), Some(90));
    let encoded_uri: String =
        url::form_urlencoded::byte_serialize(par_body["request_uri"].as_str().unwrap().as_bytes())
            .collect();
    let par_ok = app_global
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/oauth/authorize?client_id={PUBLIC_CLIENT_ID}&request_uri={encoded_uri}"
                ))
                .header(COOKIE, format!("idwick_session={SESSION_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(par_ok.status(), StatusCode::FOUND);
}

#[tokio::test]
async fn discovery_and_rfc8414_metadata_with_etag_and_cache_control() {
    let h = make_par_harness(true, 60).await;
    let app = build_router(h.state.clone());

    let oidc_resp = app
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
    assert_eq!(oidc_resp.status(), StatusCode::OK);
    let oidc_cc = oidc_resp
        .headers()
        .get(CACHE_CONTROL)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let oidc_etag = oidc_resp
        .headers()
        .get(ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let oidc_json: Value = read_json(oidc_resp).await;

    let rfc8414_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/.well-known/oauth-authorization-server")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rfc8414_resp.status(), StatusCode::OK);
    assert_eq!(
        rfc8414_resp.headers().get(CACHE_CONTROL).unwrap(),
        oidc_cc.as_str()
    );
    assert_eq!(
        rfc8414_resp.headers().get(ETAG).unwrap(),
        oidc_etag.as_str()
    );
    let rfc8414_json: Value = read_json(rfc8414_resp).await;

    assert_eq!(oidc_json, rfc8414_json);
    assert_eq!(
        oidc_json["pushed_authorization_request_endpoint"],
        format!("{TEST_ISSUER}/oauth/par")
    );
    assert_eq!(oidc_json["require_pushed_authorization_requests"], true);

    // Conditional If-None-Match returns 304 Not Modified on both endpoints
    for path in [
        "/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server",
    ] {
        let not_mod = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .header(IF_NONE_MATCH, &oidc_etag)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(not_mod.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(not_mod.headers().get(ETAG).unwrap(), oidc_etag.as_str());
        assert_eq!(
            not_mod.headers().get(CACHE_CONTROL).unwrap(),
            oidc_cc.as_str()
        );
    }
}

#[test]
fn par_config_ttl_bounds_validation() {
    let base = OidcConfig::with_defaults(TEST_ISSUER).unwrap();
    assert!(
        base.clone()
            .with_par_config(Duration::seconds(29), false)
            .is_err()
    );
    assert!(
        base.clone()
            .with_par_config(Duration::seconds(301), false)
            .is_err()
    );
    assert!(
        base.clone()
            .with_par_config(Duration::seconds(30), false)
            .is_ok()
    );
    assert!(base.with_par_config(Duration::seconds(300), true).is_ok());
}

#[tokio::test]
async fn par_rejects_oversized_and_control_char_state_nonce_prompt() {
    let h = make_par_harness(false, 60).await;
    let app = build_router(h.state.clone());
    let challenge = compute_pkce_s256_challenge(PKCE_VERIFIER);

    let oversized_state = "s".repeat(1025);
    let oversized_nonce = "n".repeat(1025);
    let oversized_prompt = "login ".repeat(30);

    let cases: [(&str, &str); 6] = [
        ("state", oversized_state.as_str()),
        ("state", "bad\r\nstate"),
        ("nonce", oversized_nonce.as_str()),
        ("nonce", "bad\x00nonce"),
        ("prompt", oversized_prompt.as_str()),
        ("prompt", "login\nconsent"),
    ];

    for (field, value) in cases {
        let resp = app
            .clone()
            .oneshot(form_request(
                "/oauth/par",
                &[
                    ("client_id", PUBLIC_CLIENT_ID),
                    ("response_type", "code"),
                    ("redirect_uri", REDIRECT_URI),
                    ("scope", "openid"),
                    ("code_challenge", &challenge),
                    ("code_challenge_method", "S256"),
                    (field, value),
                ],
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for malformed PAR field {field}"
        );
        assert_eq!(read_json(resp).await["error"], "invalid_request");
    }
}
