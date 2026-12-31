use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeySize, PrivateDecryptingKey};
use aws_lc_rs::signature::{KeyPair, RSA_PKCS1_SHA256};
use axum::body::Body;
use axum::extract::State as AxumState;
use axum::http::header::{ACCEPT, CONTENT_TYPE, COOKIE, LOCATION, ORIGIN, SET_COOKIE};
use axum::http::{Method, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::OAuthClient;
use idwick_core::events::{DomainEvent, RecordingEventBus};
use idwick_core::ids::ClientId;
use idwick_core::ports::{ProviderAuthCompleteRequest, Storage};
use idwick_core::secrets::SecretString;
use idwick_crypto::{
    AesGcmCipher, KeyManager, KeyRotationPolicy, SigningAlgorithm, compute_pkce_s256_challenge,
    generate_master_key,
};
use idwick_oidc::OidcService;
use idwick_providers::{GoogleOidcConfig, GoogleOidcProvider, ProviderRegistry};
use idwick_server::build_router;
use idwick_server::config::RuntimeConfig;
use idwick_server::http::rate_limit::HybridRateLimiter;
use idwick_server::state::AppState;
use idwick_storage::{MemoryCache, MemoryStorage};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::{Duration, OffsetDateTime};
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

use crate::common::{TEST_ISSUER, read_json};

const GOOGLE_CLIENT_ID: &str = "google-test-client-id";
const GOOGLE_CLIENT_SECRET: &str = "google-super-secret-value-12345";

#[derive(Debug, Clone)]
struct MockUserBehavior {
    sub: String,
    email: Option<String>,
    email_verified: bool,
    name: Option<String>,
    picture: Option<String>,
    locale: Option<String>,
    hd: Option<String>,
    override_nonce: Option<String>,
}

struct MockGoogleState {
    issuer: String,
    kid: String,
    n_b64: String,
    e_b64: String,
    pkcs8_der: Vec<u8>,
    clock: Arc<FakeClock>,
    next_user: Mutex<MockUserBehavior>,
    recorded_codes: Mutex<HashMap<String, (String, String)>>, // code -> (nonce, code_challenge)
}

#[derive(Serialize)]
struct MockIdTokenClaims {
    iss: String,
    sub: String,
    aud: String,
    exp: i64,
    iat: i64,
    nonce: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    email_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    picture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    locale: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hd: Option<String>,
}

#[derive(Deserialize)]
struct MockTokenForm {
    grant_type: String,
    code: String,
    client_id: String,
    client_secret: String,
    code_verifier: String,
}

async fn start_mock_google_server(
    clock: Arc<FakeClock>,
    initial_user: MockUserBehavior,
) -> (String, Arc<MockGoogleState>) {
    let private_key = PrivateDecryptingKey::generate(KeySize::Rsa2048).unwrap();
    let pkcs8_der = private_key.as_der().unwrap().as_ref().to_vec();
    let key_pair = aws_lc_rs::rsa::KeyPair::from_pkcs8(&pkcs8_der).unwrap();
    let public_key = key_pair.public_key();
    let n_b64 = URL_SAFE_NO_PAD.encode(public_key.modulus().big_endian_without_leading_zero());
    let e_b64 = URL_SAFE_NO_PAD.encode(public_key.exponent().big_endian_without_leading_zero());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let mock_state = Arc::new(MockGoogleState {
        issuer: base_url.clone(),
        kid: "google-rsa-k1".to_owned(),
        n_b64,
        e_b64,
        pkcs8_der,
        clock,
        next_user: Mutex::new(initial_user),
        recorded_codes: Mutex::new(HashMap::new()),
    });

    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(
                |AxumState(st): AxumState<Arc<MockGoogleState>>| async move {
                    Json(json!({
                        "issuer": st.issuer,
                        "authorization_endpoint": format!("{}/authorize", st.issuer),
                        "token_endpoint": format!("{}/token", st.issuer),
                        "jwks_uri": format!("{}/jwks", st.issuer),
                    }))
                },
            ),
        )
        .route(
            "/jwks",
            get(
                |AxumState(st): AxumState<Arc<MockGoogleState>>| async move {
                    Json(json!({
                        "keys": [{
                            "kty": "RSA",
                            "kid": st.kid,
                            "use": "sig",
                            "alg": "RS256",
                            "n": st.n_b64,
                            "e": st.e_b64,
                        }]
                    }))
                },
            ),
        )
        .route(
            "/token",
            post(
                |AxumState(st): AxumState<Arc<MockGoogleState>>,
                 Form(form): Form<MockTokenForm>| async move {
                    if form.grant_type != "authorization_code"
                        || form.client_id != GOOGLE_CLIENT_ID
                        || form.client_secret != GOOGLE_CLIENT_SECRET
                    {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({ "error": "invalid_client" })),
                        );
                    }

                    let expected = st.recorded_codes.lock().unwrap().remove(&form.code);
                    let Some((nonce, expected_challenge)) = expected else {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({ "error": "invalid_grant" })),
                        );
                    };

                    if compute_pkce_s256_challenge(&form.code_verifier) != expected_challenge {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({ "error": "invalid_grant" })),
                        );
                    }

                    let user = st.next_user.lock().unwrap().clone();
                    let now = st.clock.now().unix_timestamp();
                    let claims = MockIdTokenClaims {
                        iss: st.issuer.clone(),
                        sub: user.sub,
                        aud: GOOGLE_CLIENT_ID.to_owned(),
                        exp: now + 300,
                        iat: now,
                        nonce: user.override_nonce.unwrap_or(nonce),
                        email: user.email,
                        email_verified: user.email_verified,
                        name: user.name,
                        picture: user.picture,
                        locale: user.locale,
                        hd: user.hd,
                    };

                    let header_json = json!({
                        "alg": "RS256",
                        "typ": "JWT",
                        "kid": st.kid,
                    });
                    let header_b64 =
                        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header_json).unwrap());
                    let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
                    let signing_input = format!("{header_b64}.{claims_b64}");

                    let key_pair = aws_lc_rs::rsa::KeyPair::from_pkcs8(&st.pkcs8_der).unwrap();
                    let mut sig = vec![0u8; key_pair.public_modulus_len()];
                    key_pair
                        .sign(
                            &RSA_PKCS1_SHA256,
                            &SystemRandom::new(),
                            signing_input.as_bytes(),
                            &mut sig,
                        )
                        .unwrap();
                    let sig_b64 = URL_SAFE_NO_PAD.encode(&sig);
                    let id_token = format!("{signing_input}.{sig_b64}");

                    (
                        StatusCode::OK,
                        Json(json!({
                            "access_token": "upstream-access-token",
                            "token_type": "Bearer",
                            "expires_in": 300,
                            "id_token": id_token,
                        })),
                    )
                },
            ),
        )
        .with_state(Arc::clone(&mock_state));

    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    (
        format!("{base_url}/.well-known/openid-configuration"),
        mock_state,
    )
}

struct TestHarness {
    app: Router,
    storage: Arc<MemoryStorage>,
    clock: Arc<FakeClock>,
    events: Arc<RecordingEventBus>,
    mock_google: Arc<MockGoogleState>,
}

async fn setup_harness(
    initial_user: MockUserBehavior,
    login_url: Option<String>,
    enable_docs: bool,
    hosted_domain: Option<String>,
) -> TestHarness {
    let clock = Arc::new(FakeClock::new(
        OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap(),
    ));
    let storage = Arc::new(MemoryStorage::new());
    let cache = Arc::new(MemoryCache::new());
    let events = Arc::new(RecordingEventBus::new());

    let kek = generate_master_key(idwick_crypto::KekFormat::Hex).unwrap();
    let cipher = Arc::new(AesGcmCipher::from_single_key(1, &kek).unwrap());
    let key_manager = Arc::new(KeyManager::new(
        storage.clone(),
        cipher,
        clock.clone(),
        KeyRotationPolicy::from_secs(SigningAlgorithm::EdDsa, 3600, 3600, 60).unwrap(),
    ));
    key_manager.bootstrap().await.unwrap();

    let (discovery_url, mock_google) =
        start_mock_google_server(Arc::clone(&clock), initial_user).await;

    let mut google_cfg = GoogleOidcConfig::new(
        GOOGLE_CLIENT_ID,
        SecretString::from(GOOGLE_CLIENT_SECRET.to_owned()),
    );
    google_cfg.discovery_url = discovery_url;
    google_cfg.hosted_domain = hosted_domain;

    let google_provider = GoogleOidcProvider::new(google_cfg, clock.clone()).unwrap();
    let mut registry = ProviderRegistry::new();
    registry.register(Arc::new(google_provider));

    let mut runtime = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    runtime.login_url = login_url;
    runtime.enable_docs = enable_docs;
    let rate_limiter = Arc::new(HybridRateLimiter::new(&runtime.rate_limit));

    let oidc = Arc::new(OidcService::new(
        storage.clone(),
        cache.clone(),
        Arc::clone(&key_manager),
        clock.clone(),
        events.clone(),
    ));

    let state = AppState {
        storage: storage.clone(),
        cache,
        clock: clock.clone(),
        events: events.clone(),
        key_manager,
        oidc,
        providers: Arc::new(registry),
        geoip: std::sync::Arc::new(idwick_core::NoopGeoIpLookup),
        runtime_config: Arc::new(ArcSwap::from_pointee(runtime)),
        rate_limiter,
        metrics: Arc::new(idwick_server::observability::Metrics::new()),
        session_events: Arc::new(idwick_server::session_events::SessionEventHub::in_memory()),
        outbox_wake: Arc::new(tokio::sync::Notify::new()),
    };

    let app = build_router(state);
    TestHarness {
        app,
        storage,
        clock,
        events,
        mock_google,
    }
}

fn default_mock_user() -> MockUserBehavior {
    MockUserBehavior {
        sub: "google-sub-1001".to_owned(),
        email: Some("alice@example.com".to_owned()),
        email_verified: true,
        name: Some("Alice Example".to_owned()),
        picture: Some("https://lh3.googleusercontent.com/alice.png".to_owned()),
        locale: Some("en-US".to_owned()),
        hd: Some("example.com".to_owned()),
        override_nonce: None,
    }
}

fn extract_set_cookies(headers: &axum::http::HeaderMap) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for val in headers.get_all(SET_COOKIE) {
        let s = val.to_str().unwrap();
        if let Some(first) = s.split(';').next()
            && let Some((k, v)) = first.split_once('=')
        {
            map.insert(k.trim().to_owned(), v.trim().to_owned());
        }
    }
    map
}

fn find_raw_set_cookie<'a>(headers: &'a axum::http::HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|s| s.starts_with(&format!("{name}=")))
}

/// Performs a full Google login flow against the mock upstream and returns
/// `(session_cookie, csrf_cookie, callback_response)`.
async fn perform_google_login(
    harness: &TestHarness,
    return_to: Option<&str>,
    accept_json: bool,
) -> (String, String, axum::response::Response) {
    let login_uri = match return_to {
        Some(rt) => format!(
            "/api/v1/auth/google/login?return_to={}",
            url::form_urlencoded::byte_serialize(rt.as_bytes()).collect::<String>()
        ),
        None => "/api/v1/auth/google/login".to_owned(),
    };

    let start_resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&login_uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start_resp.status(), StatusCode::FOUND);

    let tx_cookies = extract_set_cookies(start_resp.headers());
    let tx_cookie = tx_cookies
        .get("idwick_auth_tx")
        .expect("idwick_auth_tx cookie must be set")
        .clone();

    let location = start_resp
        .headers()
        .get(LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let parsed_loc = Url::parse(location).unwrap();
    let params: HashMap<String, String> = parsed_loc.query_pairs().into_owned().collect();

    assert_eq!(
        params.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    let state = params.get("state").unwrap().clone();
    let nonce = params.get("nonce").unwrap().clone();
    let code_challenge = params.get("code_challenge").unwrap().clone();

    let code = format!("mock-code-{}", uuid::Uuid::now_v7());
    harness
        .mock_google
        .recorded_codes
        .lock()
        .unwrap()
        .insert(code.clone(), (nonce, code_challenge));

    let mut cb_req = Request::builder()
        .uri(format!(
            "/api/v1/auth/google/callback?code={code}&state={state}"
        ))
        .header(COOKIE, format!("idwick_auth_tx={tx_cookie}"));
    if accept_json {
        cb_req = cb_req.header(ACCEPT, "application/json");
    }

    let cb_resp = harness
        .app
        .clone()
        .oneshot(cb_req.body(Body::empty()).unwrap())
        .await
        .unwrap();

    let cookies = extract_set_cookies(cb_resp.headers());
    let sess = cookies.get("idwick_session").cloned().unwrap_or_default();
    let csrf = cookies.get("idwick_csrf").cloned().unwrap_or_default();
    (sess, csrf, cb_resp)
}

#[tokio::test]
async fn google_oidc_e2e_jit_create_returning_user_and_sso_cookies() {
    let harness = setup_harness(default_mock_user(), None, true, None).await;

    // 1. Provider discovery lists Google.
    let prov_resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/providers")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prov_resp.status(), StatusCode::OK);
    let prov_json = read_json(prov_resp).await;
    assert_eq!(prov_json["providers"][0]["id"], "google");
    assert_eq!(prov_json["providers"][0]["kind"], "oidc");
    assert_eq!(
        prov_json["providers"][0]["login_url"],
        "/api/v1/auth/google/login"
    );

    // 2. First Google login JIT-creates user + identity + session + audit logs.
    let (sess1, csrf1, cb1) = perform_google_login(&harness, None, true).await;
    assert_eq!(cb1.status(), StatusCode::OK);

    let raw_sess_cookie = find_raw_set_cookie(cb1.headers(), "idwick_session").unwrap();
    assert!(raw_sess_cookie.contains("HttpOnly"));
    assert!(raw_sess_cookie.contains("SameSite=Lax"));
    assert!(raw_sess_cookie.contains("Secure"));
    assert!(raw_sess_cookie.contains("Path=/"));

    let raw_csrf_cookie = find_raw_set_cookie(cb1.headers(), "idwick_csrf").unwrap();
    assert!(!raw_csrf_cookie.contains("HttpOnly"));
    assert!(raw_csrf_cookie.contains("SameSite=Lax"));
    assert!(raw_csrf_cookie.contains("Secure"));

    let cb1_body = read_json(cb1).await;
    assert_eq!(cb1_body["created"], true);
    let user_id_str = cb1_body["user"]["id"].as_str().unwrap().to_owned();
    assert_eq!(cb1_body["user"]["display_name"], "Alice Example");
    assert_eq!(cb1_body["user"]["email"], "alice@example.com");
    assert_eq!(cb1_body["user"]["email_verified"], true);

    let events = harness.events.snapshot();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, DomainEvent::UserCreated { .. }))
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, DomainEvent::LoginSucceeded { .. }))
    );

    // 3. User edits display_name via PATCH /api/v1/profile.
    let patch_resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/profile")
                .header(ORIGIN, TEST_ISSUER)
                .header("X-CSRF-Token", &csrf1)
                .header(
                    COOKIE,
                    format!("idwick_session={sess1}; idwick_csrf={csrf1}"),
                )
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "display_name": "Custom Alice" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(patch_resp.status(), StatusCode::OK);

    // 4. Returning login with different upstream name does NOT overwrite user-edited profile.
    harness.mock_google.next_user.lock().unwrap().name = Some("Google Changed Name".to_owned());
    let (_sess2, _csrf2, cb2) = perform_google_login(&harness, None, true).await;
    assert_eq!(cb2.status(), StatusCode::OK);
    let cb2_body = read_json(cb2).await;
    assert_eq!(cb2_body["created"], false);
    assert_eq!(cb2_body["user"]["id"], user_id_str);
    assert_eq!(cb2_body["user"]["display_name"], "Custom Alice");
}

#[tokio::test]
async fn oauth_authorize_login_continuation_end_to_end() {
    let harness = setup_harness(
        default_mock_user(),
        Some("/api/v1/auth/google/login".to_owned()),
        false,
        None,
    )
    .await;

    let now = harness.clock.now();
    harness
        .storage
        .sync_oauth_clients(&[OAuthClient {
            client_id: ClientId::new("spa-app").unwrap(),
            name: "SPA".to_owned(),
            client_secret_hash: None,
            redirect_uris: vec!["https://app.example.com/cb".to_owned()],
            post_logout_redirect_uris: vec![],
            allowed_scopes: vec![
                "openid".to_owned(),
                "profile".to_owned(),
                "email".to_owned(),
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
            created_at: now,
            updated_at: now,
        }])
        .await
        .unwrap();

    let rp_verifier = "rp_pkce_verifier_0123456789abcdefghijklmnopqrstuvwxyz";
    let rp_challenge = compute_pkce_s256_challenge(rp_verifier);
    let authorize_uri = format!(
        "/oauth/authorize?response_type=code&client_id=spa-app&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&scope=openid%20profile%20email&state=rp-state-1&nonce=rp-nonce-1&code_challenge={rp_challenge}&code_challenge_method=S256"
    );

    // 1. Unauthenticated /oauth/authorize redirects to Google login with return_to.
    let auth_resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&authorize_uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), StatusCode::FOUND);
    let login_redirect = auth_resp.headers().get(LOCATION).unwrap().to_str().unwrap();
    assert!(login_redirect.starts_with("/api/v1/auth/google/login?return_to="));

    // Extract return_to and complete Google login.
    let parsed_login = Url::parse(&format!("https://auth.example.com{login_redirect}")).unwrap();
    let return_to = parsed_login
        .query_pairs()
        .find(|(k, _)| k == "return_to")
        .unwrap()
        .1
        .into_owned();

    let (sess, _csrf, cb_resp) = perform_google_login(&harness, Some(&return_to), false).await;
    assert_eq!(cb_resp.status(), StatusCode::FOUND);
    let continued_uri = cb_resp.headers().get(LOCATION).unwrap().to_str().unwrap();
    assert_eq!(continued_uri, authorize_uri);

    // 2. Follow continuation back to /oauth/authorize with the newly issued SSO cookie.
    let auth_resp2 = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri(continued_uri)
                .header(COOKIE, format!("idwick_session={sess}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_resp2.status(), StatusCode::FOUND);
    let rp_callback = auth_resp2
        .headers()
        .get(LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let parsed_cb = Url::parse(rp_callback).unwrap();
    let cb_params: HashMap<String, String> = parsed_cb.query_pairs().into_owned().collect();
    assert_eq!(
        cb_params.get("state").map(String::as_str),
        Some("rp-state-1")
    );
    let auth_code = cb_params.get("code").unwrap();

    // 3. Exchange authorization_code at /oauth/token.
    let token_resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth/token")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=authorization_code&client_id=spa-app&code={auth_code}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&code_verifier={rp_verifier}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(token_resp.status(), StatusCode::OK);
    let token_json = read_json(token_resp).await;
    assert!(token_json["access_token"].as_str().is_some());
    assert!(token_json["id_token"].as_str().is_some());
}

#[tokio::test]
async fn profile_update_tri_state_validation_and_audit_logs() {
    let harness = setup_harness(default_mock_user(), None, false, None).await;
    let (sess, csrf, _) = perform_google_login(&harness, None, true).await;
    let cookie_header = format!("idwick_session={sess}; idwick_csrf={csrf}");

    // 1. Valid partial update.
    let resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/profile")
                .header(ORIGIN, TEST_ISSUER)
                .header("X-CSRF-Token", &csrf)
                .header(COOKIE, &cookie_header)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "username": "alice_dev",
                        "display_name": "Alice Dev",
                        "avatar_url": "https://cdn.example.com/avatar.png",
                        "locale": "ru-RU",
                        "zoneinfo": "Europe/Berlin",
                        "preferences": { "theme": "dark", "compact": true }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert_eq!(body["username"], "alice_dev");
    assert_eq!(body["display_name"], "Alice Dev");
    assert_eq!(body["preferences"]["theme"], "dark");

    // 2. Tri-state null clears display_name without touching username.
    let resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/profile")
                .header(ORIGIN, TEST_ISSUER)
                .header("X-CSRF-Token", &csrf)
                .header(COOKIE, &cookie_header)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "display_name": null }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert_eq!(body["username"], "alice_dev");
    assert!(body["display_name"].is_null());

    // 3. Non-HTTPS avatar_url rejected with RFC 9457 Problem Details.
    let bad_avatar = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/profile")
                .header(ORIGIN, TEST_ISSUER)
                .header("X-CSRF-Token", &csrf)
                .header(COOKIE, &cookie_header)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "avatar_url": "javascript:alert(1)" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_avatar.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        bad_avatar.headers().get(CONTENT_TYPE).unwrap(),
        "application/problem+json"
    );
    assert_eq!(read_json(bad_avatar).await["code"], "validation_error");

    // 4. Oversized preferences (> 4 KiB) rejected with RFC 9457 Problem Details.
    let huge = "x".repeat(4100);
    let bad_prefs = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/profile")
                .header(ORIGIN, TEST_ISSUER)
                .header("X-CSRF-Token", &csrf)
                .header(COOKIE, &cookie_header)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "preferences": { "blob": huge } }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_prefs.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        bad_prefs.headers().get(CONTENT_TYPE).unwrap(),
        "application/problem+json"
    );
    assert_eq!(read_json(bad_prefs).await["code"], "validation_error");

    // 5. Explicit null preferences rejected with RFC 9457 400.
    let null_prefs = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/profile")
                .header(ORIGIN, TEST_ISSUER)
                .header("X-CSRF-Token", &csrf)
                .header(COOKIE, &cookie_header)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"preferences": null}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(null_prefs.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        null_prefs.headers().get(CONTENT_TYPE).unwrap(),
        "application/problem+json"
    );
    assert_eq!(read_json(null_prefs).await["code"], "validation_error");

    // 6. GET /api/v1/profile includes Cache-Control: no-store.
    let get_prof = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/profile")
                .header(COOKIE, &cookie_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_prof.status(), StatusCode::OK);
    assert_eq!(
        get_prof
            .headers()
            .get(axum::http::header::CACHE_CONTROL)
            .unwrap(),
        "no-store"
    );
}

#[tokio::test]
async fn sessions_list_revoke_single_revoke_others_and_isolation() {
    let harness = setup_harness(default_mock_user(), None, false, None).await;

    // User A creates 3 sessions.
    let (sess1, csrf1, cb1) = perform_google_login(&harness, None, true).await;
    let s1_id = read_json(cb1).await["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    harness.clock.advance(Duration::seconds(1));
    let (_sess2, _csrf2, cb2) = perform_google_login(&harness, None, true).await;
    let s2_id = read_json(cb2).await["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    harness.clock.advance(Duration::seconds(1));
    let (_sess3, _csrf3, _cb3) = perform_google_login(&harness, None, true).await;

    // User B creates 1 session.
    harness.mock_google.next_user.lock().unwrap().sub = "google-sub-2002".to_owned();
    harness.mock_google.next_user.lock().unwrap().email = Some("bob@example.com".to_owned());
    let (sess_b, _csrf_b, cb_b) = perform_google_login(&harness, None, true).await;
    let sb_id = read_json(cb_b).await["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let cookie_a = format!("idwick_session={sess1}; idwick_csrf={csrf1}");

    // 1. User A lists 3 active sessions, only s1 is_current.
    let list_resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/sessions")
                .header(COOKIE, &cookie_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_json = read_json(list_resp).await;
    let sessions = list_json["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 3);
    assert!(sessions.iter().all(|s| s.get("session_hash").is_none()));
    assert_eq!(
        sessions.iter().filter(|s| s["is_current"] == true).count(),
        1
    );
    assert!(
        sessions
            .iter()
            .any(|s| s["id"] == s1_id && s["is_current"] == true)
    );

    // 2. Cross-user revocation returns 404 and leaves User B's session intact.
    let cross_resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/sessions/{sb_id}"))
                .header(ORIGIN, TEST_ISSUER)
                .header("X-CSRF-Token", &csrf1)
                .header(COOKIE, &cookie_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(read_json(cross_resp).await["code"], "session_not_found");

    // Malformed UUID path returns RFC 9457 application/problem+json 400 (never text/plain).
    let bad_uuid = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/api/v1/sessions/not-a-uuid")
                .header(ORIGIN, TEST_ISSUER)
                .header("X-CSRF-Token", &csrf1)
                .header(COOKIE, &cookie_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_uuid.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        bad_uuid.headers().get(CONTENT_TYPE).unwrap(),
        "application/problem+json"
    );
    assert_eq!(read_json(bad_uuid).await["code"], "invalid_session_id");

    // User B can still access /api/v1/profile.
    let prof_b = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/profile")
                .header(COOKIE, format!("idwick_session={sess_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prof_b.status(), StatusCode::OK);

    // 3. Revoke single session S2.
    let del_s2 = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/sessions/{s2_id}"))
                .header(ORIGIN, TEST_ISSUER)
                .header("X-CSRF-Token", &csrf1)
                .header(COOKIE, &cookie_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_s2.status(), StatusCode::OK);
    assert_eq!(read_json(del_s2).await["revoked"], true);

    // 4. Revoke all other sessions (revokes S3, keeps S1).
    let del_others = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/api/v1/sessions")
                .header(ORIGIN, TEST_ISSUER)
                .header("X-CSRF-Token", &csrf1)
                .header(COOKIE, &cookie_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_others.status(), StatusCode::OK);
    assert_eq!(read_json(del_others).await["revoked_count"], 1);

    // 5. Logout revokes current session S1 and invalidates subsequent /api/v1/profile calls.
    let logout_resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/logout")
                .header(ORIGIN, TEST_ISSUER)
                .header("X-CSRF-Token", &csrf1)
                .header(COOKIE, &cookie_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout_resp.status(), StatusCode::OK);

    let after_logout = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/profile")
                .header(COOKIE, &cookie_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_logout.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn security_regressions_state_nonce_csrf_open_redirect_and_duplicate_email_isolation() {
    let harness = setup_harness(default_mock_user(), None, false, None).await;

    // 1. Open redirect in return_to rejected.
    for bad in [
        "https://evil.example",
        "//evil.example/cb",
        "/\\evil.example",
    ] {
        let encoded: String = url::form_urlencoded::byte_serialize(bad.as_bytes()).collect();
        let resp = harness
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/auth/google/login?return_to={encoded}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "must reject {bad}");
        assert_eq!(read_json(resp).await["code"], "invalid_return_to");
    }

    // 2. State mismatch rejected.
    let bad_state = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/google/callback?code=abc&state=nonexistent-state")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_state.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(read_json(bad_state).await["code"], "invalid_auth_state");

    // 2b. State replay and Login-CSRF binding cookie mismatch rejected.
    let start_for_replay = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/google/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let loc_replay = start_for_replay
        .headers()
        .get(LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let parsed_replay = Url::parse(loc_replay).unwrap();
    let replay_params: HashMap<String, String> = parsed_replay.query_pairs().into_owned().collect();
    let replay_state = replay_params.get("state").unwrap().clone();

    // Missing/wrong idwick_auth_tx cookie rejected with login_csrf_invalid AND consumes state via GETDEL.
    let bad_csrf_cb = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1/auth/google/callback?code=c1&state={replay_state}"
                ))
                .header(COOKIE, "idwick_auth_tx=wrong-binding-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_csrf_cb.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(read_json(bad_csrf_cb).await["code"], "login_csrf_invalid");

    // Replaying the same state immediately fails with invalid_auth_state.
    let replayed_cb = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1/auth/google/callback?code=c1&state={replay_state}"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replayed_cb.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(read_json(replayed_cb).await["code"], "invalid_auth_state");

    // 3. Nonce mismatch in upstream ID token rejected.
    harness.mock_google.next_user.lock().unwrap().override_nonce =
        Some("tampered-nonce".to_owned());
    let (_s, _c, bad_nonce_resp) = perform_google_login(&harness, None, true).await;
    assert_eq!(bad_nonce_resp.status(), StatusCode::UNAUTHORIZED);
    harness.mock_google.next_user.lock().unwrap().override_nonce = None;

    // 4. Duplicate email with different provider_user_id NEVER auto-merges accounts.
    let (sess1, csrf1, cb1) = perform_google_login(&harness, None, true).await;
    assert_eq!(cb1.status(), StatusCode::OK);
    let user1_id = read_json(cb1).await["user"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    harness.mock_google.next_user.lock().unwrap().sub = "google-sub-different-9999".to_owned();
    let (_sess2, _csrf2, cb2) = perform_google_login(&harness, None, true).await;
    assert_eq!(cb2.status(), StatusCode::OK);
    let cb2_json = read_json(cb2).await;
    assert_eq!(cb2_json["created"], true);
    assert_ne!(
        cb2_json["user"]["id"].as_str().unwrap(),
        user1_id,
        "different provider_user_id with same email must create a separate user"
    );

    // 5. CSRF rejection: wrong Origin, missing Origin/Sec-Fetch-Site, wrong X-CSRF-Token.
    let cookie_hdr = format!("idwick_session={sess1}; idwick_csrf={csrf1}");
    let bad_origin = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/profile")
                .header(ORIGIN, "https://evil.example")
                .header("X-CSRF-Token", &csrf1)
                .header(COOKIE, &cookie_hdr)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);
    assert_eq!(read_json(bad_origin).await["code"], "csrf_invalid");

    let missing_csrf_hdr = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/logout")
                .header(ORIGIN, TEST_ISSUER)
                .header(COOKIE, &cookie_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_csrf_hdr.status(), StatusCode::FORBIDDEN);
    assert_eq!(read_json(missing_csrf_hdr).await["code"], "csrf_invalid");

    // Sec-Fetch-Site fallback: cross-site rejected, same-origin allowed when Origin is absent.
    let cross_sfs = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/profile")
                .header("Sec-Fetch-Site", "cross-site")
                .header("X-CSRF-Token", &csrf1)
                .header(COOKIE, &cookie_hdr)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_sfs.status(), StatusCode::FORBIDDEN);

    let same_sfs = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/profile")
                .header("Sec-Fetch-Site", "same-origin")
                .header("X-CSRF-Token", &csrf1)
                .header(COOKIE, &cookie_hdr)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(same_sfs.status(), StatusCode::OK);

    // 6. Zero secret leakage in Debug formatting.
    let cfg = GoogleOidcConfig::new(
        GOOGLE_CLIENT_ID,
        SecretString::from("super-secret-google-client-secret".to_owned()),
    );
    assert!(!format!("{cfg:?}").contains("super-secret-google-client-secret"));

    let complete_req = ProviderAuthCompleteRequest {
        code: SecretString::from("secret-auth-code".to_owned()),
        redirect_uri: "https://auth.example.com/api/v1/auth/google/callback".to_owned(),
        code_verifier: SecretString::from("secret-pkce-verifier".to_owned()),
        expected_nonce: "secret-nonce".to_owned(),
    };
    let debug_str = format!("{complete_req:?}");
    assert!(!debug_str.contains("secret-auth-code"));
    assert!(!debug_str.contains("secret-pkce-verifier"));
    assert!(!debug_str.contains("secret-nonce"));
}

#[tokio::test]
async fn google_hosted_domain_filter_rejects_foreign_workspace_domain() {
    let harness = setup_harness(
        default_mock_user(),
        None,
        false,
        Some("corp.internal".to_owned()),
    )
    .await;

    let (_s, _c, resp) = perform_google_login(&harness, None, true).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(read_json(resp).await["code"], "forbidden");
}

#[tokio::test]
async fn openapi_31_document_and_docs_ui() {
    let harness = setup_harness(default_mock_user(), None, true, None).await;

    let spec_resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/openapi.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(spec_resp.status(), StatusCode::OK);
    let spec = read_json(spec_resp).await;
    assert!(
        spec["openapi"].as_str().unwrap().starts_with("3.1."),
        "expected OpenAPI 3.1, got {}",
        spec["openapi"]
    );
    let paths = spec["paths"].as_object().unwrap();
    for expected in [
        "/api/v1/auth/providers",
        "/api/v1/auth/{provider}/login",
        "/api/v1/auth/{provider}/callback",
        "/api/v1/auth/logout",
        "/api/v1/profile",
        "/api/v1/sessions",
        "/api/v1/sessions/{id}",
    ] {
        assert!(
            paths.contains_key(expected),
            "OpenAPI missing path {expected}"
        );
    }
    let schemes = spec["components"]["securitySchemes"].as_object().unwrap();
    assert!(schemes.contains_key("cookie_auth"));
    assert!(schemes.contains_key("csrf_token"));
    assert!(
        spec["paths"]["/api/v1/profile"]["get"]["responses"]["401"]["content"]
            .get("application/problem+json")
            .is_some()
    );

    let docs_resp = harness
        .app
        .clone()
        .oneshot(Request::builder().uri("/docs").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(docs_resp.status(), StatusCode::OK);

    // When enable_docs = false, /docs is not mounted.
    let disabled_harness = setup_harness(default_mock_user(), None, false, None).await;
    let disabled_docs = disabled_harness
        .app
        .clone()
        .oneshot(Request::builder().uri("/docs").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(disabled_docs.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn profile_hardened_username_and_display_name_validation_and_ci_uniqueness() {
    let harness = setup_harness(default_mock_user(), None, false, None).await;
    let (session_cookie, csrf, resp) = perform_google_login(&harness, None, true).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie_header = format!("idwick_session={session_cookie}; idwick_csrf={csrf}");

    // Valid mixed-case username and Unicode display_name succeed.
    let ok_patch = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/profile")
                .header(ORIGIN, TEST_ISSUER)
                .header("X-CSRF-Token", &csrf)
                .header(COOKIE, &cookie_header)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "username": "Alice_Dev",
                        "display_name": "Иван Петров"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_patch.status(), StatusCode::OK);
    let body = read_json(ok_patch).await;
    assert_eq!(body["username"], "Alice_Dev");
    assert_eq!(body["display_name"], "Иван Петров");

    // Invalid usernames (leading dot, consecutive punctuation, reserved) rejected with 400.
    for bad_username in [".alice", "alice..dev", "admin", "Profile", "ab"] {
        let resp = harness
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri("/api/v1/profile")
                    .header(ORIGIN, TEST_ISSUER)
                    .header("X-CSRF-Token", &csrf)
                    .header(COOKIE, &cookie_header)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "username": bad_username }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected bad username '{bad_username}' to be rejected"
        );
        assert_eq!(read_json(resp).await["code"], "validation_error");
    }

    // Invalid display names (BiDi, zero-width, control chars, double spaces, blank) rejected.
    for bad_display in [
        "Alice\u{200B}Bob",
        "Alice\u{202E}Bob",
        "Alice\nBob",
        "Alice  Bob",
        "   ",
    ] {
        let resp = harness
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri("/api/v1/profile")
                    .header(ORIGIN, TEST_ISSUER)
                    .header("X-CSRF-Token", &csrf)
                    .header(COOKIE, &cookie_header)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "display_name": bad_display }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected bad display_name '{bad_display:?}' to be rejected"
        );
        assert_eq!(read_json(resp).await["code"], "validation_error");
    }

    // Second user attempting to claim case-variant "alice_dev" gets 409 username_taken.
    {
        let mut next = harness.mock_google.next_user.lock().unwrap();
        next.sub = "google-user-bob-456".to_owned();
        next.email = Some("bob@example.com".to_owned());
        next.name = Some("Bob".to_owned());
    }
    let (bob_session, bob_csrf, bob_resp) = perform_google_login(&harness, None, true).await;
    assert_eq!(bob_resp.status(), StatusCode::OK);
    let bob_cookie = format!("idwick_session={bob_session}; idwick_csrf={bob_csrf}");

    let conflict_resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/profile")
                .header(ORIGIN, TEST_ISSUER)
                .header("X-CSRF-Token", &bob_csrf)
                .header(COOKIE, &bob_cookie)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "username": "alice_dev" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);
    assert_eq!(read_json(conflict_resp).await["code"], "username_taken");
}

#[tokio::test]
async fn sessions_enrichment_last_seen_throttling_and_revoke_others_alias() {
    let harness = setup_harness(default_mock_user(), None, false, None).await;

    // Login #1 (desktop Chrome on macOS)
    let (s1, _c1, r1) = perform_google_login(&harness, None, true).await;
    assert_eq!(r1.status(), StatusCode::OK);

    // Login #2 (current session, mobile Safari on iPhone)
    let (s2, c2, r2) = perform_google_login(&harness, None, true).await;
    assert_eq!(r2.status(), StatusCode::OK);
    let _ = s1;

    // Verify parsed User-Agent fields directly via a seeded session with a Chrome/macOS UA.
    let mut tx = harness.storage.begin().await.unwrap();
    let users = tx
        .list_users(&idwick_core::ports::UserListFilter {
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap();
    let uid = users.items[0].id;
    let now = harness.clock.now();
    tx.create_session(&idwick_core::domain::Session {
        id: idwick_core::ids::SessionId::new_at(now),
        user_id: uid,
        session_hash: SecretString::from("seeded-chrome-session-hash".to_owned()),
        user_agent: Some(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.36"
                .to_owned(),
        ),
        ip_address: Some("203.0.113.55".to_owned()),
        amr: vec!["pwd".to_owned(), "totp".to_owned(), "mfa".to_owned()],
        auth_time: now,
        acr: idwick_core::domain::ACR_AAL1.to_owned(),
        step_up_at: None,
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

    let cookie_s2 = format!("idwick_session={s2}; idwick_csrf={c2}");
    let list_1 = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/sessions")
                .header(COOKIE, &cookie_s2)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_1.status(), StatusCode::OK);
    let list_1_json = read_json(list_1).await;
    let sessions_1 = list_1_json["sessions"].as_array().unwrap();
    assert_eq!(sessions_1.len(), 3);
    let chrome_session = sessions_1
        .iter()
        .find(|s| s["ip_address"] == "203.0.113.55")
        .unwrap();
    assert_eq!(chrome_session["device_type"], "desktop");
    assert_eq!(chrome_session["browser"], "Chrome 132");
    assert_eq!(chrome_session["os"], "macOS");
    assert_eq!(chrome_session["amr"], json!(["pwd", "totp", "mfa"]));
    let current_1 = sessions_1.iter().find(|s| s["is_current"] == true).unwrap();
    assert_eq!(current_1["amr"], json!(["fed"]));
    assert!(current_1["device_type"].is_string());
    let initial_last_seen = current_1["last_seen_at"].as_str().unwrap().to_owned();
    assert_eq!(initial_last_seen, current_1["created_at"].as_str().unwrap());

    // Advance FakeClock by 2 minutes (< 5 min throttle) -> last_seen_at stays unchanged.
    harness.clock.advance(Duration::minutes(2));
    let list_2 = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/sessions")
                .header(COOKIE, &cookie_s2)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_2.status(), StatusCode::OK);
    let list_2_json = read_json(list_2).await;
    let current_2 = list_2_json["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["is_current"] == true)
        .unwrap();
    assert_eq!(
        current_2["last_seen_at"].as_str().unwrap(),
        initial_last_seen
    );

    // Advance FakeClock by 4 more minutes (total 6 min >= 5 min throttle) -> last_seen_at updates.
    harness.clock.advance(Duration::minutes(4));
    let list_3 = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/sessions")
                .header(COOKIE, &cookie_s2)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_3.status(), StatusCode::OK);
    let list_3_json = read_json(list_3).await;
    let current_3 = list_3_json["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["is_current"] == true)
        .unwrap();
    assert_ne!(
        current_3["last_seen_at"].as_str().unwrap(),
        initial_last_seen
    );

    // DELETE /api/v1/sessions/others revokes only the other sessions.
    let revoke_others = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/api/v1/sessions/others")
                .header(ORIGIN, TEST_ISSUER)
                .header("X-CSRF-Token", &c2)
                .header(COOKIE, &cookie_s2)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoke_others.status(), StatusCode::OK);
    assert_eq!(read_json(revoke_others).await["revoked_count"], 2);

    let list_after = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/sessions")
                .header(COOKIE, &cookie_s2)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_after.status(), StatusCode::OK);
    let remaining = read_json(list_after).await["sessions"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0]["is_current"], true);
}
