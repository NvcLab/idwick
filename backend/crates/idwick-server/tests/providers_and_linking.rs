#![cfg(all(
    feature = "provider-google",
    feature = "provider-github",
    feature = "provider-discord",
    feature = "provider-apple",
    feature = "provider-oidc"
))]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use axum::body::Body;
use axum::extract::State as AxumState;
use axum::http::header::{
    ACCEPT, AUTHORIZATION, CONTENT_TYPE, COOKIE, LOCATION, ORIGIN, SET_COOKIE,
};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http_body_util::BodyExt;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::UserCredential;
use idwick_core::events::RecordingEventBus;
use idwick_core::ids::{CredentialId, KeyId, UserId};
use idwick_core::ports::{AuditLogFilter, Storage};
use idwick_core::secrets::{SecretBox, SecretString};
use idwick_crypto::{
    AesGcmCipher, JwtValidation, KekFormat, KeyManager, KeyRotationPolicy, SigningAlgorithm,
    UpstreamJwk, compute_pkce_s256_challenge, generate_ed25519_keypair, generate_master_key,
    sign_jwt, verify_upstream_jwt,
};
use idwick_oidc::OidcService;
use idwick_providers::{
    AppleOidcConfig, AppleOidcProvider, CustomOidcConfig, CustomOidcProvider, DiscordOAuthConfig,
    DiscordOAuthProvider, GitHubOAuthConfig, GitHubOAuthProvider, ProviderRegistry,
};
use idwick_server::build_router;
use idwick_server::config::{AppConfig, CustomOidcProviderServerConfig, RuntimeConfig};
use idwick_server::http::rate_limit::HybridRateLimiter;
use idwick_server::state::AppState;
use idwick_storage::{MemoryCache, MemoryStorage};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

const TEST_ISSUER: &str = "https://auth.example.com";

fn fixed_clock() -> Arc<FakeClock> {
    Arc::new(FakeClock::new(
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
    ))
}

async fn build_test_app(
    providers: ProviderRegistry,
    clock: Arc<FakeClock>,
) -> (Router, AppState, Arc<MemoryStorage>) {
    let storage = Arc::new(MemoryStorage::new());
    let cache = Arc::new(MemoryCache::new());
    let kek = generate_master_key(KekFormat::Hex).unwrap();
    let cipher = Arc::new(AesGcmCipher::from_single_key(1, &kek).unwrap());
    let key_manager = Arc::new(KeyManager::new(
        Arc::clone(&storage) as Arc<dyn Storage>,
        cipher,
        Arc::clone(&clock) as Arc<dyn Clock>,
        KeyRotationPolicy::default(),
    ));
    key_manager.bootstrap().await.unwrap();

    let runtime = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    let rate_limiter = Arc::new(HybridRateLimiter::new(&runtime.rate_limit));
    let runtime_arc = Arc::new(ArcSwap::from_pointee(runtime));

    let events = Arc::new(RecordingEventBus::new());
    let oidc = Arc::new(OidcService::new(
        Arc::clone(&storage) as Arc<dyn Storage>,
        Arc::clone(&cache) as Arc<dyn idwick_core::ports::CacheStore>,
        Arc::clone(&key_manager),
        Arc::clone(&clock) as Arc<dyn Clock>,
        Arc::clone(&events) as Arc<dyn idwick_core::events::EventBus>,
    ));

    let state = AppState {
        storage: Arc::clone(&storage) as Arc<dyn Storage>,
        cache: Arc::clone(&cache) as Arc<dyn idwick_core::ports::CacheStore>,
        key_manager,
        oidc,
        providers: Arc::new(providers),
        events,
        clock: Arc::clone(&clock) as Arc<dyn Clock>,
        rate_limiter,
        runtime_config: runtime_arc,
        metrics: Arc::new(idwick_server::observability::Metrics::new()),
    };

    let router = build_router(state.clone());
    (router, state, storage)
}

fn extract_set_cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    for val in headers.get_all(SET_COOKIE) {
        let s = val.to_str().ok()?;
        if let Some(rest) = s.strip_prefix(&prefix) {
            return Some(rest.split(';').next().unwrap_or("").to_owned());
        }
    }
    None
}

async fn read_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

// =============================================================================
// Mock GitHub OAuth2 Server
// =============================================================================

struct MockGitHubState {
    next_user_id: Mutex<u64>,
    next_login: Mutex<String>,
    next_email: Mutex<String>,
    expected_client_secret: String,
    recorded_challenges: Mutex<HashMap<String, String>>,
}

async fn start_mock_github() -> (String, Arc<MockGitHubState>) {
    let state = Arc::new(MockGitHubState {
        next_user_id: Mutex::new(424242),
        next_login: Mutex::new("octocat".to_owned()),
        next_email: Mutex::new("octocat@example.com".to_owned()),
        expected_client_secret: "gh-secret-do-not-leak".to_owned(),
        recorded_challenges: Mutex::new(HashMap::new()),
    });

    #[derive(Deserialize)]
    struct GhTokenForm {
        client_id: String,
        client_secret: String,
        code: String,
        code_verifier: String,
    }

    let app = Router::new()
        .route(
            "/login/oauth/access_token",
            post(
                |AxumState(st): AxumState<Arc<MockGitHubState>>, Form(form): Form<GhTokenForm>| async move {
                    if form.client_id != "gh-client-id"
                        || form.client_secret != st.expected_client_secret
                    {
                        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "bad_client" })));
                    }
                    if let Some(expected_challenge) =
                        st.recorded_challenges.lock().unwrap().get(&form.code)
                    {
                        let actual = compute_pkce_s256_challenge(&form.code_verifier);
                        if &actual != expected_challenge {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(json!({ "error": "invalid_grant" })),
                            );
                        }
                    }
                    (
                        StatusCode::OK,
                        Json(json!({ "access_token": format!("gho_token_{}", form.code) })),
                    )
                },
            ),
        )
        .route(
            "/user",
            get(
                |AxumState(st): AxumState<Arc<MockGitHubState>>, headers: HeaderMap| async move {
                    let auth = headers
                        .get(AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if !auth.starts_with("Bearer gho_token_") {
                        return (StatusCode::UNAUTHORIZED, Json(json!({})));
                    }
                    let id = *st.next_user_id.lock().unwrap();
                    let login = st.next_login.lock().unwrap().clone();
                    (
                        StatusCode::OK,
                        Json(json!({
                            "id": id,
                            "login": login,
                            "name": "The Octocat",
                            "avatar_url": "https://avatars.githubusercontent.com/u/424242"
                        })),
                    )
                },
            ),
        )
        .route(
            "/user/emails",
            get(|AxumState(st): AxumState<Arc<MockGitHubState>>| async move {
                let email = st.next_email.lock().unwrap().clone();
                Json(json!([
                    { "email": "unverified@example.com", "primary": false, "verified": false },
                    { "email": email, "primary": true, "verified": true }
                ]))
            }),
        )
        .with_state(Arc::clone(&state));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), state)
}

// =============================================================================
// Mock Discord OAuth2 Server
// =============================================================================

async fn start_mock_discord() -> String {
    #[derive(Deserialize)]
    struct DiscordTokenForm {
        grant_type: String,
        client_id: String,
        client_secret: String,
        code: String,
    }

    let app = Router::new()
        .route(
            "/api/oauth2/token",
            post(|Form(form): Form<DiscordTokenForm>| async move {
                if form.grant_type != "authorization_code"
                    || form.client_id != "dc-client-id"
                    || form.client_secret != "dc-secret-do-not-leak"
                {
                    return (StatusCode::UNAUTHORIZED, Json(json!({})));
                }
                (
                    StatusCode::OK,
                    Json(json!({ "access_token": format!("dc_tok_{}", form.code) })),
                )
            }),
        )
        .route(
            "/api/v10/users/@me",
            get(|headers: HeaderMap| async move {
                let auth = headers
                    .get(AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if !auth.starts_with("Bearer dc_tok_") {
                    return (StatusCode::UNAUTHORIZED, Json(json!({})));
                }
                (
                    StatusCode::OK,
                    Json(json!({
                        "id": "987654321098765432",
                        "username": "wumpus",
                        "global_name": "Wumpus",
                        "avatar": "a_1234567890abcdef",
                        "email": "wumpus@example.com",
                        "verified": true,
                        "locale": "en-US"
                    })),
                )
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

// =============================================================================
// Mock Apple / Custom OIDC Server (EdDSA ID tokens + ES256 client_secret check)
// =============================================================================

struct MockOidcState {
    issuer: String,
    kid: KeyId,
    pub_jwk: idwick_crypto::PublicJwk,
    priv_pkcs8: SecretBox<[u8]>,
    clock: Arc<FakeClock>,
    client_id: String,
    apple_client_jwk: Option<UpstreamJwk>,
    recorded_nonces: Mutex<HashMap<String, String>>,
    next_sub: Mutex<String>,
    omit_id_token_profile: bool,
    userinfo_sub_override: Mutex<Option<String>>,
    verified_apple_client_secret: Mutex<bool>,
}

async fn start_mock_oidc_server(
    clock: Arc<FakeClock>,
    client_id: &str,
    apple_client_jwk: Option<UpstreamJwk>,
    omit_id_token_profile: bool,
) -> (String, Arc<MockOidcState>) {
    let kid = KeyId::new("upstream-ed-k1").unwrap();
    let (pub_jwk, priv_pkcs8) = generate_ed25519_keypair(&kid).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let st = Arc::new(MockOidcState {
        issuer: base_url.clone(),
        kid,
        pub_jwk,
        priv_pkcs8,
        clock,
        client_id: client_id.to_owned(),
        apple_client_jwk,
        recorded_nonces: Mutex::new(HashMap::new()),
        next_sub: Mutex::new("oidc-sub-001".to_owned()),
        omit_id_token_profile,
        userinfo_sub_override: Mutex::new(None),
        verified_apple_client_secret: Mutex::new(false),
    });

    #[derive(Deserialize)]
    struct OidcTokenForm {
        code: String,
        client_id: String,
        client_secret: String,
    }

    #[derive(Deserialize)]
    struct AppleClientSecretCheck {
        iss: String,
        sub: String,
        aud: String,
    }

    #[derive(Serialize)]
    struct UpstreamIdClaims {
        iss: String,
        sub: String,
        aud: String,
        exp: i64,
        iat: i64,
        nonce: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        email: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        email_verified: Option<Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        is_private_email: Option<Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    }

    let app =
        Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(|AxumState(st): AxumState<Arc<MockOidcState>>| async move {
                    Json(json!({
                        "issuer": st.issuer,
                        "authorization_endpoint": format!("{}/authorize", st.issuer),
                        "token_endpoint": format!("{}/token", st.issuer),
                        "jwks_uri": format!("{}/jwks", st.issuer),
                        "userinfo_endpoint": format!("{}/userinfo", st.issuer),
                    }))
                }),
            )
            .route(
                "/jwks",
                get(|AxumState(st): AxumState<Arc<MockOidcState>>| async move {
                    Json(json!({ "keys": [st.pub_jwk] }))
                }),
            )
            .route(
                "/token",
                post(
                    |AxumState(st): AxumState<Arc<MockOidcState>>,
                     Form(form): Form<OidcTokenForm>| async move {
                        if form.client_id != st.client_id {
                            return (StatusCode::UNAUTHORIZED, Json(json!({})));
                        }
                        if let Some(ref client_jwk) = st.apple_client_jwk {
                            let validation = JwtValidation {
                                validate_exp: false,
                                validate_aud: false,
                                ..Default::default()
                            };
                            let verified = verify_upstream_jwt::<AppleClientSecretCheck>(
                                &form.client_secret,
                                client_jwk,
                                &validation,
                            );
                            let Ok(data) = verified else {
                                return (
                                    StatusCode::UNAUTHORIZED,
                                    Json(json!({ "error": "bad_apple_jwt" })),
                                );
                            };
                            if data.claims.iss != "TEAM123456"
                                || data.claims.sub != st.client_id
                                || data.claims.aud != st.issuer
                            {
                                return (
                                    StatusCode::UNAUTHORIZED,
                                    Json(json!({ "error": "bad_apple_claims" })),
                                );
                            }
                            *st.verified_apple_client_secret.lock().unwrap() = true;
                        }

                        let nonce = st
                            .recorded_nonces
                            .lock()
                            .unwrap()
                            .get(&form.code)
                            .cloned()
                            .unwrap_or_else(|| "missing".to_owned());
                        let now = st.clock.now().unix_timestamp();
                        let sub = st.next_sub.lock().unwrap().clone();

                        let claims = if st.apple_client_jwk.is_some() {
                            UpstreamIdClaims {
                                iss: st.issuer.clone(),
                                sub,
                                aud: st.client_id.clone(),
                                exp: now + 600,
                                iat: now,
                                nonce,
                                email: Some("relay@privaterelay.appleid.com".to_owned()),
                                // Apple frequently encodes booleans as strings!
                                email_verified: Some(json!("true")),
                                is_private_email: Some(json!("true")),
                                name: None,
                            }
                        } else if st.omit_id_token_profile {
                            UpstreamIdClaims {
                                iss: st.issuer.clone(),
                                sub,
                                aud: st.client_id.clone(),
                                exp: now + 600,
                                iat: now,
                                nonce,
                                email: None,
                                email_verified: None,
                                is_private_email: None,
                                name: None,
                            }
                        } else {
                            UpstreamIdClaims {
                                iss: st.issuer.clone(),
                                sub,
                                aud: st.client_id.clone(),
                                exp: now + 600,
                                iat: now,
                                nonce,
                                email: Some("corp@example.com".to_owned()),
                                email_verified: Some(json!(true)),
                                is_private_email: None,
                                name: Some("Corp User".to_owned()),
                            }
                        };

                        let id_token =
                            sign_jwt(&st.kid, SigningAlgorithm::EdDsa, &st.priv_pkcs8, &claims)
                                .unwrap();
                        (
                            StatusCode::OK,
                            Json(json!({
                                "id_token": id_token,
                                "access_token": "upstream_access_tok",
                                "token_type": "Bearer"
                            })),
                        )
                    },
                ),
            )
            .route(
                "/userinfo",
                get(|AxumState(st): AxumState<Arc<MockOidcState>>| async move {
                    let sub = st
                        .userinfo_sub_override
                        .lock()
                        .unwrap()
                        .clone()
                        .unwrap_or_else(|| st.next_sub.lock().unwrap().clone());
                    Json(json!({
                        "sub": sub,
                        "email": "userinfo@example.com",
                        "email_verified": true,
                        "name": "UserInfo Name",
                        "picture": "https://cdn.example.com/avatar.png",
                        "locale": "ru"
                    }))
                }),
            )
            .with_state(Arc::clone(&st));

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (base_url, st)
}

fn generate_p256_pem_and_jwk(kid: &str) -> (SecretString, UpstreamJwk) {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
    let dashes = "-----";
    let pem = SecretString::from(format!(
        "{dashes}BEGIN PRIVATE KEY{dashes}\n{}\n{dashes}END PRIVATE KEY{dashes}\n",
        STANDARD.encode(pkcs8.as_ref())
    ));
    let pub_bytes = kp.public_key().as_ref();
    let jwk = UpstreamJwk {
        kty: "EC".into(),
        kid: Some(kid.into()),
        key_use: Some("sig".into()),
        alg: Some("ES256".into()),
        n: None,
        e: None,
        crv: Some("P-256".into()),
        x: Some(URL_SAFE_NO_PAD.encode(&pub_bytes[1..33])),
        y: Some(URL_SAFE_NO_PAD.encode(&pub_bytes[33..65])),
    };
    (pem, jwk)
}

// =============================================================================
// Helper: Perform Interactive Login and Return (session_cookie, csrf_cookie, user_json)
// =============================================================================

async fn login_via_provider(
    app: &Router,
    provider_id: &str,
    code: &str,
    record_auth_params: impl FnOnce(&Url),
    use_form_post: bool,
) -> (String, String, Value) {
    let start_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/auth/{provider_id}/login"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start_resp.status(), StatusCode::FOUND);

    let auth_tx = extract_set_cookie_value(start_resp.headers(), "idwick_auth_tx").unwrap();
    let location = start_resp
        .headers()
        .get(LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let auth_url = Url::parse(location).unwrap();
    record_auth_params(&auth_url);

    let state_param = auth_url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();

    let cb_resp = if use_form_post {
        let body = format!("code={code}&state={state_param}");
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/auth/{provider_id}/callback"))
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(ACCEPT, "application/json")
                    .header(COOKIE, format!("idwick_auth_tx={auth_tx}"))
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap()
    } else {
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/auth/{provider_id}/callback?code={code}&state={state_param}"
                    ))
                    .header(ACCEPT, "application/json")
                    .header(COOKIE, format!("idwick_auth_tx={auth_tx}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    };

    assert_eq!(cb_resp.status(), StatusCode::OK);
    let session = extract_set_cookie_value(cb_resp.headers(), "idwick_session").unwrap();
    let csrf = extract_set_cookie_value(cb_resp.headers(), "idwick_csrf").unwrap();
    let body = read_json(cb_resp).await;
    (session, csrf, body)
}

// =============================================================================
// Tests
// =============================================================================

#[tokio::test]
async fn github_discord_apple_and_custom_oidc_mock_flows_and_secret_redaction() {
    let clock = fixed_clock();

    // 1. GitHub
    let (gh_base, gh_state) = start_mock_github().await;
    let mut gh_cfg =
        GitHubOAuthConfig::new("gh-client-id", SecretString::from("gh-secret-do-not-leak"));
    gh_cfg.authorize_url = format!("{gh_base}/login/oauth/authorize");
    gh_cfg.token_url = format!("{gh_base}/login/oauth/access_token");
    gh_cfg.api_base_url = gh_base.clone();
    assert!(!format!("{gh_cfg:?}").contains("gh-secret-do-not-leak"));
    let gh_provider = Arc::new(GitHubOAuthProvider::new(gh_cfg).unwrap());
    assert!(!format!("{gh_provider:?}").contains("gh-secret-do-not-leak"));

    // 2. Discord
    let dc_base = start_mock_discord().await;
    let mut dc_cfg =
        DiscordOAuthConfig::new("dc-client-id", SecretString::from("dc-secret-do-not-leak"));
    dc_cfg.authorize_url = format!("{dc_base}/oauth2/authorize");
    dc_cfg.token_url = format!("{dc_base}/api/oauth2/token");
    dc_cfg.api_base_url = format!("{dc_base}/api/v10");
    assert!(!format!("{dc_cfg:?}").contains("dc-secret-do-not-leak"));
    let dc_provider = Arc::new(DiscordOAuthProvider::new(dc_cfg).unwrap());

    // 3. Apple (ES256 dynamic client_secret + form_post + string email_verified)
    let (apple_pem, apple_client_jwk) = generate_p256_pem_and_jwk("APPLEKEY99");
    let (apple_base, apple_state) = start_mock_oidc_server(
        Arc::clone(&clock),
        "com.example.idwick",
        Some(apple_client_jwk),
        false,
    )
    .await;
    let mut apple_cfg =
        AppleOidcConfig::new("com.example.idwick", "TEAM123456", "APPLEKEY99", apple_pem);
    apple_cfg.discovery_url = format!("{apple_base}/.well-known/openid-configuration");
    apple_cfg.token_audience = apple_base.clone();
    assert!(!format!("{apple_cfg:?}").contains("BEGIN PRIVATE KEY"));
    let apple_provider =
        Arc::new(AppleOidcProvider::new(apple_cfg, Arc::clone(&clock) as Arc<dyn Clock>).unwrap());
    assert!(apple_provider.uses_form_post());

    // 4. Custom OIDC with userinfo enrichment
    let (custom_base, custom_state) =
        start_mock_oidc_server(Arc::clone(&clock), "custom-client", None, true).await;
    let custom_cfg = CustomOidcConfig::new(
        "authentik",
        "Authentik SSO",
        "custom-client",
        SecretString::from("custom-secret-do-not-leak"),
        format!("{custom_base}/.well-known/openid-configuration"),
    );
    assert!(!format!("{custom_cfg:?}").contains("custom-secret-do-not-leak"));
    let custom_provider = Arc::new(
        CustomOidcProvider::new(custom_cfg, Arc::clone(&clock) as Arc<dyn Clock>).unwrap(),
    );

    let mut registry = ProviderRegistry::new();
    registry.register(gh_provider);
    registry.register(dc_provider);
    registry.register(apple_provider);
    registry.register(custom_provider);

    let (app, _state, _storage) = build_test_app(registry, clock).await;

    // Verify /api/v1/auth/providers lists all 4 providers
    let providers_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/auth/providers")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(providers_resp.status(), StatusCode::OK);
    let providers_json = read_json(providers_resp).await;
    let ids: Vec<&str> = providers_json["providers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["apple", "authentik", "discord", "github"]);

    // Flow 1: GitHub
    let (_, _, gh_body) = login_via_provider(
        &app,
        "github",
        "gh-code-1",
        |url| {
            let challenge = url
                .query_pairs()
                .find(|(k, _)| k == "code_challenge")
                .unwrap()
                .1
                .into_owned();
            gh_state
                .recorded_challenges
                .lock()
                .unwrap()
                .insert("gh-code-1".to_owned(), challenge);
        },
        false,
    )
    .await;
    assert_eq!(gh_body["user"]["email"], "octocat@example.com");
    assert_eq!(gh_body["user"]["email_verified"], true);
    assert_eq!(gh_body["user"]["identities"][0]["provider"], "github");
    assert_eq!(
        gh_body["user"]["identities"][0]["provider_user_id"],
        "424242"
    );

    // Flow 2: Discord
    let (_, _, dc_body) = login_via_provider(&app, "discord", "dc-code-1", |_| {}, false).await;
    assert_eq!(dc_body["user"]["display_name"], "Wumpus");
    assert_eq!(dc_body["user"]["email"], "wumpus@example.com");
    assert_eq!(dc_body["user"]["email_verified"], true);
    assert_eq!(
        dc_body["user"]["avatar_url"],
        "https://cdn.discordapp.com/avatars/987654321098765432/a_1234567890abcdef.png"
    );
    assert_eq!(dc_body["user"]["identities"][0]["provider"], "discord");

    // Flow 3: Apple (POST response_mode=form_post + ES256 client_secret verification)
    let (_, _, apple_body) = login_via_provider(
        &app,
        "apple",
        "apple-code-1",
        |url| {
            let mode = url
                .query_pairs()
                .find(|(k, _)| k == "response_mode")
                .unwrap()
                .1;
            assert_eq!(mode, "form_post");
            let nonce = url
                .query_pairs()
                .find(|(k, _)| k == "nonce")
                .unwrap()
                .1
                .into_owned();
            apple_state
                .recorded_nonces
                .lock()
                .unwrap()
                .insert("apple-code-1".to_owned(), nonce);
        },
        true,
    )
    .await;
    assert!(*apple_state.verified_apple_client_secret.lock().unwrap());
    assert_eq!(
        apple_body["user"]["email"],
        "relay@privaterelay.appleid.com"
    );
    assert_eq!(apple_body["user"]["email_verified"], true);
    assert_eq!(apple_body["user"]["identities"][0]["provider"], "apple");

    // Flow 4: Custom OIDC with userinfo enrichment
    let (_, _, custom_body) = login_via_provider(
        &app,
        "authentik",
        "custom-code-1",
        |url| {
            let nonce = url
                .query_pairs()
                .find(|(k, _)| k == "nonce")
                .unwrap()
                .1
                .into_owned();
            custom_state
                .recorded_nonces
                .lock()
                .unwrap()
                .insert("custom-code-1".to_owned(), nonce);
        },
        false,
    )
    .await;
    assert_eq!(custom_body["user"]["email"], "userinfo@example.com");
    assert_eq!(custom_body["user"]["display_name"], "UserInfo Name");
    assert_eq!(
        custom_body["user"]["identities"][0]["provider"],
        "authentik"
    );
}

#[tokio::test]
async fn explicit_account_linking_unlinking_conflict_lockout_and_csrf_guards() {
    let clock = fixed_clock();
    let (gh_base, gh_state) = start_mock_github().await;
    let dc_base = start_mock_discord().await;

    let mut gh_cfg =
        GitHubOAuthConfig::new("gh-client-id", SecretString::from("gh-secret-do-not-leak"));
    gh_cfg.authorize_url = format!("{gh_base}/login/oauth/authorize");
    gh_cfg.token_url = format!("{gh_base}/login/oauth/access_token");
    gh_cfg.api_base_url = gh_base;

    let mut dc_cfg =
        DiscordOAuthConfig::new("dc-client-id", SecretString::from("dc-secret-do-not-leak"));
    dc_cfg.authorize_url = format!("{dc_base}/oauth2/authorize");
    dc_cfg.token_url = format!("{dc_base}/api/oauth2/token");
    dc_cfg.api_base_url = format!("{dc_base}/api/v10");

    let mut registry = ProviderRegistry::new();
    registry.register(Arc::new(GitHubOAuthProvider::new(gh_cfg).unwrap()));
    registry.register(Arc::new(DiscordOAuthProvider::new(dc_cfg).unwrap()));

    let (app, _state, storage) = build_test_app(registry, Arc::clone(&clock)).await;

    // 1. User A logs in with Discord (creates 1 identity: discord).
    let (sess_a, csrf_a, login_a) =
        login_via_provider(&app, "discord", "dc-a", |_| {}, false).await;
    let user_a_id = login_a["user"]["id"].as_str().unwrap().to_owned();
    let discord_ident_id = login_a["user"]["identities"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 2. Last-identity lockout guard: User A tries to unlink their only identity -> 409 Conflict.
    let lockout_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/profile/identities/{discord_ident_id}"))
                .header(ORIGIN, TEST_ISSUER)
                .header("x-csrf-token", &csrf_a)
                .header(
                    COOKIE,
                    format!("idwick_session={sess_a}; idwick_csrf={csrf_a}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(lockout_resp.status(), StatusCode::CONFLICT);
    let lockout_json = read_json(lockout_resp).await;
    assert_eq!(lockout_json["code"], "last_login_method");

    // 3. Missing CSRF token on POST /link -> 403 Forbidden.
    let no_csrf_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/profile/identities/github/link")
                .header(ORIGIN, TEST_ISSUER)
                .header(
                    COOKIE,
                    format!("idwick_session={sess_a}; idwick_csrf={csrf_a}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf_resp.status(), StatusCode::FORBIDDEN);

    // 4. User A initiates explicit linking for GitHub -> 200 OK with authorization_url + tx cookie.
    let link_start = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/profile/identities/github/link")
                .header(ORIGIN, TEST_ISSUER)
                .header("x-csrf-token", &csrf_a)
                .header(
                    COOKIE,
                    format!("idwick_session={sess_a}; idwick_csrf={csrf_a}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(link_start.status(), StatusCode::OK);
    let link_tx_cookie = extract_set_cookie_value(link_start.headers(), "idwick_auth_tx").unwrap();
    let link_start_json = read_json(link_start).await;
    let link_url = Url::parse(link_start_json["authorization_url"].as_str().unwrap()).unwrap();
    let link_state = link_url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();

    // 5. Link-CSRF guard: completing callback without idwick_auth_tx cookie -> 401.
    //    (We use a separate link tx so we don't consume link_state before testing session mismatch!)
    let link_start_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/profile/identities/github/link")
                .header(ORIGIN, TEST_ISSUER)
                .header("x-csrf-token", &csrf_a)
                .header(
                    COOKIE,
                    format!("idwick_session={sess_a}; idwick_csrf={csrf_a}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let csrf_test_url = Url::parse(
        read_json(link_start_csrf).await["authorization_url"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let csrf_test_state = csrf_test_url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();

    let bad_cookie_cb = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/auth/github/callback?code=gh-bad&state={csrf_test_state}"
                ))
                .header(ACCEPT, "application/json")
                .header(
                    COOKIE,
                    format!("idwick_session={sess_a}; idwick_auth_tx=wrong-token"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_cookie_cb.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(read_json(bad_cookie_cb).await["code"], "login_csrf_invalid");

    // 6. Complete GitHub link for User A -> 200 OK with 2 identities!
    let link_cb = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/auth/github/callback?code=gh-link-a&state={link_state}"
                ))
                .header(ACCEPT, "application/json")
                .header(
                    COOKIE,
                    format!("idwick_session={sess_a}; idwick_auth_tx={link_tx_cookie}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(link_cb.status(), StatusCode::OK);
    let linked_profile = read_json(link_cb).await;
    assert_eq!(linked_profile["id"], user_a_id);
    assert_eq!(linked_profile["identities"].as_array().unwrap().len(), 2);
    let github_ident_id = linked_profile["identities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["provider"] == "github")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 7. Re-linking same GitHub account to User A -> 409 Conflict (identity_already_linked_to_self).
    let relink_start = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/profile/identities/github/link")
                .header(ORIGIN, TEST_ISSUER)
                .header("x-csrf-token", &csrf_a)
                .header(
                    COOKIE,
                    format!("idwick_session={sess_a}; idwick_csrf={csrf_a}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let relink_tx = extract_set_cookie_value(relink_start.headers(), "idwick_auth_tx").unwrap();
    let relink_url = Url::parse(
        read_json(relink_start).await["authorization_url"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let relink_state = relink_url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let relink_cb = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/auth/github/callback?code=gh-relink&state={relink_state}"
                ))
                .header(ACCEPT, "application/json")
                .header(
                    COOKIE,
                    format!("idwick_session={sess_a}; idwick_auth_tx={relink_tx}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(relink_cb.status(), StatusCode::CONFLICT);
    assert_eq!(
        read_json(relink_cb).await["code"],
        "identity_already_linked_to_self"
    );

    // 8. User B logs in with a DIFFERENT GitHub account (id = 777777).
    *gh_state.next_user_id.lock().unwrap() = 777777;
    *gh_state.next_login.lock().unwrap() = "user_b".to_owned();
    let (sess_b, csrf_b, login_b) = login_via_provider(&app, "github", "gh-b", |_| {}, false).await;
    assert_ne!(login_b["user"]["id"], user_a_id);

    // 9. Cross-user link hijack test: User B tries to link User A's GitHub (id = 424242) -> 409 Conflict!
    *gh_state.next_user_id.lock().unwrap() = 424242;
    let hijack_start = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/profile/identities/github/link")
                .header(ORIGIN, TEST_ISSUER)
                .header("x-csrf-token", &csrf_b)
                .header(
                    COOKIE,
                    format!("idwick_session={sess_b}; idwick_csrf={csrf_b}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let hijack_tx = extract_set_cookie_value(hijack_start.headers(), "idwick_auth_tx").unwrap();
    let hijack_url = Url::parse(
        read_json(hijack_start).await["authorization_url"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let hijack_state = hijack_url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let hijack_cb = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/auth/github/callback?code=gh-hijack&state={hijack_state}"
                ))
                .header(ACCEPT, "application/json")
                .header(
                    COOKIE,
                    format!("idwick_session={sess_b}; idwick_auth_tx={hijack_tx}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hijack_cb.status(), StatusCode::CONFLICT);
    assert_eq!(
        read_json(hijack_cb).await["code"],
        "identity_already_linked"
    );

    // 10. Session-mismatch guard: User A initiates link, User B submits callback with User B's session -> 401!
    let sm_start = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/profile/identities/github/link")
                .header(ORIGIN, TEST_ISSUER)
                .header("x-csrf-token", &csrf_a)
                .header(
                    COOKIE,
                    format!("idwick_session={sess_a}; idwick_csrf={csrf_a}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let sm_tx = extract_set_cookie_value(sm_start.headers(), "idwick_auth_tx").unwrap();
    let sm_url = Url::parse(
        read_json(sm_start).await["authorization_url"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let sm_state = sm_url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let sm_cb = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/auth/github/callback?code=gh-sm&state={sm_state}"
                ))
                .header(ACCEPT, "application/json")
                .header(
                    COOKIE,
                    format!("idwick_session={sess_b}; idwick_auth_tx={sm_tx}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sm_cb.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(read_json(sm_cb).await["code"], "link_session_mismatch");

    // 11. Cross-user unlink attempt: User B tries to DELETE User A's GitHub identity -> 404 Not Found.
    let cross_del = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/profile/identities/{github_ident_id}"))
                .header(ORIGIN, TEST_ISSUER)
                .header("x-csrf-token", &csrf_b)
                .header(
                    COOKIE,
                    format!("idwick_session={sess_b}; idwick_csrf={csrf_b}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_del.status(), StatusCode::NOT_FOUND);

    // 12. User A unlinks GitHub (still has Discord) -> 200 OK.
    let unlink_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/profile/identities/{github_ident_id}"))
                .header(ORIGIN, TEST_ISSUER)
                .header("x-csrf-token", &csrf_a)
                .header(
                    COOKIE,
                    format!("idwick_session={sess_a}; idwick_csrf={csrf_a}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unlink_resp.status(), StatusCode::OK);
    let unlink_json = read_json(unlink_resp).await;
    assert_eq!(unlink_json["unlinked"], true);
    assert_eq!(unlink_json["identity_id"], github_ident_id);

    // 13. Add a UserCredential for User A -> now unlinking their last external identity (Discord) succeeds!
    let user_a_uuid = uuid::Uuid::parse_str(&user_a_id).unwrap();
    {
        let mut tx = storage.begin().await.unwrap();
        tx.create_credential(&UserCredential {
            id: CredentialId::new_at(clock.now()),
            user_id: UserId::from_uuid(user_a_uuid),
            kind: "passkey".to_owned(),
            external_id: Some("mock-cred-ext-id".to_owned()),
            label: Some("Mock Key".to_owned()),
            transports: Vec::new(),
            backup_eligible: Some(false),
            backup_state: Some(false),
            secret_data: SecretBox::new(b"mock-credential".to_vec().into_boxed_slice()),
            created_at: clock.now(),
            last_used_at: None,
        })
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let unlink_last_with_cred = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/profile/identities/{discord_ident_id}"))
                .header(ORIGIN, TEST_ISSUER)
                .header("x-csrf-token", &csrf_a)
                .header(
                    COOKIE,
                    format!("idwick_session={sess_a}; idwick_csrf={csrf_a}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unlink_last_with_cred.status(), StatusCode::OK);

    // 14. Verify transactional audit_logs captured both identity.linked and identity.unlinked.
    let mut tx = storage.begin().await.unwrap();
    let logs = tx
        .list_audit_logs(&AuditLogFilter {
            user_id: Some(UserId::from_uuid(user_a_uuid)),
            limit: 50,
            ..Default::default()
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let event_types: Vec<&str> = logs.items.iter().map(|e| e.event_type.as_str()).collect();
    assert!(event_types.contains(&"identity.linked"));
    assert!(event_types.contains(&"identity.unlinked"));
}

#[tokio::test]
async fn custom_oidc_config_rejects_reserved_and_duplicate_ids() {
    let clock = fixed_clock();

    let mut cfg = AppConfig::load_for_dev(None).unwrap();
    cfg.providers.custom_oidc = vec![CustomOidcProviderServerConfig {
        id: "google".to_owned(),
        display_name: "Fake Google".to_owned(),
        enabled: true,
        client_id: "cid".to_owned(),
        client_secret: SecretString::from("csec"),
        issuer_url: Some("https://idp.example.com".to_owned()),
        discovery_url: None,
        scopes: vec!["openid".to_owned()],
        pkce_enabled: true,
        fetch_userinfo: true,
    }];
    let err = cfg
        .build_provider_registry(Arc::clone(&clock) as Arc<dyn Clock>)
        .err()
        .expect("reserved id must fail");
    assert!(err.to_string().contains("reserved"));

    cfg.providers.custom_oidc = vec![
        CustomOidcProviderServerConfig {
            id: "keycloak".to_owned(),
            display_name: "Keycloak A".to_owned(),
            enabled: true,
            client_id: "cid".to_owned(),
            client_secret: SecretString::from("csec"),
            issuer_url: Some("https://idp.example.com".to_owned()),
            discovery_url: None,
            scopes: vec!["openid".to_owned()],
            pkce_enabled: true,
            fetch_userinfo: true,
        },
        CustomOidcProviderServerConfig {
            id: "keycloak".to_owned(),
            display_name: "Keycloak B".to_owned(),
            enabled: true,
            client_id: "cid2".to_owned(),
            client_secret: SecretString::from("csec2"),
            issuer_url: Some("https://idp2.example.com".to_owned()),
            discovery_url: None,
            scopes: vec!["openid".to_owned()],
            pkce_enabled: true,
            fetch_userinfo: true,
        },
    ];
    let dup_err = cfg
        .build_provider_registry(clock as Arc<dyn Clock>)
        .err()
        .expect("duplicate id must fail");
    assert!(dup_err.to_string().contains("duplicate"));
}
