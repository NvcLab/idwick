#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use axum::extract::State;
#[cfg(feature = "axum")]
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use idwick_sdk::{
    Algorithm, IdwickClient, IdwickClientConfig, IdwickError, PKCE_METHOD_S256, SecretString,
    TokenExchangeRequest, compute_pkce_s256_challenge, generate_pkce, verify_pkce_s256,
};
use jsonwebtoken::{EncodingKey, Header, encode};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::RwLock;
use uuid::Uuid;

struct TestKey {
    kid: String,
    encoding_key: EncodingKey,
    jwk_json: Value,
}

impl TestKey {
    fn generate_ed25519(kid: &str) -> Self {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new())
            .expect("generate ed25519 pkcs8");
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse ed25519 pkcs8");
        let x = URL_SAFE_NO_PAD.encode(pair.public_key().as_ref());
        let encoding_key = EncodingKey::from_ed_der(pkcs8.as_ref());
        let jwk_json = json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "alg": "EdDSA",
            "use": "sig",
            "kid": kid,
            "x": x,
        });
        Self {
            kid: kid.to_owned(),
            encoding_key,
            jwk_json,
        }
    }

    fn sign(&self, claims: &Value) -> String {
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(self.kid.clone());
        encode(&header, claims, &self.encoding_key).expect("sign test JWT")
    }
}

#[derive(Clone)]
struct MockIdwickState {
    issuer: String,
    jwks: Arc<RwLock<Vec<Value>>>,
    jwks_hits: Arc<AtomicUsize>,
}

async fn start_mock_idwick(initial_keys: Vec<Value>) -> (String, MockIdwickState) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock server");
    let addr: SocketAddr = listener.local_addr().expect("local addr");
    let issuer = format!("http://{addr}");

    let state = MockIdwickState {
        issuer: issuer.clone(),
        jwks: Arc::new(RwLock::new(initial_keys)),
        jwks_hits: Arc::new(AtomicUsize::new(0)),
    };

    let router = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(|State(st): State<MockIdwickState>| async move {
                Json(json!({
                    "issuer": st.issuer,
                    "authorization_endpoint": format!("{}/oauth/authorize", st.issuer),
                    "token_endpoint": format!("{}/oauth/token", st.issuer),
                    "userinfo_endpoint": format!("{}/oauth/userinfo", st.issuer),
                    "jwks_uri": format!("{}/.well-known/jwks.json", st.issuer),
                    "introspection_endpoint": format!("{}/oauth/introspect", st.issuer),
                    "id_token_signing_alg_values_supported": ["EdDSA", "ES256", "RS256"],
                    "code_challenge_methods_supported": ["S256"],
                }))
            }),
        )
        .route(
            "/.well-known/jwks.json",
            get(|State(st): State<MockIdwickState>| async move {
                st.jwks_hits.fetch_add(1, Ordering::SeqCst);
                let keys = st.jwks.read().await.clone();
                (
                    [(axum::http::header::CACHE_CONTROL, "public, max-age=60")],
                    Json(json!({ "keys": keys })),
                )
            }),
        )
        .route(
            "/oauth/token",
            post(|| async move {
                Json(json!({
                    "access_token": "tok_access_123",
                    "token_type": "Bearer",
                    "expires_in": 900,
                    "refresh_token": "tok_refresh_456",
                    "id_token": "tok_id_789",
                    "scope": "openid profile email"
                }))
            }),
        )
        .route(
            "/oauth/userinfo",
            get(|| async move {
                Json(json!({
                    "sub": "01950000-0000-7000-8000-000000000001",
                    "email": "alice@example.org",
                    "email_verified": true,
                    "preferred_username": "alice",
                    "roles": ["member"]
                }))
            }),
        )
        .route(
            "/oauth/introspect",
            post(|| async move {
                Json(json!({
                    "active": true,
                    "sub": "01950000-0000-7000-8000-000000000001",
                    "scope": "openid email",
                    "token_type": "Bearer"
                }))
            }),
        )
        .route(
            "/internal/users/batch",
            post(|| async move {
                Json(json!({
                    "users": [{
                        "id": "01950000-0000-7000-8000-000000000001",
                        "username": "alice",
                        "display_name": "Alice",
                        "avatar_url": null
                    }]
                }))
            }),
        )
        .route(
            "/internal/auth/telegram-miniapp",
            post(|| async move {
                Json(json!({
                    "user": {
                        "id": "01950000-0000-7000-8000-000000000001",
                        "username": "alice",
                        "display_name": "Alice",
                        "avatar_url": null,
                        "email": null,
                        "email_verified": false,
                        "has_password": false,
                        "role": "user",
                        "locale": null,
                        "zoneinfo": null,
                        "preferences": {},
                        "identities": [],
                        "created_at": "2026-01-01T00:00:00Z",
                        "updated_at": "2026-01-01T00:00:00Z"
                    },
                    "session_id": "01950000-0000-7000-8000-000000000099",
                    "session_token": "raw_session_token_abc",
                    "session_expires_at": "2026-01-08T00:00:00Z",
                    "created": true
                }))
            }),
        )
        .with_state(state.clone());

    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    (issuer, state)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_secs()
}

#[test]
fn pkce_s256_generation_and_rfc7636_vector() {
    // RFC 7636 Appendix B test vector
    let rfc_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let rfc_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    assert_eq!(compute_pkce_s256_challenge(rfc_verifier), rfc_challenge);

    let pkce = generate_pkce().expect("generate pkce");
    assert_eq!(pkce.code_challenge_method, PKCE_METHOD_S256);
    assert_eq!(pkce.code_challenge.len(), 43);
    assert!(verify_pkce_s256(&pkce.code_verifier, &pkce.code_challenge));
    let debug_str = format!("{pkce:?}");
    assert!(debug_str.contains("[REDACTED]"));
    assert!(!debug_str.contains(secrecy::ExposeSecret::expose_secret(&pkce.code_verifier)));
}

#[test]
fn client_rejects_disallowed_symmetric_algorithm_in_config() {
    let cfg = IdwickClientConfig::new("https://auth.example.com", "my-client")
        .with_allowed_algorithms(vec![Algorithm::HS256]);
    let err = IdwickClient::new(cfg).expect_err("HS256 must be rejected");
    assert!(matches!(err, IdwickError::Config(_)));
}

#[tokio::test]
async fn jwt_verification_covers_valid_claims_errors_kid_refresh_and_alg_attacks() {
    let key1 = TestKey::generate_ed25519("kid-1");
    let key2 = TestKey::generate_ed25519("kid-2");
    let (issuer, state) = start_mock_idwick(vec![key1.jwk_json.clone()]).await;

    let cfg = IdwickClientConfig::new(&issuer, "my-app")
        .with_kid_refresh_cooldown(Duration::from_millis(20));
    let client = IdwickClient::new(cfg).expect("build client");

    let now = now_unix();

    // 1. Valid access token with roles, sid, act, email, custom claim
    let valid_access = key1.sign(&json!({
        "iss": issuer,
        "sub": "user-123",
        "aud": "my-app",
        "exp": now + 300,
        "iat": now,
        "nbf": now,
        "sid": "sess-1",
        "scope": "openid profile email",
        "token_use": "access",
        "role": "admin",
        "roles": ["admin", "billing:read"],
        "act": { "sub": "admin-999" },
        "email": "alice@example.org",
        "tenant": "acme"
    }));
    let claims = client
        .verify_access_token(&valid_access)
        .await
        .expect("valid access token");
    assert_eq!(claims.sub, "user-123");
    assert_eq!(claims.sid.as_deref(), Some("sess-1"));
    assert!(claims.is_admin());
    assert!(claims.has_role("billing:read"));
    assert!(claims.has_scope("email"));
    assert!(claims.is_impersonated());
    assert_eq!(
        claims.act.as_ref().map(|a| a.sub.as_str()),
        Some("admin-999")
    );
    assert_eq!(claims.extra.get("tenant"), Some(&json!("acme")));

    // 2. Type confusion: access token rejected by verify_id_token
    let err = client
        .verify_id_token(&valid_access, None)
        .await
        .expect_err("access token must fail verify_id_token");
    assert!(matches!(err, IdwickError::InvalidTokenUse(_)));

    // 3. Valid ID token with nonce check
    let valid_id = key1.sign(&json!({
        "iss": issuer,
        "sub": "user-123",
        "aud": "my-app",
        "exp": now + 300,
        "iat": now,
        "nonce": "nonce-abc",
        "email": "alice@example.org"
    }));
    let id_claims = client
        .verify_id_token(&valid_id, Some("nonce-abc"))
        .await
        .expect("valid id token");
    assert_eq!(id_claims.sub, "user-123");
    assert!(matches!(
        client.verify_id_token(&valid_id, Some("wrong-nonce")).await,
        Err(IdwickError::InvalidNonce)
    ));
    assert!(matches!(
        client.verify_access_token(&valid_id).await,
        Err(IdwickError::InvalidTokenUse(_))
    ));

    // 4. Expired token
    let expired = key1.sign(&json!({
        "iss": issuer,
        "sub": "user-123",
        "aud": "my-app",
        "exp": now - 10,
        "iat": now - 60,
        "token_use": "access"
    }));
    assert!(matches!(
        client.verify_access_token(&expired).await,
        Err(IdwickError::TokenExpired)
    ));

    // 5. Wrong issuer
    let wrong_iss = key1.sign(&json!({
        "iss": "https://evil.example.com",
        "sub": "user-123",
        "aud": "my-app",
        "exp": now + 300,
        "iat": now,
        "token_use": "access"
    }));
    assert!(matches!(
        client.verify_access_token(&wrong_iss).await,
        Err(IdwickError::InvalidIssuer)
    ));

    // 6. Wrong audience
    let wrong_aud = key1.sign(&json!({
        "iss": issuer,
        "sub": "user-123",
        "aud": "other-client",
        "exp": now + 300,
        "iat": now,
        "token_use": "access"
    }));
    assert!(matches!(
        client.verify_access_token(&wrong_aud).await,
        Err(IdwickError::InvalidAudience)
    ));

    // 7. Rejected `alg: none`
    let none_hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#);
    let none_pay = URL_SAFE_NO_PAD.encode(
        json!({
            "iss": issuer,
            "sub": "user-123",
            "aud": "my-app",
            "exp": now + 300,
            "iat": now,
            "token_use": "access"
        })
        .to_string(),
    );
    let alg_none_token = format!("{none_hdr}.{none_pay}.");
    assert!(matches!(
        client.verify_access_token(&alg_none_token).await,
        Err(IdwickError::InvalidAlgorithm(_))
    ));

    // 8. Rejected `HS256` token
    let hs256_token = encode(
        &Header::new(Algorithm::HS256),
        &json!({
            "iss": issuer,
            "sub": "user-123",
            "aud": "my-app",
            "exp": now + 300,
            "iat": now,
            "token_use": "access"
        }),
        &EncodingKey::from_secret(b"symmetric-secret-key-at-least-32-bytes!!").expect("hs256 key"),
    )
    .expect("sign HS256");
    assert!(matches!(
        client.verify_access_token(&hs256_token).await,
        Err(IdwickError::InvalidAlgorithm(_))
    ));

    // 9. Unknown `kid` triggers automatic JWKS refresh after key rotation
    {
        let mut keys = state.jwks.write().await;
        keys.push(key2.jwk_json.clone());
    }
    let rotated_token = key2.sign(&json!({
        "iss": issuer,
        "sub": "user-rotated",
        "aud": "my-app",
        "exp": now + 300,
        "iat": now,
        "token_use": "access"
    }));
    let hits_before = state.jwks_hits.load(Ordering::SeqCst);
    let rotated_claims = client
        .verify_access_token(&rotated_token)
        .await
        .expect("unknown kid should trigger JWKS refresh and succeed");
    assert_eq!(rotated_claims.sub, "user-rotated");
    assert_eq!(state.jwks_hits.load(Ordering::SeqCst), hits_before + 1);
}

#[tokio::test]
async fn typed_http_client_calls_oidc_and_internal_endpoints() {
    let key1 = TestKey::generate_ed25519("kid-1");
    let (issuer, _state) = start_mock_idwick(vec![key1.jwk_json.clone()]).await;

    let cfg = IdwickClientConfig::new(&issuer, "my-app")
        .with_client_secret(SecretString::from("super-client-secret".to_owned()))
        .with_internal_api_key(SecretString::from("internal-secret-key".to_owned()));
    let client = IdwickClient::new(cfg).expect("build client");

    let discovery = client.discover().await.expect("discover");
    assert_eq!(discovery.issuer, issuer);

    let pkce = generate_pkce().expect("pkce");
    let auth_url = client
        .build_authorization_url(
            "https://app.example.com/cb",
            &["openid", "email"],
            "state-1",
            &pkce,
            Some("nonce-1"),
        )
        .expect("auth url");
    assert!(auth_url.as_str().contains("code_challenge_method=S256"));

    let token_resp = client
        .exchange_code(&TokenExchangeRequest {
            code: "code-123".to_owned(),
            redirect_uri: "https://app.example.com/cb".to_owned(),
            code_verifier: Some(pkce.code_verifier),
        })
        .await
        .expect("exchange_code");
    assert_eq!(token_resp.token_type, "Bearer");

    let userinfo = client
        .userinfo(&token_resp.access_token)
        .await
        .expect("userinfo");
    assert_eq!(userinfo.email.as_deref(), Some("alice@example.org"));

    let introspected = client
        .introspect(&token_resp.access_token, Some("access_token"))
        .await
        .expect("introspect");
    assert!(introspected.active);

    let batch = client
        .batch_users(&[Uuid::parse_str("01950000-0000-7000-8000-000000000001").unwrap()])
        .await
        .expect("batch_users");
    assert_eq!(batch.users.len(), 1);
    assert_eq!(batch.users[0].username.as_deref(), Some("alice"));

    let miniapp = client
        .exchange_telegram_miniapp(
            "bot-1",
            &SecretString::from("user=%7B%22id%22%3A1%7D&hash=abc".to_owned()),
        )
        .await
        .expect("telegram miniapp");
    assert!(miniapp.created);
    assert_eq!(miniapp.user.username.as_deref(), Some("alice"));
}

#[cfg(feature = "axum")]
#[tokio::test]
async fn axum_extractor_verifies_bearer_tokens_and_rejects_invalid_requests() {
    use axum::body::Body;
    use axum::http::Request;
    use axum::http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
    use http_body_util::BodyExt;
    use idwick_sdk::IdwickClaims;
    use tower::ServiceExt;

    let key1 = TestKey::generate_ed25519("kid-axum");
    let (issuer, _state) = start_mock_idwick(vec![key1.jwk_json.clone()]).await;
    let client = IdwickClient::new(IdwickClientConfig::new(&issuer, "my-app")).expect("client");

    let app = Router::new()
        .route(
            "/me",
            get(|claims: IdwickClaims| async move { Json(json!({ "sub": claims.sub })) }),
        )
        .with_state(client.clone());

    // 1. Missing Authorization header -> 401 with WWW-Authenticate: Bearer
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/me").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp.headers()
            .get(WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok()),
        Some("Bearer")
    );

    // 2. Invalid token -> 401 with WWW-Authenticate: Bearer error="invalid_token"
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/me")
                .header(AUTHORIZATION, "Bearer not-a-jwt")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp.headers()
            .get(WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok()),
        Some("Bearer error=\"invalid_token\"")
    );

    // 3. Valid Bearer token -> 200 with verified claims
    let now = now_unix();
    let token = key1.sign(&json!({
        "iss": issuer,
        "sub": "axum-user-42",
        "aud": "my-app",
        "exp": now + 300,
        "iat": now,
        "token_use": "access"
    }));
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/me")
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["sub"], "axum-user-42");
}

#[tokio::test]
async fn jwks_cache_does_not_block_reads_during_slow_kid_miss_refresh() {
    let key1 = TestKey::generate_ed25519("fast-key-1");
    let unknown_key = TestKey::generate_ed25519("slow-unknown-key");

    let jwks_calls = Arc::new(AtomicUsize::new(0));
    let jwks_calls_for_route = Arc::clone(&jwks_calls);
    let jwk1_json = key1.jwk_json.clone();

    let app = Router::new().route(
        "/.well-known/jwks.json",
        get(move || {
            let calls = Arc::clone(&jwks_calls_for_route);
            let jwk = jwk1_json.clone();
            async move {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                if n >= 1 {
                    // Simulate a slow upstream JWKS refresh on kid-miss.
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                Json(json!({ "keys": [jwk] }))
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let issuer = format!("http://{addr}");
    let client = IdwickClient::new(
        IdwickClientConfig::new(&issuer, "my-app")
            .with_jwks_uri(format!("{issuer}/.well-known/jwks.json"))
            .with_kid_refresh_cooldown(Duration::from_secs(30)),
    )
    .unwrap();

    let now = now_unix();
    let valid_token = key1.sign(&json!({
        "iss": issuer,
        "sub": "user-fast",
        "aud": "my-app",
        "exp": now + 300,
        "iat": now,
        "token_use": "access"
    }));
    let unknown_token = unknown_key.sign(&json!({
        "iss": issuer,
        "sub": "user-unknown",
        "aud": "my-app",
        "exp": now + 300,
        "iat": now,
        "token_use": "access"
    }));

    // Warm the cache.
    let warmed = client.verify_access_token(&valid_token).await.unwrap();
    assert_eq!(warmed.sub, "user-fast");

    // Start slow unknown-kid refresh in the background.
    let client_bg = client.clone();
    let unknown_bg =
        tokio::spawn(async move { client_bg.verify_access_token(&unknown_token).await });

    // Give the background task time to enter the slow HTTP fetch.
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Concurrent verification with cached key1 must complete immediately without waiting 250ms.
    let start = std::time::Instant::now();
    let claims = client.verify_access_token(&valid_token).await.unwrap();
    assert_eq!(claims.sub, "user-fast");
    assert!(
        start.elapsed() < Duration::from_millis(100),
        "cached JWT verification was blocked by in-flight refresh: {:?}",
        start.elapsed()
    );

    let bg_res = unknown_bg.await.unwrap();
    assert!(matches!(bg_res, Err(IdwickError::UnknownKey(_))));
}
