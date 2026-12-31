#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use idwick_sdk::{
    Algorithm, AuthFlow, AuthorizeUrlOptions, CallbackRequest, IdwickClient, IdwickClientConfig,
    IdwickError, IntrospectResponse, ParClientAuthMethod, ParRequest,
    ProtectedResourceMetadataParams, SecretString, StartLoginOptions, WwwAuthenticateParams,
    build_authorize_url_with_request_uri, build_protected_resource_metadata,
    build_www_authenticate_header, generate_pkce, is_personal_access_token_introspection,
    parse_personal_access_token_introspection, require_claims_scopes, require_pat_scopes,
    require_scopes,
};
use jsonwebtoken::{EncodingKey, Header, encode};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

const RESOURCE_A: &str = "https://mcp-a.example.com";
const RESOURCE_B: &str = "https://mcp-b.example.com";

#[derive(Clone)]
struct MockIdpState {
    issuer: String,
    pkcs8_der: Arc<Vec<u8>>,
    jwk: Value,
    captured_nonce: Arc<Mutex<String>>,
    captured_par_form: Arc<Mutex<HashMap<String, String>>>,
    captured_par_auth: Arc<Mutex<Option<String>>>,
    captured_token_form: Arc<Mutex<HashMap<String, String>>>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn make_ed25519_keypair(kid: &str) -> (Vec<u8>, Value) {
    let doc =
        Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new()).expect("keygen");
    let kp = Ed25519KeyPair::from_pkcs8(doc.as_ref()).expect("parse");
    let x = URL_SAFE_NO_PAD.encode(kp.public_key().as_ref());
    let jwk = json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "use": "sig",
        "alg": "EdDSA",
        "kid": kid,
        "x": x,
    });
    (doc.as_ref().to_vec(), jwk)
}

fn sign_eddsa(pkcs8_der: &[u8], kid: &str, claims: &Value) -> String {
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some(kid.to_owned());
    let key = EncodingKey::from_ed_der(pkcs8_der);
    encode(&header, claims, &key).expect("sign jwt")
}

async fn start_mock_idp() -> (String, MockIdpState) {
    let (pkcs8_der, jwk) = make_ed25519_keypair("kid-v09");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let issuer = format!("http://{addr}");

    let state = MockIdpState {
        issuer: issuer.clone(),
        pkcs8_der: Arc::new(pkcs8_der),
        jwk,
        captured_nonce: Arc::new(Mutex::new(String::new())),
        captured_par_form: Arc::new(Mutex::new(HashMap::new())),
        captured_par_auth: Arc::new(Mutex::new(None)),
        captured_token_form: Arc::new(Mutex::new(HashMap::new())),
    };

    let app = Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(|State(st): State<MockIdpState>| async move {
                Json(json!({
                    "issuer": st.issuer,
                    "authorization_endpoint": format!("{}/oauth/authorize", st.issuer),
                    "token_endpoint": format!("{}/oauth/token", st.issuer),
                    "userinfo_endpoint": format!("{}/oauth/userinfo", st.issuer),
                    "jwks_uri": format!("{}/.well-known/jwks.json", st.issuer),
                    "pushed_authorization_request_endpoint": format!("{}/oauth/par", st.issuer),
                    "require_pushed_authorization_requests": false,
                }))
            }),
        )
        .route(
            "/.well-known/jwks.json",
            get(|State(st): State<MockIdpState>| async move { Json(json!({ "keys": [st.jwk] })) }),
        )
        .route(
            "/oauth/par",
            post(
                |State(st): State<MockIdpState>,
                 headers: HeaderMap,
                 Form(form): Form<HashMap<String, String>>| async move {
                    if let Some(nonce) = form.get("nonce") {
                        *st.captured_nonce.lock().await = nonce.clone();
                    }
                    *st.captured_par_auth.lock().await = headers
                        .get(axum::http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    *st.captured_par_form.lock().await = form;
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "request_uri": "urn:ietf:params:oauth:request_uri:rust-par-1",
                            "expires_in": 60,
                        })),
                    )
                },
            ),
        )
        .route(
            "/oauth/token",
            post(
                |State(st): State<MockIdpState>, Form(form): Form<HashMap<String, String>>| async move {
                    let resource = form
                        .get("resource")
                        .cloned()
                        .unwrap_or_else(|| RESOURCE_A.to_owned());
                    *st.captured_token_form.lock().await = form;
                    let nonce = st.captured_nonce.lock().await.clone();
                    let now = now_secs();
                    let id_token = sign_eddsa(
                        &st.pkcs8_der,
                        "kid-v09",
                        &json!({
                            "iss": st.issuer,
                            "sub": "user-rust-1",
                            "aud": "mcp-client",
                            "azp": "mcp-client",
                            "nonce": nonce,
                            "iat": now,
                            "exp": now + 300,
                        }),
                    );
                    let access_token = sign_eddsa(
                        &st.pkcs8_der,
                        "kid-v09",
                        &json!({
                            "iss": st.issuer,
                            "sub": "user-rust-1",
                            "aud": resource,
                            "jti": "jti-rust-1",
                            "scope": "openid mcp:read",
                            "token_use": "access",
                            "iat": now,
                            "exp": now + 300,
                        }),
                    );
                    Json(json!({
                        "access_token": access_token,
                        "id_token": id_token,
                        "token_type": "Bearer",
                        "expires_in": 300,
                        "scope": "openid mcp:read",
                    }))
                },
            ),
        )
        .with_state(state.clone());

    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });

    (issuer, state)
}

#[tokio::test]
async fn par_rfc8707_and_auth_flow_end_to_end() {
    let (issuer, state) = start_mock_idp().await;
    let config = IdwickClientConfig::new(&issuer, "mcp-client")
        .with_client_secret(SecretString::from("client-secret-123"));
    let client = IdwickClient::new(config).expect("client");

    // 1. Direct PAR call with HTTP Basic auth and RFC 8707 resource
    let pkce = generate_pkce().expect("pkce");
    let par = client
        .push_authorization_request(&ParRequest {
            redirect_uri: "https://app.example.com/callback".to_owned(),
            scopes: vec!["openid".to_owned(), "mcp:read".to_owned()],
            code_challenge: pkce.code_challenge.clone(),
            state: Some("state-1".to_owned()),
            nonce: Some("nonce-1".to_owned()),
            prompt: None,
            acr_values: Some(vec!["urn:idwick:aal:2".to_owned()]),
            max_age: Some(300),
            resource: Some(RESOURCE_A.to_owned()),
            auth_method: ParClientAuthMethod::ClientSecretBasic,
        })
        .await
        .expect("par");
    assert_eq!(
        par.request_uri,
        "urn:ietf:params:oauth:request_uri:rust-par-1"
    );
    assert_eq!(par.expires_in, 60);

    let par_auth = state.captured_par_auth.lock().await.clone();
    assert!(par_auth.as_deref().unwrap_or("").starts_with("Basic "));
    let par_form = state.captured_par_form.lock().await.clone();
    assert_eq!(
        par_form.get("resource").map(String::as_str),
        Some(RESOURCE_A)
    );
    assert_eq!(
        par_form.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );

    let auth_url = client
        .build_authorize_url_with_request_uri(&par.request_uri)
        .expect("par url");
    assert!(auth_url.as_str().contains("request_uri="));

    let standalone_url = build_authorize_url_with_request_uri(
        &format!("{issuer}/oauth/authorize"),
        "mcp-client",
        &par.request_uri,
    )
    .expect("standalone");
    assert!(standalone_url.as_str().contains("client_id=mcp-client"));

    // Standard authorize URL with resource
    let std_url = client
        .build_authorization_url_with_options(
            "https://app.example.com/callback",
            &["openid", "mcp:read"],
            "st-2",
            &pkce,
            None,
            &AuthorizeUrlOptions {
                resource: Some(RESOURCE_A.to_owned()),
                ..Default::default()
            },
        )
        .expect("std url");
    assert!(std_url.as_str().contains("resource="));

    // 2. High-level AuthFlow with PAR + resource + state validation + ID/access token verification
    let flow = AuthFlow::new(client, "https://app.example.com/callback")
        .expect("flow")
        .with_scopes(vec!["openid".to_owned(), "mcp:read".to_owned()])
        .with_resource(RESOURCE_A)
        .with_par(true);

    let login = flow
        .start_login(&StartLoginOptions::default())
        .await
        .expect("start_login");
    assert_eq!(
        login.request_uri.as_deref(),
        Some("urn:ietf:params:oauth:request_uri:rust-par-1")
    );

    // State mismatch must fail
    let bad_cb = CallbackRequest::from_callback_url(
        "https://app.example.com/callback?code=c1&state=wrong-state",
        &login.state,
        login.code_verifier.clone(),
    );
    assert!(flow.handle_callback(&bad_cb).await.is_err());

    // Valid callback succeeds and verifies both ID token and resource-bound access token
    let mut ok_cb = CallbackRequest::from_callback_url(
        format!(
            "https://app.example.com/callback?code=c1&state={}",
            login.state
        ),
        &login.state,
        login.code_verifier,
    );
    ok_cb.expected_nonce = Some(login.nonce);
    ok_cb.verify_access_token = true;

    let result = flow.handle_callback(&ok_cb).await.expect("callback");
    assert_eq!(
        result.id_token_claims.as_ref().map(|c| c.sub.as_str()),
        Some("user-rust-1")
    );
    let access_claims = result.access_token_claims.expect("access claims");
    assert!(access_claims.aud.contains(RESOURCE_A));
    require_claims_scopes(&access_claims, &["mcp:read"]).expect("has mcp:read");
    let missing_err = require_claims_scopes(&access_claims, &["mcp:read", "mcp:write"])
        .expect_err("missing mcp:write");
    assert!(matches!(
        missing_err,
        IdwickError::InsufficientScope { ref missing, .. } if missing == &vec!["mcp:write".to_owned()]
    ));
}

#[tokio::test]
async fn strict_expected_resource_rejects_cross_resource_token() {
    let (issuer, state) = start_mock_idp().await;
    let config = IdwickClientConfig::from_issuer(&issuer)
        .with_expected_resource(RESOURCE_A)
        .with_resource_metadata_url(format!("{RESOURCE_A}/.well-known/oauth-protected-resource"));
    let client = IdwickClient::new(config).expect("client");

    let now = now_secs();
    let token_for_b = sign_eddsa(
        &state.pkcs8_der,
        "kid-v09",
        &json!({
            "iss": issuer,
            "sub": "u1",
            "aud": RESOURCE_B,
            "jti": "j-b",
            "scope": "mcp:read",
            "token_use": "access",
            "iat": now,
            "exp": now + 300,
        }),
    );

    let err = client
        .verify_access_token(&token_for_b)
        .await
        .expect_err("must reject cross-resource token");
    assert!(matches!(
        err,
        IdwickError::AudienceMismatch { ref expected, ref actual }
            if expected == &vec![RESOURCE_A.to_owned()]
                && actual.as_deref() == Some(&[RESOURCE_B.to_owned()][..])
    ));

    let token_for_a = sign_eddsa(
        &state.pkcs8_der,
        "kid-v09",
        &json!({
            "iss": issuer,
            "sub": "u1",
            "aud": RESOURCE_A,
            "jti": "j-a",
            "scope": "mcp:read",
            "token_use": "access",
            "iat": now,
            "exp": now + 300,
        }),
    );
    let claims = client
        .verify_access_token(&token_for_a)
        .await
        .expect("valid resource A token");
    assert!(claims.aud.contains(RESOURCE_A));
}

#[test]
fn rfc9728_metadata_www_authenticate_and_pat_helpers() {
    let meta = build_protected_resource_metadata(&ProtectedResourceMetadataParams {
        resource: "https://mcp-a.example.com/",
        authorization_servers: &["https://auth.example.com/"],
        scopes_supported: Some(&["mcp:read", "mcp:write"]),
        bearer_methods_supported: None,
        jwks_uri: None,
        resource_name: Some("Demo MCP"),
        resource_documentation: None,
        allow_insecure_http: false,
    })
    .expect("metadata");
    assert_eq!(meta.resource, RESOURCE_A);
    assert_eq!(meta.authorization_servers, vec!["https://auth.example.com"]);
    assert_eq!(meta.bearer_methods_supported, vec!["header"]);

    let hdr = build_www_authenticate_header(&WwwAuthenticateParams {
        resource_metadata_url: Some(
            "https://mcp-a.example.com/.well-known/oauth-protected-resource",
        ),
        scopes: Some(&["mcp:read", "mcp:write"]),
        error: Some("invalid_token"),
        ..Default::default()
    })
    .expect("header");
    assert_eq!(
        hdr,
        "Bearer resource_metadata=\"https://mcp-a.example.com/.well-known/oauth-protected-resource\", error=\"invalid_token\", scope=\"mcp:read mcp:write\""
    );

    // Header injection rejected
    let inj = build_www_authenticate_header(&WwwAuthenticateParams {
        resource_metadata_url: Some("https://mcp.example.com\r\nX-Evil: 1"),
        ..Default::default()
    });
    assert!(matches!(inj, Err(IdwickError::Config(_))));

    // PAT introspection parsing & scope checks
    let pat_resp = IntrospectResponse {
        active: true,
        scope: Some("mcp:read profile".to_owned()),
        client_id: None,
        token_type: Some("personal_access_token".to_owned()),
        exp: Some(1_900_000_000),
        iat: Some(1_700_000_000),
        nbf: None,
        sub: Some("user-42".to_owned()),
        username: Some("alice".to_owned()),
        email: Some("alice@example.com".to_owned()),
        aud: None,
        iss: Some("https://auth.example.com".to_owned()),
        jti: Some("pat-1".to_owned()),
        acr: None,
        act: None,
    };
    assert!(is_personal_access_token_introspection(&pat_resp));
    let pat = parse_personal_access_token_introspection(&pat_resp).expect("pat");
    assert_eq!(pat.sub, "user-42");
    assert_eq!(pat.username.as_deref(), Some("alice"));
    require_pat_scopes(&pat, &["mcp:read"]).expect("has scope");
    let err = require_scopes(&pat.scopes, &["mcp:read", "mcp:admin"]).expect_err("missing scope");
    assert!(matches!(
        err,
        IdwickError::InsufficientScope { ref missing, .. } if missing == &vec!["mcp:admin".to_owned()]
    ));
}
