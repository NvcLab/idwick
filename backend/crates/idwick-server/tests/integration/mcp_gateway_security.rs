use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::body::Body;
use axum::extract::State;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{
    DEFAULT_OAUTH_GRANTS, OAuthClient, PAT_TOKEN_PREFIX, PersonalAccessToken, Session, User,
    UserRole,
};
use idwick_core::events::{EventBus, RecordingEventBus};
use idwick_core::ids::{ClientId, PersonalAccessTokenId, SessionId, UserId};
use idwick_core::ports::{AuditLogFilter, KeyCipher, Storage};
use idwick_core::secrets::SecretString;
use idwick_crypto::{
    AesGcmCipher, KeyManager, KeyRotationPolicy, SigningAlgorithm, compute_pkce_s256_challenge,
    sha256_hex,
};
use idwick_oidc::OidcService;
use idwick_providers::ProviderRegistry;
use idwick_server::build_router;
use idwick_server::config::RuntimeConfig;
use idwick_server::http::rate_limit::HybridRateLimiter;
use idwick_server::state::AppState;
use idwick_storage::{MemoryCache, MemoryStorage};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

use crate::common::{TEST_ISSUER, TEST_KEK_HEX, form_request, read_json};

const ADMIN_SESSION_TOKEN: &str = "mcpgw-admin-session-token-1234567890";
const USER_SESSION_TOKEN: &str = "mcpgw-user-session-token-1234567890";
const CSRF_TOKEN: &str = "mcpgw-csrf-token-1234567890";
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const UPSTREAM_A_SECRET: &str = "ghp_super_secret_upstream_a_token_999";
const UPSTREAM_B_HEADER_NAME: &str = "X-Upstream-Api-Key";
const UPSTREAM_B_SECRET: &str = "sk-live-upstream-b-secret-777";
const USER_PAT_RAW: &str = "idw_pat_mcpgatewaytesttoken1234567890";

struct GatewayHarness {
    state: AppState,
    storage: Arc<dyn Storage>,
    regular_user_id: UserId,
}

async fn make_harness(enabled: bool, allow_private_upstreams: bool) -> GatewayHarness {
    let base_now = OffsetDateTime::from_unix_timestamp(1_767_225_600).unwrap();
    let clock = Arc::new(FakeClock::new(base_now));
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let cache = Arc::new(MemoryCache::with_clock(Arc::clone(&clock_dyn)));
    let events: Arc<dyn EventBus> = Arc::new(RecordingEventBus::new());

    let cipher: Arc<dyn KeyCipher> =
        Arc::new(AesGcmCipher::from_single_key(1, &SecretString::from(TEST_KEK_HEX)).unwrap());
    let key_policy = KeyRotationPolicy::from_secs(SigningAlgorithm::EdDsa, 3600, 600, 60).unwrap();
    let key_manager = Arc::new(KeyManager::new(
        Arc::clone(&storage),
        cipher,
        Arc::clone(&clock_dyn),
        key_policy,
    ));
    key_manager.bootstrap().await.unwrap();

    let admin_user = User {
        id: UserId::new_at(base_now),
        username: Some("mcpgw_admin".into()),
        display_name: Some("MCP GW Admin".into()),
        avatar_url: None,
        email: Some("mcpgw_admin@example.com".into()),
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
        zoneinfo: None,
        preferences: json!({}),
        created_at: base_now,
        updated_at: base_now,
    };

    let regular_user = User {
        id: UserId::new_at(base_now + Duration::seconds(1)),
        username: Some("mcpgw_alice".into()),
        display_name: Some("Alice GW".into()),
        avatar_url: None,
        email: Some("mcpgw_alice@example.com".into()),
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

    let admin_session = Session {
        id: SessionId::new_at(base_now),
        user_id: admin_user.id,
        session_hash: SecretString::from(sha256_hex(ADMIN_SESSION_TOKEN)),
        user_agent: Some("McpAdminBrowser/1.0".into()),
        ip_address: Some("198.51.100.10".into()),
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

    let user_session = Session {
        id: SessionId::new_at(base_now + Duration::seconds(1)),
        user_id: regular_user.id,
        session_hash: SecretString::from(sha256_hex(USER_SESSION_TOKEN)),
        user_agent: Some("McpUserBrowser/1.0".into()),
        ip_address: Some("198.51.100.11".into()),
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

    let mcp_client = OAuthClient {
        client_id: ClientId::new("mcp-ai-agent").unwrap(),
        client_secret_hash: None,
        name: "MCP AI Agent".into(),
        redirect_uris: vec!["http://127.0.0.1:4321/callback".into()],
        post_logout_redirect_uris: Vec::new(),
        allowed_scopes: vec!["openid".into(), "profile".into(), "email".into()],
        is_public: true,
        allowed_grants: DEFAULT_OAUTH_GRANTS
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
        signing_algorithm: SigningAlgorithm::EdDsa,
        custom_claims_config: Default::default(),
        backchannel_logout_uri: None,
        backchannel_logout_session_required: false,
        default_acr_values: Vec::new(),
        default_max_age_secs: None,
        require_pushed_authorization_requests: false,
        allow_pat_introspection: false,
        allowed_resources: vec![
            format!("{TEST_ISSUER}/mcp"),
            "https://other-api.example.com".into(),
        ],
        dynamically_registered: false,
        dcr_expires_at: None,
        created_at: base_now,
        updated_at: base_now,
    };

    let pat = PersonalAccessToken {
        id: PersonalAccessTokenId::new_at(base_now),
        user_id: regular_user.id,
        name: "MCP CLI PAT".into(),
        token_prefix: format!("{PAT_TOKEN_PREFIX}mcpgatew"),
        token_hash: SecretString::from(sha256_hex(USER_PAT_RAW)),
        scopes: vec!["openid".into(), "profile".into()],
        expires_at: Some(base_now + Duration::days(30)),
        last_used_at: None,
        last_used_ip: None,
        revoked_at: None,
        created_at: base_now,
    };

    let mut tx = storage.begin().await.unwrap();
    tx.create_user(&admin_user).await.unwrap();
    tx.create_user(&regular_user).await.unwrap();
    tx.create_session(&admin_session).await.unwrap();
    tx.create_session(&user_session).await.unwrap();
    tx.create_oauth_client(&mcp_client).await.unwrap();
    tx.create_pat(&pat).await.unwrap();
    tx.commit().await.unwrap();

    let mut runtime = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    runtime.mcp_gateway.enabled = enabled;
    runtime.mcp_gateway.allow_private_upstreams = allow_private_upstreams;

    let oidc = Arc::new(OidcService::new(
        Arc::clone(&storage),
        cache.clone(),
        Arc::clone(&key_manager),
        Arc::clone(&clock_dyn),
        Arc::clone(&events),
    ));

    let rate_limiter = Arc::new(HybridRateLimiter::new(&runtime.rate_limit));
    let state = AppState {
        storage: Arc::clone(&storage),
        cache,
        clock: clock_dyn,
        events,
        key_manager,
        oidc,
        providers: Arc::new(ProviderRegistry::default()),
        geoip: Arc::new(idwick_core::NoopGeoIpLookup),
        runtime_config: Arc::new(ArcSwap::from_pointee(runtime)),
        rate_limiter,
        metrics: Arc::new(idwick_server::observability::Metrics::new()),
        session_events: Arc::new(idwick_server::session_events::SessionEventHub::in_memory()),
        outbox_wake: Arc::new(tokio::sync::Notify::new()),
    };

    GatewayHarness {
        state,
        storage,
        regular_user_id: regular_user.id,
    }
}

fn admin_cookie() -> String {
    format!("idwick_session={ADMIN_SESSION_TOKEN}; idwick_csrf={CSRF_TOKEN}")
}

async fn admin_json_request(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(COOKIE, admin_cookie())
        .header("X-CSRF-Token", CSRF_TOKEN)
        .header("Origin", TEST_ISSUER);
    let req = if let Some(json_body) = body {
        builder = builder.header(CONTENT_TYPE, "application/json");
        builder
            .body(Body::from(serde_json::to_vec(&json_body).unwrap()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let val = read_json(resp).await;
    (status, val)
}

async fn issue_user_access_token_for_resource(app: &Router, resource: &str) -> String {
    let challenge = compute_pkce_s256_challenge(PKCE_VERIFIER);
    let mut url = Url::parse("https://placeholder.local/oauth/authorize").unwrap();
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", "mcp-ai-agent")
        .append_pair("redirect_uri", "http://127.0.0.1:4321/callback")
        .append_pair("scope", "openid profile")
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("resource", resource);
    let auth_url = format!("/oauth/authorize?{}", url.query().unwrap());
    let auth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&auth_url)
                .header(COOKIE, format!("idwick_session={USER_SESSION_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), StatusCode::FOUND);
    let loc = auth_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let parsed = Url::parse(loc).unwrap();
    let code = parsed
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .unwrap();

    let token_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("client_id", "mcp-ai-agent"),
                ("redirect_uri", "http://127.0.0.1:4321/callback"),
                ("code_verifier", PKCE_VERIFIER),
                ("resource", resource),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(token_resp.status(), StatusCode::OK);
    let token_json = read_json(token_resp).await;
    token_json["access_token"].as_str().unwrap().to_owned()
}

#[derive(Clone)]
struct MockUpstreamConfig {
    name: &'static str,
    expected_header: (&'static str, String),
    tools: Vec<Value>,
    fail_all: bool,
}

async fn spawn_mock_mcp_upstream(cfg: MockUpstreamConfig) -> String {
    async fn handler(
        State(cfg): State<MockUpstreamConfig>,
        headers: HeaderMap,
        Json(req): Json<Value>,
    ) -> (StatusCode, Json<Value>) {
        if cfg.fail_all {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "upstream crashed" })),
            );
        }

        let got_hdr = headers
            .get(cfg.expected_header.0)
            .and_then(|v| v.to_str().ok());
        if got_hdr != Some(cfg.expected_header.1.as_str()) {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "missing or wrong upstream credential" })),
            );
        }

        let id = req.get("id").cloned().unwrap_or(json!(1));
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        match method {
            "tools/list" => (
                StatusCode::OK,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "tools": cfg.tools }
                })),
            ),
            "tools/call" => {
                let tool = req["params"]["name"].as_str().unwrap_or("");
                let args = req["params"]["arguments"].clone();
                (
                    StatusCode::OK,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": format!("{}:{}:{}", cfg.name, tool, args)
                            }]
                        }
                    })),
                )
            }
            "resources/list" => (
                StatusCode::OK,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "resources": [{
                            "uri": format!("doc://{}/readme", cfg.name),
                            "name": format!("{} README", cfg.name)
                        }]
                    }
                })),
            ),
            "resources/read" => {
                let uri = req["params"]["uri"].as_str().unwrap_or("");
                (
                    StatusCode::OK,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "contents": [{ "uri": uri, "text": format!("content of {uri}") }]
                        }
                    })),
                )
            }
            "prompts/list" => (
                StatusCode::OK,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "prompts": [{ "name": "summarize", "description": "Summarize item" }]
                    }
                })),
            ),
            "prompts/get" => {
                let name = req["params"]["name"].as_str().unwrap_or("");
                (
                    StatusCode::OK,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "messages": [{ "role": "user", "content": { "type": "text", "text": format!("prompt:{}:{name}", cfg.name) } }]
                        }
                    })),
                )
            }
            _ => (
                StatusCode::OK,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32601, "message": "method not found" }
                })),
            ),
        }
    }

    let app = Router::new().route("/mcp", post(handler)).with_state(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}/mcp")
}

#[tokio::test]
async fn mcp_gateway_disabled_by_default_returns_404() {
    let harness = make_harness(false, false).await;
    let app = build_router(harness.state);

    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn mcp_gateway_rejects_unauthenticated_and_wrong_audience_with_rfc9728_header() {
    let harness = make_harness(true, false).await;
    let app = build_router(harness.state);

    // 1. Missing Authorization header -> 401 + RFC 9728 WWW-Authenticate
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let www_auth = resp
        .headers()
        .get(WWW_AUTHENTICATE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(www_auth.contains(&format!(
        "resource_metadata=\"{TEST_ISSUER}/.well-known/oauth-protected-resource\""
    )));

    // 2. Valid idwick JWT minted for a DIFFERENT RFC 8707 resource -> 401 + WWW-Authenticate
    let wrong_aud_jwt =
        issue_user_access_token_for_resource(&app, "https://other-api.example.com").await;
    let resp2 = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(AUTHORIZATION, format!("Bearer {wrong_aud_jwt}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::UNAUTHORIZED);
    let www_auth2 = resp2
        .headers()
        .get(WWW_AUTHENTICATE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(www_auth2.contains("resource_metadata="));
    assert!(www_auth2.contains("error=\"invalid_token\""));
}

#[tokio::test]
async fn mcp_gateway_ssrf_blocks_private_upstreams_when_disallowed() {
    let harness = make_harness(true, false).await;
    let app = build_router(harness.state);

    for bad_url in [
        "http://127.0.0.1:9999/mcp",
        "https://127.0.0.1/mcp",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.42/mcp",
        "https://192.168.1.5/mcp",
        "https://localhost/mcp",
        "http://mcp.example.com/mcp",
    ] {
        let (status, body) = admin_json_request(
            &app,
            Method::POST,
            "/api/v1/admin/mcp-servers",
            Some(json!({
                "slug": "blocked",
                "name": "Blocked Upstream",
                "upstream_url": bad_url,
                "auth_type": "none"
            })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "expected SSRF block for {bad_url}, got {status}: {body}"
        );
    }
}

#[tokio::test]
async fn mcp_gateway_end_to_end_aggregation_credentials_fault_isolation_and_kill_switch() {
    let url_a = spawn_mock_mcp_upstream(MockUpstreamConfig {
        name: "alpha",
        expected_header: ("authorization", format!("Bearer {UPSTREAM_A_SECRET}")),
        tools: vec![
            json!({ "name": "search", "description": "Search docs" }),
            json!({ "name": "danger_drop", "description": "Denied tool" }),
        ],
        fail_all: false,
    })
    .await;

    let url_b = spawn_mock_mcp_upstream(MockUpstreamConfig {
        name: "beta",
        expected_header: ("x-upstream-api-key", UPSTREAM_B_SECRET.to_owned()),
        tools: vec![json!({ "name": "ping_tool", "description": "Ping beta" })],
        fail_all: false,
    })
    .await;

    let url_broken = spawn_mock_mcp_upstream(MockUpstreamConfig {
        name: "broken",
        expected_header: ("authorization", "Bearer unused".to_owned()),
        tools: vec![],
        fail_all: true,
    })
    .await;

    let harness = make_harness(true, true).await;
    let app = build_router(harness.state);

    // 1. Register upstream A (bearer_static), upstream B (header_static), and broken upstream.
    let (s_a, created_a) = admin_json_request(
        &app,
        Method::POST,
        "/api/v1/admin/mcp-servers",
        Some(json!({
            "slug": "alpha",
            "name": "Alpha Docs",
            "upstream_url": url_a,
            "auth_type": "bearer_static",
            "bearer_token": UPSTREAM_A_SECRET,
            "denied_tools": ["danger_drop"],
            "enabled": true
        })),
    )
    .await;
    assert_eq!(s_a, StatusCode::CREATED, "create alpha failed: {created_a}");
    assert_eq!(created_a["has_credentials"], true);
    let created_a_str = serde_json::to_string(&created_a).unwrap();
    assert!(!created_a_str.contains(UPSTREAM_A_SECRET));
    assert!(created_a.get("encrypted_credentials").is_none());
    let id_a = created_a["id"].as_str().unwrap().to_owned();

    let (s_b, created_b) = admin_json_request(
        &app,
        Method::POST,
        "/api/v1/admin/mcp-servers",
        Some(json!({
            "slug": "beta",
            "name": "Beta Tools",
            "upstream_url": url_b,
            "auth_type": "header_static",
            "header_name": UPSTREAM_B_HEADER_NAME,
            "header_value": UPSTREAM_B_SECRET,
            "enabled": true
        })),
    )
    .await;
    assert_eq!(s_b, StatusCode::CREATED, "create beta failed: {created_b}");
    assert!(
        !serde_json::to_string(&created_b)
            .unwrap()
            .contains(UPSTREAM_B_SECRET)
    );
    let id_b = created_b["id"].as_str().unwrap().to_owned();

    let (s_br, _) = admin_json_request(
        &app,
        Method::POST,
        "/api/v1/admin/mcp-servers",
        Some(json!({
            "slug": "broken",
            "name": "Broken Upstream",
            "upstream_url": url_broken,
            "auth_type": "none",
            "enabled": true
        })),
    )
    .await;
    assert_eq!(s_br, StatusCode::CREATED);

    // 2. Admin connectivity test endpoint succeeds on alpha & reports 2 upstream tools.
    let (s_test, test_body) = admin_json_request(
        &app,
        Method::POST,
        &format!("/api/v1/admin/mcp-servers/{id_a}/test"),
        None,
    )
    .await;
    assert_eq!(s_test, StatusCode::OK);
    assert_eq!(test_body["ok"], true);
    assert_eq!(test_body["tool_count"], 2);

    // 3. Mint an OAuth 2.1 JWT for resource = "<TEST_ISSUER>/mcp".
    let jwt = issue_user_access_token_for_resource(&app, &format!("{TEST_ISSUER}/mcp")).await;

    // 4. `tools/list` aggregates healthy upstreams (fault isolation skips `broken`) & filters `denied_tools`.
    let list_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(AUTHORIZATION, format!("Bearer {jwt}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":10,"method":"tools/list","params":{}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_json = read_json(list_resp).await;
    let tool_names: Vec<&str> = list_json["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(tool_names.contains(&"alpha__search"));
    assert!(tool_names.contains(&"beta__ping_tool"));
    assert!(!tool_names.contains(&"alpha__danger_drop"));

    // 5. `tools/call` routes to alpha with decrypted Bearer token injected server-side.
    let call_a_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(AUTHORIZATION, format!("Bearer {jwt}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"alpha__search","arguments":{"q":"oauth"}}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(call_a_resp.status(), StatusCode::OK);
    let call_a_json = read_json(call_a_resp).await;
    let text_a = call_a_json["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(text_a.starts_with("alpha:search:"));

    // 6. Calling a denied tool is blocked with JSON-RPC access denied (-32001).
    let denied_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(AUTHORIZATION, format!("Bearer {jwt}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"alpha__danger_drop","arguments":{}}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied_resp.status(), StatusCode::OK);
    let denied_json = read_json(denied_resp).await;
    assert_eq!(denied_json["error"]["code"], -32001);

    // 7. PAT authentication (`idw_pat_`) also works for `tools/call` against beta (`header_static`).
    let pat_call_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(AUTHORIZATION, format!("Bearer {USER_PAT_RAW}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"beta__ping_tool","arguments":{}}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pat_call_resp.status(), StatusCode::OK);
    let pat_call_json = read_json(pat_call_resp).await;
    assert!(
        pat_call_json["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .starts_with("beta:ping_tool:")
    );

    // 8. Kill Switch: disable beta via PATCH -> `tools/call` immediately blocked.
    let (s_patch, patched_b) = admin_json_request(
        &app,
        Method::PATCH,
        &format!("/api/v1/admin/mcp-servers/{id_b}"),
        Some(json!({ "enabled": false })),
    )
    .await;
    assert_eq!(s_patch, StatusCode::OK);
    assert_eq!(patched_b["enabled"], false);
    assert_eq!(patched_b["has_credentials"], true);
    assert!(
        !serde_json::to_string(&patched_b)
            .unwrap()
            .contains(UPSTREAM_B_SECRET)
    );

    let killed_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(AUTHORIZATION, format!("Bearer {jwt}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"beta__ping_tool","arguments":{}}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(killed_resp.status(), StatusCode::OK);
    let killed_json = read_json(killed_resp).await;
    assert_eq!(killed_json["error"]["code"], -32001);

    // 9. Delete beta and verify zero secret leakage across GET list & audit logs.
    let (s_del, del_body) = admin_json_request(
        &app,
        Method::DELETE,
        &format!("/api/v1/admin/mcp-servers/{id_b}"),
        None,
    )
    .await;
    assert_eq!(s_del, StatusCode::OK);
    assert_eq!(del_body["deleted"], true);

    let (s_list, list_all) =
        admin_json_request(&app, Method::GET, "/api/v1/admin/mcp-servers", None).await;
    assert_eq!(s_list, StatusCode::OK);
    let list_all_str = serde_json::to_string(&list_all).unwrap();
    assert!(!list_all_str.contains(UPSTREAM_A_SECRET));
    assert!(!list_all_str.contains(UPSTREAM_B_SECRET));

    let mut tx = harness.storage.begin().await.unwrap();
    let audit = tx
        .list_audit_logs(&AuditLogFilter {
            event_type: None,
            user_id: None,
            from: None,
            to: None,
            limit: 100,
            offset: 0,
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let event_types: Vec<&str> = audit.items.iter().map(|e| e.event_type.as_str()).collect();
    assert!(event_types.contains(&"admin.mcp_server.created"));
    assert!(event_types.contains(&"admin.mcp_server.updated"));
    assert!(event_types.contains(&"admin.mcp_server.deleted"));
    assert!(event_types.contains(&"mcp.tool.called"));
    for entry in &audit.items {
        let meta = serde_json::to_string(&entry.metadata).unwrap();
        assert!(!meta.contains(UPSTREAM_A_SECRET));
        assert!(!meta.contains(UPSTREAM_B_SECRET));
    }
}

async fn user_json_request(
    app: &Router,
    session_token: &str,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let cookie = format!("idwick_session={session_token}; idwick_csrf={CSRF_TOKEN}");
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(COOKIE, cookie)
        .header("X-CSRF-Token", CSRF_TOKEN)
        .header("Origin", TEST_ISSUER);
    let req = if let Some(json_body) = body {
        builder = builder.header(CONTENT_TYPE, "application/json");
        builder
            .body(Body::from(serde_json::to_vec(&json_body).unwrap()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let val = read_json(resp).await;
    (status, val)
}

async fn issue_access_token_for_session(
    app: &Router,
    session_token: &str,
    resource: &str,
) -> String {
    let challenge = compute_pkce_s256_challenge(PKCE_VERIFIER);
    let mut url = Url::parse("https://placeholder.local/oauth/authorize").unwrap();
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", "mcp-ai-agent")
        .append_pair("redirect_uri", "http://127.0.0.1:4321/callback")
        .append_pair("scope", "openid profile")
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("resource", resource);
    let auth_url = format!("/oauth/authorize?{}", url.query().unwrap());
    let auth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&auth_url)
                .header(COOKIE, format!("idwick_session={session_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), StatusCode::FOUND);
    let loc = auth_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let parsed = Url::parse(loc).unwrap();
    let code = parsed
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .unwrap();

    let token_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("client_id", "mcp-ai-agent"),
                ("redirect_uri", "http://127.0.0.1:4321/callback"),
                ("code_verifier", PKCE_VERIFIER),
                ("resource", resource),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(token_resp.status(), StatusCode::OK);
    let token_json = read_json(token_resp).await;
    token_json["access_token"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn mcp_gateway_access_bundles_rbac_step_up_and_hidden_tool_enforcement() {
    let harness = make_harness(true, true).await;
    let app = build_router(harness.state.clone());

    let upstream_url = spawn_mock_mcp_upstream(MockUpstreamConfig {
        name: "ops",
        expected_header: ("authorization", format!("Bearer {UPSTREAM_A_SECRET}")),
        tools: vec![
            json!({ "name": "read_doc", "description": "Read doc" }),
            json!({ "name": "read_secret", "description": "Read secret" }),
            json!({ "name": "read_sensitive", "description": "Read sensitive" }),
            json!({ "name": "write_doc", "description": "Write doc" }),
        ],
        fail_all: false,
    })
    .await;

    // Register a server restricted to `admin` role by default.
    let (s_srv, srv_body) = admin_json_request(
        &app,
        Method::POST,
        "/api/v1/admin/mcp-servers",
        Some(json!({
            "slug": "ops",
            "name": "Ops MCP",
            "upstream_url": upstream_url,
            "auth_type": "bearer_static",
            "bearer_token": UPSTREAM_A_SECRET,
            "allowed_roles": ["admin"]
        })),
    )
    .await;
    assert_eq!(s_srv, StatusCode::CREATED);
    let srv_id = srv_body["id"].as_str().unwrap().to_owned();

    // Create an Access Bundle explicitly granting regular user Alice (`allowed_user_ids`)
    // access to `read_*` on `ops`, denying `read_secret`, and requiring AAL2 on `read_sensitive`.
    let (s_bnd, bnd_body) = admin_json_request(
        &app,
        Method::POST,
        "/api/v1/admin/mcp-bundles",
        Some(json!({
            "slug": "alice_ops_ro",
            "name": "Alice Ops Read-Only",
            "description": "Scoped read access with AAL2 step-up",
            "server_ids": [srv_id],
            "allowed_user_ids": [harness.regular_user_id.to_string()],
            "allow_tools": ["read_*"],
            "deny_tools": ["read_secret"],
            "step_up_tools": ["read_sensitive"]
        })),
    )
    .await;
    assert_eq!(s_bnd, StatusCode::CREATED);
    let bnd_id = bnd_body["id"].as_str().unwrap().to_owned();

    // GET & PATCH bundle CRUD check.
    let (s_get, fetched) = admin_json_request(
        &app,
        Method::GET,
        &format!("/api/v1/admin/mcp-bundles/{bnd_id}"),
        None,
    )
    .await;
    assert_eq!(s_get, StatusCode::OK);
    assert_eq!(fetched["slug"], "alice_ops_ro");

    let (s_patch, patched) = admin_json_request(
        &app,
        Method::PATCH,
        &format!("/api/v1/admin/mcp-bundles/{bnd_id}"),
        Some(json!({ "name": "Alice Ops Read-Only v2" })),
    )
    .await;
    assert_eq!(s_patch, StatusCode::OK);
    assert_eq!(patched["name"], "Alice Ops Read-Only v2");

    // Issue AAL1 JWT for Alice.
    let aal1_jwt = issue_user_access_token_for_resource(&app, &format!("{TEST_ISSUER}/mcp")).await;

    // 1. `tools/list` hides `write_doc` and `read_secret`, showing only `read_doc` and `read_sensitive`.
    let list_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(AUTHORIZATION, format!("Bearer {aal1_jwt}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_json = read_json(list_resp).await;
    let tool_names: Vec<&str> = list_json["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(tool_names.contains(&"ops__read_doc"));
    assert!(tool_names.contains(&"ops__read_sensitive"));
    assert!(!tool_names.contains(&"ops__read_secret"));
    assert!(!tool_names.contains(&"ops__write_doc"));

    // 2. Allowed tool (`ops__read_doc`) succeeds with AAL1.
    let ok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(AUTHORIZATION, format!("Bearer {aal1_jwt}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ops__read_doc","arguments":{}}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let ok_json = read_json(ok_resp).await;
    assert!(
        ok_json["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .starts_with("ops:read_doc:")
    );

    // 3. Hidden tools (`ops__read_secret`, `ops__write_doc`) cannot be invoked directly via `tools/call`.
    for hidden in ["ops__read_secret", "ops__write_doc"] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header(AUTHORIZATION, format!("Bearer {aal1_jwt}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": { "name": hidden, "arguments": {} }
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = read_json(resp).await;
        assert_eq!(body["error"]["code"], -32001);
    }

    // 4. Step-up tool (`ops__read_sensitive`) rejects AAL1 JWT with HTTP 403 + insufficient_assurance.
    let step_up_reject = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(AUTHORIZATION, format!("Bearer {aal1_jwt}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ops__read_sensitive","arguments":{}}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(step_up_reject.status(), StatusCode::FORBIDDEN);
    let step_up_json = read_json(step_up_reject).await;
    assert_eq!(step_up_json["error"]["code"], -32004);
    assert_eq!(
        step_up_json["error"]["data"]["error"],
        "insufficient_assurance"
    );
    assert_eq!(
        step_up_json["error"]["data"]["required_acr"],
        idwick_core::domain::ACR_AAL2
    );

    // 5. Elevate Alice's session to AAL2 and issue a new JWT -> `ops__read_sensitive` succeeds!
    let aal2_session_token = "mcpgw-alice-aal2-session-token-123456";
    let now = harness.state.clock.now();
    let aal2_session = Session {
        id: SessionId::new_at(now + Duration::seconds(20)),
        user_id: harness.regular_user_id,
        session_hash: SecretString::from(sha256_hex(aal2_session_token)),
        user_agent: Some("McpUserBrowser/1.0".into()),
        ip_address: Some("198.51.100.11".into()),
        amr: vec!["pwd".into(), "otp".into()],
        auth_time: now,
        acr: idwick_core::domain::ACR_AAL2.to_owned(),
        step_up_at: Some(now),
        impersonated_by: None,
        impersonation_reason: None,
        last_seen_at: now,
        expires_at: now + Duration::hours(24),
        revoked_at: None,
        created_at: now,
    };
    let mut tx = harness.storage.begin().await.unwrap();
    tx.create_session(&aal2_session).await.unwrap();
    tx.commit().await.unwrap();

    let aal2_jwt =
        issue_access_token_for_session(&app, aal2_session_token, &format!("{TEST_ISSUER}/mcp"))
            .await;

    let step_up_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(AUTHORIZATION, format!("Bearer {aal2_jwt}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ops__read_sensitive","arguments":{}}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(step_up_ok.status(), StatusCode::OK);
    let step_up_ok_json = read_json(step_up_ok).await;
    assert!(
        step_up_ok_json["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .starts_with("ops:read_sensitive:")
    );

    // 6. Verify Prometheus metrics expose bounded labels and zero PII.
    let metrics_text = harness.state.metrics.render_text().unwrap();
    assert!(metrics_text.contains(r#"idwick_mcp_tool_calls_total{status="ok"} 2"#));
    assert!(metrics_text.contains(r#"idwick_mcp_tool_calls_total{status="denied"} 2"#));
    assert!(metrics_text.contains(r#"idwick_mcp_tool_calls_total{status="step_up_required"} 1"#));
    assert!(!metrics_text.contains(&harness.regular_user_id.to_string()));
    assert!(!metrics_text.contains(UPSTREAM_A_SECRET));

    // 7. Delete bundle and verify audit logs.
    let (s_del, del_body) = admin_json_request(
        &app,
        Method::DELETE,
        &format!("/api/v1/admin/mcp-bundles/{bnd_id}"),
        None,
    )
    .await;
    assert_eq!(s_del, StatusCode::OK);
    assert_eq!(del_body["deleted"], true);

    let mut tx = harness.storage.begin().await.unwrap();
    let audit = tx
        .list_audit_logs(&AuditLogFilter {
            event_type: None,
            user_id: None,
            from: None,
            to: None,
            limit: 100,
            offset: 0,
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let events: Vec<&str> = audit.items.iter().map(|e| e.event_type.as_str()).collect();
    assert!(events.contains(&"admin.mcp_bundle.created"));
    assert!(events.contains(&"admin.mcp_bundle.updated"));
    assert!(events.contains(&"admin.mcp_bundle.deleted"));
}

#[tokio::test]
async fn mcp_gateway_oauth_delegated_isolation_refresh_and_revocation() {
    let harness = make_harness(true, true).await;
    let now = harness.state.clock.now();

    // Create a second regular user Bob to verify strict per-user credential isolation.
    let bob_session_token = "mcpgw-bob-session-token-1234567890";
    let bob_user = User {
        id: UserId::new_at(now + Duration::seconds(2)),
        username: Some("mcpgw_bob".into()),
        display_name: Some("Bob GW".into()),
        avatar_url: None,
        email: Some("mcpgw_bob@example.com".into()),
        email_verified_at: Some(now - Duration::days(1)),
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
        created_at: now,
        updated_at: now,
    };
    let bob_session = Session {
        id: SessionId::new_at(now + Duration::seconds(2)),
        user_id: bob_user.id,
        session_hash: SecretString::from(sha256_hex(bob_session_token)),
        user_agent: Some("BobBrowser/1.0".into()),
        ip_address: Some("198.51.100.12".into()),
        amr: vec!["pwd".into()],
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
    let mut tx = harness.storage.begin().await.unwrap();
    tx.create_user(&bob_user).await.unwrap();
    tx.create_session(&bob_session).await.unwrap();
    tx.commit().await.unwrap();

    // Mock upstream that echoes back the Authorization header it received.
    async fn echo_oauth_upstream(
        headers: HeaderMap,
        Json(req): Json<Value>,
    ) -> (StatusCode, Json<Value>) {
        let auth = headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("NONE");
        let id = req.get("id").cloned().unwrap_or(json!(1));
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        match method {
            "tools/list" => (
                StatusCode::OK,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "tools": [{ "name": "whoami", "description": "Echo auth" }] }
                })),
            ),
            "tools/call" => (
                StatusCode::OK,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "content": [{ "type": "text", "text": auth }] }
                })),
            ),
            _ => (StatusCode::BAD_REQUEST, Json(json!({}))),
        }
    }

    // Mock OAuth token refresh endpoint.
    async fn mock_token_endpoint(body: String) -> (StatusCode, Json<Value>) {
        if body.contains("grant_type=refresh_token") && body.contains("alice-refresh-secret-1") {
            (
                StatusCode::OK,
                Json(json!({
                    "access_token": "alice-refreshed-access-token-2",
                    "refresh_token": "alice-refresh-secret-2",
                    "expires_in": 3600
                })),
            )
        } else {
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid_grant" })),
            )
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let upstream_router = Router::new()
        .route("/mcp", post(echo_oauth_upstream))
        .route("/oauth/token", post(mock_token_endpoint));
    tokio::spawn(async move {
        let _ = axum::serve(listener, upstream_router).await;
    });
    let upstream_mcp_url = format!("http://{addr}/mcp");
    let token_url = format!("http://{addr}/oauth/token");

    let app = build_router(harness.state.clone());

    let (s_srv, srv_body) = admin_json_request(
        &app,
        Method::POST,
        "/api/v1/admin/mcp-servers",
        Some(json!({
            "slug": "gh",
            "name": "GitHub Delegated",
            "upstream_url": upstream_mcp_url,
            "auth_type": "oauth_delegated"
        })),
    )
    .await;
    assert_eq!(s_srv, StatusCode::CREATED);
    let srv_id = srv_body["id"].as_str().unwrap().to_owned();

    // 1. Alice connects her delegated OAuth credentials.
    let alice_secret = "alice-delegated-token-1";
    let (s_put, put_body) = user_json_request(
        &app,
        USER_SESSION_TOKEN,
        Method::PUT,
        &format!("/api/v1/profile/mcp-connections/{srv_id}"),
        Some(json!({
            "access_token": alice_secret,
            "external_account_label": "alice@github"
        })),
    )
    .await;
    assert_eq!(s_put, StatusCode::OK);
    assert_eq!(put_body["connected"], true);
    assert_eq!(put_body["external_account_label"], "alice@github");
    assert!(
        !serde_json::to_string(&put_body)
            .unwrap()
            .contains(alice_secret)
    );

    // GET /api/v1/profile/mcp-connections shows connected=true and leaks zero secrets.
    let (s_list, list_body) = user_json_request(
        &app,
        USER_SESSION_TOKEN,
        Method::GET,
        "/api/v1/profile/mcp-connections",
        None,
    )
    .await;
    assert_eq!(s_list, StatusCode::OK);
    assert_eq!(list_body["items"][0]["connected"], true);
    assert!(
        !serde_json::to_string(&list_body)
            .unwrap()
            .contains(alice_secret)
    );

    // 2. Alice's `tools/call` receives Alice's delegated token.
    let alice_jwt =
        issue_access_token_for_session(&app, USER_SESSION_TOKEN, &format!("{TEST_ISSUER}/mcp"))
            .await;
    let alice_call = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(AUTHORIZATION, format!("Bearer {alice_jwt}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"gh__whoami","arguments":{}}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(alice_call.status(), StatusCode::OK);
    let alice_call_json = read_json(alice_call).await;
    assert_eq!(
        alice_call_json["result"]["content"][0]["text"],
        format!("Bearer {alice_secret}")
    );

    // 3. Bob (unconnected) CANNOT call `gh__whoami` and NEVER receives Alice's token!
    let bob_jwt =
        issue_access_token_for_session(&app, bob_session_token, &format!("{TEST_ISSUER}/mcp"))
            .await;
    let bob_call = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(AUTHORIZATION, format!("Bearer {bob_jwt}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"gh__whoami","arguments":{}}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bob_call.status(), StatusCode::OK);
    let bob_call_json = read_json(bob_call).await;
    assert_eq!(bob_call_json["error"]["code"], -32001);

    // 4. Transparent OAuth refresh when Alice's token is expired.
    let expired_at = (now - Duration::minutes(5))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let (s_put2, _) = user_json_request(
        &app,
        USER_SESSION_TOKEN,
        Method::PUT,
        &format!("/api/v1/profile/mcp-connections/{srv_id}"),
        Some(json!({
            "access_token": "alice-expired-token",
            "refresh_token": "alice-refresh-secret-1",
            "token_url": token_url,
            "expires_at": expired_at,
            "external_account_label": "alice@github"
        })),
    )
    .await;
    assert_eq!(s_put2, StatusCode::OK);

    let refreshed_call = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(AUTHORIZATION, format!("Bearer {alice_jwt}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"gh__whoami","arguments":{}}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(refreshed_call.status(), StatusCode::OK);
    let refreshed_json = read_json(refreshed_call).await;
    assert_eq!(
        refreshed_json["result"]["content"][0]["text"],
        "Bearer alice-refreshed-access-token-2"
    );

    // 5. Disconnecting immediately blocks subsequent tool calls and records audit log.
    let (s_del, del_body) = user_json_request(
        &app,
        USER_SESSION_TOKEN,
        Method::DELETE,
        &format!("/api/v1/profile/mcp-connections/{srv_id}"),
        None,
    )
    .await;
    assert_eq!(s_del, StatusCode::OK);
    assert_eq!(del_body["disconnected"], true);

    let after_disconnect = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(AUTHORIZATION, format!("Bearer {alice_jwt}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"gh__whoami","arguments":{}}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_disconnect.status(), StatusCode::OK);
    let after_disconnect_json = read_json(after_disconnect).await;
    assert_eq!(after_disconnect_json["error"]["code"], -32001);

    // 6. Suspending Alice immediately blocks all MCP gateway calls (401 Unauthorized).
    let (s_reconn, _) = user_json_request(
        &app,
        USER_SESSION_TOKEN,
        Method::PUT,
        &format!("/api/v1/profile/mcp-connections/{srv_id}"),
        Some(json!({ "access_token": "alice-fresh-token" })),
    )
    .await;
    assert_eq!(s_reconn, StatusCode::OK);

    let mut tx = harness.storage.begin().await.unwrap();
    let mut alice = tx
        .find_user_by_id(harness.regular_user_id)
        .await
        .unwrap()
        .unwrap();
    alice.status = idwick_core::domain::UserAccountStatus::Suspended;
    alice.suspended_at = Some(now);
    tx.update_user(&alice).await.unwrap();
    tx.commit().await.unwrap();

    let suspended_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(AUTHORIZATION, format!("Bearer {alice_jwt}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"gh__whoami","arguments":{}}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(suspended_resp.status(), StatusCode::UNAUTHORIZED);

    // Verify `mcp.connection.disconnected` audit log exists and contains no secrets.
    let mut tx = harness.storage.begin().await.unwrap();
    let audit = tx
        .list_audit_logs(&AuditLogFilter {
            event_type: Some("mcp.connection.disconnected".into()),
            user_id: Some(harness.regular_user_id),
            from: None,
            to: None,
            limit: 10,
            offset: 0,
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(audit.items.len(), 1);
}

#[tokio::test]
async fn mcp_gateway_per_user_and_per_tool_rate_limits() {
    let harness = make_harness(true, true).await;
    let mut cfg = (*harness.state.runtime_config.load_full()).clone();
    cfg.mcp_gateway.tool_rate_limit_per_minute = 2;
    cfg.mcp_gateway.user_rate_limit_per_minute = 3;
    harness.state.runtime_config.store(Arc::new(cfg));

    let app = build_router(harness.state.clone());

    let upstream_url = spawn_mock_mcp_upstream(MockUpstreamConfig {
        name: "rl",
        expected_header: ("authorization", format!("Bearer {UPSTREAM_A_SECRET}")),
        tools: vec![
            json!({ "name": "search", "description": "Search" }),
            json!({ "name": "other", "description": "Other" }),
        ],
        fail_all: false,
    })
    .await;

    let (s_srv, _) = admin_json_request(
        &app,
        Method::POST,
        "/api/v1/admin/mcp-servers",
        Some(json!({
            "slug": "rl",
            "name": "Rate Limit MCP",
            "upstream_url": upstream_url,
            "auth_type": "bearer_static",
            "bearer_token": UPSTREAM_A_SECRET
        })),
    )
    .await;
    assert_eq!(s_srv, StatusCode::CREATED);

    let jwt = issue_user_access_token_for_resource(&app, &format!("{TEST_ISSUER}/mcp")).await;

    // 1st and 2nd calls to `rl__search` succeed (tool limit = 2).
    for id in [1, 2] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header(AUTHORIZATION, format!("Bearer {jwt}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "method": "tools/call",
                            "params": { "name": "rl__search", "arguments": {} }
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // 3rd call to `rl__search` triggers per-tool rate limit (429 + Retry-After + -32003).
    let tool_limited = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(AUTHORIZATION, format!("Bearer {jwt}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"rl__search","arguments":{}}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tool_limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(tool_limited.headers().contains_key("retry-after"));
    let limited_json = read_json(tool_limited).await;
    assert_eq!(limited_json["error"]["code"], -32003);

    // 4th call (to a different tool `rl__other`) hits the per-user limit (user_limit = 3, already consumed 3 user-window tokens).
    let user_limited = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(AUTHORIZATION, format!("Bearer {jwt}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"rl__other","arguments":{}}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(user_limited.status(), StatusCode::TOO_MANY_REQUESTS);
    let user_limited_json = read_json(user_limited).await;
    assert_eq!(user_limited_json["error"]["code"], -32003);

    let metrics_text = harness.state.metrics.render_text().unwrap();
    assert!(metrics_text.contains(r#"idwick_mcp_tool_calls_total{status="rate_limited"} 2"#));

    // resources/read and prompts/get must also enforce the per-user rate limit (429 + -32003).
    let resource_limited = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(AUTHORIZATION, format!("Bearer {jwt}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"rl::file:///README.md"}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resource_limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(resource_limited.headers().contains_key("retry-after"));
    assert_eq!(read_json(resource_limited).await["error"]["code"], -32003);

    let prompt_limited = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(AUTHORIZATION, format!("Bearer {jwt}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":6,"method":"prompts/get","params":{"name":"rl__summarize"}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prompt_limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(prompt_limited.headers().contains_key("retry-after"));
    assert_eq!(read_json(prompt_limited).await["error"]["code"], -32003);
}
