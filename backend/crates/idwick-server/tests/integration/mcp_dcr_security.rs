use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, LOCATION};
use axum::http::{Method, Request, StatusCode};
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{
    DEFAULT_OAUTH_GRANTS, DcrMode, GRANT_CLIENT_CREDENTIALS, OAuthClient, Session, User, UserRole,
};
use idwick_core::events::{EventBus, RecordingEventBus};
use idwick_core::ids::{ClientId, SessionId, UserId};
use idwick_core::ports::{AuditLogFilter, KeyCipher, Storage};
use idwick_core::secrets::SecretString;
use idwick_crypto::{
    AesGcmCipher, JwtValidation, KeyManager, KeyRotationPolicy, SigningAlgorithm,
    compute_pkce_s256_challenge, hash_client_secret, sha256_hex,
};
use idwick_oidc::{AccessTokenClaims, OidcService};
use idwick_providers::ProviderRegistry;
use idwick_server::build_router;
use idwick_server::config::RuntimeConfig;
use idwick_server::http::rate_limit::HybridRateLimiter;
use idwick_server::state::AppState;
use idwick_storage::{MemoryCache, MemoryStorage};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;
use url::Url;

use crate::common::{TEST_ISSUER, TEST_KEK_HEX, form_request, read_json};

const ADMIN_SESSION_TOKEN: &str = "mcp-admin-session-token-1234567890";
const USER_SESSION_TOKEN: &str = "mcp-user-session-token-1234567890";
const CSRF_TOKEN: &str = "mcp-csrf-token-1234567890";
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const MCP_RESOURCE_A: &str = "https://mcp-a.example.com";
const MCP_RESOURCE_B: &str = "https://mcp-b.example.com";

struct McpHarness {
    state: AppState,
    storage: Arc<dyn Storage>,
    key_manager: Arc<KeyManager>,
    clock: Arc<FakeClock>,
}

async fn make_harness_with_storage(
    storage: Arc<dyn Storage>,
    dcr_mode: DcrMode,
    dcr_max_active_clients: u32,
    dcr_rate_limit_per_hour: u32,
) -> McpHarness {
    let base_now = OffsetDateTime::from_unix_timestamp(1_767_225_600).unwrap();
    let clock = Arc::new(FakeClock::new(base_now));
    let clock_dyn: Arc<dyn Clock> = clock.clone();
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
        username: Some("mcp_admin".into()),
        display_name: Some("MCP Admin".into()),
        avatar_url: None,
        email: Some("mcp_admin@example.com".into()),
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
        username: Some("mcp_alice".into()),
        display_name: Some("Alice MCP".into()),
        avatar_url: None,
        email: Some("mcp_alice@example.com".into()),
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

    let restricted_client = OAuthClient {
        client_id: ClientId::new("mcp-restricted-m2m").unwrap(),
        name: "Restricted M2M".into(),
        client_secret_hash: Some(hash_client_secret(&SecretString::from(
            "m2m-secret-value-2026",
        ))),
        redirect_uris: vec!["https://app.example.com/callback".into()],
        post_logout_redirect_uris: Vec::new(),
        allowed_scopes: vec!["openid".into(), "profile".into(), "api:read".into()],
        allowed_grants: vec![
            DEFAULT_OAUTH_GRANTS[0].into(),
            DEFAULT_OAUTH_GRANTS[1].into(),
            GRANT_CLIENT_CREDENTIALS.into(),
        ],
        signing_algorithm: SigningAlgorithm::EdDsa,
        is_public: false,
        backchannel_logout_uri: None,
        backchannel_logout_session_required: false,
        custom_claims_config: None,
        default_max_age_secs: None,
        default_acr_values: Vec::new(),
        require_pushed_authorization_requests: false,
        allow_pat_introspection: false,
        allowed_resources: vec![MCP_RESOURCE_A.to_owned()],
        dynamically_registered: false,
        dcr_expires_at: None,
        created_at: base_now,
        updated_at: base_now,
    };

    let mut tx = storage.begin().await.unwrap();
    tx.create_user(&admin_user).await.unwrap();
    tx.create_user(&regular_user).await.unwrap();
    tx.create_session(&admin_session).await.unwrap();
    tx.create_session(&user_session).await.unwrap();
    tx.create_oauth_client(&restricted_client).await.unwrap();
    tx.commit().await.unwrap();

    let mut runtime = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    runtime.mcp.dcr_mode = dcr_mode;
    runtime.mcp.dcr_max_active_clients = dcr_max_active_clients;
    runtime.mcp.dcr_rate_limit_per_hour = dcr_rate_limit_per_hour;
    runtime.mcp.dcr_idle_ttl_days = 30;
    runtime.mcp.protected_resource_metadata_enabled = true;
    runtime.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];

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
        cache: cache.clone(),
        rate_limiter,
        key_manager: Arc::clone(&key_manager),
        oidc,
        clock: Arc::clone(&clock_dyn),
        events,
        providers: Arc::new(ProviderRegistry::new()),
        geoip: Arc::new(idwick_core::NoopGeoIpLookup),
        runtime_config: Arc::new(ArcSwap::from_pointee(runtime)),
        metrics: Arc::new(idwick_server::observability::Metrics::new()),
        session_events: Arc::new(idwick_server::session_events::SessionEventHub::in_memory()),
        outbox_wake: Arc::new(tokio::sync::Notify::new()),
    };

    McpHarness {
        state,
        storage,
        key_manager,
        clock,
    }
}

async fn make_harness(
    dcr_mode: DcrMode,
    dcr_max_active_clients: u32,
    dcr_rate_limit_per_hour: u32,
) -> McpHarness {
    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    make_harness_with_storage(
        storage,
        dcr_mode,
        dcr_max_active_clients,
        dcr_rate_limit_per_hour,
    )
    .await
}

fn json_req(
    method: Method,
    uri: &str,
    body: Value,
    extra_headers: &[(&str, &str)],
) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(CONTENT_TYPE, "application/json");
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    builder
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap()
}

fn admin_cookie_headers() -> Vec<(&'static str, String)> {
    vec![
        (
            "cookie",
            format!("idwick_session={ADMIN_SESSION_TOKEN}; idwick_csrf={CSRF_TOKEN}"),
        ),
        ("x-csrf-token", CSRF_TOKEN.to_owned()),
        ("origin", TEST_ISSUER.to_owned()),
    ]
}

async fn run_full_mcp_oauth21_e2e_flow(h: &McpHarness) {
    let app = build_router(h.state.clone());

    // 1. RFC 8414 Discovery advertises registration_endpoint when DCR is enabled.
    let disc_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-authorization-server")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(disc_resp.status(), StatusCode::OK);
    let disc = read_json(disc_resp).await;
    assert_eq!(
        disc["registration_endpoint"],
        format!("{TEST_ISSUER}/oauth/register")
    );

    // 2. RFC 9728 Protected Resource Metadata returns valid metadata.
    let prm_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-protected-resource")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prm_resp.status(), StatusCode::OK);
    let prm = read_json(prm_resp).await;
    assert_eq!(prm["resource"], TEST_ISSUER);
    assert_eq!(prm["authorization_servers"], json!([TEST_ISSUER]));

    // 3. Dynamic Client Registration (open mode, public PKCE client).
    let redirect_uri = "http://127.0.0.1:8765/callback";
    let reg_resp = app
        .clone()
        .oneshot(json_req(
            Method::POST,
            "/oauth/register",
            json!({
                "client_name": "Claude Desktop MCP",
                "redirect_uris": [redirect_uri],
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "scope": "openid profile offline_access",
                "software_id": "claude-desktop"
            }),
            &[],
        ))
        .await
        .unwrap();
    assert_eq!(reg_resp.status(), StatusCode::CREATED);
    let reg = read_json(reg_resp).await;
    let client_id = reg["client_id"].as_str().unwrap().to_owned();
    assert!(client_id.starts_with("dcr_"));
    assert!(reg.get("client_secret").is_none());

    // 4. Push Authorization Request (PAR) with PKCE S256 + RFC 8707 resource indicator.
    let challenge = compute_pkce_s256_challenge(PKCE_VERIFIER);
    let par_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/par",
            &[
                ("client_id", &client_id),
                ("response_type", "code"),
                ("redirect_uri", redirect_uri),
                ("scope", "openid profile offline_access"),
                ("state", "mcp-state-1"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
                ("resource", MCP_RESOURCE_A),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(par_resp.status(), StatusCode::CREATED);
    let par = read_json(par_resp).await;
    let request_uri = par["request_uri"].as_str().unwrap().to_owned();

    // 5. Authorize with PAR request_uri — DCR client MUST require explicit user consent even when serve_ui=false.
    let auth_query: String = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", &client_id)
        .append_pair("request_uri", &request_uri)
        .finish();
    let auth_url = format!("/oauth/authorize?{auth_query}");
    let auth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&auth_url)
                .header(COOKIE, format!("idwick_session={USER_SESSION_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), StatusCode::FOUND);
    let consent_loc = auth_resp
        .headers()
        .get(LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        consent_loc.starts_with("/consent?challenge="),
        "DCR client must enforce consent; got location={consent_loc}"
    );
    let challenge_token = consent_loc.strip_prefix("/consent?challenge=").unwrap();

    // 6. Approve consent via headless /api/v1/oidc/consent/{challenge}.
    let consent_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/oidc/consent/{challenge_token}"))
                .header(CONTENT_TYPE, "application/json")
                .header(
                    COOKIE,
                    format!("idwick_session={USER_SESSION_TOKEN}; idwick_csrf={CSRF_TOKEN}"),
                )
                .header("x-csrf-token", CSRF_TOKEN)
                .header("origin", TEST_ISSUER)
                .body(Body::from(r#"{"decision":"approve"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(consent_resp.status(), StatusCode::OK);
    let consent_json = read_json(consent_resp).await;
    let redirect_back = consent_json["redirect_to"].as_str().unwrap();
    let parsed_cb = Url::parse(redirect_back).unwrap();
    let code = parsed_cb
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .unwrap();

    // 7. Exchange code with matching resource -> audience-bound JWT (aud == MCP_RESOURCE_A).
    let tok_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("client_id", &client_id),
                ("code", &code),
                ("redirect_uri", redirect_uri),
                ("code_verifier", PKCE_VERIFIER),
                ("resource", MCP_RESOURCE_A),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(tok_resp.status(), StatusCode::OK);
    let tok = read_json(tok_resp).await;
    let access_token = tok["access_token"].as_str().unwrap();
    let refresh_token = tok["refresh_token"].as_str().unwrap();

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
    assert_eq!(decoded.claims.aud, MCP_RESOURCE_A);
    assert_eq!(
        decoded.claims.client_id.as_deref(),
        Some(client_id.as_str())
    );

    // 8. Refresh token with mismatched resource MUST be rejected with invalid_target.
    let bad_refresh = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("client_id", &client_id),
                ("refresh_token", refresh_token),
                ("resource", MCP_RESOURCE_B),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(bad_refresh.status(), StatusCode::BAD_REQUEST);
    let bad_refresh_json = read_json(bad_refresh).await;
    assert_eq!(bad_refresh_json["error"], "invalid_target");

    // 9. Refresh token with matching resource succeeds and preserves aud == MCP_RESOURCE_A.
    let good_refresh = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("client_id", &client_id),
                ("refresh_token", refresh_token),
                ("resource", MCP_RESOURCE_A),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(good_refresh.status(), StatusCode::OK);
    let good_refresh_json = read_json(good_refresh).await;
    let refreshed_at = good_refresh_json["access_token"].as_str().unwrap();
    let decoded2 = h
        .key_manager
        .verify_jwt::<AccessTokenClaims>(refreshed_at, &validation)
        .await
        .unwrap();
    assert_eq!(decoded2.claims.aud, MCP_RESOURCE_A);
}

#[tokio::test]
async fn mcp_oauth21_full_e2e_flow_memory() {
    let h = make_harness(DcrMode::Open, 100, 10).await;
    run_full_mcp_oauth21_e2e_flow(&h).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn mcp_oauth21_full_e2e_flow_sqlite() {
    let tmp = std::env::temp_dir().join(format!("idwick-mcp-sqlite-e2e-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&tmp).unwrap();
    let db_url = format!("sqlite://{}", tmp.join("idwick.db").display());
    let sqlite = Arc::new(
        idwick_storage::SqliteStorage::connect(&db_url, 4, std::time::Duration::from_secs(5))
            .await
            .unwrap(),
    );
    sqlite.migrate().await.unwrap();

    let h = make_harness_with_storage(sqlite.clone(), DcrMode::Open, 100, 10).await;
    run_full_mcp_oauth21_e2e_flow(&h).await;

    sqlite.close().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn dcr_disabled_mode_hides_endpoint_and_rejects_registration() {
    let h = make_harness(DcrMode::Disabled, 100, 10).await;
    let app = build_router(h.state.clone());

    let disc_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-authorization-server")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(disc_resp.status(), StatusCode::OK);
    let disc = read_json(disc_resp).await;
    assert!(disc.get("registration_endpoint").is_none());

    let reg_resp = app
        .oneshot(json_req(
            Method::POST,
            "/oauth/register",
            json!({
                "client_name": "Blocked Client",
                "redirect_uris": ["http://127.0.0.1:9000/cb"]
            }),
            &[],
        ))
        .await
        .unwrap();
    assert_eq!(reg_resp.status(), StatusCode::NOT_FOUND);
    let body = read_json(reg_resp).await;
    assert_eq!(body["error"], "registration_disabled");
}

#[tokio::test]
async fn dcr_initial_access_token_mode_enforces_token_lifecycle_and_audit_logs() {
    let h = make_harness(DcrMode::InitialAccessToken, 100, 50).await;
    let app = build_router(h.state.clone());

    // Missing Bearer token -> 401
    let no_tok = app
        .clone()
        .oneshot(json_req(
            Method::POST,
            "/oauth/register",
            json!({"redirect_uris": ["http://127.0.0.1:9000/cb"]}),
            &[],
        ))
        .await
        .unwrap();
    assert_eq!(no_tok.status(), StatusCode::UNAUTHORIZED);

    // Admin creates a single-use Initial Access Token.
    let headers = admin_cookie_headers();
    let mut req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/admin/dcr/tokens")
        .header(CONTENT_TYPE, "application/json");
    for (k, v) in &headers {
        req = req.header(*k, v.as_str());
    }
    let create_resp = app
        .clone()
        .oneshot(
            req.body(Body::from(
                serde_json::to_vec(&json!({
                    "name": "MCP Provisioning Token",
                    "max_uses": 1,
                    "ttl_seconds": 3600
                }))
                .unwrap(),
            ))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created = read_json(create_resp).await;
    let raw_iat = created["token"].as_str().unwrap().to_owned();
    let token_id = created["id"].as_str().unwrap().to_owned();
    assert!(raw_iat.starts_with("idw_dcr_"));

    // First registration with IAT succeeds (201).
    let bearer = format!("Bearer {raw_iat}");
    let ok_reg = app
        .clone()
        .oneshot(json_req(
            Method::POST,
            "/oauth/register",
            json!({
                "client_name": "IAT Confidential MCP",
                "redirect_uris": ["https://mcp-client.example.com/cb"],
                "token_endpoint_auth_method": "client_secret_basic"
            }),
            &[(AUTHORIZATION.as_str(), bearer.as_str())],
        ))
        .await
        .unwrap();
    assert_eq!(ok_reg.status(), StatusCode::CREATED);
    let ok_body = read_json(ok_reg).await;
    assert!(ok_body["client_secret"].as_str().is_some());

    // Second registration with same max_uses=1 IAT fails (401 exhausted).
    let exhausted = app
        .clone()
        .oneshot(json_req(
            Method::POST,
            "/oauth/register",
            json!({"redirect_uris": ["https://mcp-client.example.com/cb"]}),
            &[(AUTHORIZATION.as_str(), bearer.as_str())],
        ))
        .await
        .unwrap();
    assert_eq!(exhausted.status(), StatusCode::UNAUTHORIZED);

    // Admin revokes token -> 200 & audit log recorded.
    let mut del_req = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/api/v1/admin/dcr/tokens/{token_id}"));
    for (k, v) in &headers {
        del_req = del_req.header(*k, v.as_str());
    }
    let del_resp = app
        .clone()
        .oneshot(del_req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::OK);

    // Verify all 3 audit events exist.
    let mut tx = h.storage.begin().await.unwrap();
    let logs = tx
        .list_audit_logs(&AuditLogFilter {
            user_id: None,
            event_type: None,
            from: None,
            to: None,
            limit: 50,
            offset: 0,
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let event_types: Vec<&str> = logs.items.iter().map(|e| e.event_type.as_str()).collect();
    assert!(event_types.contains(&"admin.dcr_token.created"));
    assert!(event_types.contains(&"oauth.dcr.registered"));
    assert!(event_types.contains(&"admin.dcr_token.revoked"));
}

#[tokio::test]
async fn dcr_blocks_privilege_escalation_ssrf_wildcards_rate_limit_and_global_cap() {
    let h = make_harness(DcrMode::Open, 2, 100).await;
    let app = build_router(h.state.clone());

    // 1. Privilege self-escalation attempts MUST be blocked.
    for payload in [
        json!({
            "redirect_uris": ["http://127.0.0.1:9000/cb"],
            "grant_types": ["client_credentials"]
        }),
        json!({
            "redirect_uris": ["http://127.0.0.1:9000/cb"],
            "token_endpoint_auth_method": "client_secret_basic"
        }),
        json!({
            "redirect_uris": ["http://127.0.0.1:9000/cb"],
            "skip_consent": true
        }),
        json!({
            "redirect_uris": ["http://127.0.0.1:9000/cb"],
            "allow_pat_introspection": true
        }),
        json!({
            "redirect_uris": ["http://127.0.0.1:9000/cb"],
            "custom_claims": {"role": "admin"}
        }),
        json!({
            "redirect_uris": ["http://127.0.0.1:9000/cb"],
            "backchannel_logout_uri": "https://evil.example.com/logout"
        }),
        json!({
            "redirect_uris": ["http://127.0.0.1:9000/cb"],
            "scope": "openid roles"
        }),
    ] {
        let resp = app
            .clone()
            .oneshot(json_req(Method::POST, "/oauth/register", payload, &[]))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // 2. SSRF, wildcard, and dangerous redirect URIs MUST be blocked.
    for bad_uri in [
        "https://*.example.com/cb",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/cb",
        "http://evil.example.com/cb",
        "javascript:alert(1)",
    ] {
        let resp = app
            .clone()
            .oneshot(json_req(
                Method::POST,
                "/oauth/register",
                json!({"redirect_uris": [bad_uri]}),
                &[],
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected {bad_uri} to be rejected"
        );
    }

    // 3. Global active DCR client cap (max = 2) enforced.
    let h_cap = make_harness(DcrMode::Open, 2, 100).await;
    let app_cap = build_router(h_cap.state.clone());
    for i in 0..2 {
        let resp = app_cap
            .clone()
            .oneshot(json_req(
                Method::POST,
                "/oauth/register",
                json!({
                    "client_name": format!("Cap Client {i}"),
                    "redirect_uris": ["http://127.0.0.1:9000/cb"]
                }),
                &[],
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }
    let over_cap = app_cap
        .clone()
        .oneshot(json_req(
            Method::POST,
            "/oauth/register",
            json!({"redirect_uris": ["http://127.0.0.1:9000/cb"]}),
            &[],
        ))
        .await
        .unwrap();
    assert_eq!(over_cap.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        read_json(over_cap).await["error"],
        "registration_limit_reached"
    );

    // 4. Advance clock past 30-day idle TTL -> retention cleanup prunes both expired DCR clients.
    h_cap.clock.advance(Duration::days(31));
    let report = h_cap
        .storage
        .cleanup_expired(h_cap.clock.now(), Duration::days(90))
        .await
        .unwrap();
    assert_eq!(report.expired_dcr_clients, 2);

    // 5. Strict per-IP rate limit (limit = 2/hour) enforced.
    let h_rl = make_harness(DcrMode::Open, 100, 2).await;
    let app_rl = build_router(h_rl.state.clone());
    for _ in 0..2 {
        let resp = app_rl
            .clone()
            .oneshot(json_req(
                Method::POST,
                "/oauth/register",
                json!({"redirect_uris": ["http://127.0.0.1:9000/cb"]}),
                &[],
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }
    let rate_limited = app_rl
        .oneshot(json_req(
            Method::POST,
            "/oauth/register",
            json!({"redirect_uris": ["http://127.0.0.1:9000/cb"]}),
            &[],
        ))
        .await
        .unwrap();
    assert_eq!(rate_limited.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn resource_mismatch_and_allowed_resources_are_enforced() {
    let h = make_harness(DcrMode::Disabled, 100, 10).await;
    let app = build_router(h.state.clone());

    // 1. client_credentials with allowed resource succeeds and binds aud == MCP_RESOURCE_A.
    let ok_m2m = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "client_credentials"),
                ("client_id", "mcp-restricted-m2m"),
                ("client_secret", "m2m-secret-value-2026"),
                ("scope", "api:read"),
                ("resource", MCP_RESOURCE_A),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(ok_m2m.status(), StatusCode::OK);
    let ok_json = read_json(ok_m2m).await;
    let mut val = JwtValidation {
        validate_exp: false,
        validate_nbf: false,
        validate_aud: false,
        ..Default::default()
    };
    val.set_issuer(&[TEST_ISSUER]);
    let decoded = h
        .key_manager
        .verify_jwt::<AccessTokenClaims>(ok_json["access_token"].as_str().unwrap(), &val)
        .await
        .unwrap();
    assert_eq!(decoded.claims.aud, MCP_RESOURCE_A);

    // 2. client_credentials with disallowed resource -> 400 invalid_target.
    let bad_m2m = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "client_credentials"),
                ("client_id", "mcp-restricted-m2m"),
                ("client_secret", "m2m-secret-value-2026"),
                ("scope", "api:read"),
                ("resource", MCP_RESOURCE_B),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(bad_m2m.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(bad_m2m).await["error"], "invalid_target");

    // 3. authorization_code exchange with mismatched resource -> 400 invalid_target.
    let challenge = compute_pkce_s256_challenge(PKCE_VERIFIER);
    let auth_query: String = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", "mcp-restricted-m2m")
        .append_pair("response_type", "code")
        .append_pair("redirect_uri", "https://app.example.com/callback")
        .append_pair("scope", "openid profile")
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("resource", MCP_RESOURCE_A)
        .finish();
    let auth_url = format!("/oauth/authorize?{auth_query}");
    let auth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&auth_url)
                .header(COOKIE, format!("idwick_session={USER_SESSION_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), StatusCode::FOUND);
    let cb = Url::parse(auth_resp.headers().get(LOCATION).unwrap().to_str().unwrap()).unwrap();
    let code = cb
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .unwrap();

    let mismatch = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("client_id", "mcp-restricted-m2m"),
                ("client_secret", "m2m-secret-value-2026"),
                ("code", &code),
                ("redirect_uri", "https://app.example.com/callback"),
                ("code_verifier", PKCE_VERIFIER),
                ("resource", MCP_RESOURCE_B),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(mismatch.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(mismatch).await["error"], "invalid_target");
}

#[tokio::test]
async fn mcp_server_preset_renders_all_five_snippets() {
    let h = make_harness(DcrMode::Disabled, 100, 10).await;
    let app = build_router(h.state.clone());

    let headers = admin_cookie_headers();
    let mut req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/admin/clients/presets/mcp-server/render")
        .header(CONTENT_TYPE, "application/json");
    for (k, v) in &headers {
        req = req.header(*k, v.as_str());
    }
    let resp = app
        .oneshot(
            req.body(Body::from(
                serde_json::to_vec(&json!({
                    "app_url": "https://mcp.example.com"
                }))
                .unwrap(),
            ))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    let snippet_ids: Vec<&str> = body["snippets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        snippet_ids,
        vec!["caddy", "nginx", "fastapi", "express", "axum"]
    );
}

#[tokio::test]
async fn dcr_rejects_oversized_scope_and_sets_no_store_on_iat_creation() {
    let h = make_harness(DcrMode::Open, 100, 10).await;
    let app = build_router(h.state.clone());

    // 1. Oversized scope must be rejected without echoing the attacker payload.
    let huge_scope = format!("openid {}", "x".repeat(600));
    let resp = app
        .clone()
        .oneshot(json_req(
            Method::POST,
            "/oauth/register",
            json!({
                "client_name": "Oversized Scope Client",
                "redirect_uris": ["http://127.0.0.1:8765/callback"],
                "scope": huge_scope,
            }),
            &[],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let err_body = read_json(resp).await;
    assert_eq!(err_body["error"], "invalid_client_metadata");
    assert!(
        !err_body["error_description"]
            .as_str()
            .unwrap_or("")
            .contains("xxxx"),
        "error_description must not reflect huge scope tokens"
    );

    // 2. Creating a DCR Initial Access Token must return Cache-Control: no-store and Pragma: no-cache.
    let headers = admin_cookie_headers();
    let header_refs: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let iat_resp = app
        .oneshot(json_req(
            Method::POST,
            "/api/v1/admin/dcr/tokens",
            json!({
                "name": "No-Store IAT",
                "max_uses": 1,
                "ttl_seconds": 3600
            }),
            &header_refs,
        ))
        .await
        .unwrap();
    assert_eq!(iat_resp.status(), StatusCode::CREATED);
    assert_eq!(
        iat_resp
            .headers()
            .get(axum::http::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        iat_resp
            .headers()
            .get(axum::http::header::PRAGMA)
            .and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    let iat_body = read_json(iat_resp).await;
    let raw_token = iat_body["token"].as_str().unwrap().to_owned();
    let sample_resp = idwick_server::routes::v1::admin_dcr::CreateAdminDcrTokenResponse {
        id: uuid::Uuid::nil(),
        token: raw_token.clone(),
        metadata: idwick_server::routes::v1::admin_dcr::AdminDcrTokenDto {
            id: uuid::Uuid::nil(),
            name: "No-Store IAT".to_owned(),
            token_prefix: "idw_dcr_test".to_owned(),
            created_by: None,
            max_uses: Some(1),
            uses_count: 0,
            status: "active".to_owned(),
            expires_at: None,
            revoked_at: None,
            created_at: h.clock.now(),
            last_used_at: None,
        },
    };
    let debug_out = format!("{sample_resp:?}");
    assert!(
        !debug_out.contains(&raw_token),
        "CreateAdminDcrTokenResponse Debug must redact plaintext token"
    );
    assert!(debug_out.contains("[REDACTED]"));
}
