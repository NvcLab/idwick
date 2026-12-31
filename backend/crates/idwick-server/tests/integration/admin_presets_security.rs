use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::Router;
use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, COOKIE, LOCATION, ORIGIN};
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{Session, User, UserIdentity, UserRole};
use idwick_core::events::RecordingEventBus;
use idwick_core::ids::{IdentityId, SessionId, UserId};
use idwick_core::ports::Storage;
use idwick_core::secrets::SecretString;
use idwick_crypto::{
    AesGcmCipher, KeyManager, KeyRotationPolicy, SigningAlgorithm, compute_pkce_s256_challenge,
    generate_master_key, sha256_hex,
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
use tower::ServiceExt;
use url::Url;

use crate::common::{TEST_ISSUER, form_request};

const CSRF_TOKEN: &str = "test-csrf-token-presets-1234567890";
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

struct TestHarness {
    app: Router,
    storage: Arc<MemoryStorage>,
    clock: Arc<FakeClock>,
}

async fn setup_harness() -> TestHarness {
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

    let runtime_cfg = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    let rate_limiter = Arc::new(HybridRateLimiter::new(&runtime_cfg.rate_limit));
    let oidc = Arc::new(OidcService::new(
        storage.clone(),
        cache.clone(),
        key_manager.clone(),
        clock.clone(),
        events.clone(),
    ));
    let state = AppState {
        storage: storage.clone(),
        cache,
        clock: clock.clone(),
        events,
        key_manager,
        oidc,
        providers: Arc::new(ProviderRegistry::new()),
        geoip: std::sync::Arc::new(idwick_core::NoopGeoIpLookup),
        runtime_config: Arc::new(ArcSwap::from_pointee(runtime_cfg)),
        rate_limiter,
        metrics: Arc::new(idwick_server::observability::Metrics::new()),
        session_events: Arc::new(idwick_server::session_events::SessionEventHub::in_memory()),
        outbox_wake: Arc::new(tokio::sync::Notify::new()),
    };

    TestHarness {
        app: build_router(state),
        storage,
        clock,
    }
}

async fn seed_user_with_session(
    harness: &TestHarness,
    username: &str,
    email: &str,
    role: UserRole,
    raw_session_token: &str,
) -> User {
    let now = harness.clock.now();
    let user = User {
        id: UserId::new_at(now),
        username: Some(username.to_owned()),
        display_name: Some(format!("User {username}")),
        avatar_url: None,
        email: Some(email.to_owned()),
        email_verified_at: Some(now),
        role,
        status: idwick_core::domain::UserAccountStatus::Active,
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
    };
    let mut tx = harness.storage.begin().await.unwrap();
    tx.create_user(&user).await.unwrap();
    tx.create_identity(&UserIdentity {
        id: IdentityId::new_at(now),
        user_id: user.id,
        provider: "google".to_owned(),
        provider_user_id: format!("sub-{username}"),
        metadata: json!({}),
        linked_at: now,
    })
    .await
    .unwrap();
    tx.create_session(&Session {
        id: SessionId::new_at(now),
        user_id: user.id,
        session_hash: SecretString::from(sha256_hex(raw_session_token)),
        user_agent: Some("test-browser".to_owned()),
        ip_address: Some("127.0.0.1".to_owned()),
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
    })
    .await
    .unwrap();
    tx.commit().await.unwrap();
    user
}

async fn send_json(
    app: &Router,
    method: Method,
    uri: &str,
    session_token: Option<&str>,
    with_csrf: bool,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = session_token {
        let cookie = if with_csrf {
            format!("idwick_session={tok}; idwick_csrf={CSRF_TOKEN}")
        } else {
            format!("idwick_session={tok}")
        };
        builder = builder.header(COOKIE, cookie);
    }
    if with_csrf {
        builder = builder
            .header(ORIGIN, TEST_ISSUER)
            .header("x-csrf-token", CSRF_TOKEN);
    }
    let req = if let Some(json_body) = body {
        builder
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(json_body.to_string()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };

    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

#[tokio::test]
async fn list_presets_enforces_admin_rbac_and_returns_all_eight_presets() {
    let harness = setup_harness().await;
    seed_user_with_session(
        &harness,
        "alice",
        "alice@example.com",
        UserRole::Admin,
        "admin-tok",
    )
    .await;
    seed_user_with_session(
        &harness,
        "bob",
        "bob@example.com",
        UserRole::User,
        "user-tok",
    )
    .await;

    let (unauth_status, _) = send_json(
        &harness.app,
        Method::GET,
        "/api/v1/admin/clients/presets",
        None,
        false,
        None,
    )
    .await;
    assert_eq!(unauth_status, StatusCode::UNAUTHORIZED);

    let (non_admin_status, _) = send_json(
        &harness.app,
        Method::GET,
        "/api/v1/admin/clients/presets",
        Some("user-tok"),
        false,
        None,
    )
    .await;
    assert_eq!(non_admin_status, StatusCode::FORBIDDEN);

    let (status, body) = send_json(
        &harness.app,
        Method::GET,
        "/api/v1/admin/clients/presets",
        Some("admin-tok"),
        false,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["issuer"], TEST_ISSUER);

    let presets = body["presets"].as_array().unwrap();
    assert_eq!(presets.len(), 9);
    let ids: Vec<&str> = presets.iter().map(|p| p["id"].as_str().unwrap()).collect();
    assert_eq!(
        ids,
        vec![
            "grafana",
            "forgejo",
            "nextcloud",
            "opencloud",
            "immich",
            "outline",
            "portainer",
            "forward-auth",
            "mcp-server",
        ]
    );
}

#[tokio::test]
async fn render_presets_validates_csrf_urls_escaping_and_forward_auth_header_stripping() {
    let harness = setup_harness().await;
    seed_user_with_session(
        &harness,
        "alice",
        "alice@example.com",
        UserRole::Admin,
        "admin-tok",
    )
    .await;

    // Missing CSRF must be rejected.
    let (no_csrf_status, _) = send_json(
        &harness.app,
        Method::POST,
        "/api/v1/admin/clients/presets/grafana/render",
        Some("admin-tok"),
        false,
        Some(json!({ "app_url": "https://grafana.example.com" })),
    )
    .await;
    assert_eq!(no_csrf_status, StatusCode::FORBIDDEN);

    // Unknown preset returns 404.
    let (missing_status, _) = send_json(
        &harness.app,
        Method::POST,
        "/api/v1/admin/clients/presets/unknown-app/render",
        Some("admin-tok"),
        true,
        Some(json!({ "app_url": "https://app.example.com" })),
    )
    .await;
    assert_eq!(missing_status, StatusCode::NOT_FOUND);

    // Injection & invalid app_url attempts must fail with 400.
    for bad_url in [
        "javascript:alert(1)",
        "http://grafana.example.com",
        "https://grafana.example.com\nGF_AUTH_ANONYMOUS_ENABLED=true",
        "https://grafana.example.com';rm -rf /",
        "https://grafana.example.com\"`id`",
        "https://grafana.example.com?foo=bar",
        "app.immich:///oauth-callback",
    ] {
        let (bad_status, _) = send_json(
            &harness.app,
            Method::POST,
            "/api/v1/admin/clients/presets/grafana/render",
            Some("admin-tok"),
            true,
            Some(json!({ "app_url": bad_url })),
        )
        .await;
        assert_eq!(
            bad_status,
            StatusCode::BAD_REQUEST,
            "malicious app_url must be rejected: {bad_url}"
        );
    }

    // All 8 presets render cleanly with valid URLs.
    for preset_id in [
        "grafana",
        "forgejo",
        "nextcloud",
        "opencloud",
        "immich",
        "outline",
        "portainer",
        "forward-auth",
    ] {
        let (status, rendered) = send_json(
            &harness.app,
            Method::POST,
            &format!("/api/v1/admin/clients/presets/{preset_id}/render"),
            Some("admin-tok"),
            true,
            Some(json!({
                "app_url": format!("https://{preset_id}.example.com/"),
                "client_secret": "s3cr3t'with$chars"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "preset {preset_id} failed");
        assert_eq!(rendered["preset_id"], preset_id);
        assert!(!rendered["snippets"].as_array().unwrap().is_empty());
    }

    // Verify shell single-quoting on Forgejo CLI with special chars in secret.
    let (forgejo_status, forgejo) = send_json(
        &harness.app,
        Method::POST,
        "/api/v1/admin/clients/presets/forgejo/render",
        Some("admin-tok"),
        true,
        Some(json!({
            "app_url": "https://git.example.com",
            "client_secret": "sec'$(id)"
        })),
    )
    .await;
    assert_eq!(forgejo_status, StatusCode::OK);
    let forgejo_cli = forgejo["snippets"][0]["content"].as_str().unwrap();
    assert!(forgejo_cli.contains("--secret 'sec'\\''$(id)'"));

    // Verify Immich mobile deep-link toggle (enabled by default, removable when empty array passed).
    let (_, immich_default) = send_json(
        &harness.app,
        Method::POST,
        "/api/v1/admin/clients/presets/immich/render",
        Some("admin-tok"),
        true,
        Some(json!({ "app_url": "https://photos.example.com" })),
    )
    .await;
    let default_redirects: Vec<&str> = immich_default["redirect_uris"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(default_redirects.contains(&"app.immich:///oauth-callback"));
    assert!(default_redirects.contains(&"https://photos.example.com/auth/login"));

    let (_, immich_no_mobile) = send_json(
        &harness.app,
        Method::POST,
        "/api/v1/admin/clients/presets/immich/render",
        Some("admin-tok"),
        true,
        Some(json!({
            "app_url": "https://photos.example.com",
            "enabled_optional_redirects": []
        })),
    )
    .await;
    let no_mobile_redirects: Vec<&str> = immich_no_mobile["redirect_uris"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(!no_mobile_redirects.contains(&"app.immich:///oauth-callback"));

    // Verify ForwardAuth strips ALL 4 X-Idwick-* headers in Caddy, Nginx, and Traefik!
    let (fa_status, fa) = send_json(
        &harness.app,
        Method::POST,
        "/api/v1/admin/clients/presets/forward-auth/render",
        Some("admin-tok"),
        true,
        Some(json!({ "app_url": "https://protected.example.com" })),
    )
    .await;
    assert_eq!(fa_status, StatusCode::OK);
    assert_eq!(fa["kind"], "forward_auth");
    let snippets = fa["snippets"].as_array().unwrap();
    for proxy_id in ["caddy", "nginx", "traefik"] {
        let content = snippets.iter().find(|s| s["id"] == proxy_id).unwrap()["content"]
            .as_str()
            .unwrap();
        for header in [
            "X-Idwick-User-Id",
            "X-Idwick-Username",
            "X-Idwick-Email",
            "X-Idwick-Role",
        ] {
            assert!(
                content.contains(header),
                "ForwardAuth {proxy_id} snippet must strip/manage {header}"
            );
        }
    }
    let caddy = snippets.iter().find(|s| s["id"] == "caddy").unwrap()["content"]
        .as_str()
        .unwrap();
    assert!(caddy.contains("request_header -X-Idwick-User-Id"));
    assert!(caddy.contains("request_header -X-Idwick-Role"));

    let idwick_env = snippets.iter().find(|s| s["id"] == "idwick-env").unwrap()["content"]
        .as_str()
        .unwrap();
    assert!(idwick_env.contains("FORWARD_AUTH_ALLOWED_ORIGINS=https://protected.example.com"));
}

#[tokio::test]
async fn rfc8252_reverse_dns_redirect_uri_completes_oauth_pkce_flow_while_logout_and_forward_auth_stay_http_only()
 {
    let harness = setup_harness().await;
    seed_user_with_session(
        &harness,
        "alice",
        "alice@example.com",
        UserRole::Admin,
        "admin-tok",
    )
    .await;

    // 1. Creating an OAuth client with RFC 8252 reverse-DNS redirect_uri succeeds.
    let (create_status, created) = send_json(
        &harness.app,
        Method::POST,
        "/api/v1/admin/clients",
        Some("admin-tok"),
        true,
        Some(json!({
            "client_id": "immich-mobile",
            "name": "Immich",
            "is_public": false,
            "signing_algorithm": "RS256",
            "redirect_uris": [
                "https://photos.example.com/auth/login",
                "app.immich:///oauth-callback"
            ],
            "post_logout_redirect_uris": ["https://photos.example.com"],
            "allowed_scopes": ["openid", "profile", "email"]
        })),
    )
    .await;
    assert_eq!(create_status, StatusCode::CREATED);
    let client_secret = created["client_secret"].as_str().unwrap().to_owned();

    // 2. Dangerous or single-word schemes are rejected for redirect_uris.
    for bad_redirect in [
        "javascript:alert(1)",
        "data:text/html,hi",
        "file:///etc/passwd",
        "immich://callback",
        "app.immich:///cb#frag",
        "app.immich:///../etc",
        "app.immich://user:pass@host/cb",
    ] {
        let (bad_status, _) = send_json(
            &harness.app,
            Method::POST,
            "/api/v1/admin/clients",
            Some("admin-tok"),
            true,
            Some(json!({
                "client_id": "bad-client",
                "name": "Bad",
                "is_public": true,
                "redirect_uris": [bad_redirect],
                "allowed_scopes": ["openid"]
            })),
        )
        .await;
        assert_eq!(
            bad_status,
            StatusCode::BAD_REQUEST,
            "redirect_uri must be rejected: {bad_redirect}"
        );
    }

    // 3. post_logout_redirect_uris and backchannel_logout_uri MUST still reject reverse-DNS schemes.
    let (bad_logout_status, _) = send_json(
        &harness.app,
        Method::POST,
        "/api/v1/admin/clients",
        Some("admin-tok"),
        true,
        Some(json!({
            "client_id": "bad-logout-client",
            "name": "Bad Logout",
            "is_public": true,
            "redirect_uris": ["https://photos.example.com/auth/login"],
            "post_logout_redirect_uris": ["app.immich:///oauth-callback"],
            "allowed_scopes": ["openid"]
        })),
    )
    .await;
    assert_eq!(bad_logout_status, StatusCode::BAD_REQUEST);

    let (bad_bcl_status, _) = send_json(
        &harness.app,
        Method::POST,
        "/api/v1/admin/clients",
        Some("admin-tok"),
        true,
        Some(json!({
            "client_id": "bad-bcl-client",
            "name": "Bad BCL",
            "is_public": true,
            "redirect_uris": ["https://photos.example.com/auth/login"],
            "backchannel_logout_uri": "app.immich:///backchannel",
            "allowed_scopes": ["openid"]
        })),
    )
    .await;
    assert_eq!(bad_bcl_status, StatusCode::BAD_REQUEST);

    // 4. ForwardAuth MUST still reject reverse-DNS schemes in `rd`.
    let forward_req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/auth/forward?mode=redirect&rd=app.immich%3A%2F%2F%2Foauth-callback")
        .body(Body::empty())
        .unwrap();
    let forward_resp = harness.app.clone().oneshot(forward_req).await.unwrap();
    assert_eq!(forward_resp.status(), StatusCode::BAD_REQUEST);

    // 5. Full /oauth/authorize -> /oauth/token PKCE flow succeeds with app.immich:///oauth-callback.
    let challenge = compute_pkce_s256_challenge(PKCE_VERIFIER);
    let auth_url = format!(
        "/oauth/authorize?response_type=code&client_id=immich-mobile&redirect_uri=app.immich%3A%2F%2F%2Foauth-callback&scope=openid%20profile%20email&state=st-immich-1&code_challenge={challenge}&code_challenge_method=S256"
    );
    let auth_req = Request::builder()
        .method(Method::GET)
        .uri(auth_url)
        .header(COOKIE, "idwick_session=admin-tok")
        .body(Body::empty())
        .unwrap();
    let auth_resp = harness.app.clone().oneshot(auth_req).await.unwrap();
    assert_eq!(auth_resp.status(), StatusCode::FOUND);
    let location = auth_resp
        .headers()
        .get(LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    // If consent is required, approve consent; otherwise code is directly on app.immich:///oauth-callback.
    let final_redirect = if location.starts_with("app.immich:///oauth-callback?") {
        location
    } else {
        let consent_url = Url::parse(&format!("{TEST_ISSUER}{location}")).unwrap();
        let challenge_id = consent_url
            .query_pairs()
            .find(|(k, _)| k == "challenge")
            .map(|(_, v)| v.into_owned())
            .expect("expected consent challenge");
        let (consent_status, consent_body) = send_json(
            &harness.app,
            Method::POST,
            &format!("/api/v1/oidc/consent/{challenge_id}"),
            Some("admin-tok"),
            true,
            Some(json!({ "decision": "approve" })),
        )
        .await;
        assert_eq!(consent_status, StatusCode::OK);
        consent_body["redirect_to"].as_str().unwrap().to_owned()
    };

    assert!(
        final_redirect.starts_with("app.immich:///oauth-callback?"),
        "expected redirect to native scheme, got: {final_redirect}"
    );
    let parsed_redirect = Url::parse(&final_redirect).unwrap();
    let code = parsed_redirect
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("missing code param");
    let state = parsed_redirect
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .expect("missing state param");
    assert_eq!(state, "st-immich-1");

    // Exchange authorization code at /oauth/token with PKCE verifier & client secret.
    let token_req = form_request(
        "/oauth/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", "app.immich:///oauth-callback"),
            ("client_id", "immich-mobile"),
            ("client_secret", &client_secret),
            ("code_verifier", PKCE_VERIFIER),
        ],
    );
    let token_resp = harness.app.clone().oneshot(token_req).await.unwrap();
    assert_eq!(token_resp.status(), StatusCode::OK);
    let token_bytes = token_resp.into_body().collect().await.unwrap().to_bytes();
    let token_json: Value = serde_json::from_slice(&token_bytes).unwrap();
    assert!(token_json["access_token"].as_str().is_some());
    assert!(token_json["id_token"].as_str().is_some());
}
