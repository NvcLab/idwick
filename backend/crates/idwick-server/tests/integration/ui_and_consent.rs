use std::path::PathBuf;
use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::Router;
use axum::body::Body;
#[cfg(feature = "bundled-ui")]
use axum::http::header::{
    ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_SECURITY_POLICY, VARY, X_CONTENT_TYPE_OPTIONS,
    X_FRAME_OPTIONS,
};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_TYPE, COOKIE, ETAG, IF_NONE_MATCH, LOCATION, ORIGIN, PRAGMA,
};
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{OAuthClient, Session, User, UserRole};
use idwick_core::events::RecordingEventBus;
use idwick_core::ids::{ClientId, SessionId, UserId};
use idwick_core::ports::Storage;
use idwick_core::secrets::SecretString;
use idwick_crypto::{
    AesGcmCipher, KeyManager, KeyRotationPolicy, SigningAlgorithm, compute_pkce_s256_challenge,
    generate_master_key, sha256_hex,
};
use idwick_oidc::OidcService;
use idwick_providers::ProviderRegistry;
use idwick_server::build_router;
use idwick_server::config::{BrandingConfig, LanguageOption, RuntimeConfig, validate_branding};
use idwick_server::http::rate_limit::HybridRateLimiter;
use idwick_server::state::AppState;
use idwick_storage::{MemoryCache, MemoryStorage};
use serde_json::json;
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;
use url::Url;

use crate::common::{TEST_ISSUER, read_json};

const CSRF_TOKEN: &str = "test-csrf-token-consent-9876543210";

struct TestHarness {
    app: Router,
    storage: Arc<MemoryStorage>,
    clock: Arc<FakeClock>,
    runtime_config: Arc<ArcSwap<RuntimeConfig>>,
}

async fn setup_harness(
    serve_ui: bool,
    ui_dir: Option<PathBuf>,
    branding: Option<BrandingConfig>,
) -> TestHarness {
    let clock = Arc::new(FakeClock::new(
        OffsetDateTime::from_unix_timestamp(1_750_000_000).unwrap(),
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

    let mut runtime_cfg = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    runtime_cfg.serve_ui = serve_ui;
    if let Some(dir) = ui_dir {
        runtime_cfg.ui_dir = dir;
    }
    if let Some(b) = branding {
        runtime_cfg.branding = b;
    }

    let rate_limiter = Arc::new(HybridRateLimiter::new(&runtime_cfg.rate_limit));
    let oidc = Arc::new(OidcService::new(
        storage.clone(),
        cache.clone(),
        key_manager.clone(),
        clock.clone(),
        events.clone(),
    ));
    let runtime_config = Arc::new(ArcSwap::from_pointee(runtime_cfg));
    let state = AppState {
        storage: storage.clone(),
        cache,
        clock: clock.clone(),
        events,
        key_manager,
        oidc,
        providers: Arc::new(ProviderRegistry::new()),
        geoip: std::sync::Arc::new(idwick_core::NoopGeoIpLookup),
        runtime_config: runtime_config.clone(),
        rate_limiter,
        metrics: Arc::new(idwick_server::observability::Metrics::new()),
        session_events: Arc::new(idwick_server::session_events::SessionEventHub::in_memory()),
        outbox_wake: Arc::new(tokio::sync::Notify::new()),
    };

    TestHarness {
        app: build_router(state),
        storage,
        clock,
        runtime_config,
    }
}

async fn seed_user_and_session(
    harness: &TestHarness,
    username: &str,
    email: &str,
    raw_session_token: &str,
) -> User {
    let now = harness.clock.now();
    let user = User {
        id: UserId::new_at(now),
        username: Some(username.to_owned()),
        display_name: Some(format!("Display {username}")),
        avatar_url: None,
        email: Some(email.to_owned()),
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
        locale: Some("en".to_owned()),
        zoneinfo: None,
        preferences: json!({}),
        created_at: now,
        updated_at: now,
    };
    let session = Session {
        id: SessionId::new_at(now),
        user_id: user.id,
        session_hash: SecretString::from(sha256_hex(raw_session_token)),
        ip_address: Some("127.0.0.1".to_owned()),
        user_agent: Some("test-agent".to_owned()),
        created_at: now,
        amr: Vec::new(),
        auth_time: now,
        acr: idwick_core::domain::ACR_AAL1.to_owned(),
        step_up_at: None,
        impersonated_by: None,
        impersonation_reason: None,
        last_seen_at: now,
        expires_at: now + Duration::hours(24),
        revoked_at: None,
    };

    let mut tx = harness.storage.begin().await.unwrap();
    tx.create_user(&user).await.unwrap();
    tx.create_session(&session).await.unwrap();
    tx.commit().await.unwrap();
    user
}

async fn seed_public_client(harness: &TestHarness) {
    let now = harness.clock.now();
    let client = OAuthClient {
        client_id: ClientId::new("demo-spa").unwrap(),
        name: "Demo SPA".to_owned(),
        client_secret_hash: None,
        redirect_uris: vec!["https://app.example.com/callback".to_owned()],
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
    };
    let mut tx = harness.storage.begin().await.unwrap();
    tx.upsert_oauth_client(&client).await.unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn serve_ui_false_returns_404_on_ui_routes_and_keeps_api_working() {
    let harness = setup_harness(false, None, None).await;

    for path in [
        "/",
        "/login",
        "/consent",
        "/profile",
        "/admin",
        "/admin/clients",
    ] {
        let resp = harness
            .app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "expected 404 on {path} when SERVE_UI=false"
        );
    }

    for api_path in [
        "/health",
        "/.well-known/openid-configuration",
        "/openapi.json",
        "/api/v1/ui/config",
    ] {
        let resp = harness
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(api_path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "expected 200 on {api_path} when SERVE_UI=false"
        );
    }
}

#[cfg(feature = "bundled-ui")]
#[tokio::test]
async fn serve_ui_true_serves_spa_routes_with_strict_csp_and_blocks_traversal() {
    let temp_dir = std::env::temp_dir().join(format!("idwick-ui-test-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(temp_dir.join("assets")).unwrap();
    std::fs::write(
        temp_dir.join("index.html"),
        "<!doctype html><html><body><div id=\"root\"></div></body></html>",
    )
    .unwrap();
    std::fs::write(
        temp_dir.join("assets/app-abc123.js"),
        "console.log('idwick');",
    )
    .unwrap();

    let harness = setup_harness(true, Some(temp_dir.clone()), None).await;

    for path in [
        "/",
        "/login",
        "/login/magic-link",
        "/verify-email",
        "/reset-password",
        "/consent",
        "/profile",
        "/admin",
        "/admin/users",
        "/admin/email",
    ] {
        let resp = harness
            .app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "expected 200 on {path}");
        let csp = resp
            .headers()
            .get(CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(
            csp.contains("script-src 'self'"),
            "missing strict script-src: {csp}"
        );
        assert!(
            !csp.contains("script-src 'self' 'unsafe-inline'"),
            "CSP must not allow unsafe-inline scripts: {csp}"
        );
        assert_eq!(resp.headers().get(X_FRAME_OPTIONS).unwrap(), "DENY");
        assert_eq!(
            resp.headers().get(X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
    }

    // Hashed asset served with JS content-type
    let asset_resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/assets/app-abc123.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(asset_resp.status(), StatusCode::OK);
    assert!(
        asset_resp
            .headers()
            .get(CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("javascript")
    );

    // Path traversal blocked
    let traversal = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/assets/../../etc/passwd")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(traversal.status(), StatusCode::NOT_FOUND);

    // Unknown API routes are NEVER swallowed by SPA fallback
    let missing_api = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/does-not-exist")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_api.status(), StatusCode::NOT_FOUND);

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[cfg(feature = "bundled-ui")]
#[tokio::test]
async fn precompressed_spa_assets_negotiate_encoding_and_support_etag_304() {
    let temp_dir =
        std::env::temp_dir().join(format!("idwick-ui-precomp-test-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(temp_dir.join("assets")).unwrap();

    let html_plain = b"<!doctype html><html><body><div id=\"root\"></div></body></html>";
    let html_br = b"fake-brotli-index-html-payload";
    let html_gz = b"fake-gzip-index-html-payload";
    std::fs::write(temp_dir.join("index.html"), html_plain).unwrap();
    std::fs::write(temp_dir.join("index.html.br"), html_br).unwrap();
    std::fs::write(temp_dir.join("index.html.gz"), html_gz).unwrap();

    let js_plain = b"console.log('idwick-bundle');";
    let js_br = b"fake-brotli-js-payload";
    let js_gz = b"fake-gzip-js-payload";
    std::fs::write(temp_dir.join("assets/app-abc123.js"), js_plain).unwrap();
    std::fs::write(temp_dir.join("assets/app-abc123.js.br"), js_br).unwrap();
    std::fs::write(temp_dir.join("assets/app-abc123.js.gz"), js_gz).unwrap();

    let svg_plain = b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>";
    let svg_gz = b"fake-gzip-svg-payload";
    std::fs::write(temp_dir.join("logo.svg"), svg_plain).unwrap();
    std::fs::write(temp_dir.join("logo.svg.gz"), svg_gz).unwrap();

    let harness = setup_harness(true, Some(temp_dir.clone()), None).await;

    // 1. Accept-Encoding: br serves .br sidecar with Content-Encoding: br, Vary, ETag, and strict headers
    let br_resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/assets/app-abc123.js")
                .header(ACCEPT_ENCODING, "gzip, deflate, br")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(br_resp.status(), StatusCode::OK);
    assert_eq!(br_resp.headers().get(CONTENT_ENCODING).unwrap(), "br");
    assert_eq!(br_resp.headers().get(VARY).unwrap(), "Accept-Encoding");
    assert_eq!(
        br_resp.headers().get(CONTENT_TYPE).unwrap(),
        "text/javascript; charset=utf-8"
    );
    assert_eq!(
        br_resp.headers().get(CACHE_CONTROL).unwrap(),
        "public, max-age=31536000, immutable"
    );
    assert_eq!(br_resp.headers().get(X_FRAME_OPTIONS).unwrap(), "DENY");
    assert_eq!(
        br_resp.headers().get(X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
    let br_etag = br_resp
        .headers()
        .get(ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(br_etag.ends_with("-br\""), "unexpected br ETag: {br_etag}");
    let br_body = br_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(br_body.as_ref(), js_br);

    // 2. Accept-Encoding: gzip (or br;q=0, gzip) serves .gz sidecar
    let gz_resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/assets/app-abc123.js")
                .header(ACCEPT_ENCODING, "br;q=0, gzip;q=1.0")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(gz_resp.status(), StatusCode::OK);
    assert_eq!(gz_resp.headers().get(CONTENT_ENCODING).unwrap(), "gzip");
    assert_eq!(gz_resp.headers().get(VARY).unwrap(), "Accept-Encoding");
    let gz_etag = gz_resp
        .headers()
        .get(ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(gz_etag.ends_with("-gz\""), "unexpected gz ETag: {gz_etag}");
    assert_ne!(br_etag, gz_etag);
    let gz_body = gz_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(gz_body.as_ref(), js_gz);

    // 3. No Accept-Encoding serves uncompressed asset with Vary: Accept-Encoding and distinct ETag
    let plain_resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/assets/app-abc123.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(plain_resp.status(), StatusCode::OK);
    assert!(plain_resp.headers().get(CONTENT_ENCODING).is_none());
    assert_eq!(plain_resp.headers().get(VARY).unwrap(), "Accept-Encoding");
    let plain_etag = plain_resp
        .headers()
        .get(ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert_ne!(plain_etag, br_etag);
    assert_ne!(plain_etag, gz_etag);
    let plain_body = plain_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(plain_body.as_ref(), js_plain);

    // 4. Fallback to .gz when client accepts br+gzip and only .gz sidecar exists
    let svg_resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/logo.svg")
                .header(ACCEPT_ENCODING, "br, gzip")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(svg_resp.status(), StatusCode::OK);
    assert_eq!(svg_resp.headers().get(CONTENT_ENCODING).unwrap(), "gzip");
    assert_eq!(
        svg_resp.headers().get(CONTENT_TYPE).unwrap(),
        "image/svg+xml"
    );
    assert_eq!(
        svg_resp.headers().get(CACHE_CONTROL).unwrap(),
        "public, max-age=3600"
    );
    let svg_body = svg_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(svg_body.as_ref(), svg_gz);

    // 5. SPA index.html negotiation + If-None-Match -> 304 Not Modified
    let index_resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/login")
                .header(ACCEPT_ENCODING, "br")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(index_resp.status(), StatusCode::OK);
    assert_eq!(index_resp.headers().get(CONTENT_ENCODING).unwrap(), "br");
    assert_eq!(index_resp.headers().get(VARY).unwrap(), "Accept-Encoding");
    assert_eq!(index_resp.headers().get(CACHE_CONTROL).unwrap(), "no-cache");
    assert_eq!(
        index_resp.headers().get(CONTENT_TYPE).unwrap(),
        "text/html; charset=utf-8"
    );
    let index_br_etag = index_resp
        .headers()
        .get(ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let index_body = index_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(index_body.as_ref(), html_br);

    let not_modified = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/login")
                .header(ACCEPT_ENCODING, "br")
                .header(IF_NONE_MATCH, &index_br_etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(not_modified.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(not_modified.headers().get(ETAG).unwrap(), &index_br_etag);
    assert_eq!(not_modified.headers().get(VARY).unwrap(), "Accept-Encoding");
    assert_eq!(not_modified.headers().get(CONTENT_ENCODING).unwrap(), "br");
    assert_eq!(
        not_modified.headers().get(CACHE_CONTROL).unwrap(),
        "no-cache"
    );
    assert!(
        not_modified
            .headers()
            .get(CONTENT_SECURITY_POLICY)
            .is_some()
    );
    let nm_body = not_modified.into_body().collect().await.unwrap().to_bytes();
    assert!(nm_body.is_empty());

    // 6. Mismatched encoding ETag does not falsely return 304
    let different_encoding = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/login")
                .header(ACCEPT_ENCODING, "gzip")
                .header(IF_NONE_MATCH, &index_br_etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(different_encoding.status(), StatusCode::OK);
    assert_eq!(
        different_encoding.headers().get(CONTENT_ENCODING).unwrap(),
        "gzip"
    );
    let diff_body = different_encoding
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(diff_body.as_ref(), html_gz);

    // 7. Direct requests for .br and .gz sidecars are blocked (404)
    for direct_sidecar in ["/assets/app-abc123.js.br", "/assets/app-abc123.js.gz"] {
        let resp = harness
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(direct_sidecar)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "direct sidecar request {direct_sidecar} must return 404"
        );
    }

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn ui_config_exposes_branding_and_validation_rejects_unsafe_values() {
    let custom_branding = BrandingConfig {
        name: "Acme Identity".to_owned(),
        logo_url: Some("https://cdn.acme.example/logo.svg".to_owned()),
        primary_color: "#0f766e".to_owned(),
        default_theme: "dark".to_owned(),
        languages: vec![
            LanguageOption {
                code: "en".to_owned(),
                label: "English".to_owned(),
            },
            LanguageOption {
                code: "ru".to_owned(),
                label: "Русский".to_owned(),
            },
            LanguageOption {
                code: "de".to_owned(),
                label: "Deutsch".to_owned(),
            },
        ],
    };
    let validated = validate_branding(&custom_branding).unwrap();
    let harness = setup_harness(false, None, Some(validated)).await;

    let resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/ui/config")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert_eq!(body["brand_name"], "Acme Identity");
    assert_eq!(body["logo_url"], "https://cdn.acme.example/logo.svg");
    assert_eq!(body["primary_color"], "#0f766e");
    assert_eq!(body["default_theme"], "dark");
    assert_eq!(
        body["languages"],
        json!([
            { "code": "en", "label": "English" },
            { "code": "ru", "label": "Русский" },
            { "code": "de", "label": "Deutsch" }
        ])
    );
    assert_eq!(
        body["oidc_discovery_url"],
        "https://auth.example.com/.well-known/openid-configuration"
    );

    // Unsafe logo URLs and invalid colors must be rejected
    assert!(
        validate_branding(&BrandingConfig {
            logo_url: Some("javascript:alert(1)".to_owned()),
            ..BrandingConfig::default()
        })
        .is_err()
    );
    assert!(
        validate_branding(&BrandingConfig {
            logo_url: Some("http://insecure.example/logo.png".to_owned()),
            ..BrandingConfig::default()
        })
        .is_err()
    );
    assert!(
        validate_branding(&BrandingConfig {
            primary_color: "red; background:url(evil)".to_owned(),
            ..BrandingConfig::default()
        })
        .is_err()
    );
    assert!(
        validate_branding(&BrandingConfig {
            default_theme: "neon".to_owned(),
            ..BrandingConfig::default()
        })
        .is_err()
    );
    assert!(
        validate_branding(&BrandingConfig {
            languages: vec![],
            ..BrandingConfig::default()
        })
        .is_err()
    );
    assert!(
        validate_branding(&BrandingConfig {
            languages: vec![
                LanguageOption {
                    code: "en".to_owned(),
                    label: "English".to_owned(),
                },
                LanguageOption {
                    code: "EN".to_owned(),
                    label: "Duplicate".to_owned(),
                },
            ],
            ..BrandingConfig::default()
        })
        .is_err()
    );
    assert!(
        validate_branding(&BrandingConfig {
            languages: vec![LanguageOption {
                code: "../bad".to_owned(),
                label: "Bad".to_owned(),
            }],
            ..BrandingConfig::default()
        })
        .is_err()
    );
    assert!(
        validate_branding(&BrandingConfig {
            languages: vec![LanguageOption {
                code: "en".to_owned(),
                label: "Eng\nlish".to_owned(),
            }],
            ..BrandingConfig::default()
        })
        .is_err()
    );
}

#[tokio::test]
async fn consent_flow_enforces_user_binding_csrf_single_use_and_approve_deny() {
    let harness = setup_harness(true, None, None).await;
    seed_public_client(&harness).await;
    seed_user_and_session(
        &harness,
        "alice",
        "alice@example.com",
        "alice-session-token",
    )
    .await;
    seed_user_and_session(&harness, "bob", "bob@example.com", "bob-session-token").await;

    let verifier = "pkce-verifier-value-with-sufficient-entropy-0123456789";
    let challenge = compute_pkce_s256_challenge(verifier);

    let authz_uri = format!(
        "/oauth/authorize?response_type=code&client_id=demo-spa&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&scope=openid%20profile%20email&state=xyz123&code_challenge={challenge}&code_challenge_method=S256"
    );

    // 1. Authenticated authorize with SERVE_UI=true redirects to /consent?challenge=...
    let resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&authz_uri)
                .header(COOKIE, "idwick_session=alice-session-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    let location = resp.headers().get(LOCATION).unwrap().to_str().unwrap();
    assert!(
        location.starts_with("/consent?challenge="),
        "expected /consent redirect, got {location}"
    );
    let consent_token = location
        .trim_start_matches("/consent?challenge=")
        .to_owned();

    // 2. Another user (Bob) cannot inspect or resolve Alice's consent challenge
    let bob_get = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/oidc/consent/{consent_token}"))
                .header(COOKIE, "idwick_session=bob-session-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bob_get.status(), StatusCode::NOT_FOUND);

    // 3. Alice can inspect the consent challenge
    let alice_get = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/oidc/consent/{consent_token}"))
                .header(COOKIE, "idwick_session=alice-session-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(alice_get.status(), StatusCode::OK);
    let consent_body = read_json(alice_get).await;
    assert_eq!(consent_body["client_id"], "demo-spa");
    assert_eq!(consent_body["client_name"], "Demo SPA");
    assert_eq!(
        consent_body["scopes"],
        json!(["openid", "profile", "email"])
    );

    // 4. POST without CSRF token is rejected (403)
    let no_csrf = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/oidc/consent/{consent_token}"))
                .header(COOKIE, "idwick_session=alice-session-token")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"decision":"approve"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    // 5. Alice approves with valid CSRF -> receives redirect_to with code & state
    let approve_resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/oidc/consent/{consent_token}"))
                .header(
                    COOKIE,
                    format!("idwick_session=alice-session-token; idwick_csrf={CSRF_TOKEN}"),
                )
                .header(ORIGIN, TEST_ISSUER)
                .header("x-csrf-token", CSRF_TOKEN)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"decision":"approve"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(approve_resp.status(), StatusCode::OK);
    let approve_json = read_json(approve_resp).await;
    let redirect_to = approve_json["redirect_to"].as_str().unwrap();
    let parsed = Url::parse(redirect_to).unwrap();
    assert_eq!(
        parsed.origin().ascii_serialization(),
        "https://app.example.com"
    );
    let query_map: std::collections::HashMap<_, _> = parsed.query_pairs().into_owned().collect();
    assert!(query_map.contains_key("code"));
    assert_eq!(query_map.get("state").map(String::as_str), Some("xyz123"));

    // 6. Replaying the same consent challenge is rejected (single-use GETDEL)
    let replay = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/oidc/consent/{consent_token}"))
                .header(
                    COOKIE,
                    format!("idwick_session=alice-session-token; idwick_csrf={CSRF_TOKEN}"),
                )
                .header(ORIGIN, TEST_ISSUER)
                .header("x-csrf-token", CSRF_TOKEN)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"decision":"approve"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::NOT_FOUND);

    // 7. Deny flow redirects with error=access_denied
    let resp2 = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&authz_uri)
                .header(COOKIE, "idwick_session=alice-session-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let consent_token_2 = resp2
        .headers()
        .get(LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .trim_start_matches("/consent?challenge=")
        .to_owned();

    let deny_resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/oidc/consent/{consent_token_2}"))
                .header(
                    COOKIE,
                    format!("idwick_session=alice-session-token; idwick_csrf={CSRF_TOKEN}"),
                )
                .header(ORIGIN, TEST_ISSUER)
                .header("x-csrf-token", CSRF_TOKEN)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"decision":"deny"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(deny_resp.status(), StatusCode::OK);
    let deny_json = read_json(deny_resp).await;
    let deny_url = Url::parse(deny_json["redirect_to"].as_str().unwrap()).unwrap();
    let deny_params: std::collections::HashMap<_, _> =
        deny_url.query_pairs().into_owned().collect();
    assert_eq!(
        deny_params.get("error").map(String::as_str),
        Some("access_denied")
    );
    assert_eq!(deny_params.get("state").map(String::as_str), Some("xyz123"));
}

#[tokio::test]
async fn prompt_none_cannot_bypass_consent_when_serve_ui_true() {
    let harness = setup_harness(true, None, None).await;
    seed_public_client(&harness).await;
    let _alice = seed_user_and_session(
        &harness,
        "alice",
        "alice@example.com",
        "alice-session-token",
    )
    .await;

    let challenge = compute_pkce_s256_challenge("prompt-none-consent-bypass-verifier-1234567890");
    let authz_uri = format!(
        "/oauth/authorize?response_type=code&client_id=demo-spa&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&scope=openid%20profile&state=st42&code_challenge={challenge}&code_challenge_method=S256&prompt=none"
    );

    let resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&authz_uri)
                .header(COOKIE, "idwick_session=alice-session-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    let location = resp.headers().get(LOCATION).unwrap().to_str().unwrap();
    let parsed = Url::parse(location).unwrap();
    let params: std::collections::HashMap<_, _> = parsed.query_pairs().into_owned().collect();
    assert_eq!(
        params.get("error").map(String::as_str),
        Some("consent_required")
    );
    assert_eq!(params.get("state").map(String::as_str), Some("st42"));
    assert!(!params.contains_key("code"));
}

#[tokio::test]
async fn prompt_login_strips_login_token_from_return_to_preventing_loop() {
    let harness = setup_harness(true, None, None).await;
    seed_public_client(&harness).await;
    let _alice = seed_user_and_session(
        &harness,
        "alice",
        "alice@example.com",
        "alice-session-token",
    )
    .await;

    let challenge = compute_pkce_s256_challenge("prompt-login-loop-regression-verifier-1234567890");
    let authz_uri = format!(
        "/oauth/authorize?response_type=code&client_id=demo-spa&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&scope=openid&state=st99&code_challenge={challenge}&code_challenge_method=S256&prompt=login%20consent"
    );

    let resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&authz_uri)
                .header(COOKIE, "idwick_session=alice-session-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    let location = resp.headers().get(LOCATION).unwrap().to_str().unwrap();
    assert!(location.starts_with("/login?return_to="));
    let login_url = Url::parse(&format!("https://auth.example.com{location}")).unwrap();
    let login_params: std::collections::HashMap<_, _> =
        login_url.query_pairs().into_owned().collect();
    let return_to = login_params.get("return_to").unwrap();
    let return_url = Url::parse(&format!("https://auth.example.com{return_to}")).unwrap();
    let return_params: std::collections::HashMap<_, _> =
        return_url.query_pairs().into_owned().collect();
    assert_eq!(
        return_params.get("prompt").map(String::as_str),
        Some("consent")
    );
}

#[tokio::test]
async fn public_bootstrap_endpoints_emit_etag_cache_control_and_support_304() {
    const EXPECTED_CACHE_CONTROL: &str = "public, max-age=60, stale-while-revalidate=300";
    let harness = setup_harness(false, None, None).await;

    // 1. GET /api/v1/ui/config returns strong ETag + public Cache-Control.
    let ui_resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/ui/config")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ui_resp.status(), StatusCode::OK);
    assert_eq!(
        ui_resp
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some(EXPECTED_CACHE_CONTROL)
    );
    assert!(ui_resp.headers().get(PRAGMA).is_none());
    let ui_etag = ui_resp
        .headers()
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_owned();
    assert!(
        ui_etag.starts_with('"') && ui_etag.ends_with('"') && ui_etag.len() == 66,
        "expected strong SHA-256 ETag, got {ui_etag}"
    );
    let ui_body = read_json(ui_resp).await;
    assert_eq!(ui_body["brand_name"], "idwick");

    // 2. Conditional GET /api/v1/ui/config with matching If-None-Match returns 304 Not Modified.
    let ui_not_modified = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/ui/config")
                .header(IF_NONE_MATCH, &ui_etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ui_not_modified.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(
        ui_not_modified
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok()),
        Some(ui_etag.as_str())
    );
    assert_eq!(
        ui_not_modified
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some(EXPECTED_CACHE_CONTROL)
    );
    let empty_bytes = ui_not_modified
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert!(empty_bytes.is_empty());

    // 3. Updating branding in RuntimeConfig immediately invalidates the ETag.
    let mut updated_cfg = (**harness.runtime_config.load()).clone();
    updated_cfg.branding.name = "Acme Identity".to_owned();
    updated_cfg.branding.primary_color = "#10b981".to_owned();
    harness.runtime_config.store(Arc::new(updated_cfg));

    let ui_changed = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/ui/config")
                .header(IF_NONE_MATCH, &ui_etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ui_changed.status(), StatusCode::OK);
    let new_ui_etag = ui_changed
        .headers()
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_owned();
    assert_ne!(new_ui_etag, ui_etag);
    let updated_ui_body = read_json(ui_changed).await;
    assert_eq!(updated_ui_body["brand_name"], "Acme Identity");

    // 4. GET /api/v1/auth/providers returns strong ETag + public Cache-Control and supports 304.
    let providers_resp = harness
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
    assert_eq!(providers_resp.status(), StatusCode::OK);
    assert_eq!(
        providers_resp
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some(EXPECTED_CACHE_CONTROL)
    );
    assert!(providers_resp.headers().get(PRAGMA).is_none());
    let providers_etag = providers_resp
        .headers()
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_owned();
    assert!(
        providers_etag.starts_with('"')
            && providers_etag.ends_with('"')
            && providers_etag.len() == 66,
        "expected strong SHA-256 ETag, got {providers_etag}"
    );

    let providers_304 = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/providers")
                .header(IF_NONE_MATCH, &providers_etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(providers_304.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(
        providers_304
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some(EXPECTED_CACHE_CONTROL)
    );

    // Toggling passkeys in RuntimeConfig invalidates /api/v1/auth/providers ETag.
    let mut webauthn_cfg = (**harness.runtime_config.load()).clone();
    webauthn_cfg.webauthn.enabled = !webauthn_cfg.webauthn.enabled;
    harness.runtime_config.store(Arc::new(webauthn_cfg));

    let providers_changed = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/providers")
                .header(IF_NONE_MATCH, &providers_etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(providers_changed.status(), StatusCode::OK);
    let new_providers_etag = providers_changed
        .headers()
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_owned();
    assert_ne!(new_providers_etag, providers_etag);
}

#[tokio::test]
async fn authenticated_endpoints_never_emit_public_cache_control() {
    let harness = setup_harness(false, None, None).await;
    let _alice = seed_user_and_session(
        &harness,
        "alice",
        "alice@example.com",
        "alice-cache-security-token",
    )
    .await;

    for path in ["/api/v1/profile", "/api/v1/sessions"] {
        let resp = harness
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header(COOKIE, "idwick_session=alice-cache-security-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "expected 200 for {path}");
        let cc = resp
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert_eq!(cc, "no-store", "{path} must keep Cache-Control: no-store");
        assert!(
            !cc.contains("public"),
            "{path} must NEVER return public caching"
        );
        assert_eq!(
            resp.headers().get(PRAGMA).and_then(|v| v.to_str().ok()),
            Some("no-cache"),
            "{path} must keep Pragma: no-cache"
        );
        assert!(
            resp.headers().get(ETAG).is_none(),
            "{path} must not emit public bootstrap ETag"
        );
    }
}
