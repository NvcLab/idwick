use std::net::IpAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::body::Body;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, ETAG, IF_NONE_MATCH, LOCATION};
use axum::http::{Method, Request, StatusCode};
use axum::response::IntoResponse;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{
    AccountDeletionMode, DEFAULT_OAUTH_GRANTS, DcrMode, OAuthClient, RegistrationMode,
    StoredGovernanceSettings,
};
use idwick_core::events::{EventBus, RecordingEventBus};
use idwick_core::ids::ClientId;
use idwick_core::ports::{KeyCipher, Storage};
use idwick_core::secrets::SecretString;
use idwick_core::{GeoIpLookup, GeoIpMetadata, GeoLocation, NoopGeoIpLookup};
use idwick_crypto::{
    AesGcmCipher, KeyManager, KeyRotationPolicy, SigningAlgorithm, compute_pkce_s256_challenge,
    hash_client_secret,
};
use idwick_oidc::{OidcError, OidcService};
use idwick_providers::ProviderRegistry;
use idwick_server::build_router;
use idwick_server::config::RuntimeConfig;
use idwick_server::http::problem::{ApiProblem, format_oidc_error_detail};
use idwick_server::http::rate_limit::HybridRateLimiter;
use idwick_server::state::AppState;
use idwick_storage::{MemoryCache, MemoryStorage};
use serde_json::Value;
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;
use url::Url;

use crate::common::{TEST_ISSUER, TEST_KEK_HEX, form_request, read_json};

const REGISTERED_REDIRECT_URI: &str = "https://secret-registered-callback.example.com/oauth/cb";
const REGISTERED_RESOURCE_URI: &str = "https://internal-mcp-backend.example.com/v1";
const CLIENT_ID: &str = "cap-hints-client";
const CLIENT_SECRET: &str = "cap-hints-super-secret-value-9999";
const PAR_CLIENT_ID: &str = "cap-hints-par-only";
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

struct MockActiveGeoIp;

impl GeoIpLookup for MockActiveGeoIp {
    fn lookup(&self, _ip: IpAddr, _locale: Option<&str>) -> Option<GeoLocation> {
        None
    }

    fn metadata(&self) -> Option<GeoIpMetadata> {
        Some(GeoIpMetadata {
            database_type: "GeoLite2-City".to_owned(),
            build_epoch: 1_767_225_600,
            ip_version: 6,
        })
    }
}

async fn make_harness(
    global_require_par: bool,
    geoip: Arc<dyn GeoIpLookup>,
) -> (AppState, Arc<MemoryStorage>, OffsetDateTime) {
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

    let grants: Vec<String> = DEFAULT_OAUTH_GRANTS
        .iter()
        .map(|g| (*g).to_owned())
        .collect();
    let secret_hash = hash_client_secret(&SecretString::from(CLIENT_SECRET));

    let client = OAuthClient {
        client_id: ClientId::new(CLIENT_ID).unwrap(),
        name: "Capabilities & Hints Test Client".into(),
        redirect_uris: vec![REGISTERED_REDIRECT_URI.to_owned()],
        post_logout_redirect_uris: vec![],
        backchannel_logout_uri: None,
        backchannel_logout_session_required: false,
        allowed_scopes: vec!["openid".into(), "profile".into(), "email".into()],
        allowed_grants: grants.clone(),
        allowed_resources: vec![REGISTERED_RESOURCE_URI.to_owned()],
        client_secret_hash: Some(secret_hash),
        signing_algorithm: SigningAlgorithm::EdDsa,
        is_public: false,
        custom_claims_config: None,
        default_max_age_secs: None,
        default_acr_values: vec![],
        require_pushed_authorization_requests: false,
        allow_pat_introspection: false,
        dynamically_registered: false,
        dcr_expires_at: None,
        created_at: base_now,
        updated_at: base_now,
    };

    let par_client = OAuthClient {
        client_id: ClientId::new(PAR_CLIENT_ID).unwrap(),
        name: "PAR-Required Client".into(),
        redirect_uris: vec![REGISTERED_REDIRECT_URI.to_owned()],
        post_logout_redirect_uris: vec![],
        backchannel_logout_uri: None,
        backchannel_logout_session_required: false,
        allowed_scopes: vec!["openid".into(), "profile".into()],
        allowed_grants: grants,
        allowed_resources: vec![],
        client_secret_hash: None,
        signing_algorithm: SigningAlgorithm::EdDsa,
        is_public: true,
        custom_claims_config: None,
        default_max_age_secs: None,
        default_acr_values: vec![],
        require_pushed_authorization_requests: true,
        allow_pat_introspection: false,
        dynamically_registered: false,
        dcr_expires_at: None,
        created_at: base_now,
        updated_at: base_now,
    };

    storage
        .sync_oauth_clients(&[client, par_client])
        .await
        .unwrap();

    let mut runtime = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    runtime.serve_ui = false;
    runtime.oidc = runtime
        .oidc
        .with_par_config(Duration::seconds(60), global_require_par)
        .unwrap();
    runtime.webauthn.enabled = true;
    runtime.pat.custom_scopes = vec!["api:read".into()];

    let rate_limiter = Arc::new(HybridRateLimiter::new(&runtime.rate_limit));
    let oidc = Arc::new(OidcService::new(
        storage.clone(),
        cache.clone(),
        key_manager.clone(),
        Arc::clone(&clock_dyn),
        Arc::clone(&events),
    ));

    let state = AppState {
        storage: storage.clone(),
        cache,
        clock: clock_dyn,
        events,
        key_manager,
        oidc,
        providers: Arc::new(ProviderRegistry::new()),
        geoip,
        runtime_config: Arc::new(ArcSwap::from_pointee(runtime)),
        rate_limiter,
        metrics: Arc::new(idwick_server::observability::Metrics::new()),
        session_events: Arc::new(idwick_server::session_events::SessionEventHub::in_memory()),
        outbox_wake: Arc::new(tokio::sync::Notify::new()),
    };

    (state, storage, base_now)
}

#[tokio::test]
async fn capabilities_endpoint_returns_effective_flags_etag_and_no_secrets() {
    let (state, storage, now) = make_harness(false, Arc::new(NoopGeoIpLookup)).await;
    let app = build_router(state.clone());

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/meta/capabilities")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let cache_control = resp
        .headers()
        .get(CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    assert!(
        cache_control.contains("public"),
        "expected public cache control, got {cache_control}"
    );
    let etag = resp
        .headers()
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .expect("strong ETag header must be present")
        .to_owned();

    let body = read_json(resp).await;
    assert_eq!(body["par_enabled"], true);
    assert_eq!(body["require_pushed_authorization_requests"], false);
    assert_eq!(body["pat_enabled"], true);
    assert_eq!(body["pat_allow_non_expiring"], false);
    assert_eq!(body["pat_max_ttl_days"], 365);
    assert_eq!(body["mcp_dcr_mode"], "disabled");
    assert_eq!(body["mcp_protected_resource_metadata_enabled"], true);
    assert_eq!(body["geoip_enabled"], false);
    assert_eq!(body["passkeys_enabled"], true);
    assert_eq!(body["totp_enabled"], true);
    assert_eq!(body["email_verification_enabled"], false);
    assert_eq!(body["registration_mode"], "open");

    let scopes: Vec<&str> = body["available_scopes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(scopes.contains(&"openid"));
    assert!(scopes.contains(&"profile"));
    assert!(scopes.contains(&"email"));
    assert!(scopes.contains(&"roles"));
    assert!(scopes.contains(&"api:read"));

    // Verify zero secrets in serialized body.
    let serialized = serde_json::to_string(&body).unwrap();
    assert!(!serialized.contains(TEST_KEK_HEX));
    assert!(!serialized.contains(CLIENT_SECRET));
    assert!(!serialized.contains(REGISTERED_REDIRECT_URI));

    // Conditional If-None-Match returns 304 Not Modified.
    let not_modified = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/meta/capabilities")
                .header(IF_NONE_MATCH, etag.as_str())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(not_modified.status(), StatusCode::NOT_MODIFIED);

    // Governance DB override dynamically updates capabilities and rotates ETag.
    let mut tx = storage.begin().await.unwrap();
    tx.upsert_governance_settings(&StoredGovernanceSettings {
        registration_mode: RegistrationMode::InviteOnly,
        allowed_email_domains: vec!["example.com".into()],
        allow_existing_users_outside_domains: true,
        sensitive_action_max_age_secs: 600,
        security_alerts_enabled: true,
        security_alerts_revoke_link_ttl_secs: 86_400,
        security_alerts_cooldown_secs: 300,
        privacy_data_export_enabled: true,
        privacy_account_deletion_mode: AccountDeletionMode::GracePeriod,
        privacy_deletion_grace_period_days: 14,
        pat_enabled: false,
        pat_max_active_per_user: 10,
        pat_max_ttl_days: 90,
        pat_allow_non_expiring: true,
        pat_custom_scopes: vec!["mcp:tools".into(), "billing:read".into()],
        mcp_dcr_mode: DcrMode::InitialAccessToken,
        mcp_dcr_max_active_clients: 25,
        mcp_dcr_idle_ttl_days: 14,
        mcp_dcr_rate_limit_per_hour: 10,
        mcp_protected_resource_metadata_enabled: false,
        updated_at: now + Duration::seconds(5),
    })
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let updated = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/meta/capabilities")
                .header(IF_NONE_MATCH, etag.as_str())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(updated.status(), StatusCode::OK);
    let new_etag = updated
        .headers()
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_owned();
    assert_ne!(new_etag, etag);

    let updated_body = read_json(updated).await;
    assert_eq!(updated_body["pat_enabled"], false);
    assert_eq!(updated_body["pat_allow_non_expiring"], true);
    assert_eq!(updated_body["pat_max_ttl_days"], 90);
    assert_eq!(updated_body["mcp_dcr_mode"], "initial_access_token");
    assert_eq!(
        updated_body["mcp_protected_resource_metadata_enabled"],
        false
    );
    assert_eq!(updated_body["registration_mode"], "invite_only");
    let updated_scopes: Vec<&str> = updated_body["available_scopes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(updated_scopes.contains(&"mcp:tools"));
    assert!(updated_scopes.contains(&"billing:read"));
}

#[tokio::test]
async fn capabilities_endpoint_reports_active_geoip_and_global_par() {
    let (state, _, _) = make_harness(true, Arc::new(MockActiveGeoIp)).await;
    let app = build_router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/meta/capabilities")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert_eq!(body["geoip_enabled"], true);
    assert_eq!(body["require_pushed_authorization_requests"], true);
}

#[tokio::test]
async fn oidc_misconfiguration_errors_include_actionable_hints_without_leaking_secrets() {
    let (state, _, _) = make_harness(false, Arc::new(NoopGeoIpLookup)).await;
    let app = build_router(state);
    let challenge = compute_pkce_s256_challenge(PKCE_VERIFIER);

    // 1. redirect_uri mismatch on /oauth/authorize -> direct 400 with hint, NEVER leaks registered URI.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/oauth/authorize?response_type=code&client_id={CLIENT_ID}&redirect_uri=https://evil.example.com/cb&scope=openid&code_challenge={challenge}&code_challenge_method=S256"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = read_json(resp).await;
    assert_eq!(body["error"], "invalid_request");
    let desc = body["error_description"].as_str().unwrap();
    assert!(desc.contains("; hint:"), "expected hint in: {desc}");
    assert!(desc.contains("exact string match"));
    assert!(!desc.contains(REGISTERED_REDIRECT_URI));
    assert!(!desc.contains(CLIENT_SECRET));

    // 2. Missing PKCE code_challenge -> redirect error_description includes actionable S256 hint.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/oauth/authorize?response_type=code&client_id={CLIENT_ID}&redirect_uri={REGISTERED_REDIRECT_URI}&scope=openid"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    let loc = Url::parse(resp.headers().get(LOCATION).unwrap().to_str().unwrap()).unwrap();
    let pairs: std::collections::HashMap<_, _> = loc.query_pairs().into_owned().collect();
    assert_eq!(
        pairs.get("error").map(String::as_str),
        Some("invalid_request")
    );
    let desc = pairs.get("error_description").unwrap();
    assert!(desc.contains("; hint:"), "expected PKCE hint in: {desc}");
    assert!(desc.contains("S256"));

    // 3. Non-S256 PKCE code_challenge_method=plain on /oauth/par -> 400 with actionable hint.
    let resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/par",
            &[
                ("client_id", CLIENT_ID),
                ("client_secret", CLIENT_SECRET),
                ("response_type", "code"),
                ("redirect_uri", REGISTERED_REDIRECT_URI),
                ("scope", "openid"),
                ("code_challenge", PKCE_VERIFIER),
                ("code_challenge_method", "plain"),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = read_json(resp).await;
    assert_eq!(body["error"], "invalid_request");
    let desc = body["error_description"].as_str().unwrap();
    assert!(desc.contains("; hint:"), "expected S256 hint in: {desc}");
    assert!(desc.contains("S256"));
    assert!(!desc.contains(CLIENT_SECRET));

    // 4. require_pushed_authorization_requests violation -> 400 with POST /oauth/par hint.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/oauth/authorize?response_type=code&client_id={PAR_CLIENT_ID}&redirect_uri={REGISTERED_REDIRECT_URI}&scope=openid&code_challenge={challenge}&code_challenge_method=S256"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = read_json(resp).await;
    assert_eq!(body["error"], "invalid_request");
    let desc = body["error_description"].as_str().unwrap();
    assert!(desc.contains("; hint:"), "expected PAR hint in: {desc}");
    assert!(desc.contains("POST /oauth/par"));

    // 5. Unknown/disallowed scope on /oauth/par -> 400 invalid_scope with hint.
    let resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/par",
            &[
                ("client_id", CLIENT_ID),
                ("client_secret", CLIENT_SECRET),
                ("response_type", "code"),
                ("redirect_uri", REGISTERED_REDIRECT_URI),
                ("scope", "openid admin:root"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = read_json(resp).await;
    assert_eq!(body["error"], "invalid_scope");
    let desc = body["error_description"].as_str().unwrap();
    assert!(desc.contains("; hint:"), "expected scope hint in: {desc}");

    // 6. Disallowed RFC 8707 resource on /oauth/par -> 400 invalid_target with hint, NEVER leaks allowed_resources.
    let resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/par",
            &[
                ("client_id", CLIENT_ID),
                ("client_secret", CLIENT_SECRET),
                ("response_type", "code"),
                ("redirect_uri", REGISTERED_REDIRECT_URI),
                ("scope", "openid"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
                ("resource", "https://other-api.example.com/v1"),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = read_json(resp).await;
    assert_eq!(body["error"], "invalid_target");
    let desc = body["error_description"].as_str().unwrap();
    assert!(
        desc.contains("; hint:"),
        "expected resource hint in: {desc}"
    );
    assert!(desc.contains("RFC 8707"));
    assert!(!desc.contains(REGISTERED_RESOURCE_URI));

    // 7. Invalid/expired PAR request_uri on /oauth/authorize -> 400 with actionable hint.
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/oauth/authorize?client_id={CLIENT_ID}&request_uri=urn:ietf:params:oauth:request_uri:expired-or-unknown-token"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = read_json(resp).await;
    assert_eq!(body["error"], "invalid_request");
    let desc = body["error_description"].as_str().unwrap();
    assert!(
        desc.contains("; hint:"),
        "expected request_uri hint in: {desc}"
    );
    assert!(desc.contains("POST /oauth/par"));
}

#[tokio::test]
async fn api_problem_from_oidc_error_enriches_hints_and_sanitizes_server_errors() {
    let cases = [
        (
            OidcError::InvalidRequest(
                "redirect_uri does not match any registered URI for this client".into(),
            ),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "exact string match",
        ),
        (
            OidcError::InvalidRequest("PKCE code_challenge_method must be S256".into()),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "S256",
        ),
        (
            OidcError::InvalidRequest("pushed authorization request (PAR) is required".into()),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "POST /oauth/par",
        ),
        (
            OidcError::InvalidRequest("request_uri is invalid or expired".into()),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "POST /oauth/par",
        ),
        (
            OidcError::InvalidScope("requested scope 'foo' is not allowed".into()),
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            "scopes granted",
        ),
        (
            OidcError::InvalidTarget("requested resource is not allowed".into()),
            StatusCode::BAD_REQUEST,
            "invalid_target",
            "RFC 8707",
        ),
    ];

    for (err, expected_status, expected_code, expected_substr) in cases {
        let problem = ApiProblem::from_oidc_error(&err);
        assert_eq!(problem.status, expected_status.as_u16());
        assert_eq!(problem.code.as_ref(), expected_code);
        assert!(
            problem.detail.contains("; hint:"),
            "expected hint in detail: {}",
            problem.detail
        );
        assert!(
            problem.detail.contains(expected_substr),
            "expected '{expected_substr}' in detail: {}",
            problem.detail
        );
        // Must not duplicate `; hint:` when called on an already-enriched error.
        let already_enriched = OidcError::InvalidRequest(problem.detail.to_string());
        let formatted_again = format_oidc_error_detail(&already_enriched);
        assert_eq!(formatted_again.matches("; hint:").count(), 1);

        let resp = problem.into_response();
        assert_eq!(resp.status(), expected_status);
        assert_eq!(
            resp.headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/problem+json")
        );
    }

    // ServerError MUST NOT leak internal IPs, DB strings, or secrets.
    let internal_err = OidcError::ServerError(
        "postgres://admin:supersecret@10.0.0.42:5432/idwick connection refused".into(),
    );
    let problem = ApiProblem::from_oidc_error(&internal_err);
    assert_eq!(problem.status, StatusCode::INTERNAL_SERVER_ERROR.as_u16());
    assert_eq!(problem.code.as_ref(), "internal_error");
    assert_eq!(problem.detail.as_ref(), "an internal server error occurred");
    assert!(!problem.detail.contains("supersecret"));
    assert!(!problem.detail.contains("10.0.0.42"));
}
