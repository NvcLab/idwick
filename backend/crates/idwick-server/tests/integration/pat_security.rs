use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, ORIGIN};
use axum::http::{Method, Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{
    DEFAULT_OAUTH_GRANTS, OAuthClient, Session, User, UserAccountStatus, UserRole,
};
use idwick_core::events::{EventBus, RecordingEventBus};
use idwick_core::ids::{ClientId, SessionId, UserId};
use idwick_core::ports::{KeyCipher, Storage};
use idwick_core::secrets::SecretString;
use idwick_crypto::{
    AesGcmCipher, KeyManager, KeyRotationPolicy, SigningAlgorithm, hash_client_secret, sha256_hex,
};
use idwick_oidc::{AccountStatusAuthPolicy, OidcService, RbacClaimsEnricher};
use idwick_providers::ProviderRegistry;
use idwick_server::build_router;
use idwick_server::config::RuntimeConfig;
use idwick_server::http::rate_limit::HybridRateLimiter;
use idwick_server::state::AppState;
use idwick_storage::{MemoryCache, MemoryStorage};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;

use crate::common::{TEST_ISSUER, TEST_KEK_HEX, form_request, read_json};

const ALICE_SESSION: &str = "pat-alice-session-token-123456";
const BOB_SESSION: &str = "pat-bob-session-token-123456";
const ADMIN_SESSION: &str = "pat-admin-session-token-123456";
const CSRF_TOKEN: &str = "pat-csrf-token-value-123456";
const INTERNAL_KEY: &str = "pat-internal-api-key-super-secret-2026";

const CLIENT_ALLOWED_ID: &str = "pat-allowed-client";
const CLIENT_ALLOWED_SECRET: &str = "pat-allowed-secret-2026";
const CLIENT_DENIED_ID: &str = "pat-denied-client";
const CLIENT_DENIED_SECRET: &str = "pat-denied-secret-2026";
const CLIENT_PUBLIC_ID: &str = "pat-public-client";

struct PatHarness {
    state: AppState,
    storage: Arc<MemoryStorage>,
    clock: Arc<FakeClock>,
    alice_id: UserId,
    admin_id: UserId,
}

async fn make_pat_harness() -> PatHarness {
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

    let alice = User {
        id: UserId::new_at(base_now),
        username: Some("pat_alice".into()),
        display_name: Some("Alice PAT".into()),
        avatar_url: None,
        email: Some("alice.pat@example.com".into()),
        email_verified_at: Some(base_now - Duration::days(1)),
        role: UserRole::User,
        status: UserAccountStatus::Active,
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
    let bob = User {
        id: UserId::new_at(base_now + Duration::seconds(1)),
        username: Some("pat_bob".into()),
        display_name: Some("Bob PAT".into()),
        avatar_url: None,
        email: Some("bob.pat@example.com".into()),
        email_verified_at: Some(base_now - Duration::days(1)),
        role: UserRole::User,
        status: UserAccountStatus::Active,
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
    let admin = User {
        id: UserId::new_at(base_now + Duration::seconds(2)),
        username: Some("pat_admin".into()),
        display_name: Some("Admin PAT".into()),
        avatar_url: None,
        email: Some("admin.pat@example.com".into()),
        email_verified_at: Some(base_now - Duration::days(1)),
        role: UserRole::Admin,
        status: UserAccountStatus::Active,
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

    let make_session = |user_id: UserId, raw_tok: &str, offset: i64| Session {
        id: SessionId::new_at(base_now + Duration::seconds(offset)),
        user_id,
        session_hash: SecretString::from(sha256_hex(raw_tok)),
        user_agent: Some("PatTestBrowser/1.0".into()),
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

    let grants: Vec<String> = DEFAULT_OAUTH_GRANTS
        .iter()
        .map(|g| (*g).to_owned())
        .collect();

    let mut tx = storage.begin().await.unwrap();
    tx.create_user(&alice).await.unwrap();
    tx.create_user(&bob).await.unwrap();
    tx.create_user(&admin).await.unwrap();
    tx.create_session(&make_session(alice.id, ALICE_SESSION, 10))
        .await
        .unwrap();
    tx.create_session(&make_session(bob.id, BOB_SESSION, 11))
        .await
        .unwrap();
    tx.create_session(&make_session(admin.id, ADMIN_SESSION, 12))
        .await
        .unwrap();

    tx.create_oauth_client(&OAuthClient {
        client_id: ClientId::new(CLIENT_ALLOWED_ID).unwrap(),
        name: "PAT Allowed Backend".into(),
        client_secret_hash: Some(hash_client_secret(&SecretString::from(
            CLIENT_ALLOWED_SECRET,
        ))),
        redirect_uris: vec!["https://app.example.com/cb".into()],
        post_logout_redirect_uris: vec![],
        allowed_scopes: vec!["openid".into(), "profile".into(), "email".into()],
        allowed_grants: grants.clone(),
        signing_algorithm: SigningAlgorithm::EdDsa,
        is_public: false,
        backchannel_logout_uri: None,
        backchannel_logout_session_required: false,
        custom_claims_config: None,
        default_max_age_secs: None,
        default_acr_values: vec![],
        require_pushed_authorization_requests: false,
        allow_pat_introspection: true,
        allowed_resources: Vec::new(),
        dynamically_registered: false,
        dcr_expires_at: None,
        created_at: base_now,
        updated_at: base_now,
    })
    .await
    .unwrap();

    tx.create_oauth_client(&OAuthClient {
        client_id: ClientId::new(CLIENT_DENIED_ID).unwrap(),
        name: "PAT Denied Backend".into(),
        client_secret_hash: Some(hash_client_secret(&SecretString::from(
            CLIENT_DENIED_SECRET,
        ))),
        redirect_uris: vec!["https://other.example.com/cb".into()],
        post_logout_redirect_uris: vec![],
        allowed_scopes: vec!["openid".into(), "profile".into()],
        allowed_grants: grants.clone(),
        signing_algorithm: SigningAlgorithm::EdDsa,
        is_public: false,
        backchannel_logout_uri: None,
        backchannel_logout_session_required: false,
        custom_claims_config: None,
        default_max_age_secs: None,
        default_acr_values: vec![],
        require_pushed_authorization_requests: false,
        allow_pat_introspection: false,
        allowed_resources: Vec::new(),
        dynamically_registered: false,
        dcr_expires_at: None,
        created_at: base_now,
        updated_at: base_now,
    })
    .await
    .unwrap();

    tx.create_oauth_client(&OAuthClient {
        client_id: ClientId::new(CLIENT_PUBLIC_ID).unwrap(),
        name: "PAT Public SPA".into(),
        client_secret_hash: None,
        redirect_uris: vec!["https://spa.example.com/cb".into()],
        post_logout_redirect_uris: vec![],
        allowed_scopes: vec!["openid".into(), "profile".into()],
        allowed_grants: grants,
        signing_algorithm: SigningAlgorithm::EdDsa,
        is_public: true,
        backchannel_logout_uri: None,
        backchannel_logout_session_required: false,
        custom_claims_config: None,
        default_max_age_secs: None,
        default_acr_values: vec![],
        require_pushed_authorization_requests: false,
        allow_pat_introspection: false,
        allowed_resources: Vec::new(),
        dynamically_registered: false,
        dcr_expires_at: None,
        created_at: base_now,
        updated_at: base_now,
    })
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let mut runtime = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    runtime.internal_api_key = Some(SecretString::from(INTERNAL_KEY));
    runtime.rate_limit.auth_max_requests = 500;
    runtime.rate_limit.token_max_requests = 500;
    runtime.pat.custom_scopes = vec!["api:read".into(), "api:write".into()];

    let rate_limiter = Arc::new(HybridRateLimiter::new(&runtime.rate_limit));
    let runtime_config = Arc::new(ArcSwap::from_pointee(runtime));
    let oidc = Arc::new(OidcService::with_hooks(
        storage.clone(),
        cache.clone(),
        key_manager.clone(),
        Arc::clone(&clock_dyn),
        events.clone(),
        Arc::new(RbacClaimsEnricher::new(storage.clone())),
        Arc::new(AccountStatusAuthPolicy::new(
            storage.clone(),
            Arc::clone(&clock_dyn),
        )),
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

    PatHarness {
        state,
        storage,
        clock,
        alice_id: alice.id,
        admin_id: admin.id,
    }
}

fn authed_json(method: Method, uri: &str, session: &str, body: Option<Value>) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(
            COOKIE,
            format!("idwick_session={session}; idwick_csrf={CSRF_TOKEN}"),
        )
        .header("x-csrf-token", CSRF_TOKEN)
        .header(ORIGIN, TEST_ISSUER);
    if let Some(payload) = body {
        builder = builder.header(CONTENT_TYPE, "application/json");
        builder
            .body(Body::from(serde_json::to_vec(&payload).unwrap()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    }
}

fn basic_auth(client_id: &str, secret: &str) -> String {
    let encoded = BASE64_STANDARD.encode(format!("{client_id}:{secret}"));
    format!("Basic {encoded}")
}

#[tokio::test]
async fn pat_lifecycle_introspection_opt_in_revocation_and_security_invariants() {
    let h = make_pat_harness().await;
    let app = build_router(h.state.clone());

    // 1. GET /api/v1/profile/tokens returns policy and built-in + custom scope catalog.
    let resp = app
        .clone()
        .oneshot(authed_json(
            Method::GET,
            "/api/v1/profile/tokens",
            ALICE_SESSION,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let list_body = read_json(resp).await;
    assert_eq!(list_body["enabled"], true);
    assert_eq!(list_body["allow_non_expiring"], false);
    assert_eq!(list_body["max_ttl_days"], 365);
    let avail: Vec<&str> = list_body["available_scopes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(avail.contains(&"profile"));
    assert!(avail.contains(&"api:read"));
    assert!(avail.contains(&"api:write"));

    // 2. Scope catalog & expiration policy enforcement.
    let bad_scope = app
        .clone()
        .oneshot(authed_json(
            Method::POST,
            "/api/v1/profile/tokens",
            ALICE_SESSION,
            Some(json!({
                "name": "Bad Scope",
                "scopes": ["unconfigured:scope"],
                "expires_in_days": 30
            })),
        ))
        .await
        .unwrap();
    assert_eq!(bad_scope.status(), StatusCode::BAD_REQUEST);

    let bad_non_expiring = app
        .clone()
        .oneshot(authed_json(
            Method::POST,
            "/api/v1/profile/tokens",
            ALICE_SESSION,
            Some(json!({
                "name": "No Expiry",
                "scopes": ["profile"],
                "expires_in_days": null
            })),
        ))
        .await
        .unwrap();
    assert_eq!(bad_non_expiring.status(), StatusCode::BAD_REQUEST);
    let bad_non_exp_json = read_json(bad_non_expiring).await;
    assert_eq!(bad_non_exp_json["code"], "pat_expiration_required");

    let bad_ttl = app
        .clone()
        .oneshot(authed_json(
            Method::POST,
            "/api/v1/profile/tokens",
            ALICE_SESSION,
            Some(json!({
                "name": "Too Long",
                "scopes": ["profile"],
                "expires_in_days": 400
            })),
        ))
        .await
        .unwrap();
    assert_eq!(bad_ttl.status(), StatusCode::BAD_REQUEST);

    // 3. Create valid PAT -> 201 Created with plaintext returned ONCE.
    let create_resp = app
        .clone()
        .oneshot(authed_json(
            Method::POST,
            "/api/v1/profile/tokens",
            ALICE_SESSION,
            Some(json!({
                "name": "CI Deploy Token",
                "scopes": ["profile", "api:read"],
                "expires_in_days": 30
            })),
        ))
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created = read_json(create_resp).await;
    let plaintext = created["plaintext_token"].as_str().unwrap().to_owned();
    let pat_id = created["token"]["id"].as_str().unwrap().to_owned();
    let pat_hash = sha256_hex(&plaintext);
    assert!(plaintext.starts_with("idw_pat_"));
    assert_eq!(
        created["token"]["token_prefix"].as_str().unwrap(),
        &plaintext[..16]
    );
    assert!(created["token"].get("token_hash").is_none());

    // 4. Subsequent GET /api/v1/profile/tokens and GDPR export never leak plaintext or token_hash.
    let list_after = app
        .clone()
        .oneshot(authed_json(
            Method::GET,
            "/api/v1/profile/tokens",
            ALICE_SESSION,
            None,
        ))
        .await
        .unwrap();
    let list_after_str = serde_json::to_string(&read_json(list_after).await).unwrap();
    assert!(!list_after_str.contains(&plaintext));
    assert!(!list_after_str.contains(&pat_hash));

    let export_resp = app
        .clone()
        .oneshot(authed_json(
            Method::GET,
            "/api/v1/profile/export",
            ALICE_SESSION,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(export_resp.status(), StatusCode::OK);
    let export_json = read_json(export_resp).await;
    let export_str = serde_json::to_string(&export_json).unwrap();
    assert!(!export_str.contains(&plaintext));
    assert!(!export_str.contains(&pat_hash));
    assert_eq!(
        export_json["personal_access_tokens"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        export_json["personal_access_tokens"][0]["name"],
        "CI Deploy Token"
    );

    // 5. Introspection opt-in (1A):
    //    - Confidential client with allow_pat_introspection=false gets active: false.
    let mut denied_req = form_request("/oauth/introspect", &[("token", &plaintext)]);
    denied_req.headers_mut().insert(
        AUTHORIZATION,
        basic_auth(CLIENT_DENIED_ID, CLIENT_DENIED_SECRET)
            .parse()
            .unwrap(),
    );
    let denied_resp = app.clone().oneshot(denied_req).await.unwrap();
    assert_eq!(denied_resp.status(), StatusCode::OK);
    let denied_json = read_json(denied_resp).await;
    assert_eq!(denied_json["active"], false);
    assert!(denied_json.get("sub").is_none());

    //    - Confidential client with allow_pat_introspection=true gets full RFC 7662 metadata.
    let mut allowed_req = form_request("/oauth/introspect", &[("token", &plaintext)]);
    allowed_req.headers_mut().insert(
        AUTHORIZATION,
        basic_auth(CLIENT_ALLOWED_ID, CLIENT_ALLOWED_SECRET)
            .parse()
            .unwrap(),
    );
    let allowed_resp = app.clone().oneshot(allowed_req).await.unwrap();
    assert_eq!(allowed_resp.status(), StatusCode::OK);
    let allowed_json = read_json(allowed_resp).await;
    assert_eq!(allowed_json["active"], true);
    assert_eq!(allowed_json["token_type"], "personal_access_token");
    assert_eq!(allowed_json["sub"], h.alice_id.to_string());
    assert_eq!(allowed_json["username"], "pat_alice");
    assert_eq!(allowed_json["email"], "alice.pat@example.com");
    assert_eq!(allowed_json["scope"], "profile api:read");
    assert_eq!(allowed_json["jti"], pat_id);
    assert!(allowed_json["exp"].is_i64());
    assert!(allowed_json["iat"].is_i64());

    //    - InternalService bearer key also introspects PATs.
    let mut internal_req = form_request("/oauth/introspect", &[("token", &plaintext)]);
    internal_req.headers_mut().insert(
        AUTHORIZATION,
        format!("Bearer {INTERNAL_KEY}").parse().unwrap(),
    );
    let internal_resp = app.clone().oneshot(internal_req).await.unwrap();
    assert_eq!(internal_resp.status(), StatusCode::OK);
    assert_eq!(read_json(internal_resp).await["active"], true);

    // 6. Cross-user IDOR on DELETE /api/v1/profile/tokens/{id} -> 404, token stays active.
    let idor_resp = app
        .clone()
        .oneshot(authed_json(
            Method::DELETE,
            &format!("/api/v1/profile/tokens/{pat_id}"),
            BOB_SESSION,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(idor_resp.status(), StatusCode::NOT_FOUND);

    // 7. AccountStatusAuthPolicy: suspending Alice immediately makes her PAT inactive.
    {
        let mut tx = h.storage.begin().await.unwrap();
        let now = h.clock.now();
        tx.suspend_user(
            h.alice_id,
            None,
            Some("policy check"),
            false,
            Some(h.admin_id),
            now,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let mut susp_req = form_request("/oauth/introspect", &[("token", &plaintext)]);
    susp_req.headers_mut().insert(
        AUTHORIZATION,
        basic_auth(CLIENT_ALLOWED_ID, CLIENT_ALLOWED_SECRET)
            .parse()
            .unwrap(),
    );
    assert_eq!(
        read_json(app.clone().oneshot(susp_req).await.unwrap()).await["active"],
        false
    );

    // Unsuspend Alice -> active again.
    {
        let mut tx = h.storage.begin().await.unwrap();
        tx.unsuspend_user(h.alice_id, h.clock.now()).await.unwrap();
        tx.commit().await.unwrap();
    }
    let mut unsusp_req = form_request("/oauth/introspect", &[("token", &plaintext)]);
    unsusp_req.headers_mut().insert(
        AUTHORIZATION,
        basic_auth(CLIENT_ALLOWED_ID, CLIENT_ALLOWED_SECRET)
            .parse()
            .unwrap(),
    );
    assert_eq!(
        read_json(app.clone().oneshot(unsusp_req).await.unwrap()).await["active"],
        true
    );

    // 8. POST /oauth/revoke: unauthorized client returns 200 OK without revoking; authorized revokes.
    let mut rev_denied = form_request("/oauth/revoke", &[("token", &plaintext)]);
    rev_denied.headers_mut().insert(
        AUTHORIZATION,
        basic_auth(CLIENT_DENIED_ID, CLIENT_DENIED_SECRET)
            .parse()
            .unwrap(),
    );
    assert_eq!(
        app.clone().oneshot(rev_denied).await.unwrap().status(),
        StatusCode::OK
    );
    let mut check_still_active = form_request("/oauth/introspect", &[("token", &plaintext)]);
    check_still_active.headers_mut().insert(
        AUTHORIZATION,
        basic_auth(CLIENT_ALLOWED_ID, CLIENT_ALLOWED_SECRET)
            .parse()
            .unwrap(),
    );
    assert_eq!(
        read_json(app.clone().oneshot(check_still_active).await.unwrap()).await["active"],
        true
    );

    let mut rev_allowed = form_request("/oauth/revoke", &[("token", &plaintext)]);
    rev_allowed.headers_mut().insert(
        AUTHORIZATION,
        basic_auth(CLIENT_ALLOWED_ID, CLIENT_ALLOWED_SECRET)
            .parse()
            .unwrap(),
    );
    assert_eq!(
        app.clone().oneshot(rev_allowed).await.unwrap().status(),
        StatusCode::OK
    );
    let mut check_revoked = form_request("/oauth/introspect", &[("token", &plaintext)]);
    check_revoked.headers_mut().insert(
        AUTHORIZATION,
        basic_auth(CLIENT_ALLOWED_ID, CLIENT_ALLOWED_SECRET)
            .parse()
            .unwrap(),
    );
    assert_eq!(
        read_json(app.clone().oneshot(check_revoked).await.unwrap()).await["active"],
        false
    );
}

#[tokio::test]
async fn pat_step_up_cap_admin_controls_and_expiry() {
    let h = make_pat_harness().await;
    let app = build_router(h.state.clone());

    // Admin updates governance settings: max_active_per_user=2, allow_non_expiring=true, custom scope "billing:read".
    let gov_resp = app
        .clone()
        .oneshot(authed_json(
            Method::PUT,
            "/api/v1/admin/settings/governance",
            ADMIN_SESSION,
            Some(json!({
                "registration_mode": "open",
                "allowed_email_domains": [],
                "allow_existing_users_outside_domains": true,
                "pat_enabled": true,
                "pat_max_active_per_user": 2,
                "pat_max_ttl_days": 90,
                "pat_allow_non_expiring": true,
                "pat_custom_scopes": ["billing:read"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(gov_resp.status(), StatusCode::OK);

    // Public client cannot enable allow_pat_introspection via Admin API.
    let bad_public_patch = app
        .clone()
        .oneshot(authed_json(
            Method::PATCH,
            &format!("/api/v1/admin/clients/{CLIENT_PUBLIC_ID}"),
            ADMIN_SESSION,
            Some(json!({ "allow_pat_introspection": true })),
        ))
        .await
        .unwrap();
    assert_eq!(bad_public_patch.status(), StatusCode::BAD_REQUEST);

    // Create 2 PATs (one non-expiring, one 7-day) -> succeeds.
    let t1_resp = app
        .clone()
        .oneshot(authed_json(
            Method::POST,
            "/api/v1/profile/tokens",
            ALICE_SESSION,
            Some(json!({
                "name": "Permanent Token",
                "scopes": ["billing:read"],
                "expires_in_days": null
            })),
        ))
        .await
        .unwrap();
    assert_eq!(t1_resp.status(), StatusCode::CREATED);
    let t1_json = read_json(t1_resp).await;
    let t1_id = t1_json["token"]["id"].as_str().unwrap().to_owned();
    assert!(t1_json["token"].get("expires_at").is_none());

    let t2_resp = app
        .clone()
        .oneshot(authed_json(
            Method::POST,
            "/api/v1/profile/tokens",
            ALICE_SESSION,
            Some(json!({
                "name": "Short Token",
                "scopes": ["profile"],
                "expires_in_days": 7
            })),
        ))
        .await
        .unwrap();
    assert_eq!(t2_resp.status(), StatusCode::CREATED);
    let t2_json = read_json(t2_resp).await;
    let t2_plaintext = t2_json["plaintext_token"].as_str().unwrap().to_owned();

    // 3rd active PAT hits cap -> 409 Conflict.
    let t3_resp = app
        .clone()
        .oneshot(authed_json(
            Method::POST,
            "/api/v1/profile/tokens",
            ALICE_SESSION,
            Some(json!({
                "name": "Over Cap",
                "scopes": ["profile"],
                "expires_in_days": 7
            })),
        ))
        .await
        .unwrap();
    assert_eq!(t3_resp.status(), StatusCode::CONFLICT);
    assert_eq!(read_json(t3_resp).await["code"], "pat_limit_reached");

    // Admin lists Alice's tokens and revokes t1.
    let admin_list = app
        .clone()
        .oneshot(authed_json(
            Method::GET,
            &format!("/api/v1/admin/users/{}/tokens", h.alice_id),
            ADMIN_SESSION,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(admin_list.status(), StatusCode::OK);
    assert_eq!(
        read_json(admin_list).await["tokens"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let admin_revoke = app
        .clone()
        .oneshot(authed_json(
            Method::DELETE,
            &format!("/api/v1/admin/users/{}/tokens/{t1_id}", h.alice_id),
            ADMIN_SESSION,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(admin_revoke.status(), StatusCode::OK);
    assert_eq!(read_json(admin_revoke).await["revoked"], true);

    // Advance clock past sensitive_action_max_age_secs (300s) -> Step-Up required on create!
    h.clock.advance(Duration::seconds(600));
    let stale_step_up = app
        .clone()
        .oneshot(authed_json(
            Method::POST,
            "/api/v1/profile/tokens",
            ALICE_SESSION,
            Some(json!({
                "name": "Needs Step Up",
                "scopes": ["profile"],
                "expires_in_days": 7
            })),
        ))
        .await
        .unwrap();
    assert_eq!(stale_step_up.status(), StatusCode::FORBIDDEN);
    assert_eq!(read_json(stale_step_up).await["code"], "step_up_required");

    // Bob's revoke-all works cleanly before session expiry.
    let revoke_all = app
        .clone()
        .oneshot(authed_json(
            Method::POST,
            "/api/v1/profile/tokens/revoke-all",
            BOB_SESSION,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(revoke_all.status(), StatusCode::OK);
    assert_eq!(read_json(revoke_all).await["revoked_count"], 0);

    // Advance clock past 7 days -> t2 expires and introspects as inactive.
    h.clock.advance(Duration::days(8));
    let mut exp_req = form_request("/oauth/introspect", &[("token", &t2_plaintext)]);
    exp_req.headers_mut().insert(
        AUTHORIZATION,
        basic_auth(CLIENT_ALLOWED_ID, CLIENT_ALLOWED_SECRET)
            .parse()
            .unwrap(),
    );
    assert_eq!(
        read_json(app.clone().oneshot(exp_req).await.unwrap()).await["active"],
        false
    );
}

#[tokio::test]
async fn pat_creation_sets_no_store_cache_headers_and_redacts_debug() {
    let h = make_pat_harness().await;
    let app = build_router(h.state.clone());

    let create_resp = app
        .oneshot(authed_json(
            Method::POST,
            "/api/v1/profile/tokens",
            ALICE_SESSION,
            Some(json!({
                "name": "Cache Control PAT",
                "scopes": ["profile"],
                "expires_in_days": 7
            })),
        ))
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    assert_eq!(
        create_resp
            .headers()
            .get(axum::http::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        create_resp
            .headers()
            .get(axum::http::header::PRAGMA)
            .and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );

    let body = read_json(create_resp).await;
    let plaintext = body["plaintext_token"].as_str().unwrap().to_owned();
    let sample_resp = idwick_server::routes::v1::pat::CreatePersonalAccessTokenResponse {
        token: idwick_server::routes::v1::pat::PersonalAccessTokenDto {
            id: uuid::Uuid::nil(),
            name: "Cache Control PAT".to_owned(),
            token_prefix: "idw_pat_test".to_owned(),
            scopes: vec!["profile".to_owned()],
            status: "active".to_owned(),
            expires_at: None,
            last_used_at: None,
            last_used_ip: None,
            last_used_location: None,
            created_at: h.clock.now(),
            revoked_at: None,
        },
        plaintext_token: plaintext.clone(),
    };
    let debug_out = format!("{sample_resp:?}");
    assert!(
        !debug_out.contains(&plaintext),
        "CreatePersonalAccessTokenResponse Debug must redact plaintext_token"
    );
    assert!(debug_out.contains("[REDACTED]"));
}
