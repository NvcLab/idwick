use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::Router;
use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, COOKIE, ORIGIN};
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{
    DEFAULT_OAUTH_GRANTS, OAuthClient, RefreshToken, Session, User, UserIdentity, UserRole,
};
use idwick_core::events::RecordingEventBus;
use idwick_core::ids::{ClientId, IdentityId, RefreshTokenId, SessionId, TokenFamilyId, UserId};
use idwick_core::ports::Storage;
use idwick_core::secrets::SecretString;
use idwick_crypto::{
    AesGcmCipher, KeyManager, KeyRotationPolicy, SigningAlgorithm, generate_master_key, sha256_hex,
    verify_client_secret_hash,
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

use crate::common::TEST_ISSUER;

const CSRF_TOKEN: &str = "test-csrf-token-admin-1234567890";

struct TestHarness {
    app: Router,
    storage: Arc<MemoryStorage>,
    clock: Arc<FakeClock>,
}

async fn setup_harness() -> TestHarness {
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
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

#[tokio::test]
async fn admin_routes_enforce_401_and_403_fail_closed() {
    let harness = setup_harness().await;
    let regular = seed_user_with_session(
        &harness,
        "alice",
        "alice@example.com",
        UserRole::User,
        "alice-session-token",
    )
    .await;

    // Unauthenticated -> 401
    let (status, body) = send_json(
        &harness.app,
        Method::GET,
        "/api/v1/admin/users",
        None,
        false,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["code"], "unauthorized");

    // Authenticated regular user -> 403 Forbidden across read & write endpoints
    let endpoints = [
        (Method::GET, "/api/v1/admin/clients", None),
        (Method::GET, "/api/v1/admin/users", None),
        (Method::GET, "/api/v1/admin/audit-logs", None),
        (
            Method::POST,
            "/api/v1/admin/clients",
            Some(json!({
                "client_id": "evil-client",
                "name": "Evil",
                "redirect_uris": ["https://app.example.com/cb"],
                "is_public": true
            })),
        ),
        (
            Method::PATCH,
            &format!("/api/v1/admin/users/{}/role", regular.id.as_uuid()),
            Some(json!({ "role": "admin" })),
        ),
    ];

    for (method, path, payload) in endpoints {
        let (status, body) = send_json(
            &harness.app,
            method,
            path,
            Some("alice-session-token"),
            true,
            payload,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "path {path} must reject non-admin"
        );
        assert_eq!(body["code"], "admin_required");
    }
}

#[tokio::test]
async fn admin_client_crud_secret_rotation_and_audit_logs() {
    let harness = setup_harness().await;
    let admin = seed_user_with_session(
        &harness,
        "root",
        "root@example.com",
        UserRole::Admin,
        "admin-session-token",
    )
    .await;

    // Missing CSRF on mutation -> 403
    let (status, body) = send_json(
        &harness.app,
        Method::POST,
        "/api/v1/admin/clients",
        Some("admin-session-token"),
        false,
        Some(json!({
            "client_id": "app-1",
            "name": "App 1",
            "redirect_uris": ["https://app.example.com/callback"],
            "is_public": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], "csrf_invalid");

    // Wildcard redirect_uri rejected -> 400
    let (status, body) = send_json(
        &harness.app,
        Method::POST,
        "/api/v1/admin/clients",
        Some("admin-session-token"),
        true,
        Some(json!({
            "client_id": "bad-client",
            "name": "Bad",
            "redirect_uris": ["https://*.example.com/callback"],
            "is_public": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "invalid_redirect_uri");

    // Create confidential client -> 201 + plaintext secret returned ONCE
    let (status, created) = send_json(
        &harness.app,
        Method::POST,
        "/api/v1/admin/clients",
        Some("admin-session-token"),
        true,
        Some(json!({
            "client_id": "app-conf",
            "name": "Confidential App",
            "redirect_uris": ["https://app.example.com/callback"],
            "allowed_scopes": ["openid", "profile", "email"],
            "is_public": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let initial_secret = created["client_secret"].as_str().unwrap().to_owned();
    assert!(initial_secret.len() >= 43);
    assert_eq!(created["client"]["has_secret"], true);

    // Verify stored hash matches initial secret and GET never returns secret
    let mut tx = harness.storage.begin().await.unwrap();
    let stored = tx
        .find_oauth_client(&ClientId::new("app-conf").unwrap())
        .await
        .unwrap()
        .unwrap();
    tx.commit().await.unwrap();
    assert!(verify_client_secret_hash(
        &SecretString::from(initial_secret.clone()),
        stored.client_secret_hash.as_ref().unwrap()
    ));

    let (status, fetched) = send_json(
        &harness.app,
        Method::GET,
        "/api/v1/admin/clients/app-conf",
        Some("admin-session-token"),
        false,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(fetched.get("client_secret").is_none());
    assert!(fetched.get("client_secret_hash").is_none());

    // Duplicate client_id -> 409 Conflict
    let (status, _) = send_json(
        &harness.app,
        Method::POST,
        "/api/v1/admin/clients",
        Some("admin-session-token"),
        true,
        Some(json!({
            "client_id": "app-conf",
            "name": "Dup",
            "redirect_uris": ["https://app.example.com/callback"],
            "is_public": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Patch client metadata
    let (status, patched) = send_json(
        &harness.app,
        Method::PATCH,
        "/api/v1/admin/clients/app-conf",
        Some("admin-session-token"),
        true,
        Some(json!({
            "name": "Confidential App Renamed",
            "redirect_uris": ["https://app.example.com/cb2"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(patched["name"], "Confidential App Renamed");

    // Rotate secret -> returns new secret and invalidates old one
    let (status, rotated) = send_json(
        &harness.app,
        Method::POST,
        "/api/v1/admin/clients/app-conf/rotate-secret",
        Some("admin-session-token"),
        true,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let new_secret = rotated["client_secret"].as_str().unwrap().to_owned();
    assert_ne!(new_secret, initial_secret);

    let mut tx = harness.storage.begin().await.unwrap();
    let stored_after = tx
        .find_oauth_client(&ClientId::new("app-conf").unwrap())
        .await
        .unwrap()
        .unwrap();
    tx.commit().await.unwrap();
    assert!(!verify_client_secret_hash(
        &SecretString::from(initial_secret),
        stored_after.client_secret_hash.as_ref().unwrap()
    ));
    assert!(verify_client_secret_hash(
        &SecretString::from(new_secret),
        stored_after.client_secret_hash.as_ref().unwrap()
    ));

    // Create public client -> no secret & rotate-secret rejected with 400
    let (status, pub_created) = send_json(
        &harness.app,
        Method::POST,
        "/api/v1/admin/clients",
        Some("admin-session-token"),
        true,
        Some(json!({
            "client_id": "app-pub",
            "name": "Public SPA",
            "redirect_uris": ["https://spa.example.com/cb"],
            "is_public": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(pub_created.get("client_secret").is_none());

    let (status, err_body) = send_json(
        &harness.app,
        Method::POST,
        "/api/v1/admin/clients/app-pub/rotate-secret",
        Some("admin-session-token"),
        true,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err_body["code"], "public_client_no_secret");

    // Delete confidential client
    let (status, del) = send_json(
        &harness.app,
        Method::DELETE,
        "/api/v1/admin/clients/app-conf",
        Some("admin-session-token"),
        true,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(del["deleted"], true);

    // Verify transactional audit logs recorded all mutations
    let (status, audit) = send_json(
        &harness.app,
        Method::GET,
        &format!("/api/v1/admin/audit-logs?user_id={}", admin.id.as_uuid()),
        Some("admin-session-token"),
        false,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let event_types: Vec<&str> = audit["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["event_type"].as_str().unwrap())
        .collect();
    assert!(event_types.contains(&"admin.client_created"));
    assert!(event_types.contains(&"admin.client_updated"));
    assert!(event_types.contains(&"admin.client_secret_rotated"));
    assert!(event_types.contains(&"admin.client_deleted"));
}

#[tokio::test]
async fn admin_users_role_protection_and_force_revoke_sessions() {
    let harness = setup_harness().await;
    let admin = seed_user_with_session(
        &harness,
        "admin1",
        "admin1@example.com",
        UserRole::Admin,
        "admin1-session",
    )
    .await;
    let bob = seed_user_with_session(
        &harness,
        "bob",
        "bob@example.com",
        UserRole::User,
        "bob-session",
    )
    .await;

    // Self-demotion / last-admin protection -> 409 Conflict
    let (status, body) = send_json(
        &harness.app,
        Method::PATCH,
        &format!("/api/v1/admin/users/{}/role", admin.id.as_uuid()),
        Some("admin1-session"),
        true,
        Some(json!({ "role": "user" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "self_demotion_forbidden");

    // Promote bob to admin -> 200
    let (status, promoted) = send_json(
        &harness.app,
        Method::PATCH,
        &format!("/api/v1/admin/users/{}/role", bob.id.as_uuid()),
        Some("admin1-session"),
        true,
        Some(json!({ "role": "admin" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(promoted["user"]["role"], "admin");

    // Demote bob back to user -> 200 (admin1 still exists)
    let (status, demoted) = send_json(
        &harness.app,
        Method::PATCH,
        &format!("/api/v1/admin/users/{}/role", bob.id.as_uuid()),
        Some("admin1-session"),
        true,
        Some(json!({ "role": "user" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(demoted["user"]["role"], "user");

    // List users with filter
    let (status, list) = send_json(
        &harness.app,
        Method::GET,
        "/api/v1/admin/users?q=bob&role=user&limit=10&offset=0",
        Some("admin1-session"),
        false,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["total"], 1);
    assert_eq!(list["users"][0]["username"], "bob");

    // User detail includes identities and sessions
    let (status, detail) = send_json(
        &harness.app,
        Method::GET,
        &format!("/api/v1/admin/users/{}", bob.id.as_uuid()),
        Some("admin1-session"),
        false,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail["user"]["identities"].as_array().unwrap().len(), 1);
    assert_eq!(detail["sessions"].as_array().unwrap().len(), 1);

    // Seed an active refresh token for bob to confirm admin force-revoke revokes refresh tokens too.
    let now = harness.clock.now();
    {
        let mut tx = harness.storage.begin().await.unwrap();
        let cid = ClientId::new("admin-revoke-rt-client").unwrap();
        tx.create_oauth_client(&OAuthClient {
            client_id: cid.clone(),
            name: "Revoke RT Client".into(),
            client_secret_hash: None,
            redirect_uris: vec!["https://app.example.com/cb".into()],
            post_logout_redirect_uris: vec![],
            allowed_scopes: vec!["openid".into()],
            allowed_grants: DEFAULT_OAUTH_GRANTS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            signing_algorithm: SigningAlgorithm::EdDsa,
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
        })
        .await
        .unwrap();
        tx.create_refresh_token(&RefreshToken {
            id: RefreshTokenId::new_at(now),
            family_id: TokenFamilyId::new_at(now),
            user_id: bob.id,
            client_id: cid,
            token_hash: SecretString::from("bob-active-rt-hash".to_owned()),
            scopes: vec!["openid".into()],
            resource: None,
            expires_at: now + Duration::hours(1),
            used_at: None,
            revoked_at: None,
            created_at: now,
        })
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // Force-revoke bob's sessions
    let (status, revoked) = send_json(
        &harness.app,
        Method::POST,
        &format!("/api/v1/admin/users/{}/revoke-sessions", bob.id.as_uuid()),
        Some("admin1-session"),
        true,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(revoked["revoked_count"], 1);

    // Bob's refresh token must also be revoked in the same transaction.
    {
        let mut tx = harness.storage.begin().await.unwrap();
        let rt = tx
            .find_refresh_token_by_hash("bob-active-rt-hash")
            .await
            .unwrap()
            .unwrap();
        assert!(
            rt.revoked_at.is_some(),
            "admin force-revoke must revoke all user refresh tokens"
        );
        tx.commit().await.unwrap();
    }

    // Bob's session is now rejected on /api/v1/profile
    let (status, _) = send_json(
        &harness.app,
        Method::GET,
        "/api/v1/profile",
        Some("bob-session"),
        false,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn openapi_schema_documents_admin_forward_auth_and_internal_routes() {
    let harness = setup_harness().await;
    let (status, spec) = send_json(
        &harness.app,
        Method::GET,
        "/openapi.json",
        None,
        false,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(spec["info"]["version"], env!("CARGO_PKG_VERSION"));

    let paths = spec["paths"].as_object().unwrap();
    for expected in [
        "/api/v1/admin/clients",
        "/api/v1/admin/clients/{client_id}",
        "/api/v1/admin/clients/{client_id}/rotate-secret",
        "/api/v1/admin/users",
        "/api/v1/admin/users/{id}",
        "/api/v1/admin/users/{id}/role",
        "/api/v1/admin/users/{id}/revoke-sessions",
        "/api/v1/admin/audit-logs",
        "/api/v1/auth/forward",
        "/api/v1/profile/identities/email/start",
        "/api/v1/profile/identities/email/confirm",
        "/internal/users/batch",
    ] {
        assert!(
            paths.contains_key(expected),
            "OpenAPI schema missing expected path: {expected}"
        );
    }
}

#[tokio::test]
async fn admin_client_allowed_grants_and_signing_algorithm_validation() {
    let harness = setup_harness().await;
    let _admin = seed_user_with_session(
        &harness,
        "root-grants",
        "root-grants@example.com",
        UserRole::Admin,
        "admin-grants-session",
    )
    .await;

    // 1. Confidential M2M client with client_credentials, empty redirect_uris, custom scopes, RS256 -> 201
    let (status, created) = send_json(
        &harness.app,
        Method::POST,
        "/api/v1/admin/clients",
        Some("admin-grants-session"),
        true,
        Some(json!({
            "client_id": "m2m-service",
            "name": "M2M Service",
            "redirect_uris": [],
            "allowed_scopes": ["api:read"],
            "allowed_grants": ["client_credentials"],
            "signing_algorithm": "RS256",
            "is_public": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "body: {created}");
    assert_eq!(created["client"]["client_id"], "m2m-service");
    assert_eq!(created["client"]["redirect_uris"], json!([]));
    assert_eq!(created["client"]["allowed_scopes"], json!(["api:read"]));
    assert_eq!(
        created["client"]["allowed_grants"],
        json!(["client_credentials"])
    );
    assert_eq!(created["client"]["signing_algorithm"], "RS256");
    assert_eq!(created["client"]["has_secret"], true);

    // GET returns persisted allowed_grants and signing_algorithm
    let (status, fetched) = send_json(
        &harness.app,
        Method::GET,
        "/api/v1/admin/clients/m2m-service",
        Some("admin-grants-session"),
        false,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fetched["allowed_grants"], json!(["client_credentials"]));
    assert_eq!(fetched["signing_algorithm"], "RS256");

    // 2. Confidential M2M client without authorization_code allows empty allowed_scopes without forcing "openid"
    let (status, m2m_empty_scopes) = send_json(
        &harness.app,
        Method::POST,
        "/api/v1/admin/clients",
        Some("admin-grants-session"),
        true,
        Some(json!({
            "client_id": "m2m-empty-scopes",
            "name": "M2M Empty Scopes",
            "allowed_grants": ["client_credentials"],
            "is_public": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "body: {m2m_empty_scopes}");
    assert_eq!(m2m_empty_scopes["client"]["redirect_uris"], json!([]));
    assert_eq!(m2m_empty_scopes["client"]["allowed_scopes"], json!([]));
    assert_eq!(m2m_empty_scopes["client"]["signing_algorithm"], "EdDSA");

    // 3. Public client with client_credentials -> 400
    let (status, body) = send_json(
        &harness.app,
        Method::POST,
        "/api/v1/admin/clients",
        Some("admin-grants-session"),
        true,
        Some(json!({
            "client_id": "public-m2m-bad",
            "name": "Public M2M",
            "redirect_uris": [],
            "allowed_grants": ["client_credentials"],
            "is_public": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert_eq!(body["code"], "invalid_grants");

    // 4. Default grants (authorization_code + refresh_token): empty redirect_uris fails with 400
    let (status, body) = send_json(
        &harness.app,
        Method::POST,
        "/api/v1/admin/clients",
        Some("admin-grants-session"),
        true,
        Some(json!({
            "client_id": "authcode-no-redirect",
            "name": "AuthCode No Redirect",
            "redirect_uris": [],
            "is_public": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert_eq!(body["code"], "invalid_redirect_uri");

    // 5. Default grants with valid redirect_uri and omitted allowed_scopes defaults to ["openid"], ["authorization_code", "refresh_token"], "EdDSA"
    let (status, default_client) = send_json(
        &harness.app,
        Method::POST,
        "/api/v1/admin/clients",
        Some("admin-grants-session"),
        true,
        Some(json!({
            "client_id": "web-default",
            "name": "Web Default",
            "redirect_uris": ["https://web.example.com/callback"],
            "is_public": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "body: {default_client}");
    assert_eq!(
        default_client["client"]["allowed_scopes"],
        json!(["openid"])
    );
    assert_eq!(
        default_client["client"]["allowed_grants"],
        json!(["authorization_code", "refresh_token"])
    );
    assert_eq!(default_client["client"]["signing_algorithm"], "EdDSA");

    // 6. Update existing client to ES256 and add device_code grant (with duplicate dedup) -> 200
    let (status, updated) = send_json(
        &harness.app,
        Method::PATCH,
        "/api/v1/admin/clients/web-default",
        Some("admin-grants-session"),
        true,
        Some(json!({
            "signing_algorithm": "ES256",
            "allowed_grants": [
                "authorization_code",
                "refresh_token",
                "urn:ietf:params:oauth:grant-type:device_code",
                "refresh_token"
            ]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {updated}");
    assert_eq!(updated["signing_algorithm"], "ES256");
    assert_eq!(
        updated["allowed_grants"],
        json!([
            "authorization_code",
            "refresh_token",
            "urn:ietf:params:oauth:grant-type:device_code"
        ])
    );

    // 7. Invalid signing_algorithm on update -> 400
    let (status, body) = send_json(
        &harness.app,
        Method::PATCH,
        "/api/v1/admin/clients/web-default",
        Some("admin-grants-session"),
        true,
        Some(json!({
            "signing_algorithm": "HS256"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert_eq!(body["code"], "invalid_signing_algorithm");

    // 8. Unknown grant on update -> 400
    let (status, body) = send_json(
        &harness.app,
        Method::PATCH,
        "/api/v1/admin/clients/web-default",
        Some("admin-grants-session"),
        true,
        Some(json!({
            "allowed_grants": ["implicit"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert_eq!(body["code"], "invalid_grants");

    // 9. Empty allowed_grants on update -> 400
    let (status, body) = send_json(
        &harness.app,
        Method::PATCH,
        "/api/v1/admin/clients/web-default",
        Some("admin-grants-session"),
        true,
        Some(json!({
            "allowed_grants": []
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert_eq!(body["code"], "invalid_grants");

    // 10. Updating M2M client (redirect_uris: []) to add authorization_code without redirect_uris -> 400
    let (status, body) = send_json(
        &harness.app,
        Method::PATCH,
        "/api/v1/admin/clients/m2m-service",
        Some("admin-grants-session"),
        true,
        Some(json!({
            "allowed_grants": ["authorization_code"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert_eq!(body["code"], "invalid_redirect_uri");

    // 11. Updating public client to add client_credentials -> 400
    let (status, pub_created) = send_json(
        &harness.app,
        Method::POST,
        "/api/v1/admin/clients",
        Some("admin-grants-session"),
        true,
        Some(json!({
            "client_id": "spa-public",
            "name": "SPA Public",
            "redirect_uris": ["https://spa.example.com/cb"],
            "is_public": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "body: {pub_created}");

    let (status, body) = send_json(
        &harness.app,
        Method::PATCH,
        "/api/v1/admin/clients/spa-public",
        Some("admin-grants-session"),
        true,
        Some(json!({
            "allowed_grants": ["authorization_code", "client_credentials"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert_eq!(body["code"], "invalid_grants");
}

#[tokio::test]
async fn admin_client_backchannel_logout_uri_enforces_ssrf_policy() {
    let harness = setup_harness().await;
    seed_user_with_session(
        &harness,
        "admin-bcl-ssrf",
        "admin-bcl-ssrf@example.com",
        UserRole::Admin,
        "admin-bcl-ssrf-session",
    )
    .await;

    // Blocked private/loopback/metadata/NAT64/HTTP backchannel_logout_uri rejected on create.
    for blocked in [
        "http://127.0.0.1:8080/bcl",
        "https://169.254.169.254/latest/meta-data/",
        "https://localhost/bcl",
        "https://[64:ff9b::169.254.169.254]/bcl",
        "http://rp.example.com/bcl",
    ] {
        let (status, body) = send_json(
            &harness.app,
            Method::POST,
            "/api/v1/admin/clients",
            Some("admin-bcl-ssrf-session"),
            true,
            Some(json!({
                "client_id": "ssrf-bcl-client",
                "name": "SSRF BCL Client",
                "redirect_uris": ["https://rp.example.com/cb"],
                "backchannel_logout_uri": blocked,
                "is_public": true
            })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "expected 400 for blocked backchannel_logout_uri '{blocked}', got {body}"
        );
        assert_eq!(body["code"], "invalid_backchannel_logout_uri");
    }

    // Valid public HTTPS backchannel_logout_uri succeeds on create.
    let (status, created) = send_json(
        &harness.app,
        Method::POST,
        "/api/v1/admin/clients",
        Some("admin-bcl-ssrf-session"),
        true,
        Some(json!({
            "client_id": "valid-bcl-client",
            "name": "Valid BCL Client",
            "redirect_uris": ["https://rp.example.com/cb"],
            "backchannel_logout_uri": "https://rp.example.com/backchannel-logout",
            "is_public": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "body: {created}");

    // Updating backchannel_logout_uri to a blocked internal IP fails fast with 400.
    let (status, body) = send_json(
        &harness.app,
        Method::PATCH,
        "/api/v1/admin/clients/valid-bcl-client",
        Some("admin-bcl-ssrf-session"),
        true,
        Some(json!({
            "backchannel_logout_uri": "https://10.0.0.1/bcl"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert_eq!(body["code"], "invalid_backchannel_logout_uri");
}
