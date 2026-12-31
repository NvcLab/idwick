use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{
    DEFAULT_OAUTH_GRANTS, OAuthClient, OUTBOX_TOPIC_BACKCHANNEL_LOGOUT, OidcClientSession, Session,
    SigningAlgorithm, User, UserRole,
};
use idwick_core::events::NoopEventBus;
use idwick_core::ids::{ClientId, ClientSessionId, SessionId, UserId};
use idwick_core::ports::{AuthPolicy, CacheStore, ClaimsEnricher, NoopAuthPolicy, Storage};
use idwick_core::secrets::SecretString;
use idwick_crypto::{
    AesGcmCipher, KekFormat, KeyManager, KeyRotationPolicy, generate_master_key, sha256_hex,
};
use idwick_oidc::{OidcService, RbacClaimsEnricher};
use idwick_providers::ProviderRegistry;
use idwick_server::config::{ImpersonationMode, RuntimeConfig};
use idwick_server::http::rate_limit::HybridRateLimiter;
use idwick_server::routes::router;
use idwick_server::state::AppState;
use idwick_storage::{MemoryCache, MemoryStorage};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;

const ISSUER: &str = "https://auth.example.com";
const CSRF: &str = "csrf-test-token-123456";

struct TestEnv {
    clock: Arc<FakeClock>,
    storage: Arc<MemoryStorage>,
    app: axum::Router,
    admin_user: User,
    admin_cookie: String,
    target_user: User,
    target_cookie: String,
    other_admin: User,
}

async fn setup_env(mode: ImpersonationMode, allow_admin_target: bool) -> TestEnv {
    let now = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
    let clock = Arc::new(FakeClock::new(now));
    let storage = Arc::new(MemoryStorage::new());
    let cache = Arc::new(MemoryCache::with_clock(Arc::clone(&clock) as Arc<dyn Clock>));
    let kek = generate_master_key(KekFormat::Hex).unwrap();
    let cipher = Arc::new(AesGcmCipher::from_single_key(1, &kek).unwrap());
    let key_manager = Arc::new(KeyManager::new(
        Arc::clone(&storage) as Arc<dyn Storage>,
        cipher,
        Arc::clone(&clock) as Arc<dyn Clock>,
        KeyRotationPolicy::default(),
    ));
    key_manager.bootstrap().await.unwrap();

    let mut runtime = RuntimeConfig::for_issuer(ISSUER).unwrap();
    runtime.impersonation.mode = mode;
    runtime.impersonation.allow_admin_target = allow_admin_target;
    runtime.rate_limit.auth_max_requests = 500;
    let rate_limiter = Arc::new(HybridRateLimiter::new(&runtime.rate_limit));

    let enricher: Arc<dyn ClaimsEnricher> = Arc::new(RbacClaimsEnricher::new(
        Arc::clone(&storage) as Arc<dyn Storage>
    ));
    let policy: Arc<dyn AuthPolicy> = Arc::new(NoopAuthPolicy);
    let events: Arc<dyn idwick_core::events::EventBus> = Arc::new(NoopEventBus);
    let oidc = Arc::new(OidcService::with_hooks(
        Arc::clone(&storage) as Arc<dyn Storage>,
        Arc::clone(&cache) as Arc<dyn CacheStore>,
        Arc::clone(&key_manager),
        Arc::clone(&clock) as Arc<dyn Clock>,
        Arc::clone(&events),
        enricher,
        policy,
    ));

    let state = AppState {
        storage: Arc::clone(&storage) as Arc<dyn Storage>,
        cache: Arc::clone(&cache) as Arc<dyn CacheStore>,
        key_manager,
        clock: Arc::clone(&clock) as Arc<dyn Clock>,
        oidc,
        events,
        providers: Arc::new(ProviderRegistry::new()),
        geoip: std::sync::Arc::new(idwick_core::NoopGeoIpLookup),
        runtime_config: Arc::new(ArcSwap::from_pointee(runtime)),
        rate_limiter,
        metrics: Arc::new(idwick_server::observability::Metrics::new()),
        session_events: Arc::new(idwick_server::session_events::SessionEventHub::in_memory()),
        outbox_wake: Arc::new(tokio::sync::Notify::new()),
    };

    let admin_user = User {
        id: UserId::new_at(now),
        username: Some("admin".into()),
        display_name: Some("Admin One".into()),
        avatar_url: None,
        email: Some("admin@example.com".into()),
        email_verified_at: Some(now),
        role: UserRole::Admin,
        status: idwick_core::domain::UserAccountStatus::Active,
        suspended_until: None,
        suspended_reason: None,
        suspended_reason_public: false,
        suspended_by: None,
        suspended_at: None,
        deletion_requested_at: None,
        scheduled_deletion_at: None,
        locale: None,
        zoneinfo: None,
        preferences: json!({}),
        created_at: now,
        updated_at: now,
    };
    let target_user = User {
        id: UserId::new_at(now + Duration::seconds(1)),
        username: Some("alice".into()),
        display_name: Some("Alice Target".into()),
        avatar_url: None,
        email: Some("alice@example.com".into()),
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
        locale: None,
        zoneinfo: None,
        preferences: json!({"department": "sales"}),
        created_at: now,
        updated_at: now,
    };
    let other_admin = User {
        id: UserId::new_at(now + Duration::seconds(2)),
        username: Some("admin2".into()),
        display_name: Some("Admin Two".into()),
        avatar_url: None,
        email: Some("admin2@example.com".into()),
        email_verified_at: Some(now),
        role: UserRole::Admin,
        status: idwick_core::domain::UserAccountStatus::Active,
        suspended_until: None,
        suspended_reason: None,
        suspended_reason_public: false,
        suspended_by: None,
        suspended_at: None,
        deletion_requested_at: None,
        scheduled_deletion_at: None,
        locale: None,
        zoneinfo: None,
        preferences: json!({}),
        created_at: now,
        updated_at: now,
    };

    let admin_tok = "admin-session-token";
    let target_tok = "target-session-token";

    let mut tx = storage.begin().await.unwrap();
    tx.create_user(&admin_user).await.unwrap();
    tx.create_user(&target_user).await.unwrap();
    tx.create_user(&other_admin).await.unwrap();
    tx.create_oauth_client(&OAuthClient {
        client_id: ClientId::new("billing-app").unwrap(),
        name: "Billing".into(),
        client_secret_hash: None,
        redirect_uris: vec!["https://billing.example.com/cb".into()],
        post_logout_redirect_uris: vec![],
        allowed_scopes: vec!["openid".into(), "roles".into()],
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
    tx.create_session(&Session {
        id: SessionId::new_at(now),
        user_id: admin_user.id,
        session_hash: SecretString::from(sha256_hex(admin_tok)),
        user_agent: None,
        ip_address: None,
        amr: vec!["pwd".into()],
        auth_time: now,
        acr: idwick_core::domain::ACR_AAL1.to_owned(),
        step_up_at: None,
        impersonated_by: None,
        impersonation_reason: None,
        last_seen_at: now,
        expires_at: now + Duration::hours(2),
        revoked_at: None,
        created_at: now,
    })
    .await
    .unwrap();
    tx.create_session(&Session {
        id: SessionId::new_at(now + Duration::seconds(1)),
        user_id: target_user.id,
        session_hash: SecretString::from(sha256_hex(target_tok)),
        user_agent: None,
        ip_address: None,
        amr: vec!["pwd".into()],
        auth_time: now,
        acr: idwick_core::domain::ACR_AAL1.to_owned(),
        step_up_at: None,
        impersonated_by: None,
        impersonation_reason: None,
        last_seen_at: now,
        expires_at: now + Duration::hours(2),
        revoked_at: None,
        created_at: now,
    })
    .await
    .unwrap();
    tx.commit().await.unwrap();

    TestEnv {
        clock,
        storage,
        app: router(state),
        admin_user,
        admin_cookie: format!("idwick_session={admin_tok}; idwick_csrf={CSRF}"),
        target_user,
        target_cookie: format!("idwick_session={target_tok}; idwick_csrf={CSRF}"),
        other_admin,
    }
}

async fn json_req(
    app: &axum::Router,
    method: Method,
    uri: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Value, Vec<String>) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(COOKIE, cookie)
        .header(ORIGIN, ISSUER)
        .header("x-csrf-token", CSRF);
    let body = if let Some(val) = body {
        builder = builder.header(CONTENT_TYPE, "application/json");
        Body::from(serde_json::to_vec(&val).unwrap())
    } else {
        Body::empty()
    };
    let resp = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let set_cookies: Vec<String> = resp
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_owned))
        .collect();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json_val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json_val, set_cookies)
}

fn extract_cookie_pair(set_cookies: &[String], name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    set_cookies.iter().find_map(|hdr| {
        let first = hdr.split(';').next()?.trim();
        if first.starts_with(&prefix) {
            Some(first.to_owned())
        } else {
            None
        }
    })
}

#[tokio::test]
async fn admin_rbac_roles_and_custom_claims_validation() {
    let env = setup_env(ImpersonationMode::Disabled, false).await;

    // Grant per-client role.
    let (status, body, _) = json_req(
        &env.app,
        Method::POST,
        &format!("/api/v1/admin/users/{}/roles", env.target_user.id),
        &env.admin_cookie,
        Some(json!({"client_id": "billing-app", "role": "invoice:editor"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["role"], "invoice:editor");

    // Duplicate grant returns 409.
    let (status, _, _) = json_req(
        &env.app,
        Method::POST,
        &format!("/api/v1/admin/users/{}/roles", env.target_user.id),
        &env.admin_cookie,
        Some(json!({"client_id": "billing-app", "role": "invoice:editor"})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Client overview lists the assignment.
    let (status, overview, _) = json_req(
        &env.app,
        Method::GET,
        "/api/v1/admin/clients/billing-app/roles",
        &env.admin_cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(overview["assignments"].as_array().unwrap().len(), 1);
    assert_eq!(overview["assignments"][0]["username"], "alice");

    // Attempting to configure reserved JWT claim `act` on client is rejected with 400.
    let (status, _, _) = json_req(
        &env.app,
        Method::PATCH,
        "/api/v1/admin/clients/billing-app",
        &env.admin_cookie,
        Some(json!({
            "custom_claims_config": {
                "include_roles_without_scope": true,
                "include_global_role": true,
                "mappings": [{
                    "claim": "act",
                    "source": {"type": "username"},
                    "targets": ["access_token"]
                }]
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Revoke role succeeds.
    let (status, body, _) = json_req(
        &env.app,
        Method::DELETE,
        &format!(
            "/api/v1/admin/users/{}/roles/billing-app/invoice:editor",
            env.target_user.id
        ),
        &env.admin_cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["revoked"], true);
}

#[tokio::test]
async fn impersonation_is_rejected_in_disabled_mode() {
    let env = setup_env(ImpersonationMode::Disabled, false).await;

    let (st1, body1, _) = json_req(
        &env.app,
        Method::POST,
        "/api/v1/admin/impersonation/requests",
        &env.admin_cookie,
        Some(json!({"target_user_id": env.target_user.id.as_uuid(), "reason": "help"})),
    )
    .await;
    assert_eq!(st1, StatusCode::FORBIDDEN);
    assert_eq!(body1["code"], "impersonation_disabled");

    let (st2, _, _) = json_req(
        &env.app,
        Method::POST,
        "/api/v1/admin/impersonation/start",
        &env.admin_cookie,
        Some(json!({"target_user_id": env.target_user.id.as_uuid(), "reason": "help"})),
    )
    .await;
    assert_eq!(st2, StatusCode::FORBIDDEN);

    let (st3, _, _) = json_req(
        &env.app,
        Method::POST,
        "/api/v1/profile/impersonation/support-code",
        &env.target_cookie,
        Some(json!({"duration_minutes": 15})),
    )
    .await;
    assert_eq!(st3, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn admin_request_flow_enforces_consent_lockout_guards_and_stop_restores_admin() {
    let env = setup_env(ImpersonationMode::AdminRequest, false).await;

    // Admin-to-admin impersonation is blocked when allow_admin_target = false.
    let (st_admin, body_admin, _) = json_req(
        &env.app,
        Method::POST,
        "/api/v1/admin/impersonation/requests",
        &env.admin_cookie,
        Some(json!({"target_user_id": env.other_admin.id.as_uuid(), "reason": "check"})),
    )
    .await;
    assert_eq!(st_admin, StatusCode::FORBIDDEN);
    assert_eq!(body_admin["code"], "admin_target_forbidden");

    // 1. Brute-force lockout test: 5 wrong codes invalidate the request.
    let (st_req, req_body, _) = json_req(
        &env.app,
        Method::POST,
        "/api/v1/admin/impersonation/requests",
        &env.admin_cookie,
        Some(json!({"target_user_id": env.target_user.id.as_uuid(), "reason": "Brute force test", "duration_minutes": 15})),
    )
    .await;
    assert_eq!(st_req, StatusCode::CREATED);
    let locked_req_id = req_body["request_id"].as_str().unwrap().to_owned();
    let real_code_1 = req_body["verification_code"].as_str().unwrap().to_owned();
    let wrong_code = if real_code_1 == "000000" {
        "999999"
    } else {
        "000000"
    };

    for attempt in 1..=5 {
        let (st, b, _) = json_req(
            &env.app,
            Method::POST,
            &format!("/api/v1/profile/impersonation/requests/{locked_req_id}/approve"),
            &env.target_cookie,
            Some(json!({"verification_code": wrong_code})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        if attempt == 5 {
            assert_eq!(b["code"], "verification_code_locked");
        }
    }
    // Even the real code fails now because the request was invalidated.
    let (st_after, _, _) = json_req(
        &env.app,
        Method::POST,
        &format!("/api/v1/profile/impersonation/requests/{locked_req_id}/approve"),
        &env.target_cookie,
        Some(json!({"verification_code": real_code_1})),
    )
    .await;
    assert_eq!(st_after, StatusCode::BAD_REQUEST);

    // 2. Happy-path two-way consent flow.
    let (st_req2, req2, _) = json_req(
        &env.app,
        Method::POST,
        "/api/v1/admin/impersonation/requests",
        &env.admin_cookie,
        Some(json!({"target_user_id": env.target_user.id.as_uuid(), "reason": "Investigate billing UI", "duration_minutes": 30})),
    )
    .await;
    assert_eq!(st_req2, StatusCode::CREATED);
    let req_id = req2["request_id"].as_str().unwrap().to_owned();
    let code = req2["verification_code"].as_str().unwrap().to_owned();

    // Target sees pending request in /profile/impersonation.
    let (st_prof_imp, prof_imp, _) = json_req(
        &env.app,
        Method::GET,
        "/api/v1/profile/impersonation",
        &env.target_cookie,
        None,
    )
    .await;
    assert_eq!(st_prof_imp, StatusCode::OK);
    assert_eq!(prof_imp["pending_requests"].as_array().unwrap().len(), 1);
    assert_eq!(
        prof_imp["pending_requests"][0]["reason"],
        "Investigate billing UI"
    );

    // Target approves with 6-digit code (atomic GETDEL).
    let (st_app, _, _) = json_req(
        &env.app,
        Method::POST,
        &format!("/api/v1/profile/impersonation/requests/{req_id}/approve"),
        &env.target_cookie,
        Some(json!({"verification_code": code})),
    )
    .await;
    assert_eq!(st_app, StatusCode::OK);

    // Second approval attempt fails.
    let (st_app2, _, _) = json_req(
        &env.app,
        Method::POST,
        &format!("/api/v1/profile/impersonation/requests/{req_id}/approve"),
        &env.target_cookie,
        Some(json!({"verification_code": code})),
    )
    .await;
    assert_eq!(st_app2, StatusCode::BAD_REQUEST);

    // Admin starts session (atomic GETDEL).
    let (st_start, start_body, start_cookies) = json_req(
        &env.app,
        Method::POST,
        &format!("/api/v1/admin/impersonation/requests/{req_id}/start"),
        &env.admin_cookie,
        None,
    )
    .await;
    assert_eq!(st_start, StatusCode::OK);
    assert_eq!(start_body["target_user_id"], env.target_user.id.to_string());

    // Second start fails (single-use grant).
    let (st_start2, _, _) = json_req(
        &env.app,
        Method::POST,
        &format!("/api/v1/admin/impersonation/requests/{req_id}/start"),
        &env.admin_cookie,
        None,
    )
    .await;
    assert_eq!(st_start2, StatusCode::BAD_REQUEST);

    let imp_sess_pair = extract_cookie_pair(&start_cookies, "idwick_session").unwrap();
    let backup_pair = extract_cookie_pair(&start_cookies, "idwick_impersonator_session").unwrap();
    let imp_cookie = format!("{imp_sess_pair}; {backup_pair}; idwick_csrf={CSRF}");

    // GET /api/v1/profile reflects target user + active impersonation banner.
    let (st_prof, prof, _) =
        json_req(&env.app, Method::GET, "/api/v1/profile", &imp_cookie, None).await;
    assert_eq!(st_prof, StatusCode::OK);
    assert_eq!(prof["id"], env.target_user.id.to_string());
    assert_eq!(
        prof["impersonation"]["actor_user_id"],
        env.admin_user.id.to_string()
    );
    assert_eq!(prof["impersonation"]["reason"], "Investigate billing UI");

    // Sensitive mutations, profile/session edits, device flow, email link & admin endpoints
    // are ALL BLOCKED during impersonation.
    let random_sid = uuid::Uuid::now_v7();
    let delete_session_path = format!("/api/v1/sessions/{random_sid}");
    for (method, path, body) in [
        (Method::GET, "/api/v1/admin/users", None),
        (
            Method::PATCH,
            "/api/v1/profile",
            Some(json!({"display_name": "Impersonated Edit"})),
        ),
        (Method::DELETE, "/api/v1/sessions", None),
        (Method::DELETE, delete_session_path.as_str(), None),
        (Method::GET, "/api/v1/oidc/device?user_code=ABCD-EFGH", None),
        (
            Method::POST,
            "/api/v1/oidc/device",
            Some(json!({"user_code": "ABCD-EFGH", "decision": "approve"})),
        ),
        (
            Method::POST,
            "/api/v1/profile/identities/email/start",
            Some(json!({"email": "attacker@example.com"})),
        ),
        (
            Method::POST,
            "/api/v1/profile/identities/email/confirm",
            Some(json!({"challenge_id": "abc", "code": "123456"})),
        ),
        (
            Method::POST,
            "/api/v1/profile/password",
            Some(json!({"new_password": "NewPassword123!"})),
        ),
        (
            Method::POST,
            "/api/v1/profile/passkeys/register/start",
            Some(json!({})),
        ),
        (Method::POST, "/api/v1/profile/mfa/totp/enroll/start", None),
        (
            Method::POST,
            "/api/v1/profile/impersonation/support-code",
            Some(json!({})),
        ),
    ] {
        let (st_block, b_block, _) = json_req(&env.app, method, path, &imp_cookie, body).await;
        assert_eq!(st_block, StatusCode::FORBIDDEN, "expected 403 on {path}");
        assert_eq!(b_block["code"], "impersonation_forbidden", "path {path}");
    }

    // Stop impersonation restores admin session and writes audit log.
    let (st_stop, stop_body, stop_cookies) = json_req(
        &env.app,
        Method::POST,
        "/api/v1/auth/impersonation/stop",
        &imp_cookie,
        None,
    )
    .await;
    assert_eq!(st_stop, StatusCode::OK);
    assert_eq!(stop_body["stopped"], true);
    assert_eq!(stop_body["restored_admin_session"], true);

    let restored_pair = extract_cookie_pair(&stop_cookies, "idwick_session").unwrap();
    let restored_cookie = format!("{restored_pair}; idwick_csrf={CSRF}");
    let (st_admin_ok, _, _) = json_req(
        &env.app,
        Method::GET,
        "/api/v1/admin/users",
        &restored_cookie,
        None,
    )
    .await;
    assert_eq!(st_admin_ok, StatusCode::OK);

    // Verify all 4 audit log event types were recorded.
    let mut tx = env.storage.begin().await.unwrap();
    let logs = tx
        .list_audit_logs(&idwick_core::ports::AuditLogFilter {
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let event_types: Vec<&str> = logs.items.iter().map(|l| l.event_type.as_str()).collect();
    for expected in [
        "impersonation.requested",
        "impersonation.approved",
        "impersonation.started",
        "impersonation.ended",
    ] {
        assert!(
            event_types.contains(&expected),
            "missing audit event {expected} in {event_types:?}"
        );
    }
}

#[tokio::test]
async fn user_code_flow_single_use_and_target_user_kill_switch() {
    let env = setup_env(ImpersonationMode::UserCode, false).await;

    // Target user generates support code.
    let (st_gen, gen_body, _) = json_req(
        &env.app,
        Method::POST,
        "/api/v1/profile/impersonation/support-code",
        &env.target_cookie,
        Some(json!({"duration_minutes": 20})),
    )
    .await;
    assert_eq!(st_gen, StatusCode::CREATED);
    let code = gen_body["code"].as_str().unwrap().to_owned();

    // Admin redeems support code (atomic GETDEL).
    let (st_red, red_body, red_cookies) = json_req(
        &env.app,
        Method::POST,
        "/api/v1/admin/impersonation/redeem-code",
        &env.admin_cookie,
        Some(json!({"code": code, "reason": "Customer requested debugging"})),
    )
    .await;
    assert_eq!(st_red, StatusCode::OK);
    let imp_session_id = red_body["session_id"].as_str().unwrap().to_owned();

    // Replaying the same support code fails.
    let (st_replay, _, _) = json_req(
        &env.app,
        Method::POST,
        "/api/v1/admin/impersonation/redeem-code",
        &env.admin_cookie,
        Some(json!({"code": code, "reason": "Replay"})),
    )
    .await;
    assert_eq!(st_replay, StatusCode::BAD_REQUEST);

    let imp_pair = extract_cookie_pair(&red_cookies, "idwick_session").unwrap();
    let imp_cookie = format!("{imp_pair}; idwick_csrf={CSRF}");

    // Target user sees active support session in /profile/impersonation.
    let (st_status, status_body, _) = json_req(
        &env.app,
        Method::GET,
        "/api/v1/profile/impersonation",
        &env.target_cookie,
        None,
    )
    .await;
    assert_eq!(st_status, StatusCode::OK);
    assert_eq!(status_body["active_sessions"].as_array().unwrap().len(), 1);
    assert_eq!(
        status_body["active_sessions"][0]["session_id"],
        imp_session_id
    );

    // Target user triggers kill switch!
    let (st_kill, kill_body, _) = json_req(
        &env.app,
        Method::POST,
        &format!("/api/v1/profile/impersonation/sessions/{imp_session_id}/terminate"),
        &env.target_cookie,
        None,
    )
    .await;
    assert_eq!(st_kill, StatusCode::OK);
    assert_eq!(kill_body["revoked"], true);

    // Impersonation session is IMMEDIATELY rejected on next request.
    let (st_after_kill, _, _) =
        json_req(&env.app, Method::GET, "/api/v1/profile", &imp_cookie, None).await;
    assert_eq!(st_after_kill, StatusCode::UNAUTHORIZED);

    // Expiry test using FakeClock: generated code expires after 10 minutes.
    let (st_gen2, gen2, _) = json_req(
        &env.app,
        Method::POST,
        "/api/v1/profile/impersonation/support-code",
        &env.target_cookie,
        Some(json!({"duration_minutes": 15})),
    )
    .await;
    assert_eq!(st_gen2, StatusCode::CREATED);
    let code2 = gen2["code"].as_str().unwrap().to_owned();
    env.clock.advance(Duration::minutes(11));
    let (st_exp, _, _) = json_req(
        &env.app,
        Method::POST,
        "/api/v1/admin/impersonation/redeem-code",
        &env.admin_cookie,
        Some(json!({"code": code2, "reason": "Too late"})),
    )
    .await;
    assert_eq!(st_exp, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn admin_only_mode_works_and_requires_reason() {
    let env = setup_env(ImpersonationMode::AdminOnly, false).await;

    // Blank reason rejected.
    let (st_blank, _, _) = json_req(
        &env.app,
        Method::POST,
        "/api/v1/admin/impersonation/start",
        &env.admin_cookie,
        Some(json!({"target_user_id": env.target_user.id.as_uuid(), "reason": "   "})),
    )
    .await;
    assert_eq!(st_blank, StatusCode::BAD_REQUEST);

    // Direct start succeeds with mandatory reason.
    let (st_ok, body, _) = json_req(
        &env.app,
        Method::POST,
        "/api/v1/admin/impersonation/start",
        &env.admin_cookie,
        Some(json!({"target_user_id": env.target_user.id.as_uuid(), "reason": "Enterprise break-glass", "duration_minutes": 15})),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);
    assert_eq!(body["actor_user_id"], env.admin_user.id.to_string());
    assert_eq!(body["target_user_id"], env.target_user.id.to_string());
}

#[tokio::test]
async fn impersonation_stop_and_terminate_enqueue_backchannel_logout_events() {
    let env = setup_env(ImpersonationMode::AdminOnly, false).await;
    let now = env.clock.now();
    let bcl_client_id = ClientId::new("bcl-impersonation-rp").unwrap();

    // Seed an OAuth client with a backchannel_logout_uri.
    {
        let mut tx = env.storage.begin().await.unwrap();
        tx.create_oauth_client(&OAuthClient {
            client_id: bcl_client_id.clone(),
            name: "BCL Impersonation RP".into(),
            client_secret_hash: None,
            redirect_uris: vec!["https://rp.example.com/cb".into()],
            post_logout_redirect_uris: vec![],
            allowed_scopes: vec!["openid".into()],
            allowed_grants: DEFAULT_OAUTH_GRANTS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            signing_algorithm: SigningAlgorithm::EdDsa,
            is_public: true,
            backchannel_logout_uri: Some("https://rp.example.com/bcl".into()),
            backchannel_logout_session_required: true,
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
        tx.commit().await.unwrap();
    }

    // 1. Start impersonation session #1 -> bind OIDC client session -> actor calls /stop.
    let (st1, body1, cookies1) = json_req(
        &env.app,
        Method::POST,
        "/api/v1/admin/impersonation/start",
        &env.admin_cookie,
        Some(json!({"target_user_id": env.target_user.id.as_uuid(), "reason": "BCL stop test"})),
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    let imp_sid_1 =
        SessionId::from_uuid(uuid::Uuid::parse_str(body1["session_id"].as_str().unwrap()).unwrap());
    let imp_cookie_1 = format!(
        "{}; {}; idwick_csrf={CSRF}",
        extract_cookie_pair(&cookies1, "idwick_session").unwrap(),
        extract_cookie_pair(&cookies1, "idwick_impersonator_session").unwrap()
    );

    {
        let mut tx = env.storage.begin().await.unwrap();
        tx.create_client_session(&OidcClientSession {
            sid: ClientSessionId::new_at(now),
            session_id: imp_sid_1,
            user_id: env.target_user.id,
            client_id: bcl_client_id.clone(),
            created_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let (st_stop, _, _) = json_req(
        &env.app,
        Method::POST,
        "/api/v1/auth/impersonation/stop",
        &imp_cookie_1,
        None,
    )
    .await;
    assert_eq!(st_stop, StatusCode::OK);

    {
        let mut tx = env.storage.begin().await.unwrap();
        let events = tx
            .claim_due_outbox_events(now + Duration::seconds(1), 10)
            .await
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].topic, OUTBOX_TOPIC_BACKCHANNEL_LOGOUT);
        assert_eq!(events[0].payload["client_id"], "bcl-impersonation-rp");
        tx.mark_outbox_delivered(events[0].id, now + Duration::seconds(1))
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    // 2. Start impersonation session #2 -> bind OIDC client session -> target user calls terminate.
    let (st2, body2, _) = json_req(
        &env.app,
        Method::POST,
        "/api/v1/admin/impersonation/start",
        &env.admin_cookie,
        Some(
            json!({"target_user_id": env.target_user.id.as_uuid(), "reason": "BCL terminate test"}),
        ),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    let imp_sid_2_str = body2["session_id"].as_str().unwrap();
    let imp_sid_2 = SessionId::from_uuid(uuid::Uuid::parse_str(imp_sid_2_str).unwrap());

    {
        let mut tx = env.storage.begin().await.unwrap();
        tx.create_client_session(&OidcClientSession {
            sid: ClientSessionId::new_at(now + Duration::seconds(2)),
            session_id: imp_sid_2,
            user_id: env.target_user.id,
            client_id: bcl_client_id.clone(),
            created_at: now + Duration::seconds(2),
            revoked_at: None,
        })
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let (st_term, term_body, _) = json_req(
        &env.app,
        Method::POST,
        &format!("/api/v1/profile/impersonation/sessions/{imp_sid_2_str}/terminate"),
        &env.target_cookie,
        None,
    )
    .await;
    assert_eq!(st_term, StatusCode::OK);
    assert_eq!(term_body["revoked"], true);

    {
        let mut tx = env.storage.begin().await.unwrap();
        let events = tx
            .claim_due_outbox_events(now + Duration::seconds(5), 10)
            .await
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].topic, OUTBOX_TOPIC_BACKCHANNEL_LOGOUT);
        assert_eq!(events[0].payload["client_id"], "bcl-impersonation-rp");
        tx.commit().await.unwrap();
    }
}
