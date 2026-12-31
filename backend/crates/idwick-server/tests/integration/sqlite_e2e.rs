//! End-to-end HTTP integration test suite running against a real temp-file
//! `SqliteStorage` (WAL mode with single-writer + concurrent reader pool) paired with
//! `MemoryCache` and in-process `SessionEventHub` (zero PostgreSQL / zero Valkey).
//!
//! Exercises:
//! 1. `/health` & `/ready` probes
//! 2. Invite-only registration & 6-way concurrent single-use invite redemption (zero `SQLITE_BUSY`)
//! 3. Password login, RBAC client role claims, OIDC PKCE (`S256`) authorize + token + refresh
//!    rotation & family-wide reuse detection
//! 4. Step-up authentication (`POST /api/v1/auth/step-up/verify`) with session rotation
//! 5. GDPR personal data export (`GET /api/v1/profile/export`) + immediate self-service account
//!    deletion (`POST /api/v1/profile/delete`) + transactional Outbox enqueue + SSE kickout

use std::sync::Arc;
use std::time::Duration as StdDuration;

use arc_swap::ArcSwap;
use axum::Router;
use axum::body::Body;
use axum::http::header::{COOKIE, LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{
    AccountDeletionMode, ClientRoleAssignment, CustomClaimsConfig, DEFAULT_OAUTH_GRANTS,
    OAuthClient, OUTBOX_TOPIC_WEBHOOK, RegistrationMode, Session, SigningAlgorithm, User,
    UserAccountStatus, UserRole, WebhookEndpoint,
};
use idwick_core::events::{RecordingEventBus, SessionInvalidationEvent, SessionInvalidationReason};
use idwick_core::ids::{ClientId, InviteId, SessionId, UserId, WebhookEndpointId};
use idwick_core::ports::{AuthPolicy, ClaimsEnricher, KeyCipher, OutboxListFilter, Storage};
use idwick_core::secrets::SecretString;
use idwick_crypto::{
    AesGcmCipher, KeyManager, KeyRotationPolicy, compute_pkce_s256_challenge, generate_master_key,
    sha256_hex,
};
use idwick_oidc::{AccountStatusAuthPolicy, OidcService, RbacClaimsEnricher};
use idwick_providers::{MemoryEmailSender, ProviderRegistry};
use idwick_server::build_router;
use idwick_server::config::{EmailProviderKind, RuntimeConfig};
use idwick_server::http::rate_limit::HybridRateLimiter;
use idwick_server::observability::Metrics;
use idwick_server::session_events::SessionEventHub;
use idwick_server::state::AppState;
use idwick_storage::{MemoryCache, SqliteStorage};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tokio::sync::Notify;
use tower::ServiceExt;
use uuid::Uuid;

use crate::common::{TEST_ISSUER, fast_argon2, form_request, read_json, send_json_with_headers};

const ADMIN_CSRF: &str = "sqlite-e2e-admin-csrf-token-12345";
const USER_PASSWORD: &str = "Sqlite-Wal-Strong-Passphrase-99!";
const TEST_CLIENT_ID: &str = "sqlite-spa-client";
const TEST_REDIRECT_URI: &str = "https://spa.example.com/callback";

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|raw| {
            raw.strip_prefix(&prefix)
                .and_then(|rest| rest.split(';').next())
                .map(str::to_owned)
        })
}

fn decode_jwt_payload(jwt: &str) -> Value {
    let payload_b64 = jwt.split('.').nth(1).unwrap();
    let bytes = URL_SAFE_NO_PAD.decode(payload_b64).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn sqlite_wal_single_container_end_to_end_flows() {
    let temp_dir = std::env::temp_dir().join(format!("idwick-sqlite-e2e-{}", Uuid::now_v7()));
    let db_path = temp_dir.join("data").join("idwick.db");
    let db_url = format!("sqlite://{}", db_path.display());

    let sqlite = Arc::new(
        SqliteStorage::connect(&db_url, 4, StdDuration::from_secs(5))
            .await
            .expect("sqlite storage should connect"),
    );
    sqlite
        .migrate()
        .await
        .expect("sqlite migrations should run");

    let clock = Arc::new(FakeClock::new(
        OffsetDateTime::from_unix_timestamp(1_775_000_000).unwrap(),
    ));
    let cache = Arc::new(MemoryCache::with_clock(clock.clone()));
    let events = Arc::new(RecordingEventBus::new());
    let kek = generate_master_key(idwick_crypto::KekFormat::Hex).unwrap();
    let cipher = Arc::new(AesGcmCipher::from_single_key(1, &kek).unwrap());
    let policy = KeyRotationPolicy::from_secs(SigningAlgorithm::EdDsa, 3600, 3600, 60).unwrap();
    let key_manager = Arc::new(KeyManager::new(
        sqlite.clone(),
        cipher.clone(),
        clock.clone(),
        policy,
    ));
    key_manager.bootstrap().await.unwrap();

    let now = clock.now();
    let claims_cfg = CustomClaimsConfig {
        include_roles_without_scope: true,
        include_global_role: true,
        mappings: Vec::new(),
    };
    sqlite
        .sync_oauth_clients(&[OAuthClient {
            client_id: ClientId::new(TEST_CLIENT_ID).unwrap(),
            name: "SQLite SPA".into(),
            client_secret_hash: None,
            redirect_uris: vec![TEST_REDIRECT_URI.into()],
            post_logout_redirect_uris: Vec::new(),
            allowed_scopes: vec!["openid".into(), "profile".into(), "email".into()],
            allowed_grants: DEFAULT_OAUTH_GRANTS.iter().map(|s| (*s).into()).collect(),
            signing_algorithm: SigningAlgorithm::EdDsa,
            is_public: true,
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            custom_claims_config: Some(claims_cfg),
            default_max_age_secs: None,
            default_acr_values: Vec::new(),
            require_pushed_authorization_requests: false,
            allow_pat_introspection: false,
            allowed_resources: Vec::new(),
            dynamically_registered: false,
            dcr_expires_at: None,
            created_at: now,
            updated_at: now,
        }])
        .await
        .unwrap();

    // Seed an admin user + session and a webhook endpoint subscribed to `user.deleted`.
    let admin_id = UserId::new_at(now);
    let admin_token = "sqlite-e2e-admin-session-token";
    {
        let mut tx = sqlite.begin().await.unwrap();
        tx.create_user(&User {
            id: admin_id,
            username: Some("sqlite_admin".into()),
            display_name: Some("SQLite Admin".into()),
            avatar_url: None,
            email: Some("admin@example.com".into()),
            email_verified_at: Some(now),
            role: UserRole::Admin,
            status: UserAccountStatus::Active,
            suspended_until: None,
            suspended_reason: None,
            suspended_reason_public: false,
            suspended_by: None,
            suspended_at: None,
            deletion_requested_at: None,
            scheduled_deletion_at: None,
            locale: Some("en".into()),
            zoneinfo: Some("UTC".into()),
            preferences: json!({}),
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();
        tx.create_session(&Session {
            id: SessionId::new_at(now),
            user_id: admin_id,
            session_hash: SecretString::from(sha256_hex(admin_token)),
            user_agent: Some("sqlite-e2e".into()),
            ip_address: Some("127.0.0.1".into()),
            amr: vec!["pwd".into()],
            auth_time: now,
            acr: idwick_core::domain::ACR_AAL1.into(),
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

        let wh_id = WebhookEndpointId::new_at(now);
        let (kek_version, secret_enc) = cipher.encrypt(b"webhook-secret-sqlite-e2e").unwrap();
        tx.create_webhook_endpoint(&WebhookEndpoint {
            id: wh_id,
            url: "https://hooks.example.com/idwick".into(),
            events: vec!["user.deleted".into()],
            signing_secret_encrypted: secret_enc,
            kek_version,
            enabled: true,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let mut runtime_cfg = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    runtime_cfg.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
    runtime_cfg.password.enabled = true;
    runtime_cfg.password.registration_enabled = true;
    runtime_cfg.password.require_email_verification = false;
    runtime_cfg.password.argon2_params = fast_argon2();
    runtime_cfg.email.provider = EmailProviderKind::DevLog;
    runtime_cfg.email.sender = Arc::new(MemoryEmailSender::new());
    runtime_cfg.registration.mode = RegistrationMode::InviteOnly;
    runtime_cfg.security.sensitive_action_max_age_secs = 300;
    runtime_cfg.privacy.data_export_enabled = true;
    runtime_cfg.privacy.account_deletion_mode = AccountDeletionMode::Immediate;
    runtime_cfg.rate_limit.auth_max_requests = 500;
    runtime_cfg.rate_limit.token_max_requests = 500;

    let metrics = Arc::new(Metrics::new());
    let rate_limiter = Arc::new(HybridRateLimiter::with_metrics(
        &runtime_cfg.rate_limit,
        Arc::clone(&metrics),
    ));
    let runtime_config = Arc::new(ArcSwap::from_pointee(runtime_cfg));
    let claims_enricher: Arc<dyn ClaimsEnricher> =
        Arc::new(RbacClaimsEnricher::new(sqlite.clone()));
    let auth_policy: Arc<dyn AuthPolicy> =
        Arc::new(AccountStatusAuthPolicy::new(sqlite.clone(), clock.clone()));
    let oidc = Arc::new(OidcService::with_hooks(
        sqlite.clone(),
        cache.clone(),
        key_manager.clone(),
        clock.clone(),
        events.clone(),
        claims_enricher,
        auth_policy,
    ));
    let session_events = Arc::new(SessionEventHub::in_memory());

    let state = AppState {
        storage: sqlite.clone(),
        cache: cache.clone(),
        clock: clock.clone(),
        events,
        key_manager,
        oidc,
        providers: Arc::new(ProviderRegistry::new()),
        geoip: std::sync::Arc::new(idwick_core::NoopGeoIpLookup),
        runtime_config,
        rate_limiter,
        metrics,
        session_events: Arc::clone(&session_events),
        outbox_wake: Arc::new(Notify::new()),
    };
    let app: Router = build_router(state);

    // 1. Health & readiness checks against SQLite WAL + MemoryCache.
    let health = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    let ready = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/ready")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ready.status(), StatusCode::OK);

    // 2. Concurrent 6-way single-use invite redemption under SQLite WAL single-writer discipline.
    let admin_cookie = format!("idwick_session={admin_token}; idwick_csrf={ADMIN_CSRF}");
    let (inv_status, _, inv_body) = send_json_with_headers(
        &app,
        Method::POST,
        "/api/v1/admin/invites",
        json!({ "max_uses": 1 }),
        Some(&admin_cookie),
        Some(ADMIN_CSRF),
    )
    .await;
    assert_eq!(inv_status, StatusCode::CREATED, "invite body={inv_body}");
    let invite_code = inv_body["code"].as_str().unwrap().to_owned();
    let invite_id =
        InviteId::from_uuid(Uuid::parse_str(inv_body["invite"]["id"].as_str().unwrap()).unwrap());

    let mut race_tasks = Vec::new();
    for idx in 0..6 {
        let app_clone = app.clone();
        let code_clone = invite_code.clone();
        race_tasks.push(tokio::spawn(async move {
            let email = format!("racer-{idx}@example.com");
            let (status, _, _) = send_json_with_headers(
                &app_clone,
                Method::POST,
                "/api/v1/auth/password/register",
                json!({
                    "email": email,
                    "password": USER_PASSWORD,
                    "invite_code": code_clone,
                }),
                None,
                None,
            )
            .await;
            (email, status)
        }));
    }

    let mut winner_email = None;
    let mut rejections = 0_usize;
    for task in race_tasks {
        let (email, status) = task.await.unwrap();
        if status == StatusCode::CREATED {
            assert!(
                winner_email.is_none(),
                "expected only 1 winner for single-use invite"
            );
            winner_email = Some(email);
        } else {
            assert!(
                status == StatusCode::CONFLICT || status == StatusCode::BAD_REQUEST,
                "unexpected loser status: {status}"
            );
            rejections += 1;
        }
    }
    let winner_email = winner_email.expect("exactly 1 concurrent registration must win");
    assert_eq!(rejections, 5);

    {
        let mut tx = sqlite.begin().await.unwrap();
        let inv = tx.find_invite_by_id(invite_id).await.unwrap().unwrap();
        assert_eq!(inv.uses_count, 1);
        let redemptions = tx.list_redemptions_for_invite(invite_id).await.unwrap();
        assert_eq!(redemptions.len(), 1);
        tx.commit().await.unwrap();
    }

    // 3. Password login -> session + CSRF cookies, plus RBAC role grant.
    let (login_status, login_headers, login_body) = send_json_with_headers(
        &app,
        Method::POST,
        "/api/v1/auth/password/login",
        json!({
            "email": winner_email,
            "password": USER_PASSWORD,
        }),
        None,
        None,
    )
    .await;
    assert_eq!(login_status, StatusCode::OK, "login body={login_body}");
    let user_sess = extract_cookie(&login_headers, "idwick_session").unwrap();
    let user_csrf = extract_cookie(&login_headers, "idwick_csrf").unwrap();
    let user_id =
        UserId::from_uuid(Uuid::parse_str(login_body["user"]["id"].as_str().unwrap()).unwrap());

    {
        let mut tx = sqlite.begin().await.unwrap();
        tx.grant_user_client_role(&ClientRoleAssignment {
            user_id,
            client_id: ClientId::new(TEST_CLIENT_ID).unwrap(),
            role: "editor".into(),
            granted_by: Some(admin_id),
            created_at: clock.now(),
        })
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // 4. OIDC Authorization Code + PKCE (S256) + RBAC claims + refresh token rotation & reuse detection.
    let verifier = "sqlite_e2e_pkce_verifier_0123456789abcdefghijklmnopqrstuvwxyz";
    let challenge = compute_pkce_s256_challenge(verifier);
    let authz_query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("response_type", "code"),
            ("client_id", TEST_CLIENT_ID),
            ("redirect_uri", TEST_REDIRECT_URI),
            ("scope", "openid profile email"),
            ("state", "sqlite-state-1"),
            ("nonce", "sqlite-nonce-1"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ])
        .finish();
    let authz_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/oauth/authorize?{authz_query}"))
                .header(COOKIE, format!("idwick_session={user_sess}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(authz_resp.status(), StatusCode::FOUND);
    let location = authz_resp
        .headers()
        .get(LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let parsed_loc = url::Url::parse(location).unwrap();
    let auth_code = parsed_loc
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("authorization redirect must include code");

    let token_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", auth_code.as_str()),
                ("redirect_uri", TEST_REDIRECT_URI),
                ("client_id", TEST_CLIENT_ID),
                ("code_verifier", verifier),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(token_resp.status(), StatusCode::OK);
    let token_json = read_json(token_resp).await;
    let access_claims = decode_jwt_payload(token_json["access_token"].as_str().unwrap());
    let id_claims = decode_jwt_payload(token_json["id_token"].as_str().unwrap());
    assert_eq!(access_claims["roles"], json!(["editor"]));
    assert_eq!(id_claims["roles"], json!(["editor"]));
    assert_eq!(id_claims["nonce"], json!("sqlite-nonce-1"));

    let rt_1 = token_json["refresh_token"].as_str().unwrap().to_owned();
    let rot_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", rt_1.as_str()),
                ("client_id", TEST_CLIENT_ID),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(rot_resp.status(), StatusCode::OK);
    let rot_json = read_json(rot_resp).await;
    let rt_2 = rot_json["refresh_token"].as_str().unwrap().to_owned();
    assert_ne!(rt_1, rt_2);

    // Reusing rt_1 revokes the entire token family (including rt_2).
    let reuse_resp = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", rt_1.as_str()),
                ("client_id", TEST_CLIENT_ID),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(reuse_resp.status(), StatusCode::BAD_REQUEST);

    let rt2_after_reuse = app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", rt_2.as_str()),
                ("client_id", TEST_CLIENT_ID),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(rt2_after_reuse.status(), StatusCode::BAD_REQUEST);

    // 5. Step-Up enforcement + session rotation + GDPR export.
    clock.advance(Duration::seconds(301));
    let stale_export = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/profile/export")
                .header(COOKIE, format!("idwick_session={user_sess}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale_export.status(), StatusCode::FORBIDDEN);

    let (step_status, step_headers, _) = send_json_with_headers(
        &app,
        Method::POST,
        "/api/v1/auth/step-up/verify",
        json!({ "method": "password", "password": USER_PASSWORD }),
        Some(&format!(
            "idwick_session={user_sess}; idwick_csrf={user_csrf}"
        )),
        Some(&user_csrf),
    )
    .await;
    assert_eq!(step_status, StatusCode::OK);
    let rotated_sess = extract_cookie(&step_headers, "idwick_session").unwrap();
    let rotated_csrf = extract_cookie(&step_headers, "idwick_csrf").unwrap();
    assert_ne!(rotated_sess, user_sess);

    let export_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/profile/export")
                .header(COOKIE, format!("idwick_session={rotated_sess}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(export_resp.status(), StatusCode::OK);
    let export_json = read_json(export_resp).await;
    assert_eq!(export_json["profile"]["email"], json!(winner_email));
    assert_eq!(export_json["client_roles"][0]["role"], json!("editor"));

    // 6. Immediate GDPR self-service deletion -> Outbox `user.deleted` + SSE kickout + cascade delete.
    let mut sse_rx = session_events.subscribe();
    let (del_status, _, del_body) = send_json_with_headers(
        &app,
        Method::POST,
        "/api/v1/profile/delete",
        json!({ "confirm": "DELETE" }),
        Some(&format!(
            "idwick_session={rotated_sess}; idwick_csrf={rotated_csrf}"
        )),
        Some(&rotated_csrf),
    )
    .await;
    assert_eq!(del_status, StatusCode::OK, "delete body={del_body}");
    assert_eq!(del_body["deleted"], json!(true));

    let sse_ev = sse_rx.try_recv().unwrap();
    assert_eq!(
        sse_ev,
        SessionInvalidationEvent::UserSessionsRevoked {
            user_id,
            except_session_id: None,
            reason: SessionInvalidationReason::PendingDeletion,
        }
    );

    {
        let mut tx = sqlite.begin().await.unwrap();
        assert!(tx.find_user_by_id(user_id).await.unwrap().is_none());
        let outbox = tx
            .list_outbox_events(&OutboxListFilter {
                status: None,
                topic: Some(OUTBOX_TOPIC_WEBHOOK.into()),
                limit: 20,
                offset: 0,
            })
            .await
            .unwrap();
        assert!(
            outbox
                .items
                .iter()
                .any(|e| e.payload["event"] == json!("user.deleted")),
            "expected user.deleted webhook outbox event in SQLite"
        );
        tx.commit().await.unwrap();
    }

    sqlite.close().await;
    let _ = std::fs::remove_dir_all(&temp_dir);
}
