//! Security and integration regression tests for Issue #153 (GDPR Art. 15/17/20):
//! - Default `account_deletion_mode == disabled` (`403 account_deletion_disabled`).
//! - GDPR personal data export (`GET /api/v1/profile/export`): step-up guard, impersonation guard,
//!   3/hour per-user rate limit, strict allowlist (zero secret hashes / session_hash / TOTP seeds /
//!   backup codes / fingerprint hashes / cross-user leaks), `profile.data_exported` audit log.
//! - Self-service `immediate` deletion: `DELETE` confirmation, CSRF, step-up, last-admin guard,
//!   session/token revocation, BCL + `user.deleted` webhook + SSE kickout, cascade delete,
//!   anonymized `audit_logs`, cleared cookies.
//! - Self-service `grace_period` deletion & restricted `pending_deletion` mode: interactive login
//!   allowed, OIDC + ForwardAuth + non-allowlisted `/api/v1/profile/*` rejected (`403`),
//!   allowlisted `/profile`, `/profile/export`, `/profile/delete/cancel`, `/auth/logout` allowed;
//!   cancellation restores full access; `FakeClock` + `execute_due_account_deletions` cascades
//!   final deletion.
//! - Admin overrides (`POST /api/v1/admin/users/{id}/deletion/cancel` and `.../execute`) and
//!   `/api/v1/admin/settings/governance` Privacy override & reset.

use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::Router;
use axum::body::Body;
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE,
    USER_AGENT,
};
use axum::http::{Method, Request, StatusCode};
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{
    AccountDeletionMode, AuditLogEntry, CREDENTIAL_KIND_PASSWORD, ClientRoleAssignment,
    GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN, OAuthClient, OUTBOX_TOPIC_BACKCHANNEL_LOGOUT,
    OUTBOX_TOPIC_EMAIL_ACCOUNT_DELETION_SCHEDULED, OUTBOX_TOPIC_WEBHOOK, OidcClientSession,
    RefreshToken, Session, SigningAlgorithm, User, UserAccountStatus, UserAlertPreferences,
    UserCredential, UserIdentity, UserKnownDevice, UserMfaBackupCode, UserMfaSettings, UserRole,
    WebhookEndpoint,
};
use idwick_core::events::{RecordingEventBus, SessionInvalidationEvent, SessionInvalidationReason};
use idwick_core::ids::{
    AuditLogId, ClientId, ClientSessionId, CredentialId, IdentityId, KnownDeviceId,
    MfaBackupCodeId, RefreshTokenId, SessionId, TokenFamilyId, UserId, WebhookEndpointId,
};
use idwick_core::ports::{
    AuditLogFilter, AuthPolicy, ClaimsEnricher, KeyCipher, OutboxListFilter, Storage,
};
use idwick_core::secrets::{ExposeSecret, SecretBox, SecretString};
use idwick_crypto::{
    AesGcmCipher, KeyManager, KeyRotationPolicy, generate_master_key, hash_client_secret,
    hash_password, sha256_hex,
};
use idwick_oidc::{AccountStatusAuthPolicy, OidcService, RbacClaimsEnricher};
use idwick_providers::{MemoryEmailSender, ProviderRegistry};
use idwick_server::build_router;
use idwick_server::config::{EmailProviderKind, RuntimeConfig};
use idwick_server::http::rate_limit::HybridRateLimiter;
use idwick_server::observability::Metrics;
use idwick_server::outbox::OutboxDispatcher;
use idwick_server::routes::v1::privacy::execute_due_account_deletions;
use idwick_server::session_events::SessionEventHub;
use idwick_server::state::AppState;
use idwick_storage::{MemoryCache, MemoryStorage};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tokio::sync::Notify;
use tower::ServiceExt;

use crate::common::{TEST_ISSUER, fast_argon2, read_json};

const CSRF_TOKEN: &str = "privacy-csrf-token-1234567890abcdef";
const TEST_CLIENT_ID: &str = "privacy-app";
const TEST_CLIENT_SECRET: &str = "privacy-client-secret-top-secret";

struct PrivacyHarness {
    app: Router,
    state: AppState,
    storage: Arc<MemoryStorage>,
    clock: Arc<FakeClock>,
    email_sender: Arc<MemoryEmailSender>,
    dispatcher: OutboxDispatcher,
    session_events: Arc<SessionEventHub>,
}

async fn setup_harness(mode: AccountDeletionMode, grace_days: u32) -> PrivacyHarness {
    let clock = Arc::new(FakeClock::new(
        OffsetDateTime::from_unix_timestamp(1_770_000_000).unwrap(),
    ));
    let storage = Arc::new(MemoryStorage::new());
    let cache = Arc::new(MemoryCache::with_clock(clock.clone()));
    let events = Arc::new(RecordingEventBus::new());
    let kek = generate_master_key(idwick_crypto::KekFormat::Hex).unwrap();
    let cipher = Arc::new(AesGcmCipher::from_single_key(1, &kek).unwrap());
    let policy = KeyRotationPolicy::from_secs(SigningAlgorithm::EdDsa, 3600, 3600, 60).unwrap();
    let key_manager = Arc::new(KeyManager::new(
        storage.clone(),
        cipher.clone(),
        clock.clone(),
        policy,
    ));
    key_manager.bootstrap().await.unwrap();

    let email_sender = Arc::new(MemoryEmailSender::new());

    let mut runtime_cfg = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    runtime_cfg.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
    runtime_cfg.password.enabled = true;
    runtime_cfg.password.require_email_verification = false;
    runtime_cfg.password.argon2_params = fast_argon2();
    runtime_cfg.email.provider = EmailProviderKind::DevLog;
    runtime_cfg.email.sender = email_sender.clone();
    runtime_cfg.security.sensitive_action_max_age_secs = 300;
    runtime_cfg.privacy.data_export_enabled = true;
    runtime_cfg.privacy.account_deletion_mode = mode;
    runtime_cfg.privacy.deletion_grace_period_days = grace_days;
    runtime_cfg.outbound.connect_timeout_secs = 1;
    runtime_cfg.outbound.request_timeout_secs = 1;
    runtime_cfg.rate_limit.auth_max_requests = 500;
    runtime_cfg.rate_limit.auth_window_secs = 60;

    let now = clock.now();
    storage
        .sync_oauth_clients(&[OAuthClient {
            client_id: ClientId::new(TEST_CLIENT_ID).unwrap(),
            name: "Privacy App".to_owned(),
            client_secret_hash: Some(hash_client_secret(&SecretString::from(
                TEST_CLIENT_SECRET.to_owned(),
            ))),
            redirect_uris: vec!["https://app.example.com/callback".to_owned()],
            post_logout_redirect_uris: vec![],
            allowed_scopes: vec![
                "openid".to_owned(),
                "profile".to_owned(),
                "email".to_owned(),
                "offline_access".to_owned(),
            ],
            allowed_grants: vec![
                GRANT_AUTHORIZATION_CODE.to_owned(),
                GRANT_REFRESH_TOKEN.to_owned(),
            ],
            signing_algorithm: SigningAlgorithm::EdDsa,
            is_public: false,
            backchannel_logout_uri: Some("https://app.example.com/bcl".to_owned()),
            backchannel_logout_session_required: true,
            custom_claims_config: None,
            default_max_age_secs: None,
            default_acr_values: vec![],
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

    // Register a webhook endpoint subscribed to all deletion events so we can assert outbox rows.
    let (kek_ver, secret_ct) = cipher.encrypt(b"whsec_privacy_test_secret").unwrap();
    let mut tx = storage.begin().await.unwrap();
    tx.create_webhook_endpoint(&WebhookEndpoint {
        id: WebhookEndpointId::new_at(now),
        url: "https://hooks.example.com/idwick".to_owned(),
        signing_secret_encrypted: secret_ct,
        kek_version: kek_ver,
        events: vec![
            "user.deleted".to_owned(),
            "user.deletion_scheduled".to_owned(),
            "user.deletion_cancelled".to_owned(),
        ],
        enabled: true,
        created_at: now,
        updated_at: now,
    })
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let metrics = Arc::new(Metrics::new());
    let rate_limiter = Arc::new(HybridRateLimiter::with_metrics(
        &runtime_cfg.rate_limit,
        metrics.clone(),
    ));
    let auth_policy: Arc<dyn AuthPolicy> =
        Arc::new(AccountStatusAuthPolicy::new(storage.clone(), clock.clone()));
    let claims_enricher: Arc<dyn ClaimsEnricher> =
        Arc::new(RbacClaimsEnricher::new(storage.clone()));
    let oidc = Arc::new(OidcService::with_hooks(
        storage.clone(),
        cache.clone(),
        key_manager.clone(),
        clock.clone(),
        events.clone(),
        claims_enricher,
        auth_policy,
    ));
    let runtime_config = Arc::new(ArcSwap::from_pointee(runtime_cfg));
    let session_events = Arc::new(SessionEventHub::in_memory());
    let outbox_wake = Arc::new(Notify::new());

    let dispatcher = OutboxDispatcher::new(
        storage.clone(),
        clock.clone(),
        key_manager.clone(),
        runtime_config.clone(),
        metrics.clone(),
    );

    let state = AppState {
        storage: storage.clone(),
        cache,
        clock: clock.clone(),
        events,
        key_manager,
        oidc,
        providers: Arc::new(ProviderRegistry::new()),
        geoip: std::sync::Arc::new(idwick_core::NoopGeoIpLookup),
        runtime_config,
        rate_limiter,
        metrics,
        session_events: session_events.clone(),
        outbox_wake,
    };

    let app = build_router(state.clone());
    PrivacyHarness {
        app,
        state,
        storage,
        clock,
        email_sender,
        dispatcher,
        session_events,
    }
}

async fn seed_user(
    h: &PrivacyHarness,
    username: &str,
    email: &str,
    role: UserRole,
) -> (User, String, SessionId) {
    let now = h.clock.now();
    let user = User {
        id: UserId::new_at(now),
        username: Some(username.to_owned()),
        display_name: Some(format!("Display {username}")),
        avatar_url: None,
        email: Some(email.to_owned()),
        email_verified_at: Some(now),
        role,
        status: UserAccountStatus::Active,
        suspended_until: None,
        suspended_reason: None,
        suspended_reason_public: false,
        suspended_by: None,
        suspended_at: None,
        deletion_requested_at: None,
        scheduled_deletion_at: None,
        locale: Some("en".to_owned()),
        zoneinfo: Some("UTC".to_owned()),
        preferences: json!({ "theme": "dark" }),
        created_at: now,
        updated_at: now,
    };

    let raw_token = format!("sess-{username}-{}", user.id.as_uuid());
    let session = Session {
        id: SessionId::new_at(now),
        user_id: user.id,
        session_hash: SecretString::from(sha256_hex(&raw_token)),
        user_agent: Some("Mozilla/5.0 (X11; Linux x86_64) Chrome/133.0.0.0".to_owned()),
        ip_address: Some("198.51.100.10".to_owned()),
        amr: vec!["pwd".to_owned()],
        auth_time: now,
        acr: "urn:idwick:aal:1".to_owned(),
        step_up_at: Some(now),
        impersonated_by: None,
        impersonation_reason: None,
        last_seen_at: now,
        expires_at: now + Duration::days(7),
        revoked_at: None,
        created_at: now,
    };

    let mut tx = h.storage.begin().await.unwrap();
    let user = tx.create_user(&user).await.unwrap();
    let session = tx.create_session(&session).await.unwrap();
    tx.commit().await.unwrap();
    (user, raw_token, session.id)
}

async fn seed_additional_session(
    h: &PrivacyHarness,
    user_id: UserId,
    label: &str,
    auth_time: OffsetDateTime,
    impersonated_by: Option<UserId>,
) -> (String, SessionId) {
    let now = h.clock.now();
    let raw_token = format!("sess-extra-{label}-{}", SessionId::new_at(now).as_uuid());
    let session = Session {
        id: SessionId::new_at(now),
        user_id,
        session_hash: SecretString::from(sha256_hex(&raw_token)),
        user_agent: Some("Mozilla/5.0 (Macintosh; Intel Mac OS X) Firefox/134.0".to_owned()),
        ip_address: Some("203.0.113.5".to_owned()),
        amr: vec!["pwd".to_owned()],
        auth_time,
        acr: "urn:idwick:aal:1".to_owned(),
        step_up_at: None,
        impersonated_by,
        impersonation_reason: impersonated_by.map(|_| "support ticket #42".to_owned()),
        last_seen_at: now,
        expires_at: now + Duration::days(7),
        revoked_at: None,
        created_at: now,
    };
    let mut tx = h.storage.begin().await.unwrap();
    let created = tx.create_session(&session).await.unwrap();
    tx.commit().await.unwrap();
    (raw_token, created.id)
}

fn cookie_header(session_token: &str) -> String {
    format!("idwick_session={session_token}; idwick_csrf={CSRF_TOKEN}")
}

fn post_json_authed(uri: &str, session_token: &str, body: Value) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(ORIGIN, TEST_ISSUER)
        .header(COOKIE, cookie_header(session_token))
        .header("X-CSRF-Token", CSRF_TOKEN)
        .header(CONTENT_TYPE, "application/json")
        .header(USER_AGENT, "idwick-test-agent/1.0")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn put_json_authed(uri: &str, session_token: &str, body: Value) -> Request<Body> {
    Request::builder()
        .method(Method::PUT)
        .uri(uri)
        .header(ORIGIN, TEST_ISSUER)
        .header(COOKIE, cookie_header(session_token))
        .header("X-CSRF-Token", CSRF_TOKEN)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn delete_authed(uri: &str, session_token: &str) -> Request<Body> {
    Request::builder()
        .method(Method::DELETE)
        .uri(uri)
        .header(ORIGIN, TEST_ISSUER)
        .header(COOKIE, cookie_header(session_token))
        .header("X-CSRF-Token", CSRF_TOKEN)
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn default_disabled_mode_rejects_account_deletion_and_exposes_ui_config() {
    let h = setup_harness(AccountDeletionMode::Disabled, 14).await;
    let (_user, token, _sid) = seed_user(&h, "alice", "alice@example.com", UserRole::User).await;

    let ui_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/ui/config")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ui_resp.status(), StatusCode::OK);
    let ui_json = read_json(ui_resp).await;
    assert_eq!(ui_json["data_export_enabled"], json!(true));
    assert_eq!(ui_json["account_deletion_mode"], json!("disabled"));
    assert_eq!(ui_json["deletion_grace_period_days"], json!(14));

    let del_resp = h
        .app
        .clone()
        .oneshot(post_json_authed(
            "/api/v1/profile/delete",
            &token,
            json!({ "confirm": "DELETE" }),
        ))
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::FORBIDDEN);
    let problem = read_json(del_resp).await;
    assert_eq!(problem["code"], json!("account_deletion_disabled"));
}

#[tokio::test]
async fn gdpr_data_export_enforces_step_up_impersonation_rate_limit_and_zero_secret_leaks() {
    let h = setup_harness(AccountDeletionMode::Disabled, 14).await;
    let now = h.clock.now();
    let (alice, alice_token, _alice_sid) =
        seed_user(&h, "alice", "alice@example.com", UserRole::User).await;
    let (bob, _bob_token, _bob_sid) =
        seed_user(&h, "bob", "bob-private-secret@example.com", UserRole::Admin).await;

    let password_hash_secret = "$argon2id$v=19$m=65536,t=3,p=1$SUPER_SECRET_PASSWORD_HASH";
    let totp_secret_sentinel = "SUPER_SECRET_TOTP_SEED_BYTES";
    let backup_hash_sentinel = "deadbeef_backup_code_hash_secret_0001";
    let device_fp_sentinel = "fingerprint_hash_secret_value_1234567890";

    // Seed rich user data for Alice and private data for Bob.
    let mut tx = h.storage.begin().await.unwrap();
    tx.create_identity(&UserIdentity {
        id: IdentityId::new_at(now),
        user_id: alice.id,
        provider: "github".to_owned(),
        provider_user_id: "gh-1001".to_owned(),
        metadata: json!({ "internal_raw_token": "MUST_NOT_APPEAR" }),
        linked_at: now,
    })
    .await
    .unwrap();
    tx.create_credential(&UserCredential {
        id: CredentialId::new_at(now),
        user_id: alice.id,
        kind: CREDENTIAL_KIND_PASSWORD.to_owned(),
        external_id: None,
        label: Some("Primary password".to_owned()),
        transports: vec![],
        backup_eligible: None,
        backup_state: None,
        secret_data: SecretBox::new(password_hash_secret.as_bytes().to_vec().into_boxed_slice()),
        created_at: now,
        last_used_at: Some(now),
    })
    .await
    .unwrap();
    tx.create_credential(&UserCredential {
        id: CredentialId::new_at(now),
        user_id: alice.id,
        kind: "totp".to_owned(),
        external_id: None,
        label: Some("Authenticator".to_owned()),
        transports: vec![],
        backup_eligible: None,
        backup_state: None,
        secret_data: SecretBox::new(totp_secret_sentinel.as_bytes().to_vec().into_boxed_slice()),
        created_at: now,
        last_used_at: None,
    })
    .await
    .unwrap();
    tx.upsert_mfa_settings(&UserMfaSettings {
        user_id: alice.id,
        totp_enabled: true,
        email_otp_enabled: false,
        webauthn_enabled: false,
        require_mfa_on_magic_link: false,
        require_mfa_after_passkey: false,
        totp_last_step: None,
        updated_at: now,
    })
    .await
    .unwrap();
    tx.replace_backup_codes(
        alice.id,
        &[UserMfaBackupCode {
            id: MfaBackupCodeId::new_at(now),
            user_id: alice.id,
            code_hash: SecretString::from(backup_hash_sentinel.to_owned()),
            used_at: None,
            created_at: now,
        }],
    )
    .await
    .unwrap();
    tx.grant_user_client_role(&ClientRoleAssignment {
        user_id: alice.id,
        client_id: ClientId::new(TEST_CLIENT_ID).unwrap(),
        role: "editor".to_owned(),
        granted_by: Some(bob.id),
        created_at: now,
    })
    .await
    .unwrap();
    tx.record_or_touch_known_device(&UserKnownDevice {
        id: KnownDeviceId::new_at(now),
        user_id: alice.id,
        device_fingerprint_hash: device_fp_sentinel.to_owned(),
        ip_prefix: "198.51.100.0/24".to_owned(),
        device_summary: "Chrome on Linux".to_owned(),
        first_seen_at: now,
        last_seen_at: now,
    })
    .await
    .unwrap();
    tx.upsert_alert_preferences(&UserAlertPreferences {
        user_id: alice.id,
        new_login_email: true,
        new_login_telegram: false,
        updated_at: now,
    })
    .await
    .unwrap();
    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(alice.id),
        event_type: "auth.login.succeeded".to_owned(),
        ip_address: Some("198.51.100.10".to_owned()),
        user_agent: Some("Mozilla/5.0 Chrome/133.0".to_owned()),
        metadata: json!({ "provider": "password", "internal_secret": "DO_NOT_LEAK" }),
        created_at: now,
    })
    .await
    .unwrap();
    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(bob.id),
        event_type: "auth.login.succeeded".to_owned(),
        ip_address: Some("203.0.113.99".to_owned()),
        user_agent: Some("BobPrivateAgent/1.0".to_owned()),
        metadata: json!({ "provider": "github" }),
        created_at: now,
    })
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // 1. Impersonated session MUST be rejected (403 impersonation_forbidden).
    let (imp_token, _) = seed_additional_session(&h, alice.id, "imp", now, Some(bob.id)).await;
    let imp_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/profile/export")
                .header(COOKIE, cookie_header(&imp_token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(imp_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        read_json(imp_resp).await["code"],
        json!("impersonation_forbidden")
    );

    // 2. Stale session (> 300s old auth_time) MUST require step-up (403 step_up_required).
    let (stale_token, _) =
        seed_additional_session(&h, alice.id, "stale", now - Duration::minutes(10), None).await;
    let stale_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/profile/export")
                .header(COOKIE, cookie_header(&stale_token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        read_json(stale_resp).await["code"],
        json!("step_up_required")
    );

    // 3. Fresh session downloads allowlisted JSON attachment with proper headers & zero secret leaks.
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/profile/export")
                .header(COOKIE, cookie_header(&alice_token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(CONTENT_TYPE).unwrap(),
        "application/json"
    );
    assert_eq!(
        resp.headers().get(CONTENT_DISPOSITION).unwrap(),
        "attachment; filename=\"idwick-data-export.json\""
    );
    assert_eq!(resp.headers().get(CACHE_CONTROL).unwrap(), "no-store");

    let raw_bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let raw_text = String::from_utf8(raw_bytes.to_vec()).unwrap();

    // Critical security assertions: ZERO secrets, hashes, or other users' data.
    let alice_session_hash = sha256_hex(&alice_token);
    for forbidden in [
        password_hash_secret,
        totp_secret_sentinel,
        backup_hash_sentinel,
        device_fp_sentinel,
        alice_session_hash.as_str(),
        "MUST_NOT_APPEAR",
        "DO_NOT_LEAK",
        "bob-private-secret@example.com",
        "BobPrivateAgent",
        "session_hash",
        "secret_data",
        "device_fingerprint_hash",
    ] {
        assert!(
            !raw_text.contains(forbidden),
            "GDPR export leaked forbidden string: {forbidden}"
        );
    }

    let exported: Value = serde_json::from_str(&raw_text).unwrap();
    assert_eq!(exported["schema_version"], json!("1.0"));
    assert_eq!(exported["profile"]["email"], json!("alice@example.com"));
    assert_eq!(exported["identities"].as_array().unwrap().len(), 1);
    assert_eq!(exported["credentials_summary"].as_array().unwrap().len(), 2);
    assert_eq!(exported["mfa"]["totp_enabled"], json!(true));
    assert_eq!(exported["mfa"]["backup_codes_remaining"], json!(1));
    assert_eq!(exported["client_roles"][0]["role"], json!("editor"));
    assert_eq!(
        exported["known_devices"][0]["ip_prefix"],
        json!("198.51.100.0/24")
    );
    assert_eq!(
        exported["alert_preferences"]["new_login_email"],
        json!(true)
    );
    assert_eq!(
        exported["alert_preferences"]["new_login_telegram"],
        json!(false)
    );
    assert!(
        exported["activity"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["event_type"] == json!("auth.login.succeeded"))
    );

    // Audit log recorded `profile.data_exported`.
    let mut tx = h.storage.begin().await.unwrap();
    let logs = tx
        .list_audit_logs(&AuditLogFilter {
            user_id: Some(alice.id),
            event_type: Some("profile.data_exported".to_owned()),
            from: None,
            to: None,
            limit: 10,
            offset: 0,
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(logs.total, 1);

    // 4. Rate limit: requests 2 & 3 succeed, 4th within 1 hour returns 429 Too Many Requests.
    for expected_status in [
        StatusCode::OK,
        StatusCode::OK,
        StatusCode::TOO_MANY_REQUESTS,
    ] {
        let r = h
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/profile/export")
                    .header(COOKIE, cookie_header(&alice_token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), expected_status);
    }
}

#[tokio::test]
async fn immediate_deletion_enforces_guards_cascades_data_and_emits_kickout_bcl_webhook_audit() {
    let h = setup_harness(AccountDeletionMode::Immediate, 14).await;
    let now = h.clock.now();
    let (admin, admin_token, _admin_sid) =
        seed_user(&h, "onlyadmin", "admin@example.com", UserRole::Admin).await;
    let (alice, alice_token, alice_sid) =
        seed_user(&h, "alice", "alice@example.com", UserRole::User).await;

    // Seed refresh token & OIDC client session for Alice so we can verify revocation + BCL.
    let mut tx = h.storage.begin().await.unwrap();
    let rt_id = RefreshTokenId::new_at(now);
    tx.create_refresh_token(&RefreshToken {
        id: rt_id,
        family_id: TokenFamilyId::new_at(now),
        client_id: ClientId::new(TEST_CLIENT_ID).unwrap(),
        user_id: alice.id,
        token_hash: SecretString::from(sha256_hex("alice-refresh-raw")),
        scopes: vec!["openid".to_owned(), "offline_access".to_owned()],
        resource: None,
        expires_at: now + Duration::days(30),
        revoked_at: None,
        used_at: None,
        created_at: now,
    })
    .await
    .unwrap();
    tx.create_client_session(&OidcClientSession {
        sid: ClientSessionId::new_at(now),
        user_id: alice.id,
        client_id: ClientId::new(TEST_CLIENT_ID).unwrap(),
        session_id: alice_sid,
        created_at: now,
        revoked_at: None,
    })
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // 1. Invalid confirmation -> 400.
    let bad_confirm = h
        .app
        .clone()
        .oneshot(post_json_authed(
            "/api/v1/profile/delete",
            &alice_token,
            json!({ "confirm": "delete" }),
        ))
        .await
        .unwrap();
    assert_eq!(bad_confirm.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        read_json(bad_confirm).await["code"],
        json!("invalid_confirmation")
    );

    // 2. Last active admin cannot delete their account -> 409 last_admin_cannot_delete.
    let last_admin_resp = h
        .app
        .clone()
        .oneshot(post_json_authed(
            "/api/v1/profile/delete",
            &admin_token,
            json!({ "confirm": "DELETE" }),
        ))
        .await
        .unwrap();
    assert_eq!(last_admin_resp.status(), StatusCode::CONFLICT);
    assert_eq!(
        read_json(last_admin_resp).await["code"],
        json!("last_admin_cannot_delete")
    );

    // 3. Stale session requires step-up -> 403 step_up_required.
    let (stale_alice, _) =
        seed_additional_session(&h, alice.id, "stale", now - Duration::minutes(10), None).await;
    let stale_resp = h
        .app
        .clone()
        .oneshot(post_json_authed(
            "/api/v1/profile/delete",
            &stale_alice,
            json!({ "confirm": "DELETE" }),
        ))
        .await
        .unwrap();
    assert_eq!(stale_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        read_json(stale_resp).await["code"],
        json!("step_up_required")
    );

    // 4. Impersonated session is blocked -> 403 impersonation_forbidden.
    let (imp_alice, _) = seed_additional_session(&h, alice.id, "imp", now, Some(admin.id)).await;
    let imp_resp = h
        .app
        .clone()
        .oneshot(post_json_authed(
            "/api/v1/profile/delete",
            &imp_alice,
            json!({ "confirm": "DELETE" }),
        ))
        .await
        .unwrap();
    assert_eq!(imp_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        read_json(imp_resp).await["code"],
        json!("impersonation_forbidden")
    );

    // 5. Subscribe to SSE hub and execute immediate deletion for Alice.
    let mut sse_rx = h.session_events.subscribe();
    let del_resp = h
        .app
        .clone()
        .oneshot(post_json_authed(
            "/api/v1/profile/delete",
            &alice_token,
            json!({ "confirm": "DELETE" }),
        ))
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::OK);
    let set_cookies: Vec<String> = del_resp
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_owned))
        .collect();
    assert!(
        set_cookies
            .iter()
            .any(|c| c.starts_with("idwick_session=;") && c.contains("Max-Age=0")),
        "expected cleared session cookie: {set_cookies:?}"
    );
    assert!(
        set_cookies
            .iter()
            .any(|c| c.starts_with("idwick_csrf=;") && c.contains("Max-Age=0")),
        "expected cleared csrf cookie: {set_cookies:?}"
    );
    let del_json = read_json(del_resp).await;
    assert_eq!(del_json["mode"], json!("immediate"));
    assert_eq!(del_json["deleted"], json!(true));
    assert!(del_json.get("scheduled_deletion_at").is_none());

    // SSE kickout emitted for all of Alice's sessions.
    let ev = sse_rx.try_recv().unwrap();
    assert_eq!(
        ev,
        SessionInvalidationEvent::UserSessionsRevoked {
            user_id: alice.id,
            except_session_id: None,
            reason: SessionInvalidationReason::PendingDeletion,
        }
    );

    // User cascaded out of storage, BCL + user.deleted webhook enqueued, anonymized audit_log preserved.
    let mut tx = h.storage.begin().await.unwrap();
    assert!(tx.find_user_by_id(alice.id).await.unwrap().is_none());
    let outbox = tx
        .list_outbox_events(&OutboxListFilter {
            topic: None,
            status: None,
            limit: 50,
            offset: 0,
        })
        .await
        .unwrap();
    assert!(
        outbox
            .items
            .iter()
            .any(|e| e.topic == OUTBOX_TOPIC_BACKCHANNEL_LOGOUT)
    );
    assert!(outbox.items.iter().any(|e| {
        e.topic == OUTBOX_TOPIC_WEBHOOK && e.payload["event"] == json!("user.deleted")
    }));
    let audit = tx
        .list_audit_logs(&AuditLogFilter {
            user_id: None,
            event_type: Some("user.deleted".to_owned()),
            from: None,
            to: None,
            limit: 10,
            offset: 0,
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(audit.total, 1);
    assert_eq!(audit.items[0].user_id, None);
    assert_eq!(
        audit.items[0].metadata["deleted_user_id"],
        json!(alice.id.as_uuid().to_string())
    );
}

#[tokio::test]
async fn grace_period_restricted_mode_cancellation_and_worker_finalization() {
    let h = setup_harness(AccountDeletionMode::GracePeriod, 7).await;
    let now = h.clock.now();
    let (alice, alice_token, alice_sid) =
        seed_user(&h, "alice", "alice@example.com", UserRole::User).await;
    let (other_token, _other_sid) = seed_additional_session(&h, alice.id, "other", now, None).await;

    // Seed password for Alice so we can verify interactive login during `pending_deletion`,
    // plus an OIDC refresh token and client session so we can verify revocation + OIDC rejection.
    let pw_hash = hash_password(
        SecretString::from("StrongPassw0rd!99".to_owned()),
        fast_argon2(),
    )
    .await
    .unwrap();
    let raw_refresh = "alice-grace-refresh-token-raw";
    let mut tx = h.storage.begin().await.unwrap();
    tx.create_credential(&UserCredential {
        id: CredentialId::new_at(now),
        user_id: alice.id,
        kind: CREDENTIAL_KIND_PASSWORD.to_owned(),
        external_id: Some("alice@example.com".to_owned()),
        label: None,
        transports: vec![],
        backup_eligible: None,
        backup_state: None,
        secret_data: SecretBox::new(
            pw_hash
                .expose_secret()
                .as_bytes()
                .to_vec()
                .into_boxed_slice(),
        ),
        created_at: now,
        last_used_at: None,
    })
    .await
    .unwrap();
    tx.create_refresh_token(&RefreshToken {
        id: RefreshTokenId::new_at(now),
        family_id: TokenFamilyId::new_at(now),
        client_id: ClientId::new(TEST_CLIENT_ID).unwrap(),
        user_id: alice.id,
        token_hash: SecretString::from(sha256_hex(raw_refresh)),
        scopes: vec!["openid".to_owned(), "offline_access".to_owned()],
        resource: None,
        expires_at: now + Duration::days(30),
        revoked_at: None,
        used_at: None,
        created_at: now,
    })
    .await
    .unwrap();
    tx.create_client_session(&OidcClientSession {
        sid: ClientSessionId::new_at(now),
        user_id: alice.id,
        client_id: ClientId::new(TEST_CLIENT_ID).unwrap(),
        session_id: alice_sid,
        created_at: now,
        revoked_at: None,
    })
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // 1. Schedule deletion (grace period = 7 days).
    let mut sse_rx = h.session_events.subscribe();
    let resp = h
        .app
        .clone()
        .oneshot(post_json_authed(
            "/api/v1/profile/delete",
            &alice_token,
            json!({ "confirm": "DELETE" }),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert_eq!(body["mode"], json!("grace_period"));
    assert_eq!(body["deleted"], json!(false));
    assert!(body["scheduled_deletion_at"].is_string());

    // Other device receives SSE kickout (while current session is exempted).
    let ev = sse_rx.try_recv().unwrap();
    assert_eq!(
        ev,
        SessionInvalidationEvent::UserSessionsRevoked {
            user_id: alice.id,
            except_session_id: Some(alice_sid),
            reason: SessionInvalidationReason::PendingDeletion,
        }
    );

    // Other session is revoked in DB.
    let other_profile = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/profile")
                .header(COOKIE, cookie_header(&other_token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(other_profile.status(), StatusCode::UNAUTHORIZED);

    // Dispatch outbox email and confirm deletion-scheduled email was sent.
    let mut tx = h.storage.begin().await.unwrap();
    let outbox = tx
        .list_outbox_events(&OutboxListFilter {
            topic: None,
            status: None,
            limit: 50,
            offset: 0,
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(
        outbox
            .items
            .iter()
            .any(|e| e.topic == OUTBOX_TOPIC_EMAIL_ACCOUNT_DELETION_SCHEDULED)
    );
    assert!(outbox.items.iter().any(|e| {
        e.topic == OUTBOX_TOPIC_WEBHOOK && e.payload["event"] == json!("user.deletion_scheduled")
    }));
    let _ = h.dispatcher.process_batch().await.unwrap();
    assert!(
        h.email_sender
            .sent_messages()
            .iter()
            .any(|m| m.to == "alice@example.com" && m.subject.contains("deletion scheduled"))
    );

    // 2. Restricted mode checks:
    //    - GET /api/v1/profile -> 200 OK with status="pending_deletion" and scheduled_deletion_at.
    let prof_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/profile")
                .header(COOKIE, cookie_header(&alice_token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prof_resp.status(), StatusCode::OK);
    let prof_json = read_json(prof_resp).await;
    assert_eq!(prof_json["status"], json!("pending_deletion"));
    assert!(prof_json["scheduled_deletion_at"].is_string());

    //    - GET /api/v1/profile/export -> 200 OK (still allowed during grace period!).
    let exp_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/profile/export")
                .header(COOKIE, cookie_header(&alice_token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exp_resp.status(), StatusCode::OK);

    //    - Non-allowlisted profile mutation PATCH /api/v1/profile -> 403 account_pending_deletion.
    let patch_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/profile")
                .header(ORIGIN, TEST_ISSUER)
                .header(COOKIE, cookie_header(&alice_token))
                .header("X-CSRF-Token", CSRF_TOKEN)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "display_name": "Blocked" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(patch_resp.status(), StatusCode::FORBIDDEN);
    let patch_problem = read_json(patch_resp).await;
    assert_eq!(patch_problem["code"], json!("account_pending_deletion"));
    assert!(patch_problem["scheduled_deletion_at"].is_string());

    //    - ForwardAuth -> 403 account_pending_deletion (and does NOT clear SSO cookie).
    let fwd_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/auth/forward")
                .header(COOKIE, cookie_header(&alice_token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fwd_resp.status(), StatusCode::FORBIDDEN);
    assert!(fwd_resp.headers().get(SET_COOKIE).is_none());
    assert_eq!(
        read_json(fwd_resp).await["code"],
        json!("account_pending_deletion")
    );

    //    - OIDC /oauth/authorize -> redirects with error=access_denied (AccountStatusAuthPolicy).
    let authz_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/oauth/authorize?response_type=code&client_id={TEST_CLIENT_ID}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&scope=openid&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256"
                ))
                .header(COOKIE, cookie_header(&alice_token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(authz_resp.status(), StatusCode::FOUND);
    let loc = authz_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        loc.contains("error=access_denied"),
        "expected OIDC access_denied redirect, got: {loc}"
    );

    //    - OIDC /oauth/introspect returns active=false for revoked refresh token.
    use base64::Engine as _;
    let basic = base64::engine::general_purpose::STANDARD
        .encode(format!("{TEST_CLIENT_ID}:{TEST_CLIENT_SECRET}"));
    let introspect_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth/introspect")
                .header(AUTHORIZATION, format!("Basic {basic}"))
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("token={raw_refresh}")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(introspect_resp.status(), StatusCode::OK);
    assert_eq!(read_json(introspect_resp).await["active"], json!(false));

    //    - Interactive password login STILL works during `pending_deletion` so Alice can reach /profile.
    let login_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/password/login")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "email": "alice@example.com",
                        "password": "StrongPassw0rd!99"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);

    // 3. Cancel deletion -> restores `active` and unblocks PATCH /api/v1/profile and ForwardAuth.
    let cancel_resp = h
        .app
        .clone()
        .oneshot(post_json_authed(
            "/api/v1/profile/delete/cancel",
            &alice_token,
            json!({}),
        ))
        .await
        .unwrap();
    assert_eq!(cancel_resp.status(), StatusCode::OK);
    let cancel_json = read_json(cancel_resp).await;
    assert_eq!(cancel_json["status"], json!("active"));
    assert!(cancel_json.get("scheduled_deletion_at").is_none());

    let fwd_after = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/auth/forward")
                .header(COOKIE, cookie_header(&alice_token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fwd_after.status(), StatusCode::OK);

    // 4. Re-schedule deletion, advance FakeClock past 7 days, and run background deletion sweep.
    let resched = h
        .app
        .clone()
        .oneshot(post_json_authed(
            "/api/v1/profile/delete",
            &alice_token,
            json!({ "confirm": "DELETE" }),
        ))
        .await
        .unwrap();
    assert_eq!(resched.status(), StatusCode::OK);

    // Before deadline: worker deletes 0 users.
    h.clock.advance(Duration::days(6));
    assert_eq!(execute_due_account_deletions(&h.state).await.unwrap(), 0);

    // Past deadline: worker cascades deletion and enqueues `user.deleted` webhook + anonymized audit.
    h.clock.advance(Duration::days(2));
    assert_eq!(execute_due_account_deletions(&h.state).await.unwrap(), 1);

    let mut tx = h.storage.begin().await.unwrap();
    assert!(tx.find_user_by_id(alice.id).await.unwrap().is_none());
    let outbox_after = tx
        .list_outbox_events(&OutboxListFilter {
            topic: Some(OUTBOX_TOPIC_WEBHOOK.to_owned()),
            status: None,
            limit: 50,
            offset: 0,
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(
        outbox_after
            .items
            .iter()
            .any(|e| e.payload["event"] == json!("user.deleted"))
    );
}

#[tokio::test]
async fn admin_deletion_overrides_and_governance_privacy_settings() {
    let h = setup_harness(AccountDeletionMode::Disabled, 14).await;
    let now = h.clock.now();
    let (admin, admin_token, _admin_sid) =
        seed_user(&h, "admin", "admin@example.com", UserRole::Admin).await;
    let (alice, _alice_token, _alice_sid) =
        seed_user(&h, "alice", "alice@example.com", UserRole::User).await;

    // 1. Admin governance Privacy override -> PUT -> GET -> DELETE reset.
    let put_resp = h
        .app
        .clone()
        .oneshot(put_json_authed(
            "/api/v1/admin/settings/governance",
            &admin_token,
            json!({
                "registration_mode": "open",
                "allowed_email_domains": [],
                "allow_existing_users_outside_domains": true,
                "privacy_data_export_enabled": false,
                "privacy_account_deletion_mode": "grace_period",
                "privacy_deletion_grace_period_days": 30
            }),
        ))
        .await
        .unwrap();
    assert_eq!(put_resp.status(), StatusCode::OK);
    let put_json = read_json(put_resp).await;
    assert_eq!(put_json["source"], json!("database"));
    assert_eq!(put_json["privacy_data_export_enabled"], json!(false));
    assert_eq!(
        put_json["privacy_account_deletion_mode"],
        json!("grace_period")
    );
    assert_eq!(put_json["privacy_deletion_grace_period_days"], json!(30));

    let reset_resp = h
        .app
        .clone()
        .oneshot(delete_authed(
            "/api/v1/admin/settings/governance",
            &admin_token,
        ))
        .await
        .unwrap();
    assert_eq!(reset_resp.status(), StatusCode::OK);
    let reset_json = read_json(reset_resp).await;
    assert_eq!(reset_json["source"], json!("config"));
    assert_eq!(reset_json["privacy_data_export_enabled"], json!(true));
    assert_eq!(
        reset_json["privacy_account_deletion_mode"],
        json!("disabled")
    );
    assert_eq!(reset_json["privacy_deletion_grace_period_days"], json!(14));

    // 2. Schedule Alice for deletion directly in storage to test Admin list + cancel + execute.
    let mut tx = h.storage.begin().await.unwrap();
    tx.schedule_user_deletion(alice.id, now, now + Duration::days(14), now)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let list_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/users?status=pending_deletion")
                .header(COOKIE, cookie_header(&admin_token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_json = read_json(list_resp).await;
    assert_eq!(list_json["total"], json!(1));
    assert_eq!(list_json["users"][0]["status"], json!("pending_deletion"));
    assert!(list_json["users"][0]["scheduled_deletion_at"].is_string());

    // Admin cancel restores Alice to active.
    let cancel_resp = h
        .app
        .clone()
        .oneshot(post_json_authed(
            &format!("/api/v1/admin/users/{}/deletion/cancel", alice.id.as_uuid()),
            &admin_token,
            json!({}),
        ))
        .await
        .unwrap();
    assert_eq!(cancel_resp.status(), StatusCode::OK);
    assert_eq!(read_json(cancel_resp).await["status"], json!("active"));

    // Executing deletion on an active (non-pending) user returns 409.
    let exec_non_pending = h
        .app
        .clone()
        .oneshot(post_json_authed(
            &format!(
                "/api/v1/admin/users/{}/deletion/execute",
                alice.id.as_uuid()
            ),
            &admin_token,
            json!({}),
        ))
        .await
        .unwrap();
    assert_eq!(exec_non_pending.status(), StatusCode::CONFLICT);
    assert_eq!(
        read_json(exec_non_pending).await["code"],
        json!("account_not_pending_deletion")
    );

    // Self-execute guard returns 409 cannot_delete_self.
    let self_exec = h
        .app
        .clone()
        .oneshot(post_json_authed(
            &format!(
                "/api/v1/admin/users/{}/deletion/execute",
                admin.id.as_uuid()
            ),
            &admin_token,
            json!({}),
        ))
        .await
        .unwrap();
    assert_eq!(self_exec.status(), StatusCode::CONFLICT);
    assert_eq!(
        read_json(self_exec).await["code"],
        json!("cannot_delete_self")
    );

    // Re-schedule Alice and execute deletion immediately via Admin API.
    let mut tx = h.storage.begin().await.unwrap();
    tx.schedule_user_deletion(alice.id, now, now + Duration::days(14), now)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let exec_resp = h
        .app
        .clone()
        .oneshot(post_json_authed(
            &format!(
                "/api/v1/admin/users/{}/deletion/execute",
                alice.id.as_uuid()
            ),
            &admin_token,
            json!({}),
        ))
        .await
        .unwrap();
    assert_eq!(exec_resp.status(), StatusCode::OK);
    assert_eq!(read_json(exec_resp).await["deleted"], json!(true));

    let mut tx = h.storage.begin().await.unwrap();
    assert!(tx.find_user_by_id(alice.id).await.unwrap().is_none());
    tx.commit().await.unwrap();
}
