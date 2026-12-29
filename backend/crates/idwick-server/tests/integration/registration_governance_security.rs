//! Integration and security regression tests for Issue #150:
//! - Runtime governance settings override (`GET`/`PUT`/`DELETE /api/v1/admin/settings/governance`)
//! - Invite-Only & Closed registration enforcement across Password, Email Magic Link/OTP,
//!   OAuth/OIDC JIT, and Telegram Widget
//! - Exact email domain allowlist (anti-suffix-spoof) + invite bypass (incl. unbound Telegram)
//! - Atomic concurrent single-use invite redemption (exactly 1 success, 400/409 for all others)
//! - Encrypted Outbox invite email delivery + zero raw invite code leakage in DB/audit/validate

use std::collections::BTreeMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::header::{ACCEPT, COOKIE, LOCATION, ORIGIN, SET_COOKIE};
use axum::http::{Method, Request, StatusCode};
use idwick_core::CoreError;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{
    CREDENTIAL_KIND_PASSWORD, OUTBOX_TOPIC_EMAIL_INVITE, RegistrationMode, Session,
    SigningAlgorithm, TelegramBot, User, UserAccountStatus, UserCredential, UserIdentity, UserRole,
};
use idwick_core::events::RecordingEventBus;
use idwick_core::ids::{CredentialId, IdentityId, InviteId, SessionId, TelegramBotId, UserId};
use idwick_core::ports::{
    AuditLogFilter, ExternalIdentity, IdentityProvider, KeyCipher, OutboxListFilter,
    ProviderAuthCompleteRequest, ProviderAuthStart, ProviderAuthStartRequest, ProviderKind,
    Storage,
};
use idwick_core::secrets::{ExposeSecret, SecretBox, SecretString};
use idwick_crypto::{
    AesGcmCipher, KeyManager, KeyRotationPolicy, generate_master_key, hash_password, hmac_sha256,
    sha256_bytes, sha256_hex,
};
use idwick_oidc::OidcService;
use idwick_providers::{MemoryEmailSender, ProviderRegistry};
use idwick_server::build_router;
use idwick_server::config::{EmailProviderKind, RegistrationRuntimeConfig, RuntimeConfig};
use idwick_server::http::rate_limit::HybridRateLimiter;
use idwick_server::observability::Metrics;
use idwick_server::outbox::OutboxDispatcher;
use idwick_server::state::AppState;
use idwick_storage::{MemoryCache, MemoryStorage};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;
use uuid::Uuid;

use crate::common::{TEST_ISSUER, fast_argon2, read_json, send_json_with_headers};

const CSRF_TOKEN: &str = "reg-gov-csrf-token-1234567890";
const USER_PASSWORD: &str = "Correct-Horse-Battery-Staple-99!";
const TG_BOT_ID: &str = "555555";
const TG_BOT_TOKEN: &str = "555555:AAH_test_bot_token_for_registration_governance";

struct MockOAuthProvider {
    id: &'static str,
}

#[async_trait]
impl IdentityProvider for MockOAuthProvider {
    fn id(&self) -> &str {
        self.id
    }

    fn display_name(&self) -> &str {
        "Mock OAuth"
    }

    fn kind(&self) -> ProviderKind {
        ProviderKind::OAuth2
    }

    async fn start_auth(
        &self,
        request: &ProviderAuthStartRequest,
    ) -> Result<ProviderAuthStart, CoreError> {
        Ok(ProviderAuthStart {
            authorization_url: format!("https://mock.idp.test/authorize?state={}", request.state),
        })
    }

    async fn complete_auth(
        &self,
        request: &ProviderAuthCompleteRequest,
    ) -> Result<ExternalIdentity, CoreError> {
        let raw = request.code.expose_secret();
        let (sub, email) = match raw.split_once('|') {
            Some((s, e)) => (s.to_owned(), Some(e.to_owned())),
            None => (raw.to_owned(), None),
        };
        Ok(ExternalIdentity {
            provider: self.id.to_owned(),
            provider_user_id: sub,
            email,
            email_verified: true,
            display_name: Some("OAuth User".to_owned()),
            avatar_url: None,
            locale: Some("en".to_owned()),
            metadata: json!({}),
        })
    }
}

struct RegGovHarness {
    app: Router,
    storage: Arc<MemoryStorage>,
    clock: Arc<FakeClock>,
    key_manager: Arc<KeyManager>,
    runtime_config: Arc<ArcSwap<RuntimeConfig>>,
    metrics: Arc<Metrics>,
    email_sender: Arc<MemoryEmailSender>,
}

async fn setup_harness(reg_cfg: RegistrationRuntimeConfig) -> RegGovHarness {
    let clock = Arc::new(FakeClock::new(
        OffsetDateTime::from_unix_timestamp(1_770_000_000).unwrap(),
    ));
    let storage = Arc::new(MemoryStorage::new());
    let cache = Arc::new(MemoryCache::new());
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
    runtime_cfg.rate_limit.auth_max_requests = 500;
    runtime_cfg.password.enabled = true;
    runtime_cfg.password.registration_enabled = true;
    runtime_cfg.password.require_email_verification = false;
    runtime_cfg.password.argon2_params = fast_argon2();
    runtime_cfg.email.provider = EmailProviderKind::DevLog;
    runtime_cfg.email.magic_link_enabled = true;
    runtime_cfg.email.otp_enabled = true;
    runtime_cfg.email.sender = email_sender.clone();
    runtime_cfg.telegram.enabled = true;
    runtime_cfg.telegram.auth_date_max_age_secs = 300;
    runtime_cfg.telegram.default_widget_bot_id = Some(TelegramBotId::new(TG_BOT_ID).unwrap());
    runtime_cfg.registration = reg_cfg;

    let now = clock.now();
    let (kek_v, ct) = cipher.encrypt(TG_BOT_TOKEN.as_bytes()).unwrap();
    storage
        .sync_telegram_bots(&[TelegramBot {
            bot_id: TelegramBotId::new(TG_BOT_ID).unwrap(),
            bot_username: "gov_test_bot".to_owned(),
            kek_version: kek_v,
            bot_token_encrypted: ct,
            enabled: true,
            created_at: now,
            updated_at: now,
        }])
        .await
        .unwrap();

    let mut providers = ProviderRegistry::new();
    providers.register(Arc::new(MockOAuthProvider { id: "mock" }));

    let runtime_config = Arc::new(ArcSwap::from_pointee(runtime_cfg.clone()));
    let rate_limiter = Arc::new(HybridRateLimiter::new(&runtime_cfg.rate_limit));
    let oidc = Arc::new(OidcService::new(
        storage.clone(),
        cache.clone(),
        key_manager.clone(),
        clock.clone(),
        events.clone(),
    ));
    let metrics = Arc::new(Metrics::new());

    let state = AppState {
        storage: storage.clone(),
        cache,
        clock: clock.clone(),
        events,
        key_manager: key_manager.clone(),
        oidc,
        providers: Arc::new(providers),
        geoip: std::sync::Arc::new(idwick_core::NoopGeoIpLookup),
        runtime_config: runtime_config.clone(),
        rate_limiter,
        metrics: metrics.clone(),
        session_events: Arc::new(idwick_server::session_events::SessionEventHub::in_memory()),
        outbox_wake: Arc::new(tokio::sync::Notify::new()),
    };

    RegGovHarness {
        app: build_router(state),
        storage,
        clock,
        key_manager,
        runtime_config,
        metrics,
        email_sender,
    }
}

async fn seed_user_with_session(
    h: &RegGovHarness,
    email: &str,
    role: UserRole,
    impersonated_by: Option<UserId>,
) -> (User, String) {
    let now = h.clock.now();
    let user = User {
        id: UserId::new_at(now),
        username: None,
        display_name: Some("Test Account".to_owned()),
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
        locale: None,
        zoneinfo: None,
        preferences: json!({}),
        created_at: now,
        updated_at: now,
    };
    let raw_token = format!("sess-{}", Uuid::now_v7());
    let session = Session {
        id: SessionId::new_at(now),
        user_id: user.id,
        session_hash: SecretString::from(sha256_hex(&raw_token)),
        user_agent: None,
        ip_address: None,
        amr: vec!["pwd".to_owned()],
        auth_time: now,
        acr: idwick_core::domain::ACR_AAL1.to_owned(),
        step_up_at: None,
        impersonated_by,
        impersonation_reason: impersonated_by.map(|_| "support".to_owned()),
        last_seen_at: now,
        expires_at: now + Duration::hours(2),
        revoked_at: None,
        created_at: now,
    };
    let phc = hash_password(SecretString::from(USER_PASSWORD), fast_argon2())
        .await
        .unwrap();
    let cred = UserCredential {
        id: CredentialId::new_at(now),
        user_id: user.id,
        kind: CREDENTIAL_KIND_PASSWORD.to_owned(),
        external_id: Some(email.to_owned()),
        label: None,
        transports: Vec::new(),
        backup_eligible: None,
        backup_state: None,
        secret_data: SecretBox::new(phc.expose_secret().as_bytes().to_vec().into_boxed_slice()),
        created_at: now,
        last_used_at: None,
    };

    let mut tx = h.storage.begin().await.unwrap();
    tx.create_user(&user).await.unwrap();
    tx.create_credential(&cred).await.unwrap();
    tx.create_session(&session).await.unwrap();
    tx.commit().await.unwrap();
    (user, raw_token)
}

fn admin_cookie_header(session_token: &str) -> String {
    format!("idwick_session={session_token}; idwick_csrf={CSRF_TOKEN}")
}

fn sign_telegram_widget(
    id: i64,
    first_name: &str,
    auth_date: i64,
    invite_code: Option<&str>,
) -> Value {
    let mut fields = BTreeMap::new();
    fields.insert("auth_date", auth_date.to_string());
    fields.insert("first_name", first_name.to_owned());
    fields.insert("id", id.to_string());
    let data_check: String = fields
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("\n");
    let secret_key = sha256_bytes(TG_BOT_TOKEN.as_bytes());
    let hash_bytes = hmac_sha256(&secret_key, data_check.as_bytes());
    let hash_hex = base16ct::lower::encode_string(&hash_bytes);

    let mut body = json!({
        "bot_id": TG_BOT_ID,
        "id": id,
        "first_name": first_name,
        "auth_date": auth_date,
        "hash": hash_hex,
    });
    if let Some(code) = invite_code {
        body["invite_code"] = json!(code);
    }
    body
}

async fn create_invite_via_admin(
    app: &Router,
    admin_sess: &str,
    payload: Value,
) -> (StatusCode, Value) {
    let cookie = admin_cookie_header(admin_sess);
    let (status, _headers, json) = send_json_with_headers(
        app,
        Method::POST,
        "/api/v1/admin/invites",
        payload,
        Some(&cookie),
        Some(CSRF_TOKEN),
    )
    .await;
    (status, json)
}

#[tokio::test]
async fn governance_settings_override_reset_guards_and_ui_config_privacy() {
    let h = setup_harness(RegistrationRuntimeConfig {
        mode: RegistrationMode::Open,
        allowed_email_domains: vec!["yaml-default.example".to_owned()],
        allow_existing_users_outside_domains: true,
    })
    .await;

    let (admin, admin_sess) =
        seed_user_with_session(&h, "admin@yaml-default.example", UserRole::Admin, None).await;
    let (_regular, user_sess) =
        seed_user_with_session(&h, "user@yaml-default.example", UserRole::User, None).await;
    let (_imp_admin, imp_sess) = seed_user_with_session(
        &h,
        "imp-admin@yaml-default.example",
        UserRole::Admin,
        Some(admin.id),
    )
    .await;

    // 1. Non-admin gets 403.
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/settings/governance")
                .header(COOKIE, admin_cookie_header(&user_sess))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 2. Initial GET returns YAML/env config defaults (`source: "config"`).
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/settings/governance")
                .header(COOKIE, admin_cookie_header(&admin_sess))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert_eq!(body["source"], "config");
    assert_eq!(body["registration_mode"], "open");
    assert_eq!(
        body["allowed_email_domains"],
        json!(["yaml-default.example"])
    );

    // 3. PUT without CSRF fails 403; PUT while impersonated fails 403.
    let cookie = admin_cookie_header(&admin_sess);
    let (no_csrf_status, _, _) = send_json_with_headers(
        &h.app,
        Method::PUT,
        "/api/v1/admin/settings/governance",
        json!({ "registration_mode": "invite_only", "allowed_email_domains": ["corp.example"] }),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(no_csrf_status, StatusCode::FORBIDDEN);

    let imp_cookie = admin_cookie_header(&imp_sess);
    let (imp_put_status, _, _) = send_json_with_headers(
        &h.app,
        Method::PUT,
        "/api/v1/admin/settings/governance",
        json!({ "registration_mode": "invite_only" }),
        Some(&imp_cookie),
        Some(CSRF_TOKEN),
    )
    .await;
    assert_eq!(imp_put_status, StatusCode::FORBIDDEN);

    // 4. PUT valid override persists immediately (`source: "database"`).
    let (put_status, _, saved) = send_json_with_headers(
        &h.app,
        Method::PUT,
        "/api/v1/admin/settings/governance",
        json!({
            "registration_mode": "invite_only",
            "allowed_email_domains": ["Corp.Example", "corp.example", "team.io"],
            "allow_existing_users_outside_domains": true
        }),
        Some(&cookie),
        Some(CSRF_TOKEN),
    )
    .await;
    assert_eq!(put_status, StatusCode::OK);
    assert_eq!(saved["source"], "database");
    assert_eq!(saved["registration_mode"], "invite_only");
    assert_eq!(
        saved["allowed_email_domains"],
        json!(["corp.example", "team.io"])
    );
    assert!(saved["updated_at"].is_string());

    // 5. Public GET /api/v1/ui/config reflects override WITHOUT leaking `allowed_email_domains`.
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
    assert_eq!(ui_json["registration_mode"], "invite_only");
    assert_eq!(ui_json["invite_required"], true);
    assert!(
        ui_json.get("allowed_email_domains").is_none(),
        "ui/config must NEVER leak allowed_email_domains"
    );
    assert!(!ui_json.to_string().contains("corp.example"));

    // 6. DELETE resets override back to YAML/env defaults (`source: "config"`).
    let del_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/api/v1/admin/settings/governance")
                .header(ORIGIN, TEST_ISSUER)
                .header(COOKIE, &cookie)
                .header("x-csrf-token", CSRF_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::OK);
    let reset = read_json(del_resp).await;
    assert_eq!(reset["source"], "config");
    assert_eq!(reset["registration_mode"], "open");
    assert_eq!(
        reset["allowed_email_domains"],
        json!(["yaml-default.example"])
    );
}

#[tokio::test]
async fn closed_mode_blocks_all_new_registrations_even_with_invite_while_existing_users_sign_in() {
    let h = setup_harness(RegistrationRuntimeConfig {
        mode: RegistrationMode::Closed,
        allowed_email_domains: Vec::new(),
        allow_existing_users_outside_domains: true,
    })
    .await;

    let (_admin, admin_sess) =
        seed_user_with_session(&h, "admin@example.com", UserRole::Admin, None).await;
    let (existing, _) =
        seed_user_with_session(&h, "existing@example.com", UserRole::User, None).await;

    let now = h.clock.now();
    {
        let mut tx = h.storage.begin().await.unwrap();
        tx.create_identity(&UserIdentity {
            id: IdentityId::new_at(now),
            user_id: existing.id,
            provider: "mock".to_owned(),
            provider_user_id: "existing-oauth-sub".to_owned(),
            metadata: json!({}),
            linked_at: now,
        })
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let (status, created_inv) =
        create_invite_via_admin(&h.app, &admin_sess, json!({ "max_uses": 5 })).await;
    assert_eq!(status, StatusCode::CREATED);
    let raw_code = created_inv["code"].as_str().unwrap().to_owned();

    // 1. Password register blocked (even with invite code).
    let (pw_status, _, pw_json) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/register",
        json!({
            "email": "new@example.com",
            "password": USER_PASSWORD,
            "invite_code": raw_code,
        }),
        None,
        None,
    )
    .await;
    assert_eq!(pw_status, StatusCode::FORBIDDEN);
    assert_eq!(pw_json["code"], "registration_closed");

    // 2. Telegram widget blocked (even with invite code).
    let (tg_status, _, tg_json) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/telegram/widget",
        sign_telegram_widget(900_001, "NewTg", now.unix_timestamp(), Some(&raw_code)),
        None,
        None,
    )
    .await;
    assert_eq!(tg_status, StatusCode::FORBIDDEN);
    assert_eq!(tg_json["code"], "registration_closed");

    // 3. Email OTP verify for brand-new user blocked (even with invite code).
    let (otp_start_status, _, _) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/email/otp/start",
        json!({ "email": "new-otp@example.com", "invite_code": raw_code }),
        None,
        None,
    )
    .await;
    assert_eq!(otp_start_status, StatusCode::ACCEPTED);
    let sent = h.email_sender.last_message().unwrap();
    let otp_code: String = sent
        .text_body
        .split_whitespace()
        .find(|w| w.len() == 6 && w.chars().all(|c| c.is_ascii_digit()))
        .unwrap()
        .to_owned();
    let (otp_verify_status, _, otp_verify_json) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/email/otp/verify",
        json!({ "email": "new-otp@example.com", "code": otp_code }),
        None,
        None,
    )
    .await;
    assert_eq!(otp_verify_status, StatusCode::FORBIDDEN);
    assert_eq!(otp_verify_json["code"], "registration_closed");

    // 4. OAuth JIT callback for new user redirects cleanly to /login?error=registration_closed.
    let start = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/auth/mock/login?invite_code={raw_code}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start.status(), StatusCode::FOUND);
    let state_param = start
        .headers()
        .get(LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .split("state=")
        .nth(1)
        .unwrap()
        .to_owned();
    let tx_cookie = start
        .headers()
        .get(SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    let cb = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/auth/mock/callback?code=new-sub%7Cnew-oauth%40example.com&state={state_param}"
                ))
                .header(COOKIE, &tx_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb.status(), StatusCode::FOUND);
    assert_eq!(
        cb.headers().get(LOCATION).unwrap().to_str().unwrap(),
        "/login?error=registration_closed"
    );

    // 5. Existing password user & existing OAuth user STILL sign in normally in Closed mode.
    let (pw_login_status, _, _) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/login",
        json!({ "email": "existing@example.com", "password": USER_PASSWORD }),
        None,
        None,
    )
    .await;
    assert_eq!(pw_login_status, StatusCode::OK);

    let start2 = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/auth/mock/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let state2 = start2
        .headers()
        .get(LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .split("state=")
        .nth(1)
        .unwrap()
        .to_owned();
    let tx_cookie2 = start2
        .headers()
        .get(SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let cb2 = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/auth/mock/callback?code=existing-oauth-sub%7Cexisting%40example.com&state={state2}"
                ))
                .header(COOKIE, &tx_cookie2)
                .header(ACCEPT, "application/json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb2.status(), StatusCode::OK);
    let cb2_json = read_json(cb2).await;
    assert_eq!(cb2_json["created"], false);
}

#[tokio::test]
async fn invite_only_lifecycle_bound_email_concurrency_and_zero_leakage() {
    let h = setup_harness(RegistrationRuntimeConfig {
        mode: RegistrationMode::InviteOnly,
        allowed_email_domains: Vec::new(),
        allow_existing_users_outside_domains: true,
    })
    .await;

    let (_admin, admin_sess) =
        seed_user_with_session(&h, "admin@example.com", UserRole::Admin, None).await;
    let cookie = admin_cookie_header(&admin_sess);

    // 1. Registering without invite fails with 403 invite_required.
    let (no_inv_status, _, no_inv_json) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/register",
        json!({ "email": "alice@example.com", "password": USER_PASSWORD }),
        None,
        None,
    )
    .await;
    assert_eq!(no_inv_status, StatusCode::FORBIDDEN);
    assert_eq!(no_inv_json["code"], "invite_required");

    // 2. Create an email-bound invite with send_email: true and verify encrypted Outbox dispatch.
    let (status, bound_resp) = create_invite_via_admin(
        &h.app,
        &admin_sess,
        json!({
            "bound_email": "VIP@Example.com",
            "max_uses": 1,
            "expires_in_secs": 3600,
            "note": "Onboarding VIP",
            "send_email": true,
            "locale": "ru"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(bound_resp["email_queued"], true);
    let bound_code = bound_resp["code"].as_str().unwrap().to_owned();
    let bound_invite_id =
        InviteId::from_uuid(Uuid::parse_str(bound_resp["invite"]["id"].as_str().unwrap()).unwrap());

    // Verify raw invite code NEVER appears in DB invite row, outbox payload, or audit logs!
    {
        let mut tx = h.storage.begin().await.unwrap();
        let stored_inv = tx
            .find_invite_by_id(bound_invite_id)
            .await
            .unwrap()
            .unwrap();
        assert_ne!(stored_inv.code_hash, bound_code);
        assert!(!format!("{stored_inv:?}").contains(&bound_code));

        let outbox = tx
            .list_outbox_events(&OutboxListFilter {
                status: None,
                topic: Some(OUTBOX_TOPIC_EMAIL_INVITE.to_owned()),
                limit: 10,
                offset: 0,
            })
            .await
            .unwrap();
        assert_eq!(outbox.items.len(), 1);
        assert!(
            !outbox.items[0].payload.to_string().contains(&bound_code),
            "raw invite code must NEVER be stored in plaintext inside outbox_events"
        );

        let audits = tx
            .list_audit_logs(&AuditLogFilter {
                limit: 50,
                ..Default::default()
            })
            .await
            .unwrap();
        for a in &audits.items {
            assert!(!a.metadata.to_string().contains(&bound_code));
        }
        tx.commit().await.unwrap();
    }

    // Dispatch outbox batch -> delivers localized Russian email via MemoryEmailSender.
    let dispatcher = OutboxDispatcher::new(
        h.storage.clone(),
        h.clock.clone(),
        h.key_manager.clone(),
        h.runtime_config.clone(),
        h.metrics.clone(),
    );
    let report = dispatcher.process_batch().await.unwrap();
    assert_eq!(report.delivered, 1);
    let sent_invite_email = h.email_sender.last_message().unwrap();
    assert_eq!(sent_invite_email.to, "vip@example.com");
    assert!(sent_invite_email.subject.contains("Приглашение"));
    assert!(sent_invite_email.text_body.contains(&bound_code));

    // 3. Public POST /api/v1/auth/invite/validate never leaks bound_email.
    let (val_status, _, val_json) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/invite/validate",
        json!({ "code": bound_code }),
        None,
        None,
    )
    .await;
    assert_eq!(val_status, StatusCode::OK);
    assert_eq!(val_json, json!({ "valid": true, "email_bound": true }));
    assert!(!val_json.to_string().contains("vip@example.com"));

    // 4. Bound invite rejects mismatched email (403 invite_email_mismatch) and accepts case-insensitive match.
    let (mismatch_status, _, mismatch_json) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/register",
        json!({
            "email": "someone-else@example.com",
            "password": USER_PASSWORD,
            "invite_code": bound_code,
        }),
        None,
        None,
    )
    .await;
    assert_eq!(mismatch_status, StatusCode::FORBIDDEN);
    assert_eq!(mismatch_json["code"], "invite_email_mismatch");

    let (matched_status, _, matched_json) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/register",
        json!({
            "email": "vip@example.com",
            "password": USER_PASSWORD,
            "invite_code": bound_code,
        }),
        None,
        None,
    )
    .await;
    assert_eq!(matched_status, StatusCode::CREATED);
    assert_eq!(matched_json["user"]["role"], "user");

    // Reusing the exhausted single-use invite fails and validate returns valid=false.
    let (_, _, val_used_json) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/invite/validate",
        json!({ "code": bound_code }),
        None,
        None,
    )
    .await;
    assert_eq!(
        val_used_json,
        json!({ "valid": false, "email_bound": false })
    );

    // 5. Revoked invite and expired invite are rejected.
    let (_, rev_resp) =
        create_invite_via_admin(&h.app, &admin_sess, json!({ "max_uses": 3 })).await;
    let rev_id = rev_resp["invite"]["id"].as_str().unwrap();
    let rev_code = rev_resp["code"].as_str().unwrap().to_owned();
    let del_inv = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/admin/invites/{rev_id}"))
                .header(ORIGIN, TEST_ISSUER)
                .header(COOKIE, &cookie)
                .header("x-csrf-token", CSRF_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_inv.status(), StatusCode::OK);
    assert_eq!(read_json(del_inv).await["invite"]["status"], "revoked");

    let (rev_status, _, _) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/register",
        json!({
            "email": "after-revoke@example.com",
            "password": USER_PASSWORD,
            "invite_code": rev_code,
        }),
        None,
        None,
    )
    .await;
    assert_eq!(rev_status, StatusCode::BAD_REQUEST);

    let (_, exp_resp) = create_invite_via_admin(
        &h.app,
        &admin_sess,
        json!({ "max_uses": 1, "expires_in_secs": 60 }),
    )
    .await;
    let exp_code = exp_resp["code"].as_str().unwrap().to_owned();
    h.clock.advance(Duration::seconds(61));
    let (exp_status, _, _) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/register",
        json!({
            "email": "after-expiry@example.com",
            "password": USER_PASSWORD,
            "invite_code": exp_code,
        }),
        None,
        None,
    )
    .await;
    assert_eq!(exp_status, StatusCode::BAD_REQUEST);

    // 6. CONCURRENT single-use invite redemption: 6 racing registrations yield EXACTLY 1 success
    //    and 400/409 for all 5 losers.
    let (_, race_resp) =
        create_invite_via_admin(&h.app, &admin_sess, json!({ "max_uses": 1 })).await;
    let race_code = race_resp["code"].as_str().unwrap().to_owned();
    let race_invite_id =
        InviteId::from_uuid(Uuid::parse_str(race_resp["invite"]["id"].as_str().unwrap()).unwrap());

    let mut tasks = Vec::new();
    for idx in 0..6 {
        let app = h.app.clone();
        let code = race_code.clone();
        tasks.push(tokio::spawn(async move {
            let (status, _, _) = send_json_with_headers(
                &app,
                Method::POST,
                "/api/v1/auth/password/register",
                json!({
                    "email": format!("racer-{idx}@example.com"),
                    "password": USER_PASSWORD,
                    "invite_code": code,
                }),
                None,
                None,
            )
            .await;
            status
        }));
    }

    let mut statuses = Vec::new();
    for t in tasks {
        statuses.push(t.await.unwrap());
    }
    let successes = statuses
        .iter()
        .filter(|&&s| s == StatusCode::CREATED)
        .count();
    let rejections = statuses
        .iter()
        .filter(|&&s| s == StatusCode::CONFLICT || s == StatusCode::BAD_REQUEST)
        .count();
    assert_eq!(successes, 1, "expected exactly 1 winner, got: {statuses:?}");
    assert_eq!(rejections, 5, "expected 5 rejections, got: {statuses:?}");

    let mut tx = h.storage.begin().await.unwrap();
    let final_inv = tx.find_invite_by_id(race_invite_id).await.unwrap().unwrap();
    assert_eq!(final_inv.uses_count, 1);
    let redemptions = tx
        .list_redemptions_for_invite(race_invite_id)
        .await
        .unwrap();
    assert_eq!(redemptions.len(), 1);
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn open_mode_domain_allowlist_blocks_spoofs_and_emailless_while_valid_invite_bypasses() {
    let h = setup_harness(RegistrationRuntimeConfig {
        mode: RegistrationMode::Open,
        allowed_email_domains: vec!["example.com".to_owned()],
        allow_existing_users_outside_domains: true,
    })
    .await;

    let (_admin, admin_sess) =
        seed_user_with_session(&h, "admin@example.com", UserRole::Admin, None).await;
    let now = h.clock.now();

    // 1. Exact domain match succeeds in Open mode without an invite.
    let (ok_pw_status, _, _) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/register",
        json!({ "email": "alice@Example.COM", "password": USER_PASSWORD }),
        None,
        None,
    )
    .await;
    assert_eq!(ok_pw_status, StatusCode::CREATED);

    // 2. Non-matching domain, suffix spoof (`evil-example.com`), and subdomain (`sub.example.com`) rejected.
    for blocked_email in [
        "bob@other.org",
        "mallory@evil-example.com",
        "sub@sub.example.com",
    ] {
        let (status, _, body) = send_json_with_headers(
            &h.app,
            Method::POST,
            "/api/v1/auth/password/register",
            json!({ "email": blocked_email, "password": USER_PASSWORD }),
            None,
            None,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{blocked_email} must be rejected"
        );
        assert_eq!(body["code"], "registration_email_domain_not_allowed");
    }

    // 3. Email-less Telegram registration without invite is rejected when allowlist is active.
    let (tg_blocked_status, _, tg_blocked_json) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/telegram/widget",
        sign_telegram_widget(800_001, "NoEmail", now.unix_timestamp(), None),
        None,
        None,
    )
    .await;
    assert_eq!(tg_blocked_status, StatusCode::FORBIDDEN);
    assert_eq!(
        tg_blocked_json["code"],
        "registration_email_domain_not_allowed"
    );

    // 4. Valid unbound invite bypasses `allowed_email_domains` for BOTH external email AND Telegram!
    let (_, bypass_inv) =
        create_invite_via_admin(&h.app, &admin_sess, json!({ "max_uses": 2 })).await;
    let bypass_code = bypass_inv["code"].as_str().unwrap().to_owned();

    let (ext_pw_status, _, _) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/register",
        json!({
            "email": "guest@external-partner.org",
            "password": USER_PASSWORD,
            "invite_code": bypass_code,
        }),
        None,
        None,
    )
    .await;
    assert_eq!(ext_pw_status, StatusCode::CREATED);

    let (tg_allowed_status, _, tg_json) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/telegram/widget",
        sign_telegram_widget(
            800_002,
            "InvitedTg",
            now.unix_timestamp(),
            Some(&bypass_code),
        ),
        None,
        None,
    )
    .await;
    assert_eq!(tg_allowed_status, StatusCode::OK);
    assert_eq!(tg_json["created"], true);
}
