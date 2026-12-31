use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::Router;
use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::BodyExt;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{
    CREDENTIAL_KIND_PASSKEY, CREDENTIAL_KIND_PASSWORD, CREDENTIAL_KIND_TOTP, OAuthClient, Session,
    User, UserCredential, UserRole,
};
use idwick_core::events::RecordingEventBus;
use idwick_core::ids::{ClientId, CredentialId, SessionId, UserId};
use idwick_core::ports::{AuditLogFilter, Storage};
use idwick_core::secrets::{ExposeSecret, SecretBox, SecretString};
use idwick_crypto::{
    AesGcmCipher, KekFormat, KeyManager, KeyRotationPolicy, SigningAlgorithm,
    compute_pkce_s256_challenge, generate_dummy_password_hash, generate_master_key,
    generate_totp_code_at, hash_password_sync, sha256_hex,
};
use idwick_oidc::OidcService;
use idwick_providers::{
    HibpClient, HibpConfig, MemoryEmailSender, ProviderRegistry, WebAuthnConfig, WebAuthnProvider,
    WebAuthnRequestChallengeResponse, encode_credential_id, serialize_passkey,
};
use idwick_server::build_router;
use idwick_server::config::{EmailProviderKind, RuntimeConfig};
use idwick_server::http::rate_limit::HybridRateLimiter;
use idwick_server::observability::Metrics;
use idwick_server::state::AppState;
use idwick_storage::{MemoryCache, MemoryStorage};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;
use url::Url;
use webauthn_authenticator_rs::AuthenticatorBackend;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;

use crate::common::{TEST_ISSUER, fast_argon2};

const TEST_PASSWORD: &str = "Correct-Horse-Battery-Staple-99!";

struct MfaTestHarness {
    app: Router,
    storage: Arc<MemoryStorage>,
    clock: Arc<FakeClock>,
    email_sender: MemoryEmailSender,
    webauthn_provider: Arc<WebAuthnProvider>,
}

async fn setup_app() -> MfaTestHarness {
    let clock = Arc::new(FakeClock::new(
        OffsetDateTime::from_unix_timestamp(1_750_000_000).unwrap(),
    ));
    let storage = Arc::new(MemoryStorage::new());
    let cache = Arc::new(MemoryCache::new());
    let events = Arc::new(RecordingEventBus::new());
    let kek = generate_master_key(KekFormat::Hex).unwrap();
    let cipher = Arc::new(AesGcmCipher::from_single_key(1, &kek).unwrap());
    let policy = KeyRotationPolicy::from_secs(SigningAlgorithm::EdDsa, 3600, 3600, 60).unwrap();
    let key_manager = Arc::new(KeyManager::new(
        storage.clone(),
        cipher,
        clock.clone(),
        policy,
    ));
    key_manager.bootstrap().await.unwrap();

    let email_sender = MemoryEmailSender::new();
    let webauthn_provider = Arc::new(
        WebAuthnProvider::new(WebAuthnConfig {
            rp_id: "auth.example.com".to_owned(),
            rp_origin: Url::parse(TEST_ISSUER).unwrap(),
            rp_name: "idwick Test".to_owned(),
        })
        .unwrap(),
    );

    let mut runtime_cfg = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    runtime_cfg.password.enabled = true;
    runtime_cfg.password.registration_enabled = true;
    runtime_cfg.password.require_email_verification = false;
    runtime_cfg.password.argon2_params = fast_argon2();
    runtime_cfg.password.dummy_password_hash =
        Some(generate_dummy_password_hash(fast_argon2()).unwrap());
    runtime_cfg.password.hibp = Some(
        HibpClient::new(HibpConfig {
            enabled: false,
            ..HibpConfig::default()
        })
        .unwrap(),
    );
    runtime_cfg.email.provider = EmailProviderKind::Smtp;
    runtime_cfg.email.magic_link_enabled = true;
    runtime_cfg.email.otp_enabled = true;
    runtime_cfg.email.sender = Arc::new(email_sender.clone());
    runtime_cfg.webauthn.enabled = true;
    runtime_cfg.webauthn.provider = Some(webauthn_provider.clone());
    runtime_cfg.rate_limit.auth_max_requests = 500;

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
        metrics: Arc::new(Metrics::new()),
        session_events: Arc::new(idwick_server::session_events::SessionEventHub::in_memory()),
        outbox_wake: Arc::new(tokio::sync::Notify::new()),
    };
    let app = build_router(state);

    MfaTestHarness {
        app,
        storage,
        clock,
        email_sender,
        webauthn_provider,
    }
}

async fn seed_user_with_password_and_session(
    h: &MfaTestHarness,
    email: &str,
    verified: bool,
) -> (UserId, String, String) {
    let now = h.clock.now();
    let user_id = UserId::new_at(now);
    let user = User {
        id: user_id,
        username: Some("alice".to_owned()),
        display_name: Some("Alice".to_owned()),
        avatar_url: None,
        email: Some(email.to_owned()),
        email_verified_at: if verified { Some(now) } else { None },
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

    let pw_hash =
        hash_password_sync(&SecretString::from(TEST_PASSWORD.to_owned()), fast_argon2()).unwrap();
    let pw_cred = UserCredential {
        id: CredentialId::new_at(now),
        user_id,
        kind: CREDENTIAL_KIND_PASSWORD.to_owned(),
        external_id: Some(email.to_owned()),
        label: Some("Password".to_owned()),
        transports: Vec::new(),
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
    };

    let raw_session = format!("sess-token-{}", user_id);
    let csrf_token = "csrf-test-token-12345";
    let session = Session {
        id: SessionId::new_at(now),
        user_id,
        session_hash: SecretString::from(sha256_hex(&raw_session)),
        user_agent: Some("test-agent".to_owned()),
        ip_address: Some("127.0.0.1".to_owned()),
        amr: vec!["pwd".to_owned()],
        auth_time: now,
        acr: idwick_core::domain::ACR_AAL1.to_owned(),
        step_up_at: None,
        impersonated_by: None,
        impersonation_reason: None,
        last_seen_at: now,
        expires_at: now + Duration::hours(24),
        revoked_at: None,
        created_at: now,
    };

    let mut tx = h.storage.begin().await.unwrap();
    tx.create_user(&user).await.unwrap();
    tx.create_credential(&pw_cred).await.unwrap();
    if verified {
        tx.create_identity(&idwick_core::domain::UserIdentity {
            id: idwick_core::ids::IdentityId::new_at(now),
            user_id,
            provider: "email".to_owned(),
            provider_user_id: email.to_owned(),
            metadata: json!({ "verified_via": "seed" }),
            linked_at: now,
        })
        .await
        .unwrap();
    }
    tx.create_session(&session).await.unwrap();
    tx.commit().await.unwrap();

    (user_id, raw_session, csrf_token.to_owned())
}

async fn json_request(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
    session_token: Option<&str>,
    csrf_token: Option<&str>,
) -> (StatusCode, HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(sess) = session_token {
        let cookie = if let Some(csrf) = csrf_token {
            format!("idwick_session={sess}; idwick_csrf={csrf}")
        } else {
            format!("idwick_session={sess}")
        };
        builder = builder.header(COOKIE, cookie);
    }
    if let Some(csrf) = csrf_token {
        builder = builder
            .header("X-CSRF-Token", csrf)
            .header(ORIGIN, TEST_ISSUER);
    }
    let req = if let Some(b) = body {
        builder
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };

    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json_val = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, headers, json_val)
}

fn extract_cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(SET_COOKIE) {
        if let Ok(s) = val.to_str()
            && let Some(rest) = s.strip_prefix(&format!("{name}="))
            && let Some((v, _)) = rest.split_once(';')
            && !v.is_empty()
        {
            return Some(v.to_owned());
        }
    }
    None
}

#[tokio::test]
async fn totp_enrollment_login_replay_rejection_lockout_and_oidc_amr() {
    let h = setup_app().await;
    let (user_id, sess, csrf) =
        seed_user_with_password_and_session(&h, "alice@example.com", true).await;

    // 1. Start TOTP enrollment.
    let (status, _, start_body) = json_request(
        &h.app,
        Method::POST,
        "/api/v1/profile/mfa/totp/enroll/start",
        None,
        Some(&sess),
        Some(&csrf),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let enroll_token = start_body["enrollment_token"].as_str().unwrap().to_owned();
    let secret = SecretString::from(start_body["secret"].as_str().unwrap().to_owned());
    assert!(
        start_body["otpauth_uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/")
    );

    // 2. Confirm TOTP enrollment using FakeClock.
    let t0 = u64::try_from(h.clock.now().unix_timestamp()).unwrap();
    let enroll_code = generate_totp_code_at(&secret, t0).unwrap();
    let (status, _, confirm_body) = json_request(
        &h.app,
        Method::POST,
        "/api/v1/profile/mfa/totp/enroll/confirm",
        Some(json!({ "enrollment_token": enroll_token, "code": enroll_code })),
        Some(&sess),
        Some(&csrf),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(confirm_body["mfa"]["totp_enabled"], true);
    let backup_codes: Vec<String> = confirm_body["backup_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(backup_codes.len(), 10);

    // Verify stored TOTP secret is encrypted at rest (does NOT contain plaintext Base32 secret).
    {
        let mut tx = h.storage.begin().await.unwrap();
        let creds = tx.list_credentials_for_user(user_id).await.unwrap();
        let totp_cred = creds
            .iter()
            .find(|c| c.kind == CREDENTIAL_KIND_TOTP)
            .unwrap();
        let stored_str = String::from_utf8_lossy(totp_cred.secret_data.expose_secret());
        assert!(!stored_str.contains(secret.expose_secret()));
        tx.commit().await.unwrap();
    }

    // 3. Password login now requires MFA and does NOT set a session cookie.
    let (status, headers, login_body) = json_request(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/login",
        Some(json!({
            "email": "alice@example.com",
            "password": TEST_PASSWORD,
            "return_to": "/oauth/authorize?client_id=demo"
        })),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(login_body["mfa_required"], true);
    assert!(extract_cookie_value(&headers, "idwick_session").is_none());
    let mfa_challenge = login_body["mfa_challenge"].as_str().unwrap().to_owned();

    // 4. Same-step TOTP replay (reusing enroll_code in the same 30s step) is REJECTED!
    let (status, _, err_body) = json_request(
        &h.app,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        Some(json!({
            "mfa_challenge": mfa_challenge,
            "method": "totp",
            "code": enroll_code
        })),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(err_body["code"], "invalid_mfa_code");

    // 5. Advance FakeClock by 30s -> new TOTP code succeeds, sets session cookie, preserves return_to & amr!
    h.clock.advance(Duration::seconds(30));
    let t1 = u64::try_from(h.clock.now().unix_timestamp()).unwrap();
    let next_code = generate_totp_code_at(&secret, t1).unwrap();
    let (status, verify_headers, verify_body) = json_request(
        &h.app,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        Some(json!({
            "mfa_challenge": mfa_challenge,
            "method": "totp",
            "code": next_code
        })),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        verify_body["redirect_to"].as_str(),
        Some("/oauth/authorize?client_id=demo")
    );
    let amr: Vec<String> = verify_body["amr"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert!(amr.contains(&"pwd".to_owned()));
    assert!(amr.contains(&"otp".to_owned()));
    assert!(amr.contains(&"mfa".to_owned()));
    let mfa_session_cookie = extract_cookie_value(&verify_headers, "idwick_session").unwrap();

    // 6. GETDEL single-use guarantee: replaying the consumed mfa_challenge fails!
    let (status, _, _) = json_request(
        &h.app,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        Some(json!({
            "mfa_challenge": mfa_challenge,
            "method": "totp",
            "code": next_code
        })),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 7. OIDC id_token carries `amr` from the MFA-verified session!
    let client_id = ClientId::new("mfa-oidc-client").unwrap();
    {
        let mut tx = h.storage.begin().await.unwrap();
        let now = h.clock.now();
        tx.create_oauth_client(&OAuthClient {
            client_id: client_id.clone(),
            name: "MFA OIDC Client".to_owned(),
            client_secret_hash: None,
            redirect_uris: vec!["https://app.example.com/cb".to_owned()],
            post_logout_redirect_uris: Vec::new(),
            allowed_scopes: vec!["openid".to_owned(), "profile".to_owned()],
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
        })
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~";
    let challenge = compute_pkce_s256_challenge(verifier);
    let authz_url = format!(
        "/oauth/authorize?response_type=code&client_id=mfa-oidc-client&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&scope=openid+profile&code_challenge={challenge}&code_challenge_method=S256"
    );
    let authz_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&authz_url)
                .header(COOKIE, format!("idwick_session={mfa_session_cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(authz_resp.status(), StatusCode::FOUND);
    let location = authz_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let parsed_loc = Url::parse(location).unwrap();
    let auth_code = parsed_loc
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    let token_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth/token")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=authorization_code&client_id=mfa-oidc-client&code={auth_code}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&code_verifier={verifier}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(token_resp.status(), StatusCode::OK);
    let token_bytes = token_resp.into_body().collect().await.unwrap().to_bytes();
    let token_json: Value = serde_json::from_slice(&token_bytes).unwrap();
    let id_token = token_json["id_token"].as_str().unwrap();
    let payload_b64 = id_token.split('.').nth(1).unwrap();
    use base64::Engine;
    let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .unwrap();
    let id_claims: Value = serde_json::from_slice(&payload_bytes).unwrap();
    assert_eq!(id_claims["amr"], json!(["pwd", "otp", "mfa"]));

    // 8. 5 failed attempts lock the MFA challenge.
    let (_, _, login2) = json_request(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/login",
        Some(json!({ "email": "alice@example.com", "password": TEST_PASSWORD })),
        None,
        None,
    )
    .await;
    let ch2 = login2["mfa_challenge"].as_str().unwrap().to_owned();
    for attempt in 0..5 {
        let (st, _, body) = json_request(
            &h.app,
            Method::POST,
            "/api/v1/auth/mfa/verify",
            Some(json!({ "mfa_challenge": ch2, "method": "totp", "code": "000000" })),
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        if attempt == 4 {
            assert_eq!(body["code"], "mfa_challenge_locked");
        }
    }
    // Even a valid backup code is rejected once the challenge is locked.
    let (st, _, _) = json_request(
        &h.app,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        Some(json!({ "mfa_challenge": ch2, "method": "backup_code", "code": backup_codes[0] })),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 9. Backup code single-use consumption & replay rejection.
    let (_, _, login3) = json_request(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/login",
        Some(json!({ "email": "alice@example.com", "password": TEST_PASSWORD })),
        None,
        None,
    )
    .await;
    let ch3 = login3["mfa_challenge"].as_str().unwrap().to_owned();
    let (st, _, _) = json_request(
        &h.app,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        Some(json!({ "mfa_challenge": ch3, "method": "backup_code", "code": backup_codes[0] })),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Replay of the same backup code on a new challenge fails!
    let (_, _, login4) = json_request(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/login",
        Some(json!({ "email": "alice@example.com", "password": TEST_PASSWORD })),
        None,
        None,
    )
    .await;
    let ch4 = login4["mfa_challenge"].as_str().unwrap().to_owned();
    let (st, _, _) = json_request(
        &h.app,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        Some(json!({ "mfa_challenge": ch4, "method": "backup_code", "code": backup_codes[0] })),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 10. Audit logs recorded MFA lifecycle without leaking secrets.
    let mut tx = h.storage.begin().await.unwrap();
    let logs = tx
        .list_audit_logs(&AuditLogFilter {
            user_id: Some(user_id),
            event_type: None,
            from: None,
            to: None,
            limit: 50,
            offset: 0,
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let types: Vec<&str> = logs.items.iter().map(|l| l.event_type.as_str()).collect();
    assert!(types.contains(&"mfa.totp.enabled"));
    assert!(types.contains(&"mfa.challenge.issued"));
    assert!(types.contains(&"mfa.verify.succeeded"));
    assert!(types.contains(&"mfa.challenge.locked"));
    for entry in &logs.items {
        let meta = entry.metadata.to_string();
        assert!(!meta.contains(secret.expose_secret()));
        assert!(!meta.contains(&backup_codes[0]));
    }
}

#[tokio::test]
async fn email_otp_2fa_and_webauthn_2fa_and_dual_link_recovery() {
    let h = setup_app().await;
    let (user_id, sess, csrf) =
        seed_user_with_password_and_session(&h, "bob@example.com", true).await;

    // 1. Enabling WebAuthn 2FA without a passkey fails cleanly.
    let (st, _, body) = json_request(
        &h.app,
        Method::PATCH,
        "/api/v1/profile/mfa/preferences",
        Some(json!({ "webauthn_enabled": true })),
        Some(&sess),
        Some(&csrf),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "passkey_required");

    // 2. Register a SoftPasskey directly for Bob so we can test WebAuthn 2FA step-up.
    let mut authenticator = SoftPasskey::new(true);
    let (ccr, reg_state) = h
        .webauthn_provider
        .start_passkey_registration(user_id, "bob", "Bob", None)
        .unwrap();
    let reg_cred = authenticator
        .perform_register(Url::parse(TEST_ISSUER).unwrap(), ccr.public_key, 60_000)
        .unwrap();
    let passkey = h
        .webauthn_provider
        .finish_passkey_registration(&reg_cred, &reg_state)
        .unwrap();
    let passkey_bytes = serialize_passkey(&passkey).unwrap();
    {
        let mut tx = h.storage.begin().await.unwrap();
        let now = h.clock.now();
        tx.create_credential(&UserCredential {
            id: CredentialId::new_at(now),
            user_id,
            kind: CREDENTIAL_KIND_PASSKEY.to_owned(),
            external_id: Some(encode_credential_id(passkey.cred_id())),
            label: Some("SoftKey".to_owned()),
            transports: Vec::new(),
            backup_eligible: Some(true),
            backup_state: Some(true),
            secret_data: SecretBox::new(passkey_bytes.into_boxed_slice()),
            created_at: now,
            last_used_at: None,
        })
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // 3. Enable BOTH Email OTP 2FA and WebAuthn 2FA together -> generates initial 10 backup codes.
    let (st, _, pref_body) = json_request(
        &h.app,
        Method::PATCH,
        "/api/v1/profile/mfa/preferences",
        Some(json!({ "email_otp_enabled": true, "webauthn_enabled": true })),
        Some(&sess),
        Some(&csrf),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pref_body["mfa"]["email_otp_enabled"], true);
    assert_eq!(pref_body["mfa"]["webauthn_enabled"], true);
    assert_eq!(pref_body["backup_codes"].as_array().unwrap().len(), 10);

    // 4. Sign in -> verify via Email OTP 2FA.
    let (st, _, login_body) = json_request(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/login",
        Some(json!({ "email": "bob@example.com", "password": TEST_PASSWORD })),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(login_body["mfa_required"], true);
    let ch_email = login_body["mfa_challenge"].as_str().unwrap().to_owned();

    h.email_sender.clear();
    let (st, _, _) = json_request(
        &h.app,
        Method::POST,
        "/api/v1/auth/mfa/email/send",
        Some(json!({ "mfa_challenge": ch_email, "locale": "en" })),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let sent = h.email_sender.last_message().unwrap();
    let otp_code = sent
        .text_body
        .split_whitespace()
        .find(|w| w.len() == 6 && w.bytes().all(|b| b.is_ascii_digit()))
        .unwrap()
        .to_owned();

    let (st, _, verify_body) = json_request(
        &h.app,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        Some(json!({ "mfa_challenge": ch_email, "method": "email_otp", "code": otp_code })),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(verify_body["amr"], json!(["pwd", "otp", "mfa"]));

    // 5. Sign in -> verify via WebAuthn 2FA step-up.
    let (_, _, login_wa) = json_request(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/login",
        Some(json!({ "email": "bob@example.com", "password": TEST_PASSWORD })),
        None,
        None,
    )
    .await;
    let ch_wa = login_wa["mfa_challenge"].as_str().unwrap().to_owned();
    let (st, _, wa_start) = json_request(
        &h.app,
        Method::POST,
        "/api/v1/auth/mfa/webauthn/start",
        Some(json!({ "mfa_challenge": ch_wa })),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rcr: WebAuthnRequestChallengeResponse =
        serde_json::from_value(wa_start["options"].clone()).unwrap();
    let assertion = authenticator
        .perform_auth(Url::parse(TEST_ISSUER).unwrap(), rcr.public_key, 60_000)
        .unwrap();
    let (st, _, wa_verify) = json_request(
        &h.app,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        Some(json!({
            "mfa_challenge": ch_wa,
            "method": "webauthn",
            "credential": serde_json::to_value(&assertion).unwrap()
        })),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(wa_verify["amr"], json!(["pwd", "hwk", "mfa"]));

    // 6. "Forgot password?" recovery sends BOTH a Reset Password link AND a Magic Link.
    h.email_sender.clear();
    let (st, _, _) = json_request(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/reset/start",
        Some(json!({ "email": "bob@example.com", "locale": "en" })),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let recovery_email = h.email_sender.last_message().unwrap();
    assert!(recovery_email.text_body.contains("/reset-password?token="));
    assert!(
        recovery_email
            .text_body
            .contains("/login/magic-link?token=")
    );

    // Clicking the Magic Link succeeds and enforces Bob's active MFA.
    let magic_url = recovery_email
        .text_body
        .split_whitespace()
        .find(|w| w.contains("/login/magic-link?token="))
        .unwrap();
    let magic_token = Url::parse(magic_url)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "token")
        .unwrap()
        .1
        .into_owned();
    let (st, _, magic_resp) = json_request(
        &h.app,
        Method::POST,
        "/api/v1/auth/email/magic-link/verify",
        Some(json!({ "token": magic_token })),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(magic_resp["mfa_required"], true);
    // Strongest-first ordering: webauthn -> email_otp -> backup_code
    assert_eq!(
        magic_resp["mfa_methods"],
        json!(["webauthn", "email_otp", "backup_code"])
    );

    // 7. Toggle `require_mfa_on_magic_link = false` and `require_mfa_after_passkey = true`:
    let (st, _, pref_body2) = json_request(
        &h.app,
        Method::PATCH,
        "/api/v1/profile/mfa/preferences",
        Some(json!({
            "require_mfa_on_magic_link": false,
            "require_mfa_after_passkey": true
        })),
        Some(&sess),
        Some(&csrf),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pref_body2["mfa"]["require_mfa_on_magic_link"], false);
    assert_eq!(pref_body2["mfa"]["require_mfa_after_passkey"], true);

    // Magic Link now signs in directly without MFA prompt!
    h.email_sender.clear();
    let (st, _, _) = json_request(
        &h.app,
        Method::POST,
        "/api/v1/auth/password/reset/start",
        Some(json!({ "email": "bob@example.com", "locale": "en" })),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let recovery2 = h.email_sender.last_message().unwrap();
    let magic_url2 = recovery2
        .text_body
        .split_whitespace()
        .find(|w| w.contains("/login/magic-link?token="))
        .unwrap();
    let magic_token2 = Url::parse(magic_url2)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "token")
        .unwrap()
        .1
        .into_owned();
    let (st, magic_headers2, magic_resp2) = json_request(
        &h.app,
        Method::POST,
        "/api/v1/auth/email/magic-link/verify",
        Some(json!({ "token": magic_token2 })),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(magic_resp2["mfa_required"], false);
    assert!(extract_cookie_value(&magic_headers2, "idwick_session").is_some());

    // Passkey login now triggers 2FA step-up (excluding webauthn, offering email_otp + backup_code)!
    let (st, _, pk_start) = json_request(
        &h.app,
        Method::POST,
        "/api/v1/auth/passkey/login/start",
        Some(json!({ "username": "alice" })),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pk_ch_id = pk_start["challenge_id"].as_str().unwrap().to_owned();
    let pk_rcr: WebAuthnRequestChallengeResponse =
        serde_json::from_value(pk_start["options"].clone()).unwrap();
    let pk_assert = authenticator
        .perform_auth(Url::parse(TEST_ISSUER).unwrap(), pk_rcr.public_key, 60_000)
        .unwrap();
    let (st, pk_headers, pk_finish) = json_request(
        &h.app,
        Method::POST,
        "/api/v1/auth/passkey/login/finish",
        Some(json!({
            "challenge_id": pk_ch_id,
            "credential": serde_json::to_value(&pk_assert).unwrap()
        })),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pk_finish["mfa_required"], true);
    assert_eq!(
        pk_finish["mfa_methods"],
        json!(["email_otp", "backup_code"])
    );
    assert!(extract_cookie_value(&pk_headers, "idwick_session").is_none());
}

#[tokio::test]
async fn totp_cannot_be_silently_overwritten_and_2fa_disable_requires_verification_code() {
    let h = setup_app().await;
    let (_user_id, sess, csrf) =
        seed_user_with_password_and_session(&h, "hardened@example.com", true).await;

    // 1. First-time TOTP enrollment succeeds.
    let (st, _, start_body) = json_request(
        &h.app,
        Method::POST,
        "/api/v1/profile/mfa/totp/enroll/start",
        None,
        Some(&sess),
        Some(&csrf),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let enroll_token = start_body["enrollment_token"].as_str().unwrap().to_owned();
    let secret = SecretString::from(start_body["secret"].as_str().unwrap().to_owned());
    let code = generate_totp_code_at(
        &secret,
        u64::try_from(h.clock.now().unix_timestamp()).unwrap(),
    )
    .unwrap();

    let (st, confirm_headers, _) = json_request(
        &h.app,
        Method::POST,
        "/api/v1/profile/mfa/totp/enroll/confirm",
        Some(json!({ "enrollment_token": enroll_token, "code": code })),
        Some(&sess),
        Some(&csrf),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rotated_sess = extract_cookie_value(&confirm_headers, "idwick_session").unwrap_or(sess);

    // 2. C1 regression: attempting to start a new TOTP enrollment while TOTP is already active
    // MUST be rejected with 409 Conflict (totp_already_enabled), never silently overwritten.
    let (st, _, conflict_body) = json_request(
        &h.app,
        Method::POST,
        "/api/v1/profile/mfa/totp/enroll/start",
        None,
        Some(&rotated_sess),
        Some(&csrf),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(conflict_body["code"], "totp_already_enabled");

    // 3. H1 regression: enabling email_otp on a fresh user, then attempting to disable it with
    // an empty/omitted verification_code MUST fail closed (401 mfa_verification_required).
    let h2 = setup_app().await;
    let (_u2, sess2, csrf2) =
        seed_user_with_password_and_session(&h2, "email2fa@example.com", true).await;
    let (st, _, _) = json_request(
        &h2.app,
        Method::PATCH,
        "/api/v1/profile/mfa/preferences",
        Some(json!({ "email_otp_enabled": true })),
        Some(&sess2),
        Some(&csrf2),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, err_body) = json_request(
        &h2.app,
        Method::PATCH,
        "/api/v1/profile/mfa/preferences",
        Some(json!({ "email_otp_enabled": false })),
        Some(&sess2),
        Some(&csrf2),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(err_body["code"], "mfa_verification_required");
}
