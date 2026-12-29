use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::Router;
use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
use axum::http::{Method, Request, StatusCode};
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{CREDENTIAL_KIND_PASSKEY, Session, User, UserIdentity, UserRole};
use idwick_core::events::RecordingEventBus;
use idwick_core::ids::{CredentialId, IdentityId, SessionId, UserId};
use idwick_core::ports::Storage;
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::{
    AesGcmCipher, KeyManager, KeyRotationPolicy, SigningAlgorithm, generate_master_key, sha256_hex,
};
use idwick_oidc::OidcService;
use idwick_providers::{
    ProviderRegistry, WebAuthnCreationChallengeResponse, WebAuthnPublicKeyCredential,
    WebAuthnRegisterPublicKeyCredential, WebAuthnRequestChallengeResponse, decode_credential_id,
    deserialize_passkey,
};
use idwick_server::build_router;
use idwick_server::config::{RuntimeConfig, WebAuthnServerConfig, validate_webauthn_config};
use idwick_server::http::rate_limit::HybridRateLimiter;
use idwick_server::routes::v1::dto::{PasskeyLoginFinishRequest, PasskeyRegisterFinishRequest};
use idwick_server::state::AppState;
use idwick_storage::{MemoryCache, MemoryStorage};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;
use url::Url;
use uuid::Uuid;
use webauthn_authenticator_rs::WebauthnAuthenticator;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;

use crate::common::{TEST_ISSUER, read_json};

const TEST_RP_ID: &str = "auth.example.com";
const TEST_RP_ORIGIN: &str = "https://auth.example.com";

struct TestHarness {
    app: Router,
    storage: Arc<MemoryStorage>,
    clock: Arc<FakeClock>,
}

async fn setup_webauthn_app(auth_max_requests: u64, challenge_ttl_secs: u64) -> TestHarness {
    let clock = Arc::new(FakeClock::new(
        OffsetDateTime::from_unix_timestamp(1_750_000_000).unwrap(),
    ));
    let storage = Arc::new(MemoryStorage::new());
    let cache = Arc::new(MemoryCache::with_clock(clock.clone()));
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
    runtime_cfg.rate_limit.auth_max_requests = auth_max_requests;
    runtime_cfg.rate_limit.auth_window_secs = 60;
    runtime_cfg.webauthn = validate_webauthn_config(
        &WebAuthnServerConfig {
            enabled: true,
            rp_id: TEST_RP_ID.to_owned(),
            rp_origin: TEST_RP_ORIGIN.to_owned(),
            rp_name: "idwick Test".to_owned(),
            challenge_ttl_secs,
        },
        false,
    )
    .unwrap();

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
        metrics: Default::default(),
        session_events: Arc::new(idwick_server::session_events::SessionEventHub::in_memory()),
        outbox_wake: Arc::new(tokio::sync::Notify::new()),
    };

    TestHarness {
        app: build_router(state),
        storage,
        clock,
    }
}

struct SeededUser {
    user_id: UserId,
    identity_id: IdentityId,
    cookie_header: String,
    csrf_token: String,
}

async fn seed_authenticated_user(
    storage: &MemoryStorage,
    clock: &FakeClock,
    username: &str,
) -> SeededUser {
    let now = clock.now();
    let user_id = UserId::new_at(now);
    let identity_id = IdentityId::new_at(now);
    let raw_session = format!("sess-token-{username}-{}", Uuid::new_v4());
    let csrf_token = format!("csrf-token-{username}-{}", Uuid::new_v4());

    let mut tx = storage.begin().await.unwrap();
    tx.create_user(&User {
        id: user_id,
        username: Some(username.to_owned()),
        display_name: Some(format!("User {username}")),
        avatar_url: None,
        email: Some(format!("{username}@example.com")),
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
        preferences: json!({}),
        created_at: now,
        updated_at: now,
    })
    .await
    .unwrap();
    tx.create_identity(&UserIdentity {
        id: identity_id,
        user_id,
        provider: "google".to_owned(),
        provider_user_id: format!("sub-{username}"),
        metadata: json!({}),
        linked_at: now,
    })
    .await
    .unwrap();
    tx.create_session(&Session {
        id: SessionId::new_at(now),
        user_id,
        session_hash: SecretString::from(sha256_hex(&raw_session)),
        user_agent: Some("test-agent".to_owned()),
        ip_address: Some("127.0.0.1".to_owned()),
        amr: Vec::new(),
        auth_time: now,
        acr: idwick_core::domain::ACR_AAL1.to_owned(),
        step_up_at: None,
        impersonated_by: None,
        impersonation_reason: None,
        last_seen_at: now,
        expires_at: now + Duration::hours(1),
        revoked_at: None,
        created_at: now,
    })
    .await
    .unwrap();
    tx.commit().await.unwrap();

    SeededUser {
        user_id,
        identity_id,
        cookie_header: format!("idwick_session={raw_session}; idwick_csrf={csrf_token}"),
        csrf_token,
    }
}

fn post_auth_json(uri: &str, user: &SeededUser, body: Value) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(CONTENT_TYPE, "application/json")
        .header(ORIGIN, TEST_RP_ORIGIN)
        .header(COOKIE, &user.cookie_header)
        .header("x-csrf-token", &user.csrf_token)
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn perform_soft_register(
    auth: &mut SoftPasskey,
    origin: &str,
    options: &Value,
) -> WebAuthnRegisterPublicKeyCredential {
    let ccr: WebAuthnCreationChallengeResponse = serde_json::from_value(options.clone()).unwrap();
    let origin_url = Url::parse(origin).unwrap();
    auth.do_registration(origin_url, ccr).unwrap()
}

/// Performs a real P-256 ECDSA WebAuthn assertion via `SoftPasskey`, injecting `allow_credentials`
/// and `user_handle` when exercising discoverable (empty `allow_credentials`) request options.
fn perform_soft_discoverable_auth(
    auth: &mut SoftPasskey,
    origin: &str,
    options: &Value,
    cred_id_b64: &str,
    user_id: UserId,
) -> WebAuthnPublicKeyCredential {
    let mut rcr_val = options.clone();
    let raw_cred_id = decode_credential_id(cred_id_b64).unwrap();
    if rcr_val["publicKey"]["allowCredentials"]
        .as_array()
        .is_none_or(Vec::is_empty)
    {
        rcr_val["publicKey"]["allowCredentials"] = json!([
            {
                "type": "public-key",
                "id": cred_id_b64,
            }
        ]);
    }
    let rcr: WebAuthnRequestChallengeResponse = serde_json::from_value(rcr_val).unwrap();
    let origin_url = Url::parse(origin).unwrap();
    let mut assertion = auth.do_authentication(origin_url, rcr).unwrap();
    // Attach userHandle (resident key user_id) as a discoverable authenticator does.
    let mut assertion_val = serde_json::to_value(&assertion).unwrap();
    let user_handle_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        user_id.as_uuid().as_bytes(),
    );
    assertion_val["response"]["userHandle"] = json!(user_handle_b64);
    assertion = serde_json::from_value(assertion_val).unwrap();
    assert_eq!(assertion.raw_id.as_slice(), raw_cred_id.as_slice());
    assertion
}

async fn register_passkey_e2e(
    app: &Router,
    user: &mut SeededUser,
    soft: &mut SoftPasskey,
    label: &str,
) -> (Uuid, String) {
    let start_resp = app
        .clone()
        .oneshot(post_auth_json(
            "/api/v1/profile/passkeys/register/start",
            user,
            json!({ "label": label }),
        ))
        .await
        .unwrap();
    assert_eq!(start_resp.status(), StatusCode::OK);
    let start_json = read_json(start_resp).await;
    let challenge_id = start_json["challenge_id"].as_str().unwrap().to_owned();
    let reg_cred = perform_soft_register(soft, TEST_RP_ORIGIN, &start_json["options"]);
    let raw_cred_id_b64 = reg_cred.id.clone();

    let finish_resp = app
        .clone()
        .oneshot(post_auth_json(
            "/api/v1/profile/passkeys/register/finish",
            user,
            json!({
                "challenge_id": challenge_id,
                "credential": serde_json::to_value(&reg_cred).unwrap(),
            }),
        ))
        .await
        .unwrap();
    assert_eq!(finish_resp.status(), StatusCode::CREATED);
    // First passkey enrollment elevates the session to AAL2 and rotates session/CSRF cookies.
    let mut rotated_session: Option<String> = None;
    let mut rotated_csrf: Option<String> = None;
    for val in finish_resp.headers().get_all(SET_COOKIE) {
        if let Ok(s) = val.to_str() {
            if let Some(rest) = s.strip_prefix("idwick_session=")
                && let Some((tok, _)) = rest.split_once(';')
                && !tok.is_empty()
            {
                rotated_session = Some(tok.to_owned());
            } else if let Some(rest) = s.strip_prefix("idwick_csrf=")
                && let Some((tok, _)) = rest.split_once(';')
                && !tok.is_empty()
            {
                rotated_csrf = Some(tok.to_owned());
            }
        }
    }
    if let (Some(sess), Some(csrf)) = (rotated_session, rotated_csrf) {
        user.cookie_header = format!("idwick_session={sess}; idwick_csrf={csrf}");
        user.csrf_token = csrf;
    }
    let finish_json = read_json(finish_resp).await;
    let cred_uuid = Uuid::parse_str(finish_json["id"].as_str().unwrap()).unwrap();
    (cred_uuid, raw_cred_id_b64)
}

#[tokio::test]
async fn full_passkey_registration_management_discoverable_signin_and_oidc_continuation() {
    let harness = setup_webauthn_app(100, 300).await;
    let mut alice = seed_authenticated_user(&harness.storage, &harness.clock, "alice").await;
    let mut soft = SoftPasskey::new(true);

    // 1. Discovery endpoints advertise passkeys_enabled = true.
    let ui_cfg_resp = harness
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
    assert_eq!(ui_cfg_resp.status(), StatusCode::OK);
    assert_eq!(read_json(ui_cfg_resp).await["passkeys_enabled"], true);

    let providers_resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/auth/providers")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(providers_resp.status(), StatusCode::OK);
    assert_eq!(read_json(providers_resp).await["passkeys_enabled"], true);

    // 2. Register a Passkey.
    let (cred_id, cred_b64) =
        register_passkey_e2e(&harness.app, &mut alice, &mut soft, "MacBook Touch ID").await;

    // 3. List passkeys: metadata present, zero secret_data/blob leakage.
    let list_resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/profile/passkeys")
                .header(COOKIE, &alice.cookie_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_json = read_json(list_resp).await;
    let list_arr = list_json["passkeys"].as_array().unwrap();
    assert_eq!(list_arr.len(), 1);
    assert_eq!(list_arr[0]["id"], cred_id.to_string());
    assert_eq!(list_arr[0]["label"], "MacBook Touch ID");
    assert!(list_arr[0].get("secret_data").is_none());
    assert!(list_arr[0].get("external_id").is_none());
    assert!(list_arr[0]["last_used_at"].is_null());

    // 4. Second register/start populates excludeCredentials with the registered key.
    let second_start = harness
        .app
        .clone()
        .oneshot(post_auth_json(
            "/api/v1/profile/passkeys/register/start",
            &alice,
            json!({}),
        ))
        .await
        .unwrap();
    assert_eq!(second_start.status(), StatusCode::OK);
    let second_start_json = read_json(second_start).await;
    let excluded = second_start_json["options"]["publicKey"]["excludeCredentials"]
        .as_array()
        .expect("excludeCredentials must be populated");
    assert_eq!(excluded.len(), 1);
    assert_eq!(excluded[0]["id"], cred_b64);

    // 5. Rename passkey via PATCH.
    let patch_resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/profile/passkeys/{cred_id}"))
                .header(CONTENT_TYPE, "application/json")
                .header(ORIGIN, TEST_RP_ORIGIN)
                .header(COOKIE, &alice.cookie_header)
                .header("x-csrf-token", &alice.csrf_token)
                .body(Body::from(json!({ "label": "Work Laptop" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(patch_resp.status(), StatusCode::OK);
    assert_eq!(read_json(patch_resp).await["label"], "Work Laptop");

    // 6. Passwordless discoverable sign-in with OIDC /oauth/authorize return_to continuation.
    let oidc_return_to = "/oauth/authorize?client_id=spa&response_type=code";
    let login_start_resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/passkey/login/start")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "return_to": oidc_return_to }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_start_resp.status(), StatusCode::OK);
    let login_start_json = read_json(login_start_resp).await;
    let auth_challenge_id = login_start_json["challenge_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let assertion = perform_soft_discoverable_auth(
        &mut soft,
        TEST_RP_ORIGIN,
        &login_start_json["options"],
        &cred_b64,
        alice.user_id,
    );

    harness.clock.advance(Duration::seconds(30));
    let login_finish_resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/passkey/login/finish")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "challenge_id": auth_challenge_id,
                        "credential": serde_json::to_value(&assertion).unwrap(),
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_finish_resp.status(), StatusCode::OK);

    // Verify HttpOnly; SameSite=Lax; Secure session cookie + CSRF cookie.
    let cookies: Vec<String> = login_finish_resp
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect();
    assert!(
        cookies.iter().any(|c| c.starts_with("idwick_session=")
            && c.contains("HttpOnly")
            && c.contains("SameSite=Lax")
            && c.contains("Secure")),
        "expected hardened session cookie, got {cookies:?}"
    );
    assert!(cookies.iter().any(|c| c.starts_with("idwick_csrf=")));

    let login_json = read_json(login_finish_resp).await;
    assert_eq!(
        login_json["user"]["id"],
        alice.user_id.as_uuid().to_string()
    );
    assert_eq!(login_json["redirect_to"], oidc_return_to);

    // Verify last_used_at was updated in storage.
    let mut tx = harness.storage.begin().await.unwrap();
    let stored = tx
        .find_credential_by_id_for_update(CredentialId::from_uuid(cred_id))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.last_used_at, Some(harness.clock.now()));
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn challenge_replay_and_expiration_are_rejected() {
    let harness = setup_webauthn_app(100, 60).await;
    let alice = seed_authenticated_user(&harness.storage, &harness.clock, "alice").await;
    let mut soft = SoftPasskey::new(true);

    // 1. Expired registration challenge via FakeClock.
    let start_resp = harness
        .app
        .clone()
        .oneshot(post_auth_json(
            "/api/v1/profile/passkeys/register/start",
            &alice,
            json!({ "label": "Expired Key" }),
        ))
        .await
        .unwrap();
    let start_json = read_json(start_resp).await;
    let reg_cred = perform_soft_register(&mut soft, TEST_RP_ORIGIN, &start_json["options"]);
    harness.clock.advance(Duration::seconds(61));

    let expired_finish = harness
        .app
        .clone()
        .oneshot(post_auth_json(
            "/api/v1/profile/passkeys/register/finish",
            &alice,
            json!({
                "challenge_id": start_json["challenge_id"],
                "credential": serde_json::to_value(&reg_cred).unwrap(),
            }),
        ))
        .await
        .unwrap();
    assert_eq!(expired_finish.status(), StatusCode::UNAUTHORIZED);

    // 2. Valid registration, then replay of the same registration challenge_id fails (GETDEL).
    let start_resp2 = harness
        .app
        .clone()
        .oneshot(post_auth_json(
            "/api/v1/profile/passkeys/register/start",
            &alice,
            json!({ "label": "Valid Key" }),
        ))
        .await
        .unwrap();
    let start_json2 = read_json(start_resp2).await;
    let reg_cred2 = perform_soft_register(&mut soft, TEST_RP_ORIGIN, &start_json2["options"]);
    let cred_b64 = reg_cred2.id.clone();

    let finish_body = json!({
        "challenge_id": start_json2["challenge_id"],
        "credential": serde_json::to_value(&reg_cred2).unwrap(),
    });
    let ok_finish = harness
        .app
        .clone()
        .oneshot(post_auth_json(
            "/api/v1/profile/passkeys/register/finish",
            &alice,
            finish_body.clone(),
        ))
        .await
        .unwrap();
    assert_eq!(ok_finish.status(), StatusCode::CREATED);

    let replay_finish = harness
        .app
        .clone()
        .oneshot(post_auth_json(
            "/api/v1/profile/passkeys/register/finish",
            &alice,
            finish_body,
        ))
        .await
        .unwrap();
    assert_eq!(replay_finish.status(), StatusCode::UNAUTHORIZED);

    // 3. Login challenge replay fails (GETDEL) and expired login challenge fails (FakeClock).
    let login_start = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/passkey/login/start")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let login_start_json = read_json(login_start).await;
    let assertion = perform_soft_discoverable_auth(
        &mut soft,
        TEST_RP_ORIGIN,
        &login_start_json["options"],
        &cred_b64,
        alice.user_id,
    );
    let login_body = json!({
        "challenge_id": login_start_json["challenge_id"],
        "credential": serde_json::to_value(&assertion).unwrap(),
    });

    let first_login = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/passkey/login/finish")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(login_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(first_login.status(), StatusCode::OK);

    let replay_login = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/passkey/login/finish")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(login_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_login.status(), StatusCode::UNAUTHORIZED);

    // Expired login challenge via FakeClock.
    let exp_login_start = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/passkey/login/start")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let exp_login_json = read_json(exp_login_start).await;
    let exp_assertion = perform_soft_discoverable_auth(
        &mut soft,
        TEST_RP_ORIGIN,
        &exp_login_json["options"],
        &cred_b64,
        alice.user_id,
    );
    harness.clock.advance(Duration::seconds(61));

    let exp_login_finish = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/passkey/login/finish")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "challenge_id": exp_login_json["challenge_id"],
                        "credential": serde_json::to_value(&exp_assertion).unwrap(),
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exp_login_finish.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn wrong_origin_and_cloned_authenticator_sign_counter_regression_are_rejected() {
    let harness = setup_webauthn_app(100, 300).await;
    let mut alice = seed_authenticated_user(&harness.storage, &harness.clock, "alice").await;
    let mut soft = SoftPasskey::new(true);

    // 1. Registration signed for a wrong origin / RP ID is rejected by the server.
    let bad_start = harness
        .app
        .clone()
        .oneshot(post_auth_json(
            "/api/v1/profile/passkeys/register/start",
            &alice,
            json!({}),
        ))
        .await
        .unwrap();
    let bad_start_json = read_json(bad_start).await;
    let mut evil_options = bad_start_json["options"].clone();
    evil_options["publicKey"]["rp"]["id"] = json!("evil.example.com");
    let evil_cred = perform_soft_register(&mut soft, "https://evil.example.com", &evil_options);
    let bad_finish = harness
        .app
        .clone()
        .oneshot(post_auth_json(
            "/api/v1/profile/passkeys/register/finish",
            &alice,
            json!({
                "challenge_id": bad_start_json["challenge_id"],
                "credential": serde_json::to_value(&evil_cred).unwrap(),
            }),
        ))
        .await
        .unwrap();
    assert_eq!(bad_finish.status(), StatusCode::UNAUTHORIZED);

    // 2. Register legitimately, sign in once (counter = 1), then simulate stored counter = 50
    //    so the next assertion (counter = 2 <= 50) triggers clone detection.
    let (cred_id, cred_b64) =
        register_passkey_e2e(&harness.app, &mut alice, &mut soft, "Hardware Key").await;

    let login1 = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/passkey/login/start")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let login1_json = read_json(login1).await;
    let assertion1 = perform_soft_discoverable_auth(
        &mut soft,
        TEST_RP_ORIGIN,
        &login1_json["options"],
        &cred_b64,
        alice.user_id,
    );
    let finish1 = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/passkey/login/finish")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "challenge_id": login1_json["challenge_id"],
                        "credential": serde_json::to_value(&assertion1).unwrap(),
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(finish1.status(), StatusCode::OK);

    // Bump stored Passkey counter in DB to 50 to simulate a cloned authenticator lagging behind.
    {
        let mut tx = harness.storage.begin().await.unwrap();
        let stored = tx
            .find_credential_by_id_for_update(CredentialId::from_uuid(cred_id))
            .await
            .unwrap()
            .unwrap();
        let mut val: Value = serde_json::from_slice(stored.secret_data.expose_secret()).unwrap();
        val["cred"]["counter"] = json!(50u32);
        let updated_bytes = serde_json::to_vec(&val).unwrap();
        // Sanity check it still deserializes as a valid Passkey.
        let _ = deserialize_passkey(&updated_bytes).unwrap();
        tx.update_credential_secret_and_last_used(
            stored.id,
            &updated_bytes,
            stored.backup_eligible,
            stored.backup_state,
            harness.clock.now(),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let login2 = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/passkey/login/start")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let login2_json = read_json(login2).await;
    let regressed_assertion = perform_soft_discoverable_auth(
        &mut soft,
        TEST_RP_ORIGIN,
        &login2_json["options"],
        &cred_b64,
        alice.user_id,
    );
    let finish2 = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/passkey/login/finish")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "challenge_id": login2_json["challenge_id"],
                        "credential": serde_json::to_value(&regressed_assertion).unwrap(),
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(finish2.status(), StatusCode::UNAUTHORIZED);
    assert!(finish2.headers().get(SET_COOKIE).is_none());
}

#[tokio::test]
async fn cross_user_access_challenge_hijack_and_unified_lockout_guard() {
    let harness = setup_webauthn_app(100, 300).await;
    let mut alice = seed_authenticated_user(&harness.storage, &harness.clock, "alice").await;
    let mut bob = seed_authenticated_user(&harness.storage, &harness.clock, "bob").await;
    let mut soft = SoftPasskey::new(true);

    // 1. Cross-user registration challenge hijacking is rejected with 403 Forbidden.
    let alice_start = harness
        .app
        .clone()
        .oneshot(post_auth_json(
            "/api/v1/profile/passkeys/register/start",
            &alice,
            json!({ "label": "Alice Key" }),
        ))
        .await
        .unwrap();
    let alice_start_json = read_json(alice_start).await;
    let reg_cred = perform_soft_register(&mut soft, TEST_RP_ORIGIN, &alice_start_json["options"]);

    let bob_hijack = harness
        .app
        .clone()
        .oneshot(post_auth_json(
            "/api/v1/profile/passkeys/register/finish",
            &bob,
            json!({
                "challenge_id": alice_start_json["challenge_id"],
                "credential": serde_json::to_value(&reg_cred).unwrap(),
            }),
        ))
        .await
        .unwrap();
    assert_eq!(bob_hijack.status(), StatusCode::FORBIDDEN);

    // 2. Register a passkey for Alice.
    let (alice_cred_id, _) =
        register_passkey_e2e(&harness.app, &mut alice, &mut soft, "Alice Primary").await;

    // 3. Bob cannot rename or delete Alice's passkey (404 Not Found).
    let bob_patch = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/profile/passkeys/{alice_cred_id}"))
                .header(CONTENT_TYPE, "application/json")
                .header(ORIGIN, TEST_RP_ORIGIN)
                .header(COOKIE, &bob.cookie_header)
                .header("x-csrf-token", &bob.csrf_token)
                .body(Body::from(json!({ "label": "Stolen" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bob_patch.status(), StatusCode::NOT_FOUND);

    let bob_delete = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/profile/passkeys/{alice_cred_id}"))
                .header(ORIGIN, TEST_RP_ORIGIN)
                .header(COOKIE, &bob.cookie_header)
                .header("x-csrf-token", &bob.csrf_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bob_delete.status(), StatusCode::NOT_FOUND);

    // 4. Unified lockout guard: Alice has 1 Google identity + 1 Passkey -> she CAN unlink Google,
    //    then CANNOT delete her last remaining Passkey (409 Conflict).
    let unlink_google = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!(
                    "/api/v1/profile/identities/{}",
                    alice.identity_id.as_uuid()
                ))
                .header(ORIGIN, TEST_RP_ORIGIN)
                .header(COOKIE, &alice.cookie_header)
                .header("x-csrf-token", &alice.csrf_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unlink_google.status(), StatusCode::OK);

    let delete_last_passkey = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/profile/passkeys/{alice_cred_id}"))
                .header(ORIGIN, TEST_RP_ORIGIN)
                .header(COOKIE, &alice.cookie_header)
                .header("x-csrf-token", &alice.csrf_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(delete_last_passkey.status(), StatusCode::CONFLICT);
    assert_eq!(
        read_json(delete_last_passkey).await["code"],
        "last_login_method"
    );

    // 5. Symmetric check: Bob registers a passkey, deletes it (succeeds because Google identity remains),
    //    then cannot unlink his last Google identity (409 Conflict).
    let (bob_cred_id, _) = register_passkey_e2e(&harness.app, &mut bob, &mut soft, "Bob Key").await;
    let bob_del_ok = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/profile/passkeys/{bob_cred_id}"))
                .header(ORIGIN, TEST_RP_ORIGIN)
                .header(COOKIE, &bob.cookie_header)
                .header("x-csrf-token", &bob.csrf_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bob_del_ok.status(), StatusCode::OK);

    let bob_unlink_last = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!(
                    "/api/v1/profile/identities/{}",
                    bob.identity_id.as_uuid()
                ))
                .header(ORIGIN, TEST_RP_ORIGIN)
                .header(COOKIE, &bob.cookie_header)
                .header("x-csrf-token", &bob.csrf_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bob_unlink_last.status(), StatusCode::CONFLICT);
    assert_eq!(
        read_json(bob_unlink_last).await["code"],
        "last_login_method"
    );
}

#[tokio::test]
async fn rate_limiting_openapi_docs_config_validation_and_redacted_debug() {
    // 1. Startup RP config validation rejects non-HTTPS origin (outside --dev) and mismatched RP ID.
    let bad_http = WebAuthnServerConfig {
        enabled: true,
        rp_id: "auth.example.com".into(),
        rp_origin: "http://auth.example.com".into(),
        rp_name: "idwick".into(),
        challenge_ttl_secs: 300,
    };
    assert!(validate_webauthn_config(&bad_http, false).is_err());

    let bad_rp_mismatch = WebAuthnServerConfig {
        enabled: true,
        rp_id: "other.example.org".into(),
        rp_origin: "https://auth.example.com".into(),
        rp_name: "idwick".into(),
        challenge_ttl_secs: 300,
    };
    assert!(validate_webauthn_config(&bad_rp_mismatch, false).is_err());

    let dev_localhost = WebAuthnServerConfig {
        enabled: true,
        rp_id: "localhost".into(),
        rp_origin: "http://localhost:8080".into(),
        rp_name: "idwick".into(),
        challenge_ttl_secs: 300,
    };
    assert!(validate_webauthn_config(&dev_localhost, false).is_err());
    assert!(validate_webauthn_config(&dev_localhost, true).is_ok());

    // 2. Rate limiting triggers 429 Too Many Requests on Passkey login endpoints.
    let harness = setup_webauthn_app(2, 300).await;
    for expected in [
        StatusCode::OK,
        StatusCode::OK,
        StatusCode::TOO_MANY_REQUESTS,
    ] {
        let resp = harness
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/auth/passkey/login/start")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), expected);
    }

    // 3. OpenAPI 3.1 documents all 7 Passkey endpoints.
    let openapi_resp = harness
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/openapi.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(openapi_resp.status(), StatusCode::OK);
    let openapi = read_json(openapi_resp).await;
    let paths = openapi["paths"].as_object().unwrap();
    for required_path in [
        "/api/v1/profile/passkeys",
        "/api/v1/profile/passkeys/register/start",
        "/api/v1/profile/passkeys/register/finish",
        "/api/v1/profile/passkeys/{id}",
        "/api/v1/auth/passkey/login/start",
        "/api/v1/auth/passkey/login/finish",
    ] {
        assert!(
            paths.contains_key(required_path),
            "OpenAPI spec missing passkey path: {required_path}"
        );
    }

    // 4. Zero secret / payload leakage in Debug formatting.
    let reg_req = PasskeyRegisterFinishRequest {
        challenge_id: "chal-1".into(),
        label: Some("Key".into()),
        credential: json!({ "rawAttestationSecret": "DO_NOT_LOG_ATTESTATION" }),
    };
    assert!(!format!("{reg_req:?}").contains("DO_NOT_LOG_ATTESTATION"));

    let login_req = PasskeyLoginFinishRequest {
        challenge_id: "chal-2".into(),
        credential: json!({ "rawAssertionSignature": "DO_NOT_LOG_ASSERTION" }),
        return_to: None,
    };
    assert!(!format!("{login_req:?}").contains("DO_NOT_LOG_ASSERTION"));
    assert_eq!(CREDENTIAL_KIND_PASSKEY, "passkey");
}
