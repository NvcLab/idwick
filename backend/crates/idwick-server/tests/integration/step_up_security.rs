use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::header::{ACCEPT, COOKIE, LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use base64::Engine;
use http_body_util::BodyExt;
use idwick_core::domain::{
    ACR_AAL1, ACR_AAL2, CREDENTIAL_KIND_PASSWORD, DEFAULT_OAUTH_GRANTS, OAuthClient, Session,
    SigningAlgorithm, User, UserAccountStatus, UserCredential, UserIdentity, UserRole,
};
use idwick_core::ids::{ClientId, CredentialId, IdentityId, SessionId, UserId};
use idwick_core::ports::{
    AuditLogFilter, ExternalIdentity, IdentityProvider, ProviderAuthCompleteRequest,
    ProviderAuthStart, ProviderAuthStartRequest, ProviderKind, Storage,
};
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_core::{Clock, FakeClock, NoopEventBus};
use idwick_crypto::{
    AesGcmCipher, KeyManager, KeyRotationPolicy, compute_pkce_s256_challenge,
    generate_totp_code_at, hash_client_secret, hash_password, sha256_hex,
};
use idwick_oidc::{OidcService, RbacClaimsEnricher};
use idwick_providers::{MemoryEmailSender, ProviderRegistry};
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

use crate::common::{TEST_ISSUER, TEST_KEK_HEX, fast_argon2, form_request, send_json_with_headers};

fn pct_encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

const TEST_PASSWORD: &str = "StrongStepUpPass!2026";
const REDIRECT_URI: &str = "https://app.example.com/callback";

struct MockStepUpOAuthProvider {
    next_subject: Arc<Mutex<String>>,
    last_prompt: Arc<Mutex<Option<String>>>,
}

#[async_trait]
impl IdentityProvider for MockStepUpOAuthProvider {
    fn id(&self) -> &'static str {
        "google"
    }

    fn display_name(&self) -> &'static str {
        "Google"
    }

    fn kind(&self) -> ProviderKind {
        ProviderKind::Oidc
    }

    async fn start_auth(
        &self,
        req: &ProviderAuthStartRequest,
    ) -> Result<ProviderAuthStart, idwick_core::CoreError> {
        *self.last_prompt.lock().unwrap() = req.prompt.clone();
        let mut url = Url::parse("https://accounts.mock.example/o/oauth2/v2/auth").unwrap();
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("state", &req.state);
            q.append_pair("redirect_uri", &req.redirect_uri);
            if let Some(ref p) = req.prompt {
                q.append_pair("prompt", p);
            }
        }
        Ok(ProviderAuthStart {
            authorization_url: url.into(),
        })
    }

    async fn complete_auth(
        &self,
        _req: &ProviderAuthCompleteRequest,
    ) -> Result<ExternalIdentity, idwick_core::CoreError> {
        let sub = self.next_subject.lock().unwrap().clone();
        Ok(ExternalIdentity {
            provider: "google".to_owned(),
            provider_user_id: sub,
            email: Some("oauth-user@example.com".to_owned()),
            email_verified: true,
            display_name: Some("OAuth User".to_owned()),
            avatar_url: None,
            locale: None,
            metadata: json!({}),
        })
    }
}

struct StepUpHarness {
    app: Router,
    storage: Arc<MemoryStorage>,
    clock: Arc<FakeClock>,
    next_oauth_sub: Arc<Mutex<String>>,
    last_oauth_prompt: Arc<Mutex<Option<String>>>,
}

async fn setup_harness() -> StepUpHarness {
    let storage = Arc::new(MemoryStorage::new());
    let cache = Arc::new(MemoryCache::new());
    let clock = Arc::new(FakeClock::new(
        OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap(),
    ));
    let events = Arc::new(NoopEventBus);
    let cipher =
        Arc::new(AesGcmCipher::from_single_key(1, &SecretString::from(TEST_KEK_HEX)).unwrap());
    let key_manager = Arc::new(KeyManager::new(
        storage.clone(),
        cipher,
        clock.clone(),
        KeyRotationPolicy::from_secs(SigningAlgorithm::EdDsa, 3600, 3600, 60).unwrap(),
    ));
    key_manager.bootstrap().await.unwrap();

    let enricher = Arc::new(RbacClaimsEnricher::new(storage.clone()));
    let oidc = Arc::new(OidcService::with_hooks(
        storage.clone(),
        cache.clone(),
        key_manager.clone(),
        clock.clone(),
        events.clone(),
        enricher,
        Arc::new(idwick_core::ports::NoopAuthPolicy),
    ));

    let next_oauth_sub = Arc::new(Mutex::new("google-sub-1".to_owned()));
    let last_oauth_prompt = Arc::new(Mutex::new(None));
    let mut providers = ProviderRegistry::new();
    providers.register(Arc::new(MockStepUpOAuthProvider {
        next_subject: Arc::clone(&next_oauth_sub),
        last_prompt: Arc::clone(&last_oauth_prompt),
    }));

    let mut runtime = RuntimeConfig::for_issuer(TEST_ISSUER).unwrap();
    runtime.password.enabled = true;
    runtime.password.argon2_params = fast_argon2();
    runtime.email.provider = EmailProviderKind::DevLog;
    runtime.email.otp_enabled = true;
    runtime.email.sender = Arc::new(MemoryEmailSender::new());
    runtime.rate_limit.auth_max_requests = 500;
    runtime.rate_limit.token_max_requests = 500;

    let rate_limiter = Arc::new(HybridRateLimiter::new(&runtime.rate_limit));
    let state = AppState {
        storage: storage.clone(),
        cache,
        clock: clock.clone(),
        events,
        key_manager,
        oidc,
        providers: Arc::new(providers),
        geoip: std::sync::Arc::new(idwick_core::NoopGeoIpLookup),
        runtime_config: Arc::new(ArcSwap::from_pointee(runtime)),
        rate_limiter,
        metrics: Arc::new(Metrics::new()),
        session_events: Arc::new(idwick_server::session_events::SessionEventHub::in_memory()),
        outbox_wake: Arc::new(tokio::sync::Notify::new()),
    };

    let app = build_router(state);
    StepUpHarness {
        app,
        storage,
        clock,
        next_oauth_sub,
        last_oauth_prompt,
    }
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    for val in headers.get_all(SET_COOKIE) {
        if let Ok(s) = val.to_str()
            && let Some(rest) = s.strip_prefix(&prefix)
            && let Some((token, _)) = rest.split_once(';')
            && !token.is_empty()
        {
            return Some(token.to_owned());
        }
    }
    None
}

fn decode_jwt_payload(jwt: &str) -> Value {
    let part = jwt.split('.').nth(1).unwrap();
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(part)
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

async fn seed_client(
    h: &StepUpHarness,
    client_id: &str,
    secret: Option<&str>,
    default_max_age_secs: Option<u64>,
    default_acr_values: Vec<String>,
) {
    let now = h.clock.now();
    let client = OAuthClient {
        client_id: ClientId::new(client_id).unwrap(),
        name: format!("Client {client_id}"),
        client_secret_hash: secret.map(|s| hash_client_secret(&SecretString::from(s))),
        redirect_uris: vec![REDIRECT_URI.to_owned()],
        post_logout_redirect_uris: Vec::new(),
        allowed_scopes: vec![
            "openid".to_owned(),
            "profile".to_owned(),
            "email".to_owned(),
        ],
        allowed_grants: DEFAULT_OAUTH_GRANTS
            .iter()
            .map(|g| (*g).to_owned())
            .collect(),
        signing_algorithm: SigningAlgorithm::EdDsa,
        is_public: secret.is_none(),
        backchannel_logout_uri: None,
        backchannel_logout_session_required: false,
        custom_claims_config: None,
        default_max_age_secs,
        default_acr_values,
        require_pushed_authorization_requests: false,
        allow_pat_introspection: false,
        allowed_resources: Vec::new(),
        dynamically_registered: false,
        dcr_expires_at: None,
        created_at: now,
        updated_at: now,
    };
    let mut tx = h.storage.begin().await.unwrap();
    tx.create_oauth_client(&client).await.unwrap();
    tx.commit().await.unwrap();
}

async fn seed_user_with_password_and_session(
    h: &StepUpHarness,
    email: &str,
    role: UserRole,
) -> (UserId, String, String) {
    let now = h.clock.now();
    let user = User {
        id: UserId::new_at(now),
        username: Some(email.split('@').next().unwrap().to_owned()),
        display_name: Some("Step-Up User".to_owned()),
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
        zoneinfo: None,
        preferences: json!({}),
        created_at: now,
        updated_at: now,
    };
    let pw_hash = hash_password(SecretString::from(TEST_PASSWORD), fast_argon2())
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
        secret_data: idwick_core::secrets::SecretBox::new(
            pw_hash
                .expose_secret()
                .as_bytes()
                .to_vec()
                .into_boxed_slice(),
        ),
        created_at: now,
        last_used_at: None,
    };
    let raw_session = format!("sess-init-{}", user.id);
    let session = Session {
        id: SessionId::new_at(now),
        user_id: user.id,
        session_hash: SecretString::from(sha256_hex(&raw_session)),
        user_agent: Some("TestBrowser".to_owned()),
        ip_address: Some("203.0.113.10".to_owned()),
        amr: vec!["pwd".to_owned()],
        auth_time: now,
        acr: ACR_AAL1.to_owned(),
        step_up_at: None,
        impersonated_by: None,
        impersonation_reason: None,
        last_seen_at: now,
        expires_at: now + Duration::hours(12),
        revoked_at: None,
        created_at: now,
    };
    let mut tx = h.storage.begin().await.unwrap();
    tx.create_user(&user).await.unwrap();
    tx.create_credential(&cred).await.unwrap();
    tx.create_session(&session).await.unwrap();
    tx.commit().await.unwrap();
    (user.id, raw_session, "csrf-initial".to_owned())
}

#[tokio::test]
async fn oidc_discovery_max_age_acr_values_rotation_and_on_the_fly_totp_enrollment() {
    let h = setup_harness().await;
    let client_secret = "step-up-secret-123";
    seed_client(&h, "stepup-app", Some(client_secret), None, vec![]).await;
    let (user_id, orig_sess, orig_csrf) =
        seed_user_with_password_and_session(&h, "alice@example.com", UserRole::User).await;

    // 1. OIDC Discovery advertises acr_values_supported and acr claim.
    let disc_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/.well-known/openid-configuration")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(disc_resp.status(), StatusCode::OK);
    let disc: Value =
        serde_json::from_slice(&disc_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(disc["acr_values_supported"], json!([ACR_AAL1, ACR_AAL2]));
    assert!(
        disc["claims_supported"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "acr")
    );

    let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~";
    let challenge = compute_pkce_s256_challenge(verifier);
    let base_authz = format!(
        "/oauth/authorize?response_type=code&client_id=stepup-app&redirect_uri={}&scope=openid+profile&code_challenge={challenge}&code_challenge_method=S256&state=st1",
        pct_encode(REDIRECT_URI)
    );

    // 2. Malformed max_age returns error=invalid_request redirect after exact redirect_uri check.
    let bad_age_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("{base_authz}&max_age=-5"))
                .header(COOKIE, format!("idwick_session={orig_sess}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_age_resp.status(), StatusCode::FOUND);
    let bad_loc = bad_age_resp
        .headers()
        .get(LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(bad_loc.starts_with(REDIRECT_URI));
    assert!(bad_loc.contains("error=invalid_request"));

    // 3. max_age=0 forces step-up even on a brand-new session (and login_required under prompt=none).
    let max_age_zero_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("{base_authz}&max_age=0"))
                .header(COOKIE, format!("idwick_session={orig_sess}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(max_age_zero_resp.status(), StatusCode::FOUND);
    let loc = max_age_zero_resp
        .headers()
        .get(LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        loc.starts_with("/step-up?"),
        "expected /step-up redirect, got {loc}"
    );
    assert!(loc.contains("max_age=0"));

    let prompt_none_stale = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("{base_authz}&max_age=0&prompt=none"))
                .header(COOKIE, format!("idwick_session={orig_sess}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prompt_none_stale.status(), StatusCode::FOUND);
    assert!(
        prompt_none_stale
            .headers()
            .get(LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("error=login_required")
    );

    // 4. Password step-up rotates session_hash -> old cookie immediately returns 401!
    h.clock.advance(Duration::seconds(15));
    let (status, step_up_headers, step_up_body) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/step-up/verify",
        json!({ "method": "password", "password": TEST_PASSWORD }),
        Some(&format!(
            "idwick_session={orig_sess}; idwick_csrf={orig_csrf}"
        )),
        Some(&orig_csrf),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body={step_up_body}");
    assert_eq!(step_up_body["acr"], ACR_AAL1);
    let rotated_sess = extract_cookie(&step_up_headers, "idwick_session").unwrap();
    let rotated_csrf = extract_cookie(&step_up_headers, "idwick_csrf").unwrap();
    assert_ne!(rotated_sess, orig_sess);

    // Old pre-elevation cookie is immediately rejected with 401!
    let old_cookie_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/profile")
                .header(COOKIE, format!("idwick_session={orig_sess}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(old_cookie_resp.status(), StatusCode::UNAUTHORIZED);

    // Re-requesting /oauth/authorize?max_age=0 with the freshly rotated cookie succeeds!
    let authz_ok = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("{base_authz}&max_age=0"))
                .header(COOKIE, format!("idwick_session={rotated_sess}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(authz_ok.status(), StatusCode::FOUND);
    let ok_loc = authz_ok.headers().get(LOCATION).unwrap().to_str().unwrap();
    assert!(
        ok_loc.starts_with(REDIRECT_URI),
        "expected code redirect, got {ok_loc}"
    );

    // 5. acr_values=urn:idwick:aal:2 rejects AAL1 session (StepUpRequired & prompt=none unmet_authentication_requirements).
    let aal2_req = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("{base_authz}&acr_values={}", pct_encode(ACR_AAL2)))
                .header(COOKIE, format!("idwick_session={rotated_sess}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(aal2_req.status(), StatusCode::FOUND);
    let aal2_loc = aal2_req.headers().get(LOCATION).unwrap().to_str().unwrap();
    assert!(aal2_loc.starts_with("/step-up?"));
    assert!(aal2_loc.contains("required_acr=urn%3Aidwick%3Aaal%3A2"));

    let aal2_prompt_none = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "{base_authz}&acr_values={}&prompt=none",
                    pct_encode(ACR_AAL2)
                ))
                .header(COOKIE, format!("idwick_session={rotated_sess}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(aal2_prompt_none.status(), StatusCode::FOUND);
    assert!(
        aal2_prompt_none
            .headers()
            .get(LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("error=unmet_authentication_requirements")
    );

    // Weak method (password) rejected when required_acr=urn:idwick:aal:2.
    let (weak_status, _, weak_body) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/step-up/verify",
        json!({
            "method": "password",
            "password": TEST_PASSWORD,
            "required_acr": ACR_AAL2
        }),
        Some(&format!(
            "idwick_session={rotated_sess}; idwick_csrf={rotated_csrf}"
        )),
        Some(&rotated_csrf),
    )
    .await;
    assert_eq!(weak_status, StatusCode::FORBIDDEN);
    assert_eq!(weak_body["code"], "unmet_authentication_requirements");

    // 6. On-the-fly TOTP enrollment elevates session to AAL2 and rotates session cookie!
    let (start_st, _, enroll_start) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/profile/mfa/totp/enroll/start",
        json!({}),
        Some(&format!(
            "idwick_session={rotated_sess}; idwick_csrf={rotated_csrf}"
        )),
        Some(&rotated_csrf),
    )
    .await;
    assert_eq!(start_st, StatusCode::OK);
    let enroll_token = enroll_start["enrollment_token"].as_str().unwrap();
    let totp_secret = SecretString::from(enroll_start["secret"].as_str().unwrap().to_owned());
    let now_u64 = u64::try_from(h.clock.now().unix_timestamp()).unwrap();
    let totp_code = generate_totp_code_at(&totp_secret, now_u64).unwrap();

    let (conf_st, conf_headers, _) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/profile/mfa/totp/enroll/confirm",
        json!({ "enrollment_token": enroll_token, "code": totp_code }),
        Some(&format!(
            "idwick_session={rotated_sess}; idwick_csrf={rotated_csrf}"
        )),
        Some(&rotated_csrf),
    )
    .await;
    assert_eq!(conf_st, StatusCode::OK);
    let aal2_sess = extract_cookie(&conf_headers, "idwick_session").unwrap();
    let aal2_csrf = extract_cookie(&conf_headers, "idwick_csrf").unwrap();
    assert_ne!(aal2_sess, rotated_sess);

    // Now /oauth/authorize?acr_values=urn:idwick:aal:2 succeeds and emits acr in id_token, access_token, and /oauth/introspect!
    let aal2_ok = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("{base_authz}&acr_values={}", pct_encode(ACR_AAL2)))
                .header(COOKIE, format!("idwick_session={aal2_sess}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(aal2_ok.status(), StatusCode::FOUND);
    let aal2_cb = Url::parse(aal2_ok.headers().get(LOCATION).unwrap().to_str().unwrap()).unwrap();
    let code = aal2_cb
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    let token_resp = h
        .app
        .clone()
        .oneshot(form_request(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("client_id", "stepup-app"),
                ("client_secret", client_secret),
                ("code", &code),
                ("redirect_uri", REDIRECT_URI),
                ("code_verifier", verifier),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(token_resp.status(), StatusCode::OK);
    let tokens: Value =
        serde_json::from_slice(&token_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    let id_claims = decode_jwt_payload(tokens["id_token"].as_str().unwrap());
    let access_claims = decode_jwt_payload(tokens["access_token"].as_str().unwrap());
    assert_eq!(id_claims["acr"], ACR_AAL2);
    assert_eq!(id_claims["auth_time"], h.clock.now().unix_timestamp());
    assert_eq!(access_claims["acr"], ACR_AAL2);

    // /oauth/introspect also returns acr: urn:idwick:aal:2.
    let introspect_resp = h
        .app
        .clone()
        .oneshot(form_request(
            "/oauth/introspect",
            &[
                ("token", tokens["access_token"].as_str().unwrap()),
                ("client_id", "stepup-app"),
                ("client_secret", client_secret),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(introspect_resp.status(), StatusCode::OK);
    let introspected: Value = serde_json::from_slice(
        &introspect_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    assert_eq!(introspected["active"], true);
    assert_eq!(introspected["acr"], ACR_AAL2);

    // 7. Subsequent TOTP step-up verify also rotates session and writes auth.step_up_succeeded audit log.
    h.clock.advance(Duration::seconds(35));
    let t2 = u64::try_from(h.clock.now().unix_timestamp()).unwrap();
    let totp_code_2 = generate_totp_code_at(&totp_secret, t2).unwrap();
    let (st_totp, totp_headers, totp_body) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/step-up/verify",
        json!({ "method": "totp", "code": totp_code_2, "required_acr": ACR_AAL2 }),
        Some(&format!(
            "idwick_session={aal2_sess}; idwick_csrf={aal2_csrf}"
        )),
        Some(&aal2_csrf),
    )
    .await;
    assert_eq!(st_totp, StatusCode::OK);
    assert_eq!(totp_body["acr"], ACR_AAL2);
    assert_ne!(
        extract_cookie(&totp_headers, "idwick_session").unwrap(),
        aal2_sess
    );

    let mut tx = h.storage.begin().await.unwrap();
    let logs = tx
        .list_audit_logs(&AuditLogFilter {
            user_id: Some(user_id),
            event_type: Some("auth.step_up_succeeded".to_owned()),
            from: None,
            to: None,
            limit: 20,
            offset: 0,
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(logs.total >= 2);
}

#[tokio::test]
async fn oauth_only_reauth_enforces_strict_identity_match_and_rotates_session() {
    let h = setup_harness().await;
    let now = h.clock.now();
    let user = User {
        id: UserId::new_at(now),
        username: Some("oauthonly".to_owned()),
        display_name: Some("OAuth Only".to_owned()),
        avatar_url: None,
        email: Some("oauth-user@example.com".to_owned()),
        email_verified_at: Some(now),
        role: UserRole::User,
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
    let identity = UserIdentity {
        id: IdentityId::new_at(now),
        user_id: user.id,
        provider: "google".to_owned(),
        provider_user_id: "google-sub-1".to_owned(),
        metadata: json!({}),
        linked_at: now,
    };
    let orig_sess = "sess-oauth-only-1";
    let orig_csrf = "csrf-oauth-only-1";
    let session = Session {
        id: SessionId::new_at(now),
        user_id: user.id,
        session_hash: SecretString::from(sha256_hex(orig_sess)),
        user_agent: None,
        ip_address: None,
        amr: vec!["fed".to_owned()],
        auth_time: now,
        acr: ACR_AAL1.to_owned(),
        step_up_at: None,
        impersonated_by: None,
        impersonation_reason: None,
        last_seen_at: now,
        expires_at: now + Duration::hours(12),
        revoked_at: None,
        created_at: now,
    };
    {
        let mut tx = h.storage.begin().await.unwrap();
        tx.create_user(&user).await.unwrap();
        tx.create_identity(&identity).await.unwrap();
        tx.create_session(&session).await.unwrap();
        tx.commit().await.unwrap();
    }

    // 1. GET /api/v1/auth/step-up/methods advertises google in oauth_reauth_providers.
    let methods_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/auth/step-up/methods")
                .header(COOKIE, format!("idwick_session={orig_sess}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(methods_resp.status(), StatusCode::OK);
    let methods: Value =
        serde_json::from_slice(&methods_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(methods["oauth_reauth_providers"], json!(["google"]));
    assert_eq!(methods["password_available"], false);

    // 2. Start OAuth re-auth -> sets prompt=login & auth_tx binding cookie.
    let (st, start_headers, start_body) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/step-up/reauth/google",
        json!({ "return_to": "/profile" }),
        Some(&format!(
            "idwick_session={orig_sess}; idwick_csrf={orig_csrf}"
        )),
        Some(orig_csrf),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "body={start_body}");
    assert_eq!(
        h.last_oauth_prompt.lock().unwrap().as_deref(),
        Some("login")
    );
    let auth_url = Url::parse(start_body["authorization_url"].as_str().unwrap()).unwrap();
    let state_param = auth_url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let tx_cookie = extract_cookie(&start_headers, "idwick_auth_tx").unwrap();

    // 3. Mismatched upstream provider_user_id is REJECTED with 403 step_up_identity_mismatch!
    *h.next_oauth_sub.lock().unwrap() = "google-sub-DIFFERENT-USER".to_owned();
    let mismatch_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/auth/google/callback?code=c1&state={state_param}"
                ))
                .header(ACCEPT, "application/json")
                .header(
                    COOKIE,
                    format!("idwick_session={orig_sess}; idwick_auth_tx={tx_cookie}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mismatch_resp.status(), StatusCode::FORBIDDEN);
    let mismatch_json: Value = serde_json::from_slice(
        &mismatch_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    assert_eq!(mismatch_json["code"], "step_up_identity_mismatch");

    // 4. Matching upstream provider_user_id succeeds, rotates session cookie, and invalidates old cookie!
    let (st2, start_headers2, start_body2) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/step-up/reauth/google",
        json!({ "return_to": "/profile" }),
        Some(&format!(
            "idwick_session={orig_sess}; idwick_csrf={orig_csrf}"
        )),
        Some(orig_csrf),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    let state_param2 = Url::parse(start_body2["authorization_url"].as_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let tx_cookie2 = extract_cookie(&start_headers2, "idwick_auth_tx").unwrap();

    *h.next_oauth_sub.lock().unwrap() = "google-sub-1".to_owned();
    h.clock.advance(Duration::seconds(400));
    let ok_cb = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/auth/google/callback?code=c2&state={state_param2}"
                ))
                .header(ACCEPT, "application/json")
                .header(
                    COOKIE,
                    format!("idwick_session={orig_sess}; idwick_auth_tx={tx_cookie2}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_cb.status(), StatusCode::OK);
    let rotated = extract_cookie(ok_cb.headers(), "idwick_session").unwrap();
    assert_ne!(rotated, orig_sess);

    // Pre-rotation cookie is immediately rejected.
    let stale_resp = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/profile")
                .header(COOKIE, format!("idwick_session={orig_sess}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale_resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn profile_sensitive_action_guard_admin_toggle_and_impersonation_rejection() {
    let h = setup_harness().await;
    let (_user_id, user_sess, user_csrf) =
        seed_user_with_password_and_session(&h, "bob@example.com", UserRole::User).await;
    let (admin_id, admin_sess, admin_csrf) =
        seed_user_with_password_and_session(&h, "admin@example.com", UserRole::Admin).await;

    // 1. Advance FakeClock past default 300s -> sensitive /profile/password change returns 403 step_up_required!
    h.clock.advance(Duration::seconds(301));
    let (st_blocked, _, blocked_body) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/profile/password",
        json!({
            "current_password": TEST_PASSWORD,
            "new_password": "BrandNewStrongPassword!2026"
        }),
        Some(&format!(
            "idwick_session={user_sess}; idwick_csrf={user_csrf}"
        )),
        Some(&user_csrf),
    )
    .await;
    assert_eq!(st_blocked, StatusCode::FORBIDDEN);
    assert_eq!(blocked_body["code"], "step_up_required");
    assert_eq!(blocked_body["required_acr"], ACR_AAL1);
    assert_eq!(blocked_body["max_age_secs"], 300);

    // 2. Complete step-up verify -> password change now succeeds!
    let (st_up, up_headers, _) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/step-up/verify",
        json!({ "method": "password", "password": TEST_PASSWORD }),
        Some(&format!(
            "idwick_session={user_sess}; idwick_csrf={user_csrf}"
        )),
        Some(&user_csrf),
    )
    .await;
    assert_eq!(st_up, StatusCode::OK);
    let fresh_sess = extract_cookie(&up_headers, "idwick_session").unwrap();
    let fresh_csrf = extract_cookie(&up_headers, "idwick_csrf").unwrap();

    let (st_pw_ok, _, _) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/profile/password",
        json!({
            "current_password": TEST_PASSWORD,
            "new_password": "BrandNewStrongPassword!2026"
        }),
        Some(&format!(
            "idwick_session={fresh_sess}; idwick_csrf={fresh_csrf}"
        )),
        Some(&fresh_csrf),
    )
    .await;
    assert_eq!(st_pw_ok, StatusCode::OK);

    // 3. Admin sets sensitive_action_max_age_secs = 0 via governance settings -> guard is disabled!
    let (st_gov, _, gov_body) = send_json_with_headers(
        &h.app,
        Method::PUT,
        "/api/v1/admin/settings/governance",
        json!({
            "registration_mode": "open",
            "allowed_email_domains": [],
            "allow_existing_users_outside_domains": true,
            "sensitive_action_max_age_secs": 0
        }),
        Some(&format!(
            "idwick_session={admin_sess}; idwick_csrf={admin_csrf}"
        )),
        Some(&admin_csrf),
    )
    .await;
    assert_eq!(st_gov, StatusCode::OK);
    assert_eq!(gov_body["sensitive_action_max_age_secs"], 0);

    h.clock.advance(Duration::seconds(999));
    let (st_pw_disabled, _, _) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/profile/password",
        json!({
            "current_password": "BrandNewStrongPassword!2026",
            "new_password": "ThirdStrongPassword!2026"
        }),
        Some(&format!(
            "idwick_session={fresh_sess}; idwick_csrf={fresh_csrf}"
        )),
        Some(&fresh_csrf),
    )
    .await;
    assert_eq!(st_pw_disabled, StatusCode::OK);

    // 4. Impersonated session is rejected with 403 on ALL step-up endpoints!
    let now = h.clock.now();
    let imp_sess = "sess-impersonated-1";
    let imp_csrf = "csrf-impersonated-1";
    {
        let mut tx = h.storage.begin().await.unwrap();
        tx.create_session(&Session {
            id: SessionId::new_at(now),
            user_id: _user_id,
            session_hash: SecretString::from(sha256_hex(imp_sess)),
            user_agent: None,
            ip_address: None,
            amr: vec!["impersonation".to_owned()],
            auth_time: now,
            acr: ACR_AAL1.to_owned(),
            step_up_at: None,
            impersonated_by: Some(admin_id),
            impersonation_reason: Some("Support".to_owned()),
            last_seen_at: now,
            expires_at: now + Duration::minutes(15),
            revoked_at: None,
            created_at: now,
        })
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let imp_methods = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/auth/step-up/methods")
                .header(COOKIE, format!("idwick_session={imp_sess}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(imp_methods.status(), StatusCode::FORBIDDEN);

    let (imp_verify_st, _, imp_verify_body) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/step-up/verify",
        json!({ "method": "password", "password": "ThirdStrongPassword!2026" }),
        Some(&format!(
            "idwick_session={imp_sess}; idwick_csrf={imp_csrf}"
        )),
        Some(imp_csrf),
    )
    .await;
    assert_eq!(imp_verify_st, StatusCode::FORBIDDEN);
    assert_eq!(imp_verify_body["code"], "impersonation_forbidden");

    let (imp_reauth_st, _, _) = send_json_with_headers(
        &h.app,
        Method::POST,
        "/api/v1/auth/step-up/reauth/google",
        json!({}),
        Some(&format!(
            "idwick_session={imp_sess}; idwick_csrf={imp_csrf}"
        )),
        Some(imp_csrf),
    )
    .await;
    assert_eq!(imp_reauth_st, StatusCode::FORBIDDEN);
}
