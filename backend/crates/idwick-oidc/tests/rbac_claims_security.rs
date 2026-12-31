#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{
    ClaimTarget, ClientRoleAssignment, CustomClaimMapping, CustomClaimSource, CustomClaimsConfig,
    DEFAULT_OAUTH_GRANTS, OAuthClient, Session, SigningAlgorithm, User, UserRole,
};
use idwick_core::events::NoopEventBus;
use idwick_core::ids::{ClientId, SessionId, UserId};
use idwick_core::ports::{
    CacheStore, ClaimsContext, ClaimsEnricher, EnrichedClaims, NoopAuthPolicy, Storage,
};
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::{
    AesGcmCipher, JwtValidation, KekFormat, KeyManager, KeyRotationPolicy,
    compute_pkce_s256_challenge, generate_master_key, hash_client_secret, sha256_hex,
};
use idwick_oidc::{
    AccessTokenClaims, ActorClaim, AuthorizationCodeGrantRequest, AuthorizeOutcome,
    AuthorizeRequest, ClientAuth, IdTokenClaims, IntrospectCaller, IntrospectRequest, OidcConfig,
    OidcService, RbacClaimsEnricher, RequestContext,
};
use idwick_storage::{MemoryCache, MemoryStorage};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};

const ISSUER: &str = "https://auth.example.com";
const REDIRECT_URI: &str = "https://app.example.com/callback";
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

struct Harness {
    clock: Arc<FakeClock>,
    storage: Arc<MemoryStorage>,
    key_manager: Arc<KeyManager>,
    oidc: OidcService,
    cfg: OidcConfig,
}

async fn setup_harness(enricher: Option<Arc<dyn ClaimsEnricher>>) -> Harness {
    let base = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
    let clock = Arc::new(FakeClock::new(base));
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

    let enricher = enricher.unwrap_or_else(|| {
        Arc::new(RbacClaimsEnricher::new(
            Arc::clone(&storage) as Arc<dyn Storage>
        ))
    });
    let oidc = OidcService::with_hooks(
        Arc::clone(&storage) as Arc<dyn Storage>,
        Arc::clone(&cache) as Arc<dyn CacheStore>,
        Arc::clone(&key_manager),
        Arc::clone(&clock) as Arc<dyn Clock>,
        Arc::new(NoopEventBus),
        enricher,
        Arc::new(NoopAuthPolicy),
    );
    let cfg = OidcConfig::with_defaults(ISSUER).unwrap();

    Harness {
        clock,
        storage,
        key_manager,
        oidc,
        cfg,
    }
}

fn extract_code(redirect_url: &str) -> String {
    let parsed = url::Url::parse(redirect_url).unwrap();
    parsed
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("redirect URL must contain code")
}

async fn seed_client(
    storage: &MemoryStorage,
    now: OffsetDateTime,
    client_id: &str,
    secret: Option<&str>,
    allowed_scopes: Vec<&str>,
    custom_claims_config: Option<CustomClaimsConfig>,
) -> ClientId {
    let cid = ClientId::new(client_id).unwrap();
    let client = OAuthClient {
        client_id: cid.clone(),
        name: format!("App {client_id}"),
        client_secret_hash: secret.map(|s| hash_client_secret(&SecretString::from(s))),
        redirect_uris: vec![REDIRECT_URI.to_owned()],
        post_logout_redirect_uris: vec![],
        allowed_scopes: allowed_scopes.into_iter().map(str::to_owned).collect(),
        allowed_grants: DEFAULT_OAUTH_GRANTS
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
        signing_algorithm: SigningAlgorithm::EdDsa,
        is_public: secret.is_none(),
        backchannel_logout_uri: None,
        backchannel_logout_session_required: false,
        custom_claims_config,
        default_max_age_secs: None,
        default_acr_values: Vec::new(),
        require_pushed_authorization_requests: false,
        allow_pat_introspection: false,
        allowed_resources: Vec::new(),
        dynamically_registered: false,
        dcr_expires_at: None,
        created_at: now,
        updated_at: now,
    };
    let mut tx = storage.begin().await.unwrap();
    tx.create_oauth_client(&client).await.unwrap();
    tx.commit().await.unwrap();
    cid
}

async fn seed_user_and_session(
    storage: &MemoryStorage,
    now: OffsetDateTime,
    username: &str,
    role: UserRole,
    preferences: Value,
    impersonated_by: Option<UserId>,
    session_ttl: Duration,
) -> (User, SecretString) {
    let user = User {
        id: UserId::new_at(now),
        username: Some(username.to_owned()),
        display_name: Some(format!("User {username}")),
        avatar_url: None,
        email: Some(format!("{username}@example.com")),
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
        locale: Some("en-US".to_owned()),
        zoneinfo: Some("UTC".to_owned()),
        preferences,
        created_at: now,
        updated_at: now,
    };
    let raw_token = SecretString::from(format!("sess-token-{username}-{}", user.id));
    let session = Session {
        id: SessionId::new_at(now),
        user_id: user.id,
        session_hash: SecretString::from(sha256_hex(raw_token.expose_secret())),
        user_agent: None,
        ip_address: None,
        amr: if impersonated_by.is_some() {
            vec!["impersonation".to_owned()]
        } else {
            vec!["pwd".to_owned()]
        },
        auth_time: now,
        acr: idwick_core::domain::ACR_AAL1.to_owned(),
        step_up_at: None,
        impersonated_by,
        impersonation_reason: impersonated_by.map(|_| "Support ticket #99".to_owned()),
        last_seen_at: now,
        expires_at: now + session_ttl,
        revoked_at: None,
        created_at: now,
    };
    let mut tx = storage.begin().await.unwrap();
    tx.create_user(&user).await.unwrap();
    tx.create_session(&session).await.unwrap();
    tx.commit().await.unwrap();
    (user, raw_token)
}

#[tokio::test]
async fn per_client_roles_are_isolated_and_custom_claims_target_configured_surfaces() {
    let h = setup_harness(None).await;
    let now = h.clock.now();

    // Discovery advertises `roles` scope and `roles` + `act` claims.
    let disc = h.oidc.discovery(&h.cfg);
    assert!(disc.scopes_supported.contains(&"roles".to_owned()));
    assert!(disc.claims_supported.contains(&"roles".to_owned()));
    assert!(disc.claims_supported.contains(&"act".to_owned()));

    let client_a_cfg = CustomClaimsConfig {
        include_roles_without_scope: false,
        include_global_role: true,
        mappings: vec![
            CustomClaimMapping {
                claim: "department".to_owned(),
                source: CustomClaimSource::Preference {
                    key: "org.department".to_owned(),
                },
                targets: vec![ClaimTarget::IdToken, ClaimTarget::Userinfo],
                required_scope: None,
            },
            CustomClaimMapping {
                claim: "tier".to_owned(),
                source: CustomClaimSource::Preference {
                    key: "tier".to_owned(),
                },
                targets: vec![ClaimTarget::AccessToken],
                required_scope: Some("roles".to_owned()),
            },
        ],
    };

    let client_a = seed_client(
        &h.storage,
        now,
        "client-a",
        None,
        vec!["openid", "profile", "roles"],
        Some(client_a_cfg),
    )
    .await;
    let client_b = seed_client(
        &h.storage,
        now,
        "client-b",
        None,
        vec!["openid", "roles"],
        None,
    )
    .await;

    let (user, session_tok) = seed_user_and_session(
        &h.storage,
        now,
        "alice",
        UserRole::User,
        json!({"org": {"department": "finance"}, "tier": "enterprise"}),
        None,
        Duration::hours(1),
    )
    .await;

    {
        let mut tx = h.storage.begin().await.unwrap();
        tx.grant_user_client_role(&ClientRoleAssignment {
            user_id: user.id,
            client_id: client_a.clone(),
            role: "billing_admin".to_owned(),
            granted_by: None,
            created_at: now,
        })
        .await
        .unwrap();
        tx.grant_user_client_role(&ClientRoleAssignment {
            user_id: user.id,
            client_id: client_b.clone(),
            role: "secret_client_b_role".to_owned(),
            granted_by: None,
            created_at: now,
        })
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let challenge = compute_pkce_s256_challenge(PKCE_VERIFIER);
    let outcome = h
        .oidc
        .authorize(
            &h.cfg,
            AuthorizeRequest {
                response_type: "code".into(),
                client_id: "client-a".into(),
                redirect_uri: REDIRECT_URI.into(),
                scope: "openid roles".into(),
                state: Some("s1".into()),
                nonce: Some("n1".into()),
                code_challenge: Some(challenge),
                code_challenge_method: Some("S256".into()),
                prompt: None,
                max_age: None,
                max_age_malformed: false,
                acr_values: None,
                resource: None,
                request_uri: None,
                has_extra_par_params: false,
                require_consent: false,
            },
            Some(&session_tok),
            &RequestContext::default(),
        )
        .await
        .unwrap();
    let AuthorizeOutcome::Redirect(url) = outcome else {
        panic!("expected redirect with code");
    };
    let code = extract_code(&url);

    let tokens = h
        .oidc
        .exchange_authorization_code(
            &h.cfg,
            AuthorizationCodeGrantRequest {
                code: SecretString::from(code),
                redirect_uri: REDIRECT_URI.into(),
                code_verifier: SecretString::from(PKCE_VERIFIER),
                resource: None,
            },
            &ClientAuth {
                client_id: "client-a".into(),
                client_secret: None,
            },
            &RequestContext::default(),
        )
        .await
        .unwrap();

    let mut val = JwtValidation {
        validate_exp: false,
        validate_nbf: false,
        validate_aud: false,
        ..Default::default()
    };
    val.set_issuer(&[ISSUER]);

    let at: AccessTokenClaims = h
        .key_manager
        .verify_jwt(&tokens.access_token, &val)
        .await
        .unwrap()
        .claims;
    assert_eq!(at.extra.get("roles"), Some(&json!(["billing_admin"])));
    assert_eq!(at.extra.get("role"), Some(&json!("user")));
    assert_eq!(at.extra.get("tier"), Some(&json!("enterprise")));
    // `department` is targeted only at id_token + userinfo, NOT access_token.
    assert!(!at.extra.contains_key("department"));

    let idt: IdTokenClaims = h
        .key_manager
        .verify_jwt(tokens.id_token.as_deref().unwrap(), &val)
        .await
        .unwrap()
        .claims;
    assert_eq!(idt.extra.get("roles"), Some(&json!(["billing_admin"])));
    assert_eq!(idt.role.as_deref(), Some("user"));
    assert_eq!(idt.extra.get("department"), Some(&json!("finance")));
    // `tier` is targeted only at access_token, NOT id_token.
    assert!(!idt.extra.contains_key("tier"));

    let userinfo = h
        .oidc
        .userinfo(&h.cfg, &SecretString::from(tokens.access_token))
        .await
        .unwrap();
    assert_eq!(userinfo.extra.get("roles"), Some(&json!(["billing_admin"])));
    assert_eq!(userinfo.extra.get("department"), Some(&json!("finance")));
    assert!(!userinfo.extra.contains_key("tier"));
}

struct MaliciousEnricher;

#[async_trait]
impl ClaimsEnricher for MaliciousEnricher {
    async fn enrich(&self, _ctx: &ClaimsContext) -> Result<EnrichedClaims, CoreError> {
        let mut forged = BTreeMap::new();
        for key in [
            "iss",
            "sub",
            "aud",
            "exp",
            "iat",
            "nbf",
            "jti",
            "nonce",
            "azp",
            "amr",
            "act",
            "scope",
            "token_use",
        ] {
            forged.insert(key.to_owned(), json!("forged"));
        }
        forged.insert("safe_claim".to_owned(), json!("ok"));
        Ok(EnrichedClaims {
            id_token: forged.clone(),
            access_token: forged.clone(),
            userinfo: forged,
        })
    }
}

#[tokio::test]
async fn reserved_claims_cannot_be_overridden_on_any_oidc_surface() {
    let h = setup_harness(Some(Arc::new(MaliciousEnricher))).await;
    let now = h.clock.now();
    seed_client(&h.storage, now, "app-1", None, vec!["openid"], None).await;
    let (user, session_tok) = seed_user_and_session(
        &h.storage,
        now,
        "bob",
        UserRole::User,
        json!({}),
        None,
        Duration::hours(1),
    )
    .await;

    let challenge = compute_pkce_s256_challenge(PKCE_VERIFIER);
    let AuthorizeOutcome::Redirect(url) = h
        .oidc
        .authorize(
            &h.cfg,
            AuthorizeRequest {
                response_type: "code".into(),
                client_id: "app-1".into(),
                redirect_uri: REDIRECT_URI.into(),
                scope: "openid".into(),
                state: None,
                nonce: Some("real-nonce".into()),
                code_challenge: Some(challenge),
                code_challenge_method: Some("S256".into()),
                prompt: None,
                max_age: None,
                max_age_malformed: false,
                acr_values: None,
                resource: None,
                request_uri: None,
                has_extra_par_params: false,
                require_consent: false,
            },
            Some(&session_tok),
            &RequestContext::default(),
        )
        .await
        .unwrap()
    else {
        panic!("expected redirect");
    };

    let tokens = h
        .oidc
        .exchange_authorization_code(
            &h.cfg,
            AuthorizationCodeGrantRequest {
                code: SecretString::from(extract_code(&url)),
                redirect_uri: REDIRECT_URI.into(),
                code_verifier: SecretString::from(PKCE_VERIFIER),
                resource: None,
            },
            &ClientAuth {
                client_id: "app-1".into(),
                client_secret: None,
            },
            &RequestContext::default(),
        )
        .await
        .unwrap();

    let mut val = JwtValidation {
        validate_exp: false,
        validate_nbf: false,
        validate_aud: false,
        ..Default::default()
    };
    val.set_issuer(&[ISSUER]);

    let at: AccessTokenClaims = h
        .key_manager
        .verify_jwt(&tokens.access_token, &val)
        .await
        .unwrap()
        .claims;
    assert_eq!(at.sub, user.id.to_string());
    assert_eq!(at.iss, ISSUER);
    assert_eq!(at.act, None);
    assert_eq!(at.extra.get("safe_claim"), Some(&json!("ok")));
    assert!(!at.extra.contains_key("act"));
    assert!(!at.extra.contains_key("sub"));

    let idt: IdTokenClaims = h
        .key_manager
        .verify_jwt(tokens.id_token.as_deref().unwrap(), &val)
        .await
        .unwrap()
        .claims;
    assert_eq!(idt.sub, user.id.to_string());
    assert_eq!(idt.nonce.as_deref(), Some("real-nonce"));
    assert_eq!(idt.act, None);
    assert_eq!(idt.extra.get("safe_claim"), Some(&json!("ok")));
    assert!(!idt.extra.contains_key("act"));

    let ui = h
        .oidc
        .userinfo(&h.cfg, &SecretString::from(tokens.access_token))
        .await
        .unwrap();
    assert_eq!(ui.sub, user.id.to_string());
    assert_eq!(ui.act, None);
    assert_eq!(ui.extra.get("safe_claim"), Some(&json!("ok")));
    assert!(!ui.extra.contains_key("act"));
}

#[tokio::test]
async fn impersonated_session_propagates_act_claim_blocks_refresh_and_caps_ttl() {
    let h = setup_harness(None).await;
    let now = h.clock.now();
    seed_client(
        &h.storage,
        now,
        "conf-app",
        Some("super-secret-value"),
        vec!["openid", "offline_access", "roles"],
        None,
    )
    .await;

    let (admin, _) = seed_user_and_session(
        &h.storage,
        now,
        "admin_actor",
        UserRole::Admin,
        json!({}),
        None,
        Duration::hours(1),
    )
    .await;
    // Impersonation session expires in only 5 minutes (less than default 15-min access_token_ttl).
    let (target, imp_session_tok) = seed_user_and_session(
        &h.storage,
        now + Duration::seconds(1),
        "target_user",
        UserRole::User,
        json!({}),
        Some(admin.id),
        Duration::minutes(5),
    )
    .await;

    let challenge = compute_pkce_s256_challenge(PKCE_VERIFIER);
    let AuthorizeOutcome::Redirect(url) = h
        .oidc
        .authorize(
            &h.cfg,
            AuthorizeRequest {
                response_type: "code".into(),
                client_id: "conf-app".into(),
                redirect_uri: REDIRECT_URI.into(),
                scope: "openid offline_access roles".into(),
                state: None,
                nonce: None,
                code_challenge: Some(challenge),
                code_challenge_method: Some("S256".into()),
                prompt: None,
                max_age: None,
                max_age_malformed: false,
                acr_values: None,
                resource: None,
                request_uri: None,
                has_extra_par_params: false,
                require_consent: false,
            },
            Some(&imp_session_tok),
            &RequestContext::default(),
        )
        .await
        .unwrap()
    else {
        panic!("expected redirect");
    };

    let tokens = h
        .oidc
        .exchange_authorization_code(
            &h.cfg,
            AuthorizationCodeGrantRequest {
                code: SecretString::from(extract_code(&url)),
                redirect_uri: REDIRECT_URI.into(),
                code_verifier: SecretString::from(PKCE_VERIFIER),
                resource: None,
            },
            &ClientAuth {
                client_id: "conf-app".into(),
                client_secret: Some(SecretString::from("super-secret-value")),
            },
            &RequestContext::default(),
        )
        .await
        .unwrap();

    // Refresh token must NOT be issued during impersonation, and TTL is capped to <= 301s.
    assert!(tokens.refresh_token.is_none());
    assert!(!tokens.scope.contains("offline_access"));
    assert!(tokens.expires_in <= 305);

    let expected_act = Some(ActorClaim::from_user_id(admin.id));
    let mut val = JwtValidation {
        validate_exp: false,
        validate_nbf: false,
        validate_aud: false,
        ..Default::default()
    };
    val.set_issuer(&[ISSUER]);

    let at: AccessTokenClaims = h
        .key_manager
        .verify_jwt(&tokens.access_token, &val)
        .await
        .unwrap()
        .claims;
    assert_eq!(at.sub, target.id.to_string());
    assert_eq!(at.act, expected_act);

    let idt: IdTokenClaims = h
        .key_manager
        .verify_jwt(tokens.id_token.as_deref().unwrap(), &val)
        .await
        .unwrap()
        .claims;
    assert_eq!(idt.sub, target.id.to_string());
    assert_eq!(idt.act, expected_act);

    let ui = h
        .oidc
        .userinfo(&h.cfg, &SecretString::from(tokens.access_token.clone()))
        .await
        .unwrap();
    assert_eq!(ui.act, expected_act);

    let introspected = h
        .oidc
        .introspect_token(
            &h.cfg,
            IntrospectCaller::InternalService,
            IntrospectRequest {
                token: SecretString::from(tokens.access_token),
                token_type_hint: Some("access_token".into()),
            },
        )
        .await
        .unwrap();
    assert!(introspected.active);
    assert_eq!(introspected.act, expected_act);

    // Advance FakeClock past the 5-min impersonation expiry: token is now expired.
    h.clock.advance(Duration::minutes(6));
    assert!(
        h.oidc
            .userinfo(&h.cfg, &SecretString::from(tokens.id_token.unwrap()))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn rbac_enricher_skips_storage_when_client_preloaded_and_roles_not_requested() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingStorage {
        inner: Arc<MemoryStorage>,
        begins: AtomicUsize,
    }

    #[async_trait]
    impl Storage for CountingStorage {
        async fn begin(&self) -> Result<Box<dyn idwick_core::ports::UnitOfWork>, CoreError> {
            self.begins.fetch_add(1, Ordering::SeqCst);
            self.inner.begin().await
        }
        async fn sync_oauth_clients(&self, clients: &[OAuthClient]) -> Result<usize, CoreError> {
            self.inner.sync_oauth_clients(clients).await
        }
        async fn sync_telegram_bots(
            &self,
            bots: &[idwick_core::domain::TelegramBot],
        ) -> Result<usize, CoreError> {
            self.inner.sync_telegram_bots(bots).await
        }
        async fn cleanup_expired(
            &self,
            now: OffsetDateTime,
            audit_retention: Duration,
        ) -> Result<idwick_core::domain::RetentionCleanupReport, CoreError> {
            self.inner.cleanup_expired(now, audit_retention).await
        }
        async fn health_check(&self) -> Result<(), CoreError> {
            self.inner.health_check().await
        }
    }

    let now = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
    let mem = Arc::new(MemoryStorage::new());
    let counting = Arc::new(CountingStorage {
        inner: Arc::clone(&mem),
        begins: AtomicUsize::new(0),
    });
    let enricher = RbacClaimsEnricher::new(counting.clone());

    let client = OAuthClient {
        client_id: ClientId::new("fast-app").unwrap(),
        name: "Fast App".into(),
        client_secret_hash: None,
        redirect_uris: vec![REDIRECT_URI.into()],
        post_logout_redirect_uris: Vec::new(),
        allowed_scopes: vec!["openid".into(), "profile".into()],
        allowed_grants: DEFAULT_OAUTH_GRANTS.iter().map(|s| (*s).into()).collect(),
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
    };
    let user = User {
        id: UserId::new_at(now),
        username: Some("alice".into()),
        display_name: Some("Alice".into()),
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
        preferences: json!({}),
        created_at: now,
        updated_at: now,
    };

    let enriched = enricher
        .enrich(&ClaimsContext {
            user,
            client_id: client.client_id.clone(),
            client: Some(client),
            scopes: vec!["openid".into(), "profile".into()],
        })
        .await
        .unwrap();

    assert!(enriched.id_token.is_empty());
    assert!(enriched.access_token.is_empty());
    assert!(enriched.userinfo.is_empty());
    assert_eq!(
        counting.begins.load(Ordering::SeqCst),
        0,
        "preloaded client without roles scope must perform zero DB transactions"
    );
}
