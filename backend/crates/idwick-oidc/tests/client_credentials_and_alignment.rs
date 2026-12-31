#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{
    GRANT_AUTHORIZATION_CODE, GRANT_CLIENT_CREDENTIALS, GRANT_DEVICE_CODE, GRANT_REFRESH_TOKEN,
    OAuthClient, RefreshToken, Session, SigningAlgorithm, User, UserRole,
};
use idwick_core::events::NoopEventBus;
use idwick_core::ids::{ClientId, RefreshTokenId, SessionId, TokenFamilyId, UserId};
use idwick_core::ports::{AuditLogFilter, Storage};
use idwick_core::secrets::SecretString;
use idwick_crypto::{
    AesGcmCipher, JwtValidation, KekFormat, KeyManager, KeyRotationPolicy, compute_at_hash,
    compute_pkce_s256_challenge, generate_master_key, hash_client_secret, jwt_algorithm,
    sha256_hex,
};
use idwick_oidc::{
    AccessTokenClaims, AuthorizationCodeGrantRequest, AuthorizeOutcome, AuthorizeRequest,
    ClientAuth, ClientCredentialsGrantRequest, DEFAULT_DEVICE_CODE_TTL_SECS,
    DEFAULT_DEVICE_POLL_INTERVAL_SECS, IdTokenClaims, OidcConfig, OidcError, OidcService,
    RefreshTokenGrantRequest, RequestContext,
};
use idwick_storage::{MemoryCache, MemoryStorage};
use serde_json::json;
use time::{Duration, OffsetDateTime};
use url::Url;

const ISSUER: &str = "https://auth.example.com";

struct TestHarness {
    storage: Arc<MemoryStorage>,
    key_manager: Arc<KeyManager>,
    clock: Arc<FakeClock>,
    service: OidcService,
    config: OidcConfig,
}

impl TestHarness {
    async fn new() -> Self {
        let now = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
        let clock = Arc::new(FakeClock::new(now));
        let storage = Arc::new(MemoryStorage::new());
        let cache = Arc::new(MemoryCache::new());
        let kek = generate_master_key(KekFormat::Hex).unwrap();
        let cipher = Arc::new(AesGcmCipher::from_single_key(1, &kek).unwrap());
        let key_manager = Arc::new(KeyManager::new(
            storage.clone(),
            cipher,
            clock.clone(),
            KeyRotationPolicy::default(),
        ));
        key_manager.bootstrap().await.unwrap();
        let events = Arc::new(NoopEventBus);
        let service = OidcService::new(
            storage.clone(),
            cache,
            key_manager.clone(),
            clock.clone(),
            events,
        );
        let config = OidcConfig::with_defaults(ISSUER).unwrap();
        Self {
            storage,
            key_manager,
            clock,
            service,
            config,
        }
    }

    async fn create_client(
        &self,
        client_id: &str,
        secret: Option<&str>,
        is_public: bool,
        allowed_scopes: Vec<&str>,
        allowed_grants: Vec<&str>,
        signing_algorithm: SigningAlgorithm,
    ) -> OAuthClient {
        let now = self.clock.now();
        let client_secret_hash = secret.map(|s| hash_client_secret(&SecretString::from(s)));
        let client = OAuthClient {
            client_id: ClientId::new(client_id).unwrap(),
            name: format!("Client {client_id}"),
            client_secret_hash,
            redirect_uris: vec!["https://app.example.com/callback".to_owned()],
            post_logout_redirect_uris: vec![],
            allowed_scopes: allowed_scopes.into_iter().map(str::to_owned).collect(),
            allowed_grants: allowed_grants.into_iter().map(str::to_owned).collect(),
            signing_algorithm,
            is_public,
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
        let mut tx = self.storage.begin().await.unwrap();
        tx.create_oauth_client(&client).await.unwrap();
        tx.commit().await.unwrap();
        client
    }

    async fn create_user_and_session(&self) -> (User, SecretString) {
        let now = self.clock.now();
        let user = User {
            id: UserId::new_at(now),
            username: Some("alice".to_owned()),
            display_name: Some("Alice Example".to_owned()),
            avatar_url: None,
            email: Some("alice@example.com".to_owned()),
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
        let raw_session = SecretString::from("test-session-token-1234567890");
        let session = Session {
            id: SessionId::new_at(now),
            user_id: user.id,
            session_hash: SecretString::from(sha256_hex("test-session-token-1234567890")),
            user_agent: None,
            ip_address: None,
            amr: vec!["pwd".to_owned()],
            auth_time: now,
            acr: idwick_core::domain::ACR_AAL1.to_owned(),
            step_up_at: None,
            impersonated_by: None,
            impersonation_reason: None,
            last_seen_at: now,
            expires_at: now + Duration::hours(1),
            revoked_at: None,
            created_at: now,
        };
        let mut tx = self.storage.begin().await.unwrap();
        tx.create_user(&user).await.unwrap();
        tx.create_session(&session).await.unwrap();
        tx.commit().await.unwrap();
        (user, raw_session)
    }

    fn validation(&self) -> JwtValidation {
        let mut val = JwtValidation {
            validate_exp: false,
            validate_nbf: false,
            validate_aud: false,
            ..Default::default()
        };
        val.set_issuer(&[ISSUER]);
        val
    }
}

#[tokio::test]
async fn client_credentials_issues_jwt_per_signing_algorithm_and_writes_audit_log() {
    let harness = TestHarness::new().await;
    let ctx = RequestContext {
        ip_address: Some("198.51.100.10".to_owned()),
        user_agent: Some("m2m-worker/1.0".to_owned()),
    };

    for alg in SigningAlgorithm::ALL {
        let cid = format!("m2m-{}", alg.as_str().to_ascii_lowercase());
        let secret = "super-secret-m2m-value-123456";
        harness
            .create_client(
                &cid,
                Some(secret),
                false,
                vec!["api:read", "api:write"],
                vec![GRANT_CLIENT_CREDENTIALS],
                alg,
            )
            .await;

        let auth = ClientAuth {
            client_id: cid.clone(),
            client_secret: Some(SecretString::from(secret)),
        };

        let resp = harness
            .service
            .issue_client_credentials(
                &harness.config,
                &auth,
                ClientCredentialsGrantRequest {
                    scope: Some("api:read".to_owned()),
                    resource: None,
                },
                &ctx,
            )
            .await
            .unwrap();

        assert_eq!(resp.token_type, "Bearer");
        assert_eq!(
            resp.expires_in,
            harness.config.access_token_ttl.whole_seconds()
        );
        assert!(resp.id_token.is_none());
        assert!(resp.refresh_token.is_none());
        assert_eq!(resp.scope, "api:read");

        let decoded = harness
            .key_manager
            .verify_jwt::<AccessTokenClaims>(&resp.access_token, &harness.validation())
            .await
            .unwrap();
        assert_eq!(decoded.header.alg, jwt_algorithm(alg));
        assert_eq!(decoded.claims.sub, cid);
        assert_eq!(decoded.claims.client_id.as_deref(), Some(cid.as_str()));
        assert_eq!(decoded.claims.nbf, Some(decoded.claims.iat));
        assert_eq!(decoded.claims.scope, "api:read");
        assert_eq!(decoded.claims.token_use, "access");
    }

    let mut tx = harness.storage.begin().await.unwrap();
    let logs = tx
        .list_audit_logs(&AuditLogFilter {
            user_id: None,
            event_type: Some("oidc.client_credentials_issued".to_owned()),
            from: None,
            to: None,
            limit: 50,
            offset: 0,
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();

    assert_eq!(logs.items.len(), 3);
    for entry in &logs.items {
        assert_eq!(entry.event_type, "oidc.client_credentials_issued");
        assert!(entry.user_id.is_none());
        let meta_str = entry.metadata.to_string();
        assert!(!meta_str.contains("super-secret-m2m-value-123456"));
    }
}

#[tokio::test]
async fn client_credentials_rejects_public_client() {
    let harness = TestHarness::new().await;
    harness
        .create_client(
            "public-spa",
            None,
            true,
            vec!["api:read"],
            vec![GRANT_CLIENT_CREDENTIALS],
            SigningAlgorithm::EdDsa,
        )
        .await;

    let err = harness
        .service
        .issue_client_credentials(
            &harness.config,
            &ClientAuth {
                client_id: "public-spa".to_owned(),
                client_secret: None,
            },
            ClientCredentialsGrantRequest {
                scope: Some("api:read".to_owned()),
                resource: None,
            },
            &RequestContext::default(),
        )
        .await
        .unwrap_err();

    assert!(
        matches!(err, OidcError::InvalidClient(_)),
        "expected InvalidClient, got {err:?}"
    );
}

#[tokio::test]
async fn client_credentials_rejects_unauthorized_grant_and_disallowed_scope() {
    let harness = TestHarness::new().await;
    let secret = "confidential-secret-987654";
    harness
        .create_client(
            "web-app",
            Some(secret),
            false,
            vec!["openid", "api:read"],
            vec![GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN],
            SigningAlgorithm::EdDsa,
        )
        .await;

    let err = harness
        .service
        .issue_client_credentials(
            &harness.config,
            &ClientAuth {
                client_id: "web-app".to_owned(),
                client_secret: Some(SecretString::from(secret)),
            },
            ClientCredentialsGrantRequest {
                scope: Some("api:read".to_owned()),
                resource: None,
            },
            &RequestContext::default(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, OidcError::UnauthorizedClient(_)),
        "expected UnauthorizedClient, got {err:?}"
    );

    harness
        .create_client(
            "m2m-limited",
            Some(secret),
            false,
            vec!["api:read"],
            vec![GRANT_CLIENT_CREDENTIALS],
            SigningAlgorithm::EdDsa,
        )
        .await;

    let scope_err = harness
        .service
        .issue_client_credentials(
            &harness.config,
            &ClientAuth {
                client_id: "m2m-limited".to_owned(),
                client_secret: Some(SecretString::from(secret)),
            },
            ClientCredentialsGrantRequest {
                scope: Some("api:write".to_owned()),
                resource: None,
            },
            &RequestContext::default(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(scope_err, OidcError::InvalidScope(_)),
        "expected InvalidScope, got {scope_err:?}"
    );
}

#[tokio::test]
async fn exchange_authorization_code_uses_client_alg_at_hash_and_omits_refresh_when_disallowed() {
    let harness = TestHarness::new().await;
    let (_user, session_token) = harness.create_user_and_session().await;
    let secret = "auth-code-secret-123456";

    for (alg, allow_refresh) in [
        (SigningAlgorithm::EdDsa, true),
        (SigningAlgorithm::Es256, true),
        (SigningAlgorithm::Rs256, false),
    ] {
        let cid = format!("app-{}", alg.as_str().to_ascii_lowercase());
        let grants = if allow_refresh {
            vec![GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN]
        } else {
            vec![GRANT_AUTHORIZATION_CODE]
        };
        harness
            .create_client(
                &cid,
                Some(secret),
                false,
                vec!["openid", "profile"],
                grants,
                alg,
            )
            .await;

        let verifier = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJK";
        let challenge = compute_pkce_s256_challenge(verifier);

        let outcome = harness
            .service
            .authorize(
                &harness.config,
                AuthorizeRequest {
                    response_type: "code".to_owned(),
                    client_id: cid.clone(),
                    redirect_uri: "https://app.example.com/callback".to_owned(),
                    scope: "openid profile".to_owned(),
                    state: Some("xyz".to_owned()),
                    nonce: Some("n-1".to_owned()),
                    code_challenge: Some(challenge),
                    code_challenge_method: Some("S256".to_owned()),
                    prompt: None,
                    max_age: None,
                    max_age_malformed: false,
                    acr_values: None,
                    resource: None,
                    request_uri: None,
                    has_extra_par_params: false,
                    require_consent: false,
                },
                Some(&session_token),
                &RequestContext::default(),
            )
            .await
            .unwrap();

        let redirect_str = match outcome {
            AuthorizeOutcome::Redirect(s) => Some(s),
            _ => None,
        }
        .expect("expected Redirect outcome");
        let parsed = Url::parse(&redirect_str).unwrap();
        let code = parsed
            .query_pairs()
            .find(|(k, _)| k == "code")
            .map(|(_, v)| v.into_owned())
            .unwrap();

        let token_resp = harness
            .service
            .exchange_authorization_code(
                &harness.config,
                AuthorizationCodeGrantRequest {
                    code: SecretString::from(code),
                    redirect_uri: "https://app.example.com/callback".to_owned(),
                    code_verifier: SecretString::from(verifier),
                    resource: None,
                },
                &ClientAuth {
                    client_id: cid.clone(),
                    client_secret: Some(SecretString::from(secret)),
                },
                &RequestContext::default(),
            )
            .await
            .unwrap();

        assert_eq!(token_resp.refresh_token.is_some(), allow_refresh);
        let id_token = token_resp.id_token.as_deref().unwrap();

        let access_decoded = harness
            .key_manager
            .verify_jwt::<AccessTokenClaims>(&token_resp.access_token, &harness.validation())
            .await
            .unwrap();
        assert_eq!(access_decoded.header.alg, jwt_algorithm(alg));
        assert_eq!(
            access_decoded.claims.client_id.as_deref(),
            Some(cid.as_str())
        );

        let id_decoded = harness
            .key_manager
            .verify_jwt::<IdTokenClaims>(id_token, &harness.validation())
            .await
            .unwrap();
        assert_eq!(id_decoded.header.alg, jwt_algorithm(alg));
        assert_eq!(
            id_decoded.claims.at_hash.as_deref(),
            Some(compute_at_hash(&token_resp.access_token, alg).as_str())
        );
    }
}

#[tokio::test]
async fn refresh_access_token_handles_openid_and_non_openid_tokens() {
    let harness = TestHarness::new().await;
    let (user, _session_token) = harness.create_user_and_session().await;
    let secret = "refresh-secret-123456";
    let cid = "es256-refresh-client";
    harness
        .create_client(
            cid,
            Some(secret),
            false,
            vec!["openid", "profile", "api:read", "api:write"],
            vec![GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN],
            SigningAlgorithm::Es256,
        )
        .await;

    let now = harness.clock.now();
    let openid_rt_raw = "raw-refresh-openid-token-123456";
    let non_openid_rt_raw = "raw-refresh-non-openid-token-123456";

    {
        let mut tx = harness.storage.begin().await.unwrap();
        tx.create_refresh_token(&RefreshToken {
            id: RefreshTokenId::new_at(now),
            family_id: TokenFamilyId::new_at(now),
            user_id: user.id,
            client_id: ClientId::new(cid).unwrap(),
            token_hash: SecretString::from(sha256_hex(openid_rt_raw)),
            scopes: vec!["openid".to_owned(), "profile".to_owned()],
            expires_at: now + Duration::days(1),
            resource: None,
            used_at: None,
            revoked_at: None,
            created_at: now,
        })
        .await
        .unwrap();
        tx.create_refresh_token(&RefreshToken {
            id: RefreshTokenId::new_at(now),
            family_id: TokenFamilyId::new_at(now),
            user_id: user.id,
            client_id: ClientId::new(cid).unwrap(),
            token_hash: SecretString::from(sha256_hex(non_openid_rt_raw)),
            scopes: vec!["api:read".to_owned(), "api:write".to_owned()],
            expires_at: now + Duration::days(1),
            resource: None,
            used_at: None,
            revoked_at: None,
            created_at: now,
        })
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let auth = ClientAuth {
        client_id: cid.to_owned(),
        client_secret: Some(SecretString::from(secret)),
    };

    // 1. openid refresh token mints id_token signed with ES256 and ES256 at_hash.
    let openid_resp = harness
        .service
        .refresh_access_token(
            &harness.config,
            RefreshTokenGrantRequest {
                refresh_token: SecretString::from(openid_rt_raw),
                scope: None,
                resource: None,
            },
            &auth,
            &RequestContext::default(),
        )
        .await
        .unwrap();
    assert!(openid_resp.refresh_token.is_some());
    let id_token = openid_resp.id_token.as_deref().unwrap();
    let id_decoded = harness
        .key_manager
        .verify_jwt::<IdTokenClaims>(id_token, &harness.validation())
        .await
        .unwrap();
    assert_eq!(
        id_decoded.header.alg,
        jwt_algorithm(SigningAlgorithm::Es256)
    );
    assert_eq!(
        id_decoded.claims.at_hash.as_deref(),
        Some(compute_at_hash(&openid_resp.access_token, SigningAlgorithm::Es256).as_str())
    );

    // 2. non-openid refresh token omits id_token and supports downscoping without requiring openid.
    let non_openid_resp = harness
        .service
        .refresh_access_token(
            &harness.config,
            RefreshTokenGrantRequest {
                refresh_token: SecretString::from(non_openid_rt_raw),
                scope: Some("api:read".to_owned()),
                resource: None,
            },
            &auth,
            &RequestContext::default(),
        )
        .await
        .unwrap();
    assert!(non_openid_resp.id_token.is_none());
    assert!(non_openid_resp.refresh_token.is_some());
    assert_eq!(non_openid_resp.scope, "api:read");
}

#[tokio::test]
async fn discovery_document_and_oidc_config_device_defaults() {
    let harness = TestHarness::new().await;
    assert_eq!(
        harness.config.device_code_ttl,
        Duration::seconds(DEFAULT_DEVICE_CODE_TTL_SECS)
    );
    assert_eq!(
        harness.config.device_poll_interval,
        Duration::seconds(DEFAULT_DEVICE_POLL_INTERVAL_SECS)
    );
    assert_eq!(
        harness.config.device_verification_url,
        "https://auth.example.com/device"
    );

    let custom = OidcConfig::with_defaults(ISSUER)
        .unwrap()
        .with_device_config(
            Duration::seconds(300),
            Duration::seconds(10),
            Some("https://verify.example.com/activate".to_owned()),
        )
        .unwrap();
    assert_eq!(custom.device_code_ttl, Duration::seconds(300));
    assert_eq!(custom.device_poll_interval, Duration::seconds(10));
    assert_eq!(
        custom.device_verification_url,
        "https://verify.example.com/activate"
    );

    assert!(
        OidcConfig::with_defaults(ISSUER)
            .unwrap()
            .with_device_config(Duration::ZERO, Duration::seconds(5), None)
            .is_err()
    );
    assert!(
        OidcConfig::with_defaults(ISSUER)
            .unwrap()
            .with_device_config(Duration::seconds(10), Duration::seconds(20), None)
            .is_err()
    );
    assert!(
        OidcConfig::with_defaults(ISSUER)
            .unwrap()
            .with_device_config(
                Duration::seconds(600),
                Duration::seconds(5),
                Some("javascript:alert(1)".to_owned()),
            )
            .is_err()
    );

    let doc = harness.service.discovery(&harness.config);
    assert_eq!(
        doc.introspection_endpoint,
        "https://auth.example.com/oauth/introspect"
    );
    assert_eq!(
        doc.introspection_endpoint_auth_methods_supported,
        vec![
            "client_secret_basic".to_owned(),
            "client_secret_post".to_owned(),
        ]
    );
    assert_eq!(
        doc.device_authorization_endpoint,
        "https://auth.example.com/oauth/device_authorization"
    );
    assert_eq!(
        doc.id_token_signing_alg_values_supported,
        vec!["EdDSA".to_owned(), "ES256".to_owned(), "RS256".to_owned()]
    );
    assert_eq!(
        doc.grant_types_supported,
        vec![
            GRANT_AUTHORIZATION_CODE.to_owned(),
            GRANT_REFRESH_TOKEN.to_owned(),
            GRANT_CLIENT_CREDENTIALS.to_owned(),
            GRANT_DEVICE_CODE.to_owned(),
        ]
    );

    // Verify new RFC 8628 error codes.
    assert_eq!(
        OidcError::AuthorizationPending("pending".into()).error_code(),
        "authorization_pending"
    );
    assert_eq!(
        OidcError::SlowDown("slow down".into()).error_code(),
        "slow_down"
    );
    assert_eq!(
        OidcError::ExpiredToken("expired".into()).error_code(),
        "expired_token"
    );
}
