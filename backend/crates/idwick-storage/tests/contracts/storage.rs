#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use idwick_core::CoreError;
use idwick_core::domain::{
    AuditLogEntry, DEFAULT_OAUTH_GRANTS, GRANT_AUTHORIZATION_CODE, GRANT_CLIENT_CREDENTIALS,
    GRANT_DEVICE_CODE, MAX_USER_PREFERENCES_BYTES, OAuthClient, RefreshToken, Session,
    SigningAlgorithm, SigningKey, SigningKeyStatus, User, UserAccountStatus, UserCredential,
    UserIdentity, UserRole,
};
use idwick_core::ids::{
    AuditLogId, ClientId, CredentialId, IdentityId, KeyId, RefreshTokenId, SessionId,
    TokenFamilyId, UserId,
};
use idwick_core::ports::{Storage, UserListFilter};
use idwick_core::secrets::{ExposeSecret, SecretBox, SecretString};
use serde_json::json;
use time::{Duration, OffsetDateTime};
use tokio::task::JoinSet;
use uuid::Uuid;

fn sample_user(now: OffsetDateTime, suffix: &str) -> User {
    User {
        id: UserId::new_at(now),
        username: Some(format!("user_{suffix}")),
        display_name: Some("Alice".into()),
        avatar_url: Some("https://example.com/avatar.png".into()),
        email: Some(format!("alice+{suffix}@example.com")),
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
        locale: Some("en-US".into()),
        zoneinfo: Some("UTC".into()),
        preferences: json!({"theme": "dark"}),
        created_at: now,
        updated_at: now,
    }
}

/// Shared contract test suite for any `Storage` implementation (PostgreSQL or in-memory).
pub async fn run_storage_contract_suite(storage: Arc<dyn Storage>) {
    let now = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();

    // 1. Health check.
    storage.health_check().await.unwrap();

    // 2. Atomic multi-table UnitOfWork rollback and commit (users + user_identities + audit_logs).
    let suffix = Uuid::now_v7().to_string();
    let rolled_back_user = sample_user(now, &format!("rb_{suffix}"));
    let rolled_back_identity = UserIdentity {
        id: IdentityId::new_at(now),
        user_id: rolled_back_user.id,
        provider: "google".into(),
        provider_user_id: format!("sub-rb-{suffix}"),
        metadata: json!({"hd": "example.com"}),
        linked_at: now,
    };
    let rolled_back_audit = AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(rolled_back_user.id),
        event_type: "user.created".into(),
        ip_address: Some("203.0.113.10".into()),
        user_agent: Some("idwick-contract-test".into()),
        metadata: json!({"provider": "google"}),
        created_at: now,
    };

    {
        let mut tx = storage.begin().await.unwrap();
        tx.create_user(&rolled_back_user).await.unwrap();
        tx.create_identity(&rolled_back_identity).await.unwrap();
        tx.insert_audit_log(&rolled_back_audit).await.unwrap();
        tx.rollback().await.unwrap();
    }
    {
        let mut tx = storage.begin().await.unwrap();
        assert!(
            tx.find_user_by_id(rolled_back_user.id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            tx.find_identity_by_provider("google", &rolled_back_identity.provider_user_id)
                .await
                .unwrap()
                .is_none()
        );
        tx.commit().await.unwrap();
    }

    let user = sample_user(now, &format!("ok_{suffix}"));
    let identity = UserIdentity {
        id: IdentityId::new_at(now),
        user_id: user.id,
        provider: "google".into(),
        provider_user_id: format!("sub-ok-{suffix}"),
        metadata: json!({"verified": true}),
        linked_at: now,
    };
    let audit = AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(user.id),
        event_type: "user.created".into(),
        ip_address: Some("203.0.113.11".into()),
        user_agent: Some("idwick-contract-test".into()),
        metadata: json!({"provider": "google"}),
        created_at: now,
    };

    {
        let mut tx = storage.begin().await.unwrap();
        tx.create_user(&user).await.unwrap();
        tx.create_identity(&identity).await.unwrap();
        tx.insert_audit_log(&audit).await.unwrap();
        tx.commit().await.unwrap();
    }
    {
        let mut tx = storage.begin().await.unwrap();
        let fetched_user = tx.find_user_by_id(user.id).await.unwrap().unwrap();
        assert_eq!(fetched_user.username, user.username);
        assert_eq!(fetched_user.preferences, json!({"theme": "dark"}));

        let fetched_id = tx
            .find_identity_by_provider("google", &identity.provider_user_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fetched_id.user_id, user.id);

        let logs = tx.list_audit_logs_for_user(user.id, 10).await.unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].event_type, "user.created");
        tx.commit().await.unwrap();
    }

    // 3. Enforce users.preferences <= 4096 bytes CHECK constraint.
    let oversized_prefs = json!({"blob": "x".repeat(MAX_USER_PREFERENCES_BYTES + 64)});
    let mut bad_user = sample_user(now, &format!("bigprefs_{suffix}"));
    bad_user.preferences = oversized_prefs.clone();
    {
        let mut tx = storage.begin().await.unwrap();
        let err = tx.create_user(&bad_user).await.unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidInput(_)),
            "expected InvalidInput for oversized preferences, got {err:?}"
        );
        tx.rollback().await.unwrap();
    }
    {
        let mut tx = storage.begin().await.unwrap();
        let mut updated = user.clone();
        updated.preferences = oversized_prefs;
        let err = tx.update_user(&updated).await.unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidInput(_)),
            "expected InvalidInput on update_user with oversized preferences, got {err:?}"
        );
        tx.rollback().await.unwrap();
    }

    // 4. Enforce UNIQUE (provider, provider_user_id) — no silent account merging.
    let other_user = sample_user(now, &format!("other_{suffix}"));
    {
        let mut tx = storage.begin().await.unwrap();
        tx.create_user(&other_user).await.unwrap();
        let duplicate_identity = UserIdentity {
            id: IdentityId::new_at(now),
            user_id: other_user.id,
            provider: identity.provider.clone(),
            provider_user_id: identity.provider_user_id.clone(),
            metadata: json!({}),
            linked_at: now,
        };
        let err = tx.create_identity(&duplicate_identity).await.unwrap_err();
        assert!(
            matches!(err, CoreError::Conflict(_)),
            "expected Conflict on duplicate (provider, provider_user_id), got {err:?}"
        );
        tx.rollback().await.unwrap();
    }

    // 5. Credentials CRUD, WebAuthn metadata/lookup, partial uniqueness, and redacted Debug.
    let ext_id = format!("cred-ext-{suffix}");
    let credential = UserCredential {
        id: CredentialId::new_at(now),
        user_id: user.id,
        kind: "passkey".into(),
        external_id: Some(ext_id.clone()),
        label: Some("YubiKey 5".into()),
        transports: vec!["usb".into(), "nfc".into()],
        backup_eligible: Some(false),
        backup_state: Some(false),
        secret_data: SecretBox::new(b"opaque-passkey-material".to_vec().into_boxed_slice()),
        created_at: now,
        last_used_at: None,
    };
    assert!(!format!("{credential:?}").contains("opaque-passkey-material"));
    {
        let mut tx = storage.begin().await.unwrap();
        tx.create_credential(&credential).await.unwrap();
        assert!(
            tx.touch_credential_last_used(credential.id, now + Duration::seconds(10))
                .await
                .unwrap()
        );
        let found_ext = tx
            .find_credential_by_external_id("passkey", &ext_id)
            .await
            .unwrap()
            .expect("credential should be found by (kind, external_id)");
        assert_eq!(found_ext.id, credential.id);
        assert_eq!(found_ext.label.as_deref(), Some("YubiKey 5"));
        assert_eq!(found_ext.transports, vec!["usb", "nfc"]);
        assert_eq!(found_ext.backup_eligible, Some(false));
        assert_eq!(found_ext.backup_state, Some(false));

        let locked = tx
            .find_credential_by_id_for_update(credential.id)
            .await
            .unwrap()
            .expect("credential should be found for update");
        assert_eq!(locked.id, credential.id);

        let updated_time = now + Duration::seconds(25);
        assert!(
            tx.update_credential_secret_and_last_used(
                credential.id,
                b"updated-passkey-material",
                Some(true),
                Some(true),
                updated_time,
            )
            .await
            .unwrap()
        );

        let renamed = tx
            .update_credential_label(credential.id, Some("Work YubiKey"))
            .await
            .unwrap()
            .expect("credential should be returned after label update");
        assert_eq!(renamed.label.as_deref(), Some("Work YubiKey"));

        let creds = tx.list_credentials_for_user(user.id).await.unwrap();
        assert_eq!(creds.len(), 1);
        assert_eq!(
            creds[0].secret_data.expose_secret(),
            b"updated-passkey-material"
        );
        assert_eq!(creds[0].backup_eligible, Some(true));
        assert_eq!(creds[0].backup_state, Some(true));
        assert_eq!(creds[0].last_used_at, Some(updated_time));
        assert_eq!(creds[0].label.as_deref(), Some("Work YubiKey"));

        // Multiple NULL external_id credentials are allowed (partial unique index).
        let null_ext_1 = UserCredential {
            id: CredentialId::new_at(now + Duration::milliseconds(1)),
            user_id: user.id,
            kind: "totp".into(),
            external_id: None,
            label: None,
            transports: Vec::new(),
            backup_eligible: None,
            backup_state: None,
            secret_data: SecretBox::new(b"totp-1".to_vec().into_boxed_slice()),
            created_at: now + Duration::milliseconds(1),
            last_used_at: None,
        };
        let null_ext_2 = UserCredential {
            id: CredentialId::new_at(now + Duration::milliseconds(2)),
            user_id: user.id,
            kind: "totp".into(),
            external_id: None,
            label: None,
            transports: Vec::new(),
            backup_eligible: None,
            backup_state: None,
            secret_data: SecretBox::new(b"totp-2".to_vec().into_boxed_slice()),
            created_at: now + Duration::milliseconds(2),
            last_used_at: None,
        };
        tx.create_credential(&null_ext_1).await.unwrap();
        tx.create_credential(&null_ext_2).await.unwrap();
        tx.commit().await.unwrap();
    }
    // Duplicate (kind, external_id) must fail with Conflict.
    {
        let mut tx = storage.begin().await.unwrap();
        let dup_ext = UserCredential {
            id: CredentialId::new_at(now + Duration::milliseconds(3)),
            user_id: user.id,
            kind: "passkey".into(),
            external_id: Some(ext_id.clone()),
            label: Some("Dup".into()),
            transports: Vec::new(),
            backup_eligible: Some(false),
            backup_state: Some(false),
            secret_data: SecretBox::new(b"dup".to_vec().into_boxed_slice()),
            created_at: now + Duration::milliseconds(3),
            last_used_at: None,
        };
        let err = tx.create_credential(&dup_ext).await.unwrap_err();
        assert!(
            matches!(err, CoreError::Conflict(_)),
            "expected Conflict on duplicate (kind, external_id), got {err:?}"
        );
        tx.rollback().await.unwrap();
    }

    // 6. Idempotent declarative oauth_clients sync and CRUD with allowed_grants & signing_algorithm.
    let public_client_id = ClientId::new(format!("spa-{suffix}")).unwrap();
    let conf_client_id = ClientId::new(format!("srv-{suffix}")).unwrap();
    let default_grants: Vec<String> = DEFAULT_OAUTH_GRANTS.iter().map(|s| (*s).into()).collect();
    let initial_clients = vec![
        OAuthClient {
            client_id: public_client_id.clone(),
            name: "SPA v1".into(),
            client_secret_hash: None,
            redirect_uris: vec!["https://spa.example.com/cb".into()],
            post_logout_redirect_uris: vec!["https://spa.example.com/logout-done".into()],
            allowed_scopes: vec!["openid".into(), "profile".into()],
            allowed_grants: default_grants.clone(),
            signing_algorithm: SigningAlgorithm::EdDsa,
            is_public: true,
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            custom_claims_config: None,
            default_max_age_secs: Some(600),
            default_acr_values: vec![idwick_core::domain::ACR_AAL1.into()],
            require_pushed_authorization_requests: true,
            allow_pat_introspection: false,
            allowed_resources: Vec::new(),
            dynamically_registered: false,
            dcr_expires_at: None,
            created_at: now,
            updated_at: now,
        },
        OAuthClient {
            client_id: conf_client_id.clone(),
            name: "Backend v1".into(),
            client_secret_hash: Some(SecretString::from("hash-v1")),
            redirect_uris: vec!["https://api.example.com/cb".into()],
            post_logout_redirect_uris: vec![],
            allowed_scopes: vec!["openid".into(), "email".into()],
            allowed_grants: vec![
                GRANT_AUTHORIZATION_CODE.into(),
                GRANT_CLIENT_CREDENTIALS.into(),
            ],
            signing_algorithm: SigningAlgorithm::Rs256,
            is_public: false,
            backchannel_logout_uri: Some("https://api.example.com/logout".into()),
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
        },
    ];
    assert_eq!(
        storage.sync_oauth_clients(&initial_clients).await.unwrap(),
        2
    );

    let updated_clients = vec![OAuthClient {
        name: "SPA v2".into(),
        redirect_uris: vec![
            "https://spa.example.com/cb".into(),
            "https://spa.example.com/cb2".into(),
        ],
        allowed_grants: vec![GRANT_AUTHORIZATION_CODE.into(), GRANT_DEVICE_CODE.into()],
        signing_algorithm: SigningAlgorithm::Es256,
        updated_at: now + Duration::seconds(60),
        ..initial_clients[0].clone()
    }];
    assert_eq!(
        storage.sync_oauth_clients(&updated_clients).await.unwrap(),
        1
    );

    {
        let mut tx = storage.begin().await.unwrap();
        let fetched = tx
            .find_oauth_client(&public_client_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fetched.name, "SPA v2");
        assert_eq!(fetched.redirect_uris.len(), 2);
        assert_eq!(
            fetched.allowed_grants,
            vec![GRANT_AUTHORIZATION_CODE, GRANT_DEVICE_CODE]
        );
        assert_eq!(fetched.signing_algorithm, SigningAlgorithm::Es256);
        assert_eq!(fetched.default_max_age_secs, Some(600));
        assert_eq!(
            fetched.default_acr_values,
            vec![idwick_core::domain::ACR_AAL1]
        );
        assert!(fetched.require_pushed_authorization_requests);
        assert_eq!(fetched.created_at, now);

        let fetched_conf = tx
            .find_oauth_client(&conf_client_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            fetched_conf.allowed_grants,
            vec![GRANT_AUTHORIZATION_CODE, GRANT_CLIENT_CREDENTIALS]
        );
        assert_eq!(fetched_conf.signing_algorithm, SigningAlgorithm::Rs256);

        // Create, find, update, and upsert round-trip for allowed_grants and signing_algorithm.
        let crud_client_id = ClientId::new(format!("crud-{suffix}")).unwrap();
        let mut crud_client = OAuthClient {
            client_id: crud_client_id.clone(),
            name: "CRUD Client".into(),
            client_secret_hash: Some(SecretString::from("crud-secret")),
            redirect_uris: vec![],
            post_logout_redirect_uris: vec![],
            allowed_scopes: vec!["api:read".into()],
            allowed_grants: vec![GRANT_CLIENT_CREDENTIALS.into()],
            signing_algorithm: SigningAlgorithm::Rs256,
            is_public: false,
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            custom_claims_config: None,
            default_max_age_secs: Some(300),
            default_acr_values: vec![idwick_core::domain::ACR_AAL2.into()],
            require_pushed_authorization_requests: true,
            allow_pat_introspection: false,
            allowed_resources: Vec::new(),
            dynamically_registered: false,
            dcr_expires_at: None,
            created_at: now,
            updated_at: now,
        };
        let created = tx.create_oauth_client(&crud_client).await.unwrap();
        assert_eq!(created.allowed_grants, vec![GRANT_CLIENT_CREDENTIALS]);
        assert_eq!(created.signing_algorithm, SigningAlgorithm::Rs256);
        assert_eq!(created.default_max_age_secs, Some(300));
        assert_eq!(
            created.default_acr_values,
            vec![idwick_core::domain::ACR_AAL2]
        );
        assert!(created.require_pushed_authorization_requests);

        crud_client.allowed_grants =
            vec![GRANT_CLIENT_CREDENTIALS.into(), GRANT_DEVICE_CODE.into()];
        crud_client.signing_algorithm = SigningAlgorithm::Es256;
        crud_client.default_max_age_secs = None;
        crud_client.default_acr_values = Vec::new();
        crud_client.require_pushed_authorization_requests = false;
        crud_client.updated_at = now + Duration::seconds(120);
        let updated = tx.update_oauth_client(&crud_client).await.unwrap();
        assert_eq!(
            updated.allowed_grants,
            vec![GRANT_CLIENT_CREDENTIALS, GRANT_DEVICE_CODE]
        );
        assert_eq!(updated.signing_algorithm, SigningAlgorithm::Es256);
        assert_eq!(updated.default_max_age_secs, None);
        assert!(updated.default_acr_values.is_empty());
        assert!(!updated.require_pushed_authorization_requests);

        crud_client.allowed_grants = default_grants.clone();
        crud_client.signing_algorithm = SigningAlgorithm::EdDsa;
        crud_client.require_pushed_authorization_requests = true;
        crud_client.updated_at = now + Duration::seconds(180);
        let upserted = tx.upsert_oauth_client(&crud_client).await.unwrap();
        assert_eq!(upserted.allowed_grants, default_grants);
        assert!(upserted.require_pushed_authorization_requests);
        assert_eq!(upserted.signing_algorithm, SigningAlgorithm::EdDsa);

        let refetched = tx
            .find_oauth_client(&crud_client_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(refetched.allowed_grants, default_grants);
        assert_eq!(refetched.signing_algorithm, SigningAlgorithm::EdDsa);
        tx.commit().await.unwrap();
    }

    // 7. Sessions lifecycle.
    let session = Session {
        id: SessionId::new_at(now),
        user_id: user.id,
        session_hash: SecretString::from(format!("sess-hash-{suffix}")),
        user_agent: Some("Firefox".into()),
        ip_address: Some("198.51.100.42".into()),
        amr: vec!["pwd".into(), "otp".into(), "mfa".into()],
        auth_time: now,
        acr: idwick_core::domain::ACR_AAL2.into(),
        step_up_at: None,
        impersonated_by: None,
        impersonation_reason: None,
        last_seen_at: now,
        expires_at: now + Duration::hours(24),
        revoked_at: None,
        created_at: now,
    };
    {
        let mut tx = storage.begin().await.unwrap();
        tx.create_session(&session).await.unwrap();
        let found = tx
            .find_session_by_hash(session.session_hash.expose_secret())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.id, session.id);
        assert_eq!(found.last_seen_at, now);
        let touched_at = now + Duration::minutes(6);
        assert!(
            tx.touch_session_last_seen(session.id, touched_at)
                .await
                .unwrap()
        );
        let found_by_id = tx.find_session_by_id(session.id).await.unwrap().unwrap();
        assert_eq!(found_by_id.id, session.id);
        assert_eq!(found_by_id.last_seen_at, touched_at);

        let keep_session = Session {
            id: SessionId::new_at(now + Duration::seconds(1)),
            user_id: user.id,
            session_hash: SecretString::from(format!("sess-keep-{suffix}")),
            user_agent: Some("Chrome".into()),
            ip_address: Some("198.51.100.43".into()),
            amr: Vec::new(),
            auth_time: now + Duration::seconds(1),
            acr: idwick_core::domain::ACR_AAL1.into(),
            step_up_at: None,
            impersonated_by: None,
            impersonation_reason: None,
            last_seen_at: now + Duration::seconds(1),
            expires_at: now + Duration::hours(24),
            revoked_at: None,
            created_at: now + Duration::seconds(1),
        };
        let other_session = Session {
            id: SessionId::new_at(now + Duration::seconds(2)),
            user_id: user.id,
            session_hash: SecretString::from(format!("sess-other-{suffix}")),
            user_agent: Some("Safari".into()),
            ip_address: Some("198.51.100.44".into()),
            amr: Vec::new(),
            auth_time: now + Duration::seconds(2),
            acr: idwick_core::domain::ACR_AAL1.into(),
            step_up_at: None,
            impersonated_by: None,
            impersonation_reason: None,
            last_seen_at: now + Duration::seconds(2),
            expires_at: now + Duration::hours(24),
            revoked_at: None,
            created_at: now + Duration::seconds(2),
        };
        tx.create_session(&keep_session).await.unwrap();
        tx.create_session(&other_session).await.unwrap();

        let revoked_others = tx
            .revoke_other_user_sessions(user.id, keep_session.id, now + Duration::seconds(4))
            .await
            .unwrap();
        assert_eq!(revoked_others, 2);
        assert!(
            tx.find_session_by_id(keep_session.id)
                .await
                .unwrap()
                .unwrap()
                .revoked_at
                .is_none()
        );
        assert!(
            tx.find_session_by_id(other_session.id)
                .await
                .unwrap()
                .unwrap()
                .revoked_at
                .is_some()
        );
        assert!(
            tx.revoke_session(keep_session.id, now + Duration::seconds(5))
                .await
                .unwrap()
        );
        assert!(
            !tx.revoke_session(keep_session.id, now + Duration::seconds(6))
                .await
                .unwrap()
        );
        tx.commit().await.unwrap();

        // Pool-level single-JOIN active session lookup: revoked session must not be returned.
        assert!(
            storage
                .find_active_session_with_user(keep_session.session_hash.expose_secret(), now)
                .await
                .unwrap()
                .is_none()
        );
    }

    // 7b. Pool-level single-JOIN active session lookup: active vs expired vs unknown.
    {
        let active_session = Session {
            id: SessionId::new_at(now + Duration::seconds(10)),
            user_id: user.id,
            session_hash: SecretString::from(format!("sess-join-active-{suffix}")),
            user_agent: Some("Firefox".into()),
            ip_address: Some("198.51.100.45".into()),
            amr: vec!["pwd".into()],
            auth_time: now + Duration::seconds(10),
            acr: idwick_core::domain::ACR_AAL1.into(),
            step_up_at: None,
            impersonated_by: None,
            impersonation_reason: None,
            last_seen_at: now + Duration::seconds(10),
            expires_at: now + Duration::hours(1),
            revoked_at: None,
            created_at: now + Duration::seconds(10),
        };
        let mut tx = storage.begin().await.unwrap();
        tx.create_session(&active_session).await.unwrap();
        tx.commit().await.unwrap();

        let (found_session, found_user) = storage
            .find_active_session_with_user(
                active_session.session_hash.expose_secret(),
                now + Duration::minutes(30),
            )
            .await
            .unwrap()
            .expect("active session + user must be returned");
        assert_eq!(found_session.id, active_session.id);
        assert_eq!(found_user.id, user.id);

        // Expired at boundary (`now == expires_at`) must fail closed.
        assert!(
            storage
                .find_active_session_with_user(
                    active_session.session_hash.expose_secret(),
                    active_session.expires_at,
                )
                .await
                .unwrap()
                .is_none()
        );

        // Unknown hash must return None.
        assert!(
            storage
                .find_active_session_with_user("nonexistent-session-hash", now)
                .await
                .unwrap()
                .is_none()
        );
    }

    // 8. Refresh token atomic consumption under concurrency + family revocation.
    let family_id = TokenFamilyId::new_at(now);
    let rt1 = RefreshToken {
        id: RefreshTokenId::new_at(now),
        family_id,
        user_id: user.id,
        client_id: conf_client_id.clone(),
        token_hash: SecretString::from(format!("rt1-hash-{suffix}")),
        scopes: vec!["openid".into(), "email".into()],
        resource: None,
        expires_at: now + Duration::days(30),
        used_at: None,
        revoked_at: None,
        created_at: now,
    };
    let rt2 = RefreshToken {
        id: RefreshTokenId::new_at(now + Duration::seconds(1)),
        family_id,
        user_id: user.id,
        client_id: conf_client_id.clone(),
        token_hash: SecretString::from(format!("rt2-hash-{suffix}")),
        scopes: vec!["openid".into(), "email".into()],
        resource: None,
        expires_at: now + Duration::days(30),
        used_at: None,
        revoked_at: None,
        created_at: now + Duration::seconds(1),
    };
    {
        let mut tx = storage.begin().await.unwrap();
        tx.create_refresh_token(&rt1).await.unwrap();
        tx.create_refresh_token(&rt2).await.unwrap();
        tx.commit().await.unwrap();
    }

    let mut set = JoinSet::new();
    for _ in 0..8 {
        let st = Arc::clone(&storage);
        let token_id = rt1.id;
        let used_at = now + Duration::seconds(2);
        set.spawn(async move {
            let mut tx = st.begin().await.unwrap();
            let consumed = tx.consume_refresh_token(token_id, used_at).await.unwrap();
            tx.commit().await.unwrap();
            consumed.is_some()
        });
    }
    let mut consume_winners = 0usize;
    while let Some(res) = set.join_next().await {
        if res.unwrap() {
            consume_winners += 1;
        }
    }
    assert_eq!(
        consume_winners, 1,
        "strictly one concurrent consume_refresh_token call must succeed"
    );

    {
        let mut tx = storage.begin().await.unwrap();
        let revoked_count = tx
            .revoke_refresh_token_family(family_id, now + Duration::seconds(3))
            .await
            .unwrap();
        assert_eq!(revoked_count, 2);
        let found_rt2 = tx
            .find_refresh_token_by_hash(rt2.token_hash.expose_secret())
            .await
            .unwrap()
            .unwrap();
        assert!(found_rt2.revoked_at.is_some());
        // Consuming an already-revoked token must return None.
        assert!(
            tx.consume_refresh_token(rt2.id, now + Duration::seconds(4))
                .await
                .unwrap()
                .is_none()
        );
        tx.commit().await.unwrap();
    }

    // Revoking all user refresh tokens must revoke tokens across multiple families for that user.
    let fam_a = TokenFamilyId::new_at(now);
    let fam_b = TokenFamilyId::new_at(now);
    let rt_a = RefreshToken {
        id: RefreshTokenId::new_at(now),
        family_id: fam_a,
        user_id: user.id,
        client_id: conf_client_id.clone(),
        token_hash: SecretString::from(format!("rt-user-all-a-{suffix}")),
        scopes: vec!["openid".into()],
        resource: None,
        expires_at: now + Duration::hours(1),
        used_at: None,
        revoked_at: None,
        created_at: now,
    };
    let rt_b = RefreshToken {
        id: RefreshTokenId::new_at(now + Duration::milliseconds(2)),
        family_id: fam_b,
        user_id: user.id,
        client_id: conf_client_id.clone(),
        token_hash: SecretString::from(format!("rt-user-all-b-{suffix}")),
        scopes: vec!["openid".into()],
        resource: None,
        expires_at: now + Duration::hours(1),
        used_at: None,
        revoked_at: None,
        created_at: now,
    };
    {
        let mut tx = storage.begin().await.unwrap();
        tx.create_refresh_token(&rt_a).await.unwrap();
        tx.create_refresh_token(&rt_b).await.unwrap();
        let revoked_all = tx
            .revoke_all_user_refresh_tokens(user.id, now + Duration::seconds(5))
            .await
            .unwrap();
        assert_eq!(revoked_all, 2);
        assert!(
            tx.consume_refresh_token(rt_a.id, now + Duration::seconds(6))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            tx.consume_refresh_token(rt_b.id, now + Duration::seconds(6))
                .await
                .unwrap()
                .is_none()
        );
        tx.commit().await.unwrap();
    }

    // Consuming an expired refresh token must also return None.
    let expired_for_consume = RefreshToken {
        id: RefreshTokenId::new_at(now - Duration::hours(2)),
        family_id,
        user_id: user.id,
        client_id: conf_client_id.clone(),
        token_hash: SecretString::from(format!("rt-exp-consume-{suffix}")),
        scopes: vec!["openid".into()],
        resource: None,
        expires_at: now - Duration::seconds(1),
        used_at: None,
        revoked_at: None,
        created_at: now - Duration::hours(2),
    };
    {
        let mut tx = storage.begin().await.unwrap();
        tx.create_refresh_token(&expired_for_consume).await.unwrap();
        assert!(
            tx.consume_refresh_token(expired_for_consume.id, now)
                .await
                .unwrap()
                .is_none()
        );
        tx.rollback().await.unwrap();
    }

    // 9. Signing keys partial unique index: UNIQUE (algorithm) WHERE status = 'active'.
    let alg = format!("EdDSA-{suffix}");
    let key1 = SigningKey {
        kid: KeyId::new(format!("kid-1-{suffix}")).unwrap(),
        algorithm: alg.clone(),
        kek_version: 1,
        public_jwk: json!({"kty": "OKP", "crv": "Ed25519", "kid": "1"}),
        private_key_encrypted: vec![1, 2, 3, 4],
        status: SigningKeyStatus::Active,
        created_at: now,
        rotated_at: None,
    };
    let key2_active = SigningKey {
        kid: KeyId::new(format!("kid-2-{suffix}")).unwrap(),
        algorithm: alg.clone(),
        kek_version: 1,
        public_jwk: json!({"kty": "OKP", "crv": "Ed25519", "kid": "2"}),
        private_key_encrypted: vec![5, 6, 7, 8],
        status: SigningKeyStatus::Active,
        created_at: now + Duration::seconds(1),
        rotated_at: None,
    };
    let key3_verify = SigningKey {
        kid: KeyId::new(format!("kid-3-{suffix}")).unwrap(),
        algorithm: alg.clone(),
        kek_version: 1,
        public_jwk: json!({"kty": "OKP", "crv": "Ed25519", "kid": "3"}),
        private_key_encrypted: vec![9, 10, 11, 12],
        status: SigningKeyStatus::VerifyOnly,
        created_at: now + Duration::seconds(2),
        rotated_at: Some(now + Duration::seconds(2)),
    };
    {
        let mut tx = storage.begin().await.unwrap();
        tx.create_signing_key(&key1).await.unwrap();
        tx.create_signing_key(&key3_verify).await.unwrap();
        tx.commit().await.unwrap();
    }
    {
        let mut tx = storage.begin().await.unwrap();
        let err = tx.create_signing_key(&key2_active).await.unwrap_err();
        assert!(
            matches!(err, CoreError::Conflict(_)),
            "expected Conflict for second active signing key on same algorithm, got {err:?}"
        );
        tx.rollback().await.unwrap();
    }
    // Rotating key1 to verify_only allows key2 to become active.
    {
        let mut tx = storage.begin().await.unwrap();
        tx.update_signing_key_status(
            &key1.kid,
            SigningKeyStatus::VerifyOnly,
            Some(now + Duration::seconds(10)),
        )
        .await
        .unwrap();
        tx.create_signing_key(&key2_active).await.unwrap();
        let active = tx.find_active_signing_key(&alg).await.unwrap().unwrap();
        assert_eq!(active.kid, key2_active.kid);
        // Transitioning VerifyOnly -> Retired with rotated_at=None must preserve rotated_at.
        let retired = tx
            .update_signing_key_status(&key1.kid, SigningKeyStatus::Retired, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(retired.status, SigningKeyStatus::Retired);
        assert_eq!(retired.rotated_at, Some(now + Duration::seconds(10)));
        tx.commit().await.unwrap();
    }

    // Zero or negative audit_retention must be rejected to prevent accidental full-table wipes.
    assert!(matches!(
        storage.cleanup_expired(now, Duration::ZERO).await,
        Err(CoreError::InvalidInput(_))
    ));

    // 10. Retention cleanup prunes expired sessions, refresh tokens, and aged audit logs only.
    let expired_session = Session {
        id: SessionId::new_at(now - Duration::days(2)),
        user_id: user.id,
        session_hash: SecretString::from(format!("expired-sess-{suffix}")),
        user_agent: None,
        ip_address: None,
        amr: Vec::new(),
        auth_time: now - Duration::days(2),
        acr: idwick_core::domain::ACR_AAL1.into(),
        step_up_at: None,
        impersonated_by: None,
        impersonation_reason: None,
        last_seen_at: now - Duration::days(2),
        expires_at: now - Duration::seconds(1),
        revoked_at: None,
        created_at: now - Duration::days(2),
    };
    let expired_rt = RefreshToken {
        id: RefreshTokenId::new_at(now - Duration::days(40)),
        family_id,
        user_id: user.id,
        client_id: conf_client_id.clone(),
        token_hash: SecretString::from(format!("expired-rt-{suffix}")),
        scopes: vec!["openid".into()],
        resource: None,
        expires_at: now - Duration::seconds(1),
        used_at: None,
        revoked_at: None,
        created_at: now - Duration::days(40),
    };
    let old_audit = AuditLogEntry {
        id: AuditLogId::new_at(now - Duration::days(100)),
        user_id: Some(user.id),
        event_type: "legacy.event".into(),
        ip_address: None,
        user_agent: None,
        metadata: json!({}),
        created_at: now - Duration::days(100),
    };
    {
        let mut tx = storage.begin().await.unwrap();
        tx.create_session(&expired_session).await.unwrap();
        tx.create_refresh_token(&expired_rt).await.unwrap();
        tx.insert_audit_log(&old_audit).await.unwrap();
        tx.commit().await.unwrap();
    }

    let report = storage
        .cleanup_expired(now, Duration::days(90))
        .await
        .unwrap();
    assert!(report.expired_sessions >= 1);
    assert!(report.expired_refresh_tokens >= 1);
    assert!(report.expired_audit_logs >= 1);

    {
        let mut tx = storage.begin().await.unwrap();
        assert!(
            tx.find_session_by_hash(expired_session.session_hash.expose_secret())
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            tx.find_session_by_hash(session.session_hash.expose_secret())
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            tx.find_refresh_token_by_hash(expired_rt.token_hash.expose_secret())
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            tx.find_refresh_token_by_hash(rt1.token_hash.expose_secret())
                .await
                .unwrap()
                .is_some()
        );
        let remaining_logs = tx.list_audit_logs_for_user(user.id, 10).await.unwrap();
        assert_eq!(remaining_logs.len(), 1);
        assert_eq!(remaining_logs[0].id, audit.id);

        // 7. Admin listing, email lookup, batch lookup, admin counting & audit log pagination.
        tx.lock_admin_role_changes().await.unwrap();
        let batch = tx.find_users_by_ids(&[user.id, user.id]).await.unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].id, user.id);

        let by_email = tx
            .find_users_by_email(&user.email.as_deref().unwrap().to_uppercase())
            .await
            .unwrap();
        assert!(by_email.iter().any(|u| u.id == user.id));

        let listed = tx
            .list_users(&idwick_core::ports::UserListFilter {
                query: user.username.clone(),
                role: Some(UserRole::User),
                status: None,
                now: None,
                limit: 10,
                offset: 0,
            })
            .await
            .unwrap();
        assert!(listed.total >= 1);
        assert!(listed.items.iter().any(|u| u.id == user.id));

        let admin_count_before = tx.count_admins().await.unwrap();
        let mut promoted = user.clone();
        promoted.role = UserRole::Admin;
        tx.update_user(&promoted).await.unwrap();
        assert_eq!(tx.count_admins().await.unwrap(), admin_count_before + 1);

        let audit_page = tx
            .list_audit_logs(&idwick_core::ports::AuditLogFilter {
                user_id: Some(user.id),
                event_type: Some(audit.event_type.clone()),
                from: Some(now - Duration::minutes(1)),
                to: Some(now + Duration::minutes(1)),
                limit: 10,
                offset: 0,
            })
            .await
            .unwrap();
        assert_eq!(audit_page.total, 1);
        assert_eq!(audit_page.items[0].id, audit.id);

        tx.commit().await.unwrap();
    }

    // 8. Multi-bot encrypted Telegram registry CRUD, idempotent sync & rollback contract.
    let bot_id = idwick_core::TelegramBotId::new(format!("bot-{suffix}")).unwrap();
    let initial_ciphertext = vec![0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4];
    let bot = idwick_core::domain::TelegramBot {
        bot_id: bot_id.clone(),
        bot_username: "contract_test_bot".into(),
        kek_version: 1,
        bot_token_encrypted: initial_ciphertext.clone(),
        enabled: true,
        created_at: now,
        updated_at: now,
    };
    {
        let mut tx = storage.begin().await.unwrap();
        let created = tx.create_telegram_bot(&bot).await.unwrap();
        assert_eq!(created.bot_id, bot_id);
        assert_eq!(created.bot_token_encrypted, initial_ciphertext);
        assert_eq!(created.kek_version, 1);
        tx.commit().await.unwrap();
    }
    // Duplicate bot_id must fail with Conflict.
    {
        let mut tx = storage.begin().await.unwrap();
        let err = tx.create_telegram_bot(&bot).await.unwrap_err();
        assert!(matches!(err, CoreError::Conflict(_)));
        tx.rollback().await.unwrap();
    }
    // Idempotent sync_telegram_bots updates ciphertext & kek_version while preserving created_at.
    let rotated_ciphertext = vec![0xCA, 0xFE, 0xBA, 0xBE, 9, 8, 7, 6];
    let synced_bot = idwick_core::domain::TelegramBot {
        bot_id: bot_id.clone(),
        bot_username: "contract_test_bot_v2".into(),
        kek_version: 2,
        bot_token_encrypted: rotated_ciphertext.clone(),
        enabled: false,
        created_at: now + Duration::seconds(30),
        updated_at: now + Duration::seconds(30),
    };
    assert_eq!(storage.sync_telegram_bots(&[synced_bot]).await.unwrap(), 1);
    {
        let mut tx = storage.begin().await.unwrap();
        let fetched = tx
            .find_telegram_bot_for_update(&bot_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fetched.bot_username, "contract_test_bot_v2");
        assert_eq!(fetched.kek_version, 2);
        assert_eq!(fetched.bot_token_encrypted, rotated_ciphertext);
        assert!(!fetched.enabled);
        assert_eq!(fetched.created_at, now);
        assert!(
            tx.list_telegram_bots()
                .await
                .unwrap()
                .iter()
                .any(|b| b.bot_id == bot_id)
        );
        assert!(tx.delete_telegram_bot(&bot_id).await.unwrap());
        assert!(!tx.delete_telegram_bot(&bot_id).await.unwrap());
        tx.commit().await.unwrap();
    }

    // 9. MFA settings & atomic single-use backup codes contract.
    {
        let mut tx = storage.begin().await.unwrap();
        assert!(tx.get_mfa_settings(user.id).await.unwrap().is_none());
        let settings = idwick_core::domain::UserMfaSettings {
            user_id: user.id,
            totp_enabled: true,
            email_otp_enabled: true,
            webauthn_enabled: false,
            require_mfa_on_magic_link: true,
            require_mfa_after_passkey: false,
            totp_last_step: Some(56_666_666),
            updated_at: now,
        };
        let saved = tx.upsert_mfa_settings(&settings).await.unwrap();
        assert_eq!(saved, settings);

        let code1 = idwick_core::domain::UserMfaBackupCode {
            id: idwick_core::ids::MfaBackupCodeId::new_at(now),
            user_id: user.id,
            code_hash: SecretString::from(format!("backup-hash-1-{suffix}")),
            used_at: None,
            created_at: now,
        };
        let code2 = idwick_core::domain::UserMfaBackupCode {
            id: idwick_core::ids::MfaBackupCodeId::new_at(now + Duration::seconds(1)),
            user_id: user.id,
            code_hash: SecretString::from(format!("backup-hash-2-{suffix}")),
            used_at: None,
            created_at: now,
        };
        tx.replace_backup_codes(user.id, &[code1.clone(), code2])
            .await
            .unwrap();
        assert_eq!(tx.count_unused_backup_codes(user.id).await.unwrap(), 2);

        // First consumption succeeds; immediate replay returns false.
        assert!(
            tx.consume_backup_code(user.id, code1.code_hash.expose_secret(), now)
                .await
                .unwrap()
        );
        assert!(
            !tx.consume_backup_code(user.id, code1.code_hash.expose_secret(), now)
                .await
                .unwrap()
        );
        assert_eq!(tx.count_unused_backup_codes(user.id).await.unwrap(), 1);
        assert_eq!(tx.delete_all_backup_codes(user.id).await.unwrap(), 2);
        assert_eq!(tx.count_unused_backup_codes(user.id).await.unwrap(), 0);
        tx.commit().await.unwrap();
    }

    // 10. Per-client RBAC roles, custom_claims_config, and impersonated sessions contract.
    {
        let admin_actor = sample_user(now + Duration::seconds(50), &format!("actor_{suffix}"));
        let mut admin_actor = admin_actor;
        admin_actor.role = UserRole::Admin;
        let rbac_client_id = ClientId::new(format!("rbac-{suffix}")).unwrap();
        let claims_cfg = idwick_core::domain::CustomClaimsConfig {
            include_roles_without_scope: true,
            include_global_role: true,
            mappings: vec![idwick_core::domain::CustomClaimMapping {
                claim: "department".into(),
                source: idwick_core::domain::CustomClaimSource::Preference {
                    key: "department".into(),
                },
                targets: vec![
                    idwick_core::domain::ClaimTarget::IdToken,
                    idwick_core::domain::ClaimTarget::Userinfo,
                ],
                required_scope: None,
            }],
        };

        let mut tx = storage.begin().await.unwrap();
        tx.create_user(&admin_actor).await.unwrap();
        let rbac_client = OAuthClient {
            client_id: rbac_client_id.clone(),
            name: "RBAC App".into(),
            client_secret_hash: None,
            redirect_uris: vec!["https://rbac.example.com/cb".into()],
            post_logout_redirect_uris: vec![],
            allowed_scopes: vec!["openid".into(), "roles".into()],
            allowed_grants: default_grants.clone(),
            signing_algorithm: SigningAlgorithm::EdDsa,
            is_public: true,
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            custom_claims_config: Some(claims_cfg.clone()),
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
        let saved_client = tx.create_oauth_client(&rbac_client).await.unwrap();
        assert_eq!(saved_client.custom_claims_config, Some(claims_cfg));

        let assignment = idwick_core::domain::ClientRoleAssignment {
            user_id: user.id,
            client_id: rbac_client_id.clone(),
            role: "billing_admin".into(),
            granted_by: Some(admin_actor.id),
            created_at: now,
        };
        let granted = tx.grant_user_client_role(&assignment).await.unwrap();
        assert_eq!(granted.role, "billing_admin");
        tx.commit().await.unwrap();

        // Duplicate grant returns Conflict (isolated tx so PostgreSQL doesn't abort subsequent queries).
        {
            let mut tx_dup = storage.begin().await.unwrap();
            assert!(matches!(
                tx_dup.grant_user_client_role(&assignment).await,
                Err(CoreError::Conflict(_))
            ));
            tx_dup.rollback().await.unwrap();
        }

        // Invalid role syntax returns InvalidInput.
        {
            let mut tx_bad = storage.begin().await.unwrap();
            let bad_role = idwick_core::domain::ClientRoleAssignment {
                role: "INVALID ROLE!".into(),
                ..assignment.clone()
            };
            assert!(matches!(
                tx_bad.grant_user_client_role(&bad_role).await,
                Err(CoreError::InvalidInput(_))
            ));
            tx_bad.rollback().await.unwrap();
        }

        // Self-impersonation is rejected by constraint.
        {
            let mut tx_self = storage.begin().await.unwrap();
            let self_imp = Session {
                id: SessionId::new_at(now + Duration::seconds(55)),
                user_id: admin_actor.id,
                session_hash: SecretString::from(format!("self-imp-{suffix}")),
                user_agent: None,
                ip_address: None,
                amr: vec!["impersonation".into()],
                auth_time: now,
                acr: idwick_core::domain::ACR_AAL1.into(),
                step_up_at: None,
                impersonated_by: Some(admin_actor.id),
                impersonation_reason: Some("self".into()),
                last_seen_at: now,
                expires_at: now + Duration::minutes(15),
                revoked_at: None,
                created_at: now,
            };
            assert!(matches!(
                tx_self.create_session(&self_imp).await,
                Err(CoreError::InvalidInput(_))
            ));
            tx_self.rollback().await.unwrap();
        }

        let mut tx = storage.begin().await.unwrap();
        let user_roles = tx
            .list_user_client_roles(user.id, Some(&rbac_client_id))
            .await
            .unwrap();
        assert_eq!(user_roles.len(), 1);
        assert_eq!(user_roles[0].role, "billing_admin");

        let client_roles = tx
            .list_client_role_assignments(&rbac_client_id)
            .await
            .unwrap();
        assert_eq!(client_roles.len(), 1);

        // Valid impersonation session is listed as active.
        let imp_session = Session {
            id: SessionId::new_at(now + Duration::seconds(56)),
            user_id: user.id,
            session_hash: SecretString::from(format!("imp-sess-{suffix}")),
            user_agent: Some("SupportBrowser".into()),
            ip_address: Some("198.51.100.99".into()),
            amr: vec!["impersonation".into()],
            auth_time: now,
            acr: idwick_core::domain::ACR_AAL1.into(),
            step_up_at: None,
            impersonated_by: Some(admin_actor.id),
            impersonation_reason: Some("Ticket #123".into()),
            last_seen_at: now,
            expires_at: now + Duration::minutes(15),
            revoked_at: None,
            created_at: now,
        };
        tx.create_session(&imp_session).await.unwrap();
        let active_imp = tx
            .list_active_impersonation_sessions_for_user(user.id, now)
            .await
            .unwrap();
        assert_eq!(active_imp.len(), 1);
        assert_eq!(active_imp[0].impersonated_by, Some(admin_actor.id));
        assert_eq!(
            active_imp[0].impersonation_reason.as_deref(),
            Some("Ticket #123")
        );

        // Deleting client cascades user_client_roles.
        assert!(tx.delete_oauth_client(&rbac_client_id).await.unwrap());
        assert!(
            tx.list_user_client_roles(user.id, Some(&rbac_client_id))
                .await
                .unwrap()
                .is_empty()
        );
        tx.commit().await.unwrap();
    }

    // 10. Outbox lease recovery contract: claiming moves to Processing with a 120s lease;
    //     expired Processing leases are automatically reclaimed.
    {
        let outbox_id = idwick_core::ids::OutboxEventId::new_at(now + Duration::seconds(70));
        let event = idwick_core::domain::OutboxEvent {
            id: outbox_id,
            topic: idwick_core::domain::OUTBOX_TOPIC_WEBHOOK.to_owned(),
            payload: json!({"event": "lease.test"}),
            status: idwick_core::domain::OutboxStatus::Pending,
            attempts: 0,
            max_attempts: 5,
            next_attempt_at: now,
            last_error: None,
            created_at: now,
            delivered_at: None,
        };

        let mut tx = storage.begin().await.unwrap();
        tx.enqueue_outbox_event(&event).await.unwrap();
        tx.commit().await.unwrap();

        // First claim acquires lease until now + 120s.
        let mut tx = storage.begin().await.unwrap();
        let claimed = tx.claim_due_outbox_events(now, 10).await.unwrap();
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].id, outbox_id);
        assert_eq!(
            claimed[0].status,
            idwick_core::domain::OutboxStatus::Processing
        );
        assert_eq!(claimed[0].next_attempt_at, now + Duration::seconds(120));
        tx.commit().await.unwrap();

        // While lease is active (now + 60s), another worker cannot reclaim it.
        let mut tx = storage.begin().await.unwrap();
        let premature = tx
            .claim_due_outbox_events(now + Duration::seconds(60), 10)
            .await
            .unwrap();
        assert!(
            premature.iter().all(|e| e.id != outbox_id),
            "active processing lease must not be reclaimed prematurely"
        );
        tx.commit().await.unwrap();

        // Once lease expires (now + 121s), a surviving worker reclaims the abandoned row.
        let mut tx = storage.begin().await.unwrap();
        let reclaimed = tx
            .claim_due_outbox_events(now + Duration::seconds(121), 10)
            .await
            .unwrap();
        let reclaimed_event = reclaimed
            .iter()
            .find(|e| e.id == outbox_id)
            .expect("expired processing lease must be reclaimed");
        assert_eq!(
            reclaimed_event.status,
            idwick_core::domain::OutboxStatus::Processing
        );
        assert_eq!(
            reclaimed_event.next_attempt_at,
            now + Duration::seconds(241)
        );
        tx.mark_outbox_delivered(outbox_id, now + Duration::seconds(122))
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    // 11. User account moderation contract: suspend, ban, unsuspend, effective status filter,
    //     active admin count, automatic expiry reset, and ON DELETE SET NULL on suspended_by.
    {
        let mod_now = now + Duration::hours(1);
        let actor_admin = {
            let mut u = sample_user(mod_now, &format!("mod-admin-{suffix}"));
            u.role = UserRole::Admin;
            u
        };
        let target_user = sample_user(
            mod_now + Duration::seconds(1),
            &format!("mod-user-{suffix}"),
        );
        let second_admin = {
            let mut u = sample_user(
                mod_now + Duration::seconds(2),
                &format!("mod-admin2-{suffix}"),
            );
            u.role = UserRole::Admin;
            u
        };

        let mut tx = storage.begin().await.unwrap();
        let actor_admin = tx.create_user(&actor_admin).await.unwrap();
        let target_user = tx.create_user(&target_user).await.unwrap();
        let second_admin = tx.create_user(&second_admin).await.unwrap();
        let active_admins_baseline = tx.count_active_admins(mod_now).await.unwrap();
        assert!(active_admins_baseline >= 2);

        // Temporary suspension with TTL + private reason.
        let until = mod_now + Duration::hours(2);
        let suspended = tx
            .suspend_user(
                target_user.id,
                Some(until),
                Some("suspicious activity"),
                false,
                Some(actor_admin.id),
                mod_now,
            )
            .await
            .unwrap();
        assert_eq!(
            suspended.status,
            idwick_core::domain::UserAccountStatus::Suspended
        );
        assert_eq!(suspended.suspended_until, Some(until));
        assert_eq!(
            suspended.suspended_reason.as_deref(),
            Some("suspicious activity")
        );
        assert!(!suspended.suspended_reason_public);
        assert_eq!(suspended.suspended_by, Some(actor_admin.id));
        assert_eq!(suspended.suspended_at, Some(mod_now));
        assert!(!suspended.is_active(mod_now));
        assert!(suspended.is_active(until));

        // Status filtering respects `now` for expired temporary suspensions.
        let listed_suspended = tx
            .list_users(&idwick_core::ports::UserListFilter {
                query: target_user.username.clone(),
                role: None,
                status: Some(idwick_core::domain::UserAccountStatus::Suspended),
                now: Some(mod_now + Duration::hours(1)),
                limit: 10,
                offset: 0,
            })
            .await
            .unwrap();
        assert_eq!(listed_suspended.items.len(), 1);
        assert_eq!(listed_suspended.items[0].id, target_user.id);

        let listed_after_expiry = tx
            .list_users(&idwick_core::ports::UserListFilter {
                query: target_user.username.clone(),
                role: None,
                status: Some(idwick_core::domain::UserAccountStatus::Active),
                now: Some(until + Duration::seconds(1)),
                limit: 10,
                offset: 0,
            })
            .await
            .unwrap();
        assert_eq!(listed_after_expiry.items.len(), 1);
        assert_eq!(listed_after_expiry.items[0].id, target_user.id);

        // Suspending second_admin drops active admin count until its suspension expires.
        let admin_until = mod_now + Duration::minutes(30);
        tx.suspend_user(
            second_admin.id,
            Some(admin_until),
            Some("temporary lock"),
            true,
            Some(actor_admin.id),
            mod_now,
        )
        .await
        .unwrap();
        assert_eq!(
            tx.count_active_admins(mod_now).await.unwrap(),
            active_admins_baseline - 1
        );
        assert_eq!(
            tx.count_active_admins(admin_until).await.unwrap(),
            active_admins_baseline
        );

        // Banning clears suspended_until and persists public reason flag.
        let banned = tx
            .ban_user(
                target_user.id,
                Some("permanent policy breach"),
                true,
                Some(actor_admin.id),
                mod_now + Duration::minutes(5),
            )
            .await
            .unwrap();
        assert_eq!(
            banned.status,
            idwick_core::domain::UserAccountStatus::Banned
        );
        assert_eq!(banned.suspended_until, None);
        assert!(banned.suspended_reason_public);
        assert!(!banned.is_active(mod_now + Duration::days(365)));

        // Resetting expired suspensions restores second_admin while leaving banned target_user banned.
        let reset_count = tx
            .reset_expired_suspensions(admin_until + Duration::seconds(1))
            .await
            .unwrap();
        assert!(reset_count >= 1);
        let reloaded_admin2 = tx.find_user_by_id(second_admin.id).await.unwrap().unwrap();
        assert_eq!(
            reloaded_admin2.status,
            idwick_core::domain::UserAccountStatus::Active
        );
        assert!(reloaded_admin2.suspended_reason.is_none());

        // Deleting actor_admin sets suspended_by = NULL on target_user (ON DELETE SET NULL).
        assert!(tx.delete_user(actor_admin.id).await.unwrap());
        let reloaded_target = tx.find_user_by_id(target_user.id).await.unwrap().unwrap();
        assert_eq!(reloaded_target.suspended_by, None);
        assert_eq!(
            reloaded_target.status,
            idwick_core::domain::UserAccountStatus::Banned
        );

        // Unsuspend restores banned target_user cleanly.
        let restored = tx
            .unsuspend_user(target_user.id, mod_now + Duration::hours(1))
            .await
            .unwrap();
        assert_eq!(
            restored.status,
            idwick_core::domain::UserAccountStatus::Active
        );
        assert!(restored.suspended_until.is_none());
        assert!(restored.suspended_reason.is_none());
        assert!(!restored.suspended_reason_public);
        assert!(restored.suspended_at.is_none());

        tx.commit().await.unwrap();
    }

    // 12. OidcClientSessionRepo::find_client_session_by_sid (active vs revoked vs missing).
    {
        let sid_now = now + Duration::hours(2);
        let sid_user = sample_user(sid_now, &format!("sid-user-{suffix}"));
        let sid_client_id = ClientId::new(format!("sid-client-{suffix}")).unwrap();
        let sid_client = OAuthClient {
            client_id: sid_client_id.clone(),
            name: "SID Lookup Client".into(),
            client_secret_hash: None,
            redirect_uris: vec!["https://sid.example.com/cb".into()],
            post_logout_redirect_uris: Vec::new(),
            allowed_scopes: vec!["openid".into()],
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
            created_at: sid_now,
            updated_at: sid_now,
        };
        let sso_session = Session {
            id: SessionId::new_at(sid_now),
            user_id: sid_user.id,
            session_hash: SecretString::from(format!("sid-session-hash-{suffix}")),
            amr: vec!["pwd".into()],
            auth_time: sid_now,
            acr: idwick_core::domain::ACR_AAL1.into(),
            step_up_at: None,
            impersonated_by: None,
            impersonation_reason: None,
            ip_address: None,
            user_agent: None,
            last_seen_at: sid_now,
            expires_at: sid_now + Duration::hours(1),
            revoked_at: None,
            created_at: sid_now,
        };
        let client_session = idwick_core::domain::OidcClientSession {
            sid: idwick_core::ids::ClientSessionId::new_at(sid_now),
            session_id: sso_session.id,
            user_id: sid_user.id,
            client_id: sid_client_id.clone(),
            created_at: sid_now,
            revoked_at: None,
        };

        let mut tx = storage.begin().await.unwrap();
        tx.create_user(&sid_user).await.unwrap();
        tx.create_oauth_client(&sid_client).await.unwrap();
        tx.create_session(&sso_session).await.unwrap();
        tx.create_client_session(&client_session).await.unwrap();

        // Missing sid returns None.
        let missing = tx
            .find_client_session_by_sid(idwick_core::ids::ClientSessionId::new_at(
                sid_now + Duration::seconds(1),
            ))
            .await
            .unwrap();
        assert!(missing.is_none());

        // Active sid returns Some with revoked_at == None.
        let active = tx
            .find_client_session_by_sid(client_session.sid)
            .await
            .unwrap()
            .expect("active client session should be found by sid");
        assert_eq!(active.sid, client_session.sid);
        assert_eq!(active.session_id, sso_session.id);
        assert_eq!(active.user_id, sid_user.id);
        assert_eq!(active.client_id, sid_client_id);
        assert!(active.revoked_at.is_none());

        // Revoking the parent SSO session's client sessions populates revoked_at.
        let revoke_ts = sid_now + Duration::minutes(5);
        let revoked_list = tx
            .revoke_client_sessions_for_sso_session(sso_session.id, revoke_ts)
            .await
            .unwrap();
        assert_eq!(revoked_list.len(), 1);

        let revoked = tx
            .find_client_session_by_sid(client_session.sid)
            .await
            .unwrap()
            .expect("revoked client session should still be retrievable by sid");
        assert_eq!(revoked.revoked_at, Some(revoke_ts));

        tx.commit().await.unwrap();
    }

    // 13. Governance settings singleton CRUD/reset and registration invites atomic lifecycle contract.
    {
        use idwick_core::domain::{
            InviteStatus, RegistrationInvite, RegistrationInviteRedemption, RegistrationMode,
            StoredGovernanceSettings,
        };
        use idwick_core::ids::{InviteId, InviteRedemptionId};
        use idwick_core::ports::InviteListFilter;

        let gov_now = now + Duration::hours(3);

        // Governance settings singleton: absent initially -> upsert -> update -> delete.
        let mut tx = storage.begin().await.unwrap();
        let _ = tx.delete_governance_settings().await.unwrap();
        assert!(tx.get_governance_settings().await.unwrap().is_none());

        let initial_settings = StoredGovernanceSettings {
            registration_mode: RegistrationMode::InviteOnly,
            allowed_email_domains: vec!["example.com".to_owned(), "corp.io".to_owned()],
            allow_existing_users_outside_domains: true,
            sensitive_action_max_age_secs: 300,
            security_alerts_enabled: true,
            security_alerts_revoke_link_ttl_secs: 86_400,
            security_alerts_cooldown_secs: 300,
            privacy_data_export_enabled: true,
            privacy_account_deletion_mode: idwick_core::domain::AccountDeletionMode::GracePeriod,
            privacy_deletion_grace_period_days: 14,
            pat_enabled: true,
            pat_max_active_per_user: 50,
            pat_max_ttl_days: 365,
            pat_allow_non_expiring: false,
            pat_custom_scopes: vec!["api:read".to_owned()],
            mcp_dcr_mode: idwick_core::domain::DcrMode::InitialAccessToken,
            mcp_dcr_max_active_clients: 150,
            mcp_dcr_idle_ttl_days: 45,
            mcp_dcr_rate_limit_per_hour: 20,
            mcp_protected_resource_metadata_enabled: true,
            updated_at: gov_now,
        };
        let saved = tx
            .upsert_governance_settings(&initial_settings)
            .await
            .unwrap();
        assert_eq!(saved, initial_settings);
        assert_eq!(
            tx.get_governance_settings().await.unwrap(),
            Some(initial_settings.clone())
        );

        let updated_settings = StoredGovernanceSettings {
            registration_mode: RegistrationMode::Closed,
            allowed_email_domains: vec![],
            allow_existing_users_outside_domains: false,
            sensitive_action_max_age_secs: 0,
            security_alerts_enabled: false,
            security_alerts_revoke_link_ttl_secs: 3600,
            security_alerts_cooldown_secs: 60,
            privacy_data_export_enabled: false,
            privacy_account_deletion_mode: idwick_core::domain::AccountDeletionMode::Immediate,
            privacy_deletion_grace_period_days: 30,
            pat_enabled: false,
            pat_max_active_per_user: 10,
            pat_max_ttl_days: 90,
            pat_allow_non_expiring: true,
            pat_custom_scopes: vec![],
            mcp_dcr_mode: idwick_core::domain::DcrMode::Disabled,
            mcp_dcr_max_active_clients: 100,
            mcp_dcr_idle_ttl_days: 30,
            mcp_dcr_rate_limit_per_hour: 10,
            mcp_protected_resource_metadata_enabled: true,
            updated_at: gov_now + Duration::seconds(10),
        };
        let saved2 = tx
            .upsert_governance_settings(&updated_settings)
            .await
            .unwrap();
        assert_eq!(saved2, updated_settings);
        assert!(tx.delete_governance_settings().await.unwrap());
        assert!(!tx.delete_governance_settings().await.unwrap());
        assert!(tx.get_governance_settings().await.unwrap().is_none());
        tx.commit().await.unwrap();

        // 13b. Atomic step-up session rotation contract: old session_hash is immediately
        // invalidated while new session_hash resolves with updated auth_time, step_up_at, acr, amr.
        let step_up_now = gov_now + Duration::minutes(10);
        let orig_hash = format!("step-up-orig-hash-{suffix}");
        let rotated_hash = format!("step-up-new-hash-{suffix}");
        let step_up_session = Session {
            id: SessionId::new_at(gov_now),
            user_id: user.id,
            session_hash: SecretString::from(orig_hash.clone()),
            user_agent: Some("StepUpBrowser".into()),
            ip_address: Some("198.51.100.77".into()),
            amr: vec!["pwd".into()],
            auth_time: gov_now,
            acr: idwick_core::domain::ACR_AAL1.into(),
            step_up_at: None,
            impersonated_by: None,
            impersonation_reason: None,
            last_seen_at: gov_now,
            expires_at: gov_now + Duration::hours(2),
            revoked_at: None,
            created_at: gov_now,
        };
        {
            let mut tx = storage.begin().await.unwrap();
            tx.create_session(&step_up_session).await.unwrap();
            let rotated = tx
                .rotate_session_step_up(
                    step_up_session.id,
                    &rotated_hash,
                    step_up_now,
                    step_up_now,
                    idwick_core::domain::ACR_AAL2,
                    &["pwd".into(), "otp".into(), "mfa".into()],
                )
                .await
                .unwrap()
                .expect("active session must rotate on step-up");
            assert_eq!(rotated.session_hash.expose_secret(), rotated_hash);
            assert_eq!(rotated.auth_time, step_up_now);
            assert_eq!(rotated.step_up_at, Some(step_up_now));
            assert_eq!(rotated.acr, idwick_core::domain::ACR_AAL2);
            assert_eq!(rotated.amr, vec!["pwd", "otp", "mfa"]);
            assert!(tx.find_session_by_hash(&orig_hash).await.unwrap().is_none());
            assert!(
                tx.find_session_by_hash(&rotated_hash)
                    .await
                    .unwrap()
                    .is_some()
            );
            tx.commit().await.unwrap();
        }
        assert!(
            storage
                .find_active_session_with_user(&orig_hash, step_up_now)
                .await
                .unwrap()
                .is_none()
        );
        let (found_rotated, _) = storage
            .find_active_session_with_user(&rotated_hash, step_up_now)
            .await
            .unwrap()
            .expect("rotated session must resolve via pool-level lookup");
        assert_eq!(found_rotated.acr, idwick_core::domain::ACR_AAL2);
        assert_eq!(found_rotated.step_up_at, Some(step_up_now));
        assert_eq!(found_rotated.auth_time, step_up_now);

        // Registration invites: create, duplicate hash conflict, FOR UPDATE lookup, atomic increment,
        // redemption tracking, status filtering (active/used/expired/revoked), and idempotent revoke.
        let creator = sample_user(gov_now, &format!("inv-admin-{suffix}"));
        let redeemer = sample_user(
            gov_now + Duration::seconds(1),
            &format!("inv-user-{suffix}"),
        );

        let mut tx = storage.begin().await.unwrap();
        let creator = tx.create_user(&creator).await.unwrap();
        let redeemer = tx.create_user(&redeemer).await.unwrap();

        let active_hash = format!("hash-active-{suffix}");
        let active_invite = RegistrationInvite {
            id: InviteId::new_at(gov_now),
            code_hash: active_hash.clone(),
            code_prefix: "inv_actv".to_owned(),
            bound_email: Some(format!("bound-{suffix}@example.com")),
            max_uses: 1,
            uses_count: 0,
            note: Some("single-use VIP".to_owned()),
            created_by: Some(creator.id),
            expires_at: Some(gov_now + Duration::hours(24)),
            revoked_at: None,
            created_at: gov_now,
        };
        let created_active = tx.create_invite(&active_invite).await.unwrap();
        assert_eq!(created_active, active_invite);
        tx.commit().await.unwrap();

        // Duplicate code_hash must fail with Conflict (isolated tx so Postgres abort does not poison later queries).
        let mut tx_dup_invite = storage.begin().await.unwrap();
        let dup_invite = RegistrationInvite {
            id: InviteId::new_at(gov_now + Duration::seconds(1)),
            ..active_invite.clone()
        };
        assert!(matches!(
            tx_dup_invite.create_invite(&dup_invite).await,
            Err(CoreError::Conflict(_))
        ));
        tx_dup_invite.rollback().await.unwrap();

        let mut tx = storage.begin().await.unwrap();

        // Create expired and to-be-revoked invites for status filter coverage.
        let expired_invite = RegistrationInvite {
            id: InviteId::new_at(gov_now + Duration::seconds(2)),
            code_hash: format!("hash-expired-{suffix}"),
            code_prefix: "inv_expd".to_owned(),
            bound_email: None,
            max_uses: 2,
            uses_count: 0,
            note: None,
            created_by: Some(creator.id),
            expires_at: Some(gov_now - Duration::seconds(5)),
            revoked_at: None,
            created_at: gov_now + Duration::seconds(2),
        };
        tx.create_invite(&expired_invite).await.unwrap();

        let revokable_invite = RegistrationInvite {
            id: InviteId::new_at(gov_now + Duration::seconds(3)),
            code_hash: format!("hash-revoke-{suffix}"),
            code_prefix: "inv_revk".to_owned(),
            bound_email: None,
            max_uses: 5,
            uses_count: 0,
            note: None,
            created_by: Some(creator.id),
            expires_at: None,
            revoked_at: None,
            created_at: gov_now + Duration::seconds(3),
        };
        tx.create_invite(&revokable_invite).await.unwrap();

        // Lookup by code_hash FOR UPDATE + atomic increment.
        let locked = tx
            .find_invite_by_code_hash_for_update(&active_hash)
            .await
            .unwrap()
            .expect("invite must be found by code_hash");
        assert_eq!(locked.id, active_invite.id);

        let incremented = tx.increment_invite_uses(active_invite.id).await.unwrap();
        assert_eq!(incremented.uses_count, 1);
        assert_eq!(incremented.status_at(gov_now), InviteStatus::Used);

        // Exceeding max_uses must fail with Conflict.
        assert!(matches!(
            tx.increment_invite_uses(active_invite.id).await,
            Err(CoreError::Conflict(_))
        ));

        // Record redemption + duplicate redemption conflict + list redemptions.
        let redemption = RegistrationInviteRedemption {
            id: InviteRedemptionId::new_at(gov_now + Duration::seconds(4)),
            invite_id: active_invite.id,
            user_id: redeemer.id,
            redeemed_at: gov_now + Duration::seconds(4),
        };
        tx.record_invite_redemption(&redemption).await.unwrap();
        tx.commit().await.unwrap();

        // Duplicate redemption conflict in isolated tx (PostgreSQL aborts tx on unique violation).
        let mut tx_dup_redemption = storage.begin().await.unwrap();
        let dup_redemption = RegistrationInviteRedemption {
            id: InviteRedemptionId::new_at(gov_now + Duration::seconds(5)),
            ..redemption.clone()
        };
        assert!(matches!(
            tx_dup_redemption
                .record_invite_redemption(&dup_redemption)
                .await,
            Err(CoreError::Conflict(_))
        ));
        tx_dup_redemption.rollback().await.unwrap();

        let mut tx = storage.begin().await.unwrap();
        let redemptions = tx
            .list_redemptions_for_invite(active_invite.id)
            .await
            .unwrap();
        assert_eq!(redemptions, vec![redemption]);

        // Revoke invite idempotently.
        let revoked_at = gov_now + Duration::seconds(6);
        let revoked = tx
            .revoke_invite(revokable_invite.id, revoked_at)
            .await
            .unwrap()
            .expect("revokable invite must exist");
        assert_eq!(revoked.revoked_at, Some(revoked_at));
        let revoked_again = tx
            .revoke_invite(revokable_invite.id, revoked_at + Duration::seconds(10))
            .await
            .unwrap()
            .expect("idempotent revoke returns invite");
        assert_eq!(revoked_again.revoked_at, Some(revoked_at));

        // Status filter queries find each lifecycle state accurately.
        let used_page = tx
            .list_invites(&InviteListFilter {
                status: Some(InviteStatus::Used),
                now: gov_now,
                limit: 50,
                offset: 0,
            })
            .await
            .unwrap();
        assert!(used_page.items.iter().any(|i| i.id == active_invite.id));

        let expired_page = tx
            .list_invites(&InviteListFilter {
                status: Some(InviteStatus::Expired),
                now: gov_now,
                limit: 50,
                offset: 0,
            })
            .await
            .unwrap();
        assert!(expired_page.items.iter().any(|i| i.id == expired_invite.id));

        let revoked_page = tx
            .list_invites(&InviteListFilter {
                status: Some(InviteStatus::Revoked),
                now: gov_now,
                limit: 50,
                offset: 0,
            })
            .await
            .unwrap();
        assert!(
            revoked_page
                .items
                .iter()
                .any(|i| i.id == revokable_invite.id)
        );

        tx.commit().await.unwrap();
    }

    // 14. Security alerts: user_known_devices, user_alert_preferences, cascade delete,
    //     and scoped list_user_activity_logs contract.
    {
        use idwick_core::domain::{
            StoredGovernanceSettings, UserAlertPreferences, UserKnownDevice,
        };
        use idwick_core::ids::KnownDeviceId;

        let alerts_now = now + Duration::hours(4);
        let alert_user = sample_user(alerts_now, &format!("alerts-u1-{suffix}"));
        let other_user = sample_user(alerts_now, &format!("alerts-u2-{suffix}"));

        let mut tx = storage.begin().await.unwrap();
        tx.create_user(&alert_user).await.unwrap();
        tx.create_user(&other_user).await.unwrap();

        // Alert preferences default absent -> upsert -> update.
        assert!(
            tx.get_alert_preferences(alert_user.id)
                .await
                .unwrap()
                .is_none()
        );
        let prefs1 = UserAlertPreferences {
            user_id: alert_user.id,
            new_login_email: true,
            new_login_telegram: false,
            updated_at: alerts_now,
        };
        assert_eq!(tx.upsert_alert_preferences(&prefs1).await.unwrap(), prefs1);
        assert_eq!(
            tx.get_alert_preferences(alert_user.id).await.unwrap(),
            Some(prefs1)
        );
        let prefs2 = UserAlertPreferences {
            user_id: alert_user.id,
            new_login_email: false,
            new_login_telegram: true,
            updated_at: alerts_now + Duration::seconds(5),
        };
        assert_eq!(tx.upsert_alert_preferences(&prefs2).await.unwrap(), prefs2);

        // Known devices: first insert returns is_new = true; repeat same (fp, ip_prefix) touches
        // last_seen_at and device_summary while preserving id & first_seen_at with is_new = false.
        let dev1 = UserKnownDevice {
            id: KnownDeviceId::new_at(alerts_now),
            user_id: alert_user.id,
            device_fingerprint_hash: "fp-desktop-macos-chrome-123456".to_owned(),
            ip_prefix: "198.51.100.0/24".to_owned(),
            device_summary: "Chrome 132 on macOS".to_owned(),
            first_seen_at: alerts_now,
            last_seen_at: alerts_now,
        };
        let (inserted, is_new) = tx.record_or_touch_known_device(&dev1).await.unwrap();
        assert!(is_new);
        assert_eq!(inserted, dev1);

        let dev1_touch = UserKnownDevice {
            id: KnownDeviceId::new_at(alerts_now + Duration::seconds(30)),
            user_id: alert_user.id,
            device_fingerprint_hash: dev1.device_fingerprint_hash.clone(),
            ip_prefix: dev1.ip_prefix.clone(),
            device_summary: "Chrome 133 on macOS".to_owned(),
            first_seen_at: alerts_now + Duration::seconds(30),
            last_seen_at: alerts_now + Duration::seconds(30),
        };
        let (touched, is_new_touch) = tx.record_or_touch_known_device(&dev1_touch).await.unwrap();
        assert!(!is_new_touch);
        assert_eq!(touched.id, dev1.id);
        assert_eq!(touched.first_seen_at, dev1.first_seen_at);
        assert_eq!(touched.last_seen_at, alerts_now + Duration::seconds(30));
        assert_eq!(touched.device_summary, "Chrome 133 on macOS");

        // Different subnet for same fingerprint is a new device record.
        let dev2 = UserKnownDevice {
            id: KnownDeviceId::new_at(alerts_now + Duration::seconds(60)),
            user_id: alert_user.id,
            device_fingerprint_hash: dev1.device_fingerprint_hash.clone(),
            ip_prefix: "203.0.113.0/24".to_owned(),
            device_summary: "Chrome 133 on macOS".to_owned(),
            first_seen_at: alerts_now + Duration::seconds(60),
            last_seen_at: alerts_now + Duration::seconds(60),
        };
        let (inserted2, is_new2) = tx.record_or_touch_known_device(&dev2).await.unwrap();
        assert!(is_new2);
        assert_eq!(inserted2, dev2);

        let listed = tx
            .list_known_devices_for_user(alert_user.id, 10)
            .await
            .unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].id, dev2.id);
        assert_eq!(listed[1].id, dev1.id);

        // User activity logs: strictly scoped to user_id and allowlisted event_types.
        tx.insert_audit_log(&AuditLogEntry {
            id: AuditLogId::new_at(alerts_now + Duration::seconds(1)),
            user_id: Some(alert_user.id),
            event_type: "auth.login.succeeded".to_owned(),
            ip_address: Some("198.51.100.10".to_owned()),
            user_agent: Some("Mozilla/5.0".to_owned()),
            metadata: json!({ "provider": "google" }),
            created_at: alerts_now + Duration::seconds(1),
        })
        .await
        .unwrap();
        tx.insert_audit_log(&AuditLogEntry {
            id: AuditLogId::new_at(alerts_now + Duration::seconds(2)),
            user_id: Some(alert_user.id),
            event_type: "admin.client_created".to_owned(),
            ip_address: Some("198.51.100.10".to_owned()),
            user_agent: None,
            metadata: json!({ "secret_internal": "nope" }),
            created_at: alerts_now + Duration::seconds(2),
        })
        .await
        .unwrap();
        tx.insert_audit_log(&AuditLogEntry {
            id: AuditLogId::new_at(alerts_now + Duration::seconds(3)),
            user_id: Some(other_user.id),
            event_type: "auth.login.succeeded".to_owned(),
            ip_address: Some("203.0.113.9".to_owned()),
            user_agent: None,
            metadata: json!({}),
            created_at: alerts_now + Duration::seconds(3),
        })
        .await
        .unwrap();

        let activity = tx
            .list_user_activity_logs(
                alert_user.id,
                &["auth.login.succeeded", "session.revoked"],
                10,
                0,
            )
            .await
            .unwrap();
        assert_eq!(activity.total, 1);
        assert_eq!(activity.items.len(), 1);
        assert_eq!(activity.items[0].event_type, "auth.login.succeeded");
        assert_eq!(activity.items[0].user_id, Some(alert_user.id));

        tx.commit().await.unwrap();

        // Isolated rolled-back transactions for validation / constraint rejection checks.
        let mut tx_bad_gov = storage.begin().await.unwrap();
        let bad_gov = StoredGovernanceSettings {
            registration_mode: idwick_core::domain::RegistrationMode::Open,
            allowed_email_domains: vec![],
            allow_existing_users_outside_domains: true,
            sensitive_action_max_age_secs: 300,
            security_alerts_enabled: true,
            security_alerts_revoke_link_ttl_secs: 60, // below min 300
            security_alerts_cooldown_secs: 300,
            privacy_data_export_enabled: true,
            privacy_account_deletion_mode: idwick_core::domain::AccountDeletionMode::Disabled,
            privacy_deletion_grace_period_days: 14,
            pat_enabled: true,
            pat_max_active_per_user: 50,
            pat_max_ttl_days: 365,
            pat_allow_non_expiring: false,
            pat_custom_scopes: vec![],
            mcp_dcr_mode: idwick_core::domain::DcrMode::Disabled,
            mcp_dcr_max_active_clients: 100,
            mcp_dcr_idle_ttl_days: 30,
            mcp_dcr_rate_limit_per_hour: 10,
            mcp_protected_resource_metadata_enabled: true,
            updated_at: alerts_now,
        };
        assert!(matches!(
            tx_bad_gov.upsert_governance_settings(&bad_gov).await,
            Err(CoreError::InvalidInput(_))
        ));
        tx_bad_gov.rollback().await.unwrap();

        let mut tx_bad_dev = storage.begin().await.unwrap();
        let bad_dev = UserKnownDevice {
            id: KnownDeviceId::new_at(alerts_now),
            user_id: alert_user.id,
            device_fingerprint_hash: "too-short".to_owned(),
            ip_prefix: "198.51.100.0/24".to_owned(),
            device_summary: "Chrome".to_owned(),
            first_seen_at: alerts_now,
            last_seen_at: alerts_now,
        };
        assert!(matches!(
            tx_bad_dev.record_or_touch_known_device(&bad_dev).await,
            Err(CoreError::InvalidInput(_))
        ));
        tx_bad_dev.rollback().await.unwrap();

        // Cascade delete on user deletion removes known devices and alert preferences.
        let mut tx_del = storage.begin().await.unwrap();
        assert!(tx_del.delete_user(alert_user.id).await.unwrap());
        assert!(
            tx_del
                .list_known_devices_for_user(alert_user.id, 10)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            tx_del
                .get_alert_preferences(alert_user.id)
                .await
                .unwrap()
                .is_none()
        );
        tx_del.commit().await.unwrap();

        // 15. Account deletion lifecycle (`pending_deletion`, due-for-deletion sweep, active admin count,
        //     and privacy grace period bounds).
        let del_now = alerts_now + Duration::hours(1);
        let mut del_admin = sample_user(del_now, &format!("del_admin_{suffix}"));
        del_admin.role = UserRole::Admin;
        let del_user = sample_user(del_now, &format!("del_user_{suffix}"));

        let mut tx = storage.begin().await.unwrap();
        let del_admin = tx.create_user(&del_admin).await.unwrap();
        let del_user = tx.create_user(&del_user).await.unwrap();
        let active_admins_before = tx.count_active_admins(del_now).await.unwrap();

        let scheduled_admin = del_now + Duration::days(7);
        let scheduled_user = del_now + Duration::days(14);

        let pending_admin = tx
            .schedule_user_deletion(del_admin.id, del_now, scheduled_admin, del_now)
            .await
            .unwrap();
        assert_eq!(pending_admin.status, UserAccountStatus::PendingDeletion);
        assert_eq!(pending_admin.deletion_requested_at, Some(del_now));
        assert_eq!(pending_admin.scheduled_deletion_at, Some(scheduled_admin));
        assert!(!pending_admin.is_active(del_now));
        assert!(pending_admin.is_pending_deletion());

        // `count_active_admins` MUST exclude `PendingDeletion` admins.
        let active_admins_after_schedule = tx.count_active_admins(del_now).await.unwrap();
        assert_eq!(active_admins_after_schedule, active_admins_before - 1);

        let pending_user = tx
            .schedule_user_deletion(del_user.id, del_now, scheduled_user, del_now)
            .await
            .unwrap();
        assert_eq!(pending_user.status, UserAccountStatus::PendingDeletion);

        // `list_users` filters by `PendingDeletion`.
        let listed_pending = tx
            .list_users(&UserListFilter {
                query: Some(format!("del_user_{suffix}")),
                role: None,
                status: Some(UserAccountStatus::PendingDeletion),
                now: Some(del_now),
                limit: 10,
                offset: 0,
            })
            .await
            .unwrap();
        assert_eq!(listed_pending.total, 1);
        assert_eq!(listed_pending.items[0].id, del_user.id);

        // Before deadlines, neither user is due.
        let due_none = tx
            .find_users_due_for_deletion(del_now + Duration::days(6), 50)
            .await
            .unwrap();
        assert!(
            !due_none
                .iter()
                .any(|u| u.id == del_admin.id || u.id == del_user.id)
        );

        // At +7d, only `del_admin` is due; at +14d both are due in oldest-due-first order.
        let due_admin_only = tx
            .find_users_due_for_deletion(scheduled_admin, 50)
            .await
            .unwrap();
        assert!(due_admin_only.iter().any(|u| u.id == del_admin.id));
        assert!(!due_admin_only.iter().any(|u| u.id == del_user.id));

        let due_both = tx
            .find_users_due_for_deletion(scheduled_user, 50)
            .await
            .unwrap();
        let pos_admin = due_both.iter().position(|u| u.id == del_admin.id).unwrap();
        let pos_user = due_both.iter().position(|u| u.id == del_user.id).unwrap();
        assert!(pos_admin < pos_user);

        // Cancelling deletion restores `Active` and clears deletion timestamps.
        let restored_admin = tx
            .cancel_user_deletion(del_admin.id, del_now + Duration::hours(1))
            .await
            .unwrap();
        assert_eq!(restored_admin.status, UserAccountStatus::Active);
        assert_eq!(restored_admin.deletion_requested_at, None);
        assert_eq!(restored_admin.scheduled_deletion_at, None);
        assert_eq!(
            tx.count_active_admins(del_now + Duration::hours(1))
                .await
                .unwrap(),
            active_admins_before
        );

        tx.commit().await.unwrap();

        // Isolated rolled-back transactions for invalid deletion & privacy bounds checks.
        let mut tx_bad_sched = storage.begin().await.unwrap();
        assert!(matches!(
            tx_bad_sched
                .schedule_user_deletion(
                    del_user.id,
                    del_now,
                    del_now - Duration::seconds(1),
                    del_now,
                )
                .await,
            Err(CoreError::InvalidInput(_))
        ));
        tx_bad_sched.rollback().await.unwrap();

        let mut tx_bad_privacy = storage.begin().await.unwrap();
        let bad_privacy = StoredGovernanceSettings {
            registration_mode: idwick_core::domain::RegistrationMode::Open,
            allowed_email_domains: vec![],
            allow_existing_users_outside_domains: true,
            sensitive_action_max_age_secs: 300,
            security_alerts_enabled: true,
            security_alerts_revoke_link_ttl_secs: 86_400,
            security_alerts_cooldown_secs: 300,
            privacy_data_export_enabled: true,
            privacy_account_deletion_mode: idwick_core::domain::AccountDeletionMode::GracePeriod,
            privacy_deletion_grace_period_days: 91, // above max 90
            pat_enabled: true,
            pat_max_active_per_user: 50,
            pat_max_ttl_days: 365,
            pat_allow_non_expiring: false,
            pat_custom_scopes: vec![],
            mcp_dcr_mode: idwick_core::domain::DcrMode::Disabled,
            mcp_dcr_max_active_clients: 100,
            mcp_dcr_idle_ttl_days: 30,
            mcp_dcr_rate_limit_per_hour: 10,
            mcp_protected_resource_metadata_enabled: true,
            updated_at: del_now,
        };
        assert!(matches!(
            tx_bad_privacy
                .upsert_governance_settings(&bad_privacy)
                .await,
            Err(CoreError::InvalidInput(_))
        ));
        tx_bad_privacy.rollback().await.unwrap();

        let mut tx_cleanup = storage.begin().await.unwrap();
        assert!(tx_cleanup.delete_user(del_admin.id).await.unwrap());
        assert!(tx_cleanup.delete_user(del_user.id).await.unwrap());
        tx_cleanup.commit().await.unwrap();
    }

    // 14. KEK rotation storage primitives: signing key encryption update, paginated credentials by kind,
    //     in-place credential secret update (without mutating last_used_at), and outbox payload update.
    {
        let kek_now = now + Duration::hours(3);
        let kek_user = sample_user(kek_now, &format!("kek-rot-{suffix}"));
        let kek_kid = KeyId::new(format!("kek-rot-kid-{suffix}")).unwrap();
        let kek_key = SigningKey {
            kid: kek_kid.clone(),
            algorithm: "EdDSA".to_owned(),
            kek_version: 1,
            public_jwk: json!({"kty": "OKP", "crv": "Ed25519", "kid": kek_kid.as_str()}),
            private_key_encrypted: vec![1, 2, 3, 4],
            status: SigningKeyStatus::VerifyOnly,
            created_at: kek_now,
            rotated_at: Some(kek_now),
        };
        let totp_kind = format!("totp_{suffix}");
        let totp_cred_1 = UserCredential {
            id: CredentialId::new_at(kek_now),
            user_id: kek_user.id,
            kind: totp_kind.clone(),
            external_id: Some(format!("totp-ext-1-{suffix}")),
            label: Some("TOTP 1".to_owned()),
            transports: vec![],
            backup_eligible: None,
            backup_state: None,
            secret_data: SecretBox::new(b"v1-blob-1".to_vec().into_boxed_slice()),
            created_at: kek_now,
            last_used_at: Some(kek_now),
        };
        let totp_cred_2 = UserCredential {
            id: CredentialId::new_at(kek_now + Duration::seconds(1)),
            user_id: kek_user.id,
            kind: totp_kind.clone(),
            external_id: Some(format!("totp-ext-2-{suffix}")),
            label: Some("TOTP 2".to_owned()),
            transports: vec![],
            backup_eligible: None,
            backup_state: None,
            secret_data: SecretBox::new(b"v1-blob-2".to_vec().into_boxed_slice()),
            created_at: kek_now + Duration::seconds(1),
            last_used_at: None,
        };
        let outbox_id = idwick_core::ids::OutboxEventId::new_at(kek_now);
        let outbox_ev = idwick_core::domain::OutboxEvent {
            id: outbox_id,
            topic: idwick_core::domain::OUTBOX_TOPIC_EMAIL_INVITE.to_owned(),
            payload: json!({"kek_version": 1, "code_encrypted": "djE="}),
            status: idwick_core::domain::OutboxStatus::Pending,
            attempts: 2,
            max_attempts: 5,
            next_attempt_at: kek_now + Duration::minutes(5),
            last_error: Some("transient".to_owned()),
            created_at: kek_now,
            delivered_at: None,
        };

        let mut tx = storage.begin().await.unwrap();
        tx.create_user(&kek_user).await.unwrap();
        tx.create_signing_key(&kek_key).await.unwrap();
        tx.create_credential(&totp_cred_1).await.unwrap();
        tx.create_credential(&totp_cred_2).await.unwrap();
        tx.enqueue_outbox_event(&outbox_ev).await.unwrap();
        tx.commit().await.unwrap();

        // Invalid kek_version <= 0 must fail cleanly in its own rolled-back tx.
        let mut tx_bad = storage.begin().await.unwrap();
        assert!(matches!(
            tx_bad
                .update_signing_key_encryption(&kek_kid, 0, &[9, 9])
                .await,
            Err(CoreError::InvalidInput(_))
        ));
        tx_bad.rollback().await.unwrap();

        let mut tx = storage.begin().await.unwrap();
        // Update signing key encryption preserves status & rotated_at.
        let rotated_key = tx
            .update_signing_key_encryption(&kek_kid, 2, &[5, 6, 7, 8])
            .await
            .unwrap()
            .expect("signing key should exist");
        assert_eq!(rotated_key.kek_version, 2);
        assert_eq!(rotated_key.private_key_encrypted, vec![5, 6, 7, 8]);
        assert_eq!(rotated_key.status, SigningKeyStatus::VerifyOnly);
        assert_eq!(rotated_key.rotated_at, Some(kek_now));
        let missing_kid = KeyId::new(format!("missing-kid-{suffix}")).unwrap();
        assert!(
            tx.update_signing_key_encryption(&missing_kid, 2, &[1])
                .await
                .unwrap()
                .is_none()
        );

        // Paginated list_credentials_by_kind returns deterministic order.
        let page1 = tx.list_credentials_by_kind(&totp_kind, 1, 0).await.unwrap();
        assert_eq!(page1.total, 2);
        assert_eq!(page1.items.len(), 1);
        assert_eq!(page1.items[0].id, totp_cred_1.id);
        let page2 = tx.list_credentials_by_kind(&totp_kind, 1, 1).await.unwrap();
        assert_eq!(page2.total, 2);
        assert_eq!(page2.items.len(), 1);
        assert_eq!(page2.items[0].id, totp_cred_2.id);

        // update_credential_secret_data updates secret_data without changing last_used_at.
        assert!(
            tx.update_credential_secret_data(totp_cred_1.id, b"v2-blob-1")
                .await
                .unwrap()
        );
        assert!(
            !tx.update_credential_secret_data(CredentialId::new_at(kek_now), b"nope")
                .await
                .unwrap()
        );
        let refreshed_c1 = tx
            .find_credential_by_id_for_update(totp_cred_1.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(refreshed_c1.secret_data.expose_secret(), b"v2-blob-1");
        assert_eq!(refreshed_c1.last_used_at, Some(kek_now));

        // update_outbox_payload updates only payload, keeping status/attempts/last_error untouched.
        assert!(
            tx.update_outbox_payload(
                outbox_id,
                &json!({"kek_version": 2, "code_encrypted": "djI="})
            )
            .await
            .unwrap()
        );
        assert!(
            !tx.update_outbox_payload(idwick_core::ids::OutboxEventId::new_at(kek_now), &json!({}))
                .await
                .unwrap()
        );
        let refreshed_ev = tx.find_outbox_event(outbox_id).await.unwrap().unwrap();
        assert_eq!(refreshed_ev.payload["kek_version"], 2);
        assert_eq!(refreshed_ev.payload["code_encrypted"], "djI=");
        assert_eq!(
            refreshed_ev.status,
            idwick_core::domain::OutboxStatus::Pending
        );
        assert_eq!(refreshed_ev.attempts, 2);
        assert_eq!(refreshed_ev.last_error.as_deref(), Some("transient"));

        assert!(tx.delete_user(kek_user.id).await.unwrap());
        tx.commit().await.unwrap();
    }

    // 18. Outbox claim fencing & manual retry restrictions (#03 & #09).
    {
        let fence_now = now + Duration::hours(12);
        let ev_id = idwick_core::ids::OutboxEventId::new_at(fence_now);
        let ev = idwick_core::domain::OutboxEvent {
            id: ev_id,
            topic: "webhook.fencing.test".into(),
            payload: json!({"ok": true}),
            status: idwick_core::domain::OutboxStatus::Pending,
            attempts: 0,
            max_attempts: 3,
            next_attempt_at: fence_now,
            last_error: None,
            created_at: fence_now,
            delivered_at: None,
        };
        let mut tx = storage.begin().await.unwrap();
        tx.enqueue_outbox_event(&ev).await.unwrap();
        // Calling mark_outbox_delivered or mark_outbox_failed before claiming (status='pending')
        // must be rejected by claim fencing.
        assert!(
            !tx.mark_outbox_delivered(ev_id, fence_now + Duration::seconds(1))
                .await
                .unwrap()
        );
        assert!(
            !tx.mark_outbox_failed(
                ev_id,
                1,
                fence_now + Duration::seconds(10),
                false,
                "unclaimed",
            )
            .await
            .unwrap()
        );
        let claimed = tx
            .claim_due_outbox_events(fence_now + Duration::seconds(1), 50)
            .await
            .unwrap();
        assert!(claimed.iter().any(|e| e.id == ev_id));

        // Manual retry MUST be refused while status = 'processing'.
        assert!(
            tx.retry_outbox_event(ev_id, fence_now + Duration::seconds(2))
                .await
                .unwrap()
                .is_none(),
            "manual retry must refuse processing outbox events"
        );

        // First worker delivers it cleanly.
        assert!(
            tx.mark_outbox_delivered(ev_id, fence_now + Duration::seconds(3))
                .await
                .unwrap()
        );
        // Late worker after lease expiry CANNOT overwrite 'delivered' back to 'pending' or 'dead_letter'.
        assert!(
            !tx.mark_outbox_failed(
                ev_id,
                1,
                fence_now + Duration::seconds(30),
                false,
                "late worker timeout",
            )
            .await
            .unwrap(),
            "late worker must not overwrite delivered outbox row back to pending"
        );
        assert!(
            !tx.mark_outbox_delivered(ev_id, fence_now + Duration::seconds(4))
                .await
                .unwrap(),
            "duplicate mark_outbox_delivered on delivered row must return false"
        );
        let final_ev = tx.find_outbox_event(ev_id).await.unwrap().unwrap();
        assert_eq!(
            final_ev.status,
            idwick_core::domain::OutboxStatus::Delivered
        );
        assert_eq!(final_ev.last_error, None);

        // Dead-lettered event CAN be manually retried.
        let dl_id = idwick_core::ids::OutboxEventId::new_at(fence_now + Duration::seconds(5));
        tx.enqueue_outbox_event(&idwick_core::domain::OutboxEvent {
            id: dl_id,
            topic: "webhook.dl.test".into(),
            payload: json!({"dl": true}),
            status: idwick_core::domain::OutboxStatus::Pending,
            attempts: 0,
            max_attempts: 1,
            next_attempt_at: fence_now + Duration::seconds(5),
            last_error: None,
            created_at: fence_now + Duration::seconds(5),
            delivered_at: None,
        })
        .await
        .unwrap();
        let claimed_dl = tx
            .claim_due_outbox_events(fence_now + Duration::seconds(6), 50)
            .await
            .unwrap();
        assert!(claimed_dl.iter().any(|e| e.id == dl_id));
        assert!(
            tx.mark_outbox_failed(
                dl_id,
                1,
                fence_now + Duration::seconds(60),
                true,
                "permanent failure",
            )
            .await
            .unwrap()
        );
        let retried = tx
            .retry_outbox_event(dl_id, fence_now + Duration::seconds(7))
            .await
            .unwrap()
            .expect("dead_letter event must be retryable");
        assert_eq!(retried.status, idwick_core::domain::OutboxStatus::Pending);
        assert_eq!(retried.attempts, 0);
        tx.commit().await.unwrap();
    }

    // 19. Active sessions remain visible behind >500 newer revoked rows (#08).
    {
        let sess_now = now + Duration::hours(13);
        let mut tx = storage.begin().await.unwrap();
        let heavy_user = tx
            .create_user(&sample_user(sess_now, &format!("heavy-sess-{suffix}")))
            .await
            .unwrap();

        let old_active_id = SessionId::new_at(sess_now);
        tx.create_session(&Session {
            id: old_active_id,
            user_id: heavy_user.id,
            session_hash: SecretString::from(format!("active-hash-{suffix}")),
            user_agent: Some("test-agent".into()),
            ip_address: Some("198.51.100.10".into()),
            amr: vec!["pwd".into()],
            auth_time: sess_now,
            acr: idwick_core::domain::AuthAssuranceLevel::Aal1
                .as_str()
                .to_owned(),
            step_up_at: None,
            impersonated_by: None,
            impersonation_reason: None,
            last_seen_at: sess_now,
            expires_at: sess_now + Duration::days(7),
            revoked_at: None,
            created_at: sess_now,
        })
        .await
        .unwrap();

        for i in 1..=505i64 {
            let ts = sess_now + Duration::seconds(i);
            tx.create_session(&Session {
                id: SessionId::new_at(ts),
                user_id: heavy_user.id,
                session_hash: SecretString::from(format!("revoked-hash-{suffix}-{i}")),
                user_agent: None,
                ip_address: None,
                amr: vec!["pwd".into()],
                auth_time: ts,
                acr: idwick_core::domain::AuthAssuranceLevel::Aal1
                    .as_str()
                    .to_owned(),
                step_up_at: None,
                impersonated_by: None,
                impersonation_reason: None,
                last_seen_at: ts,
                expires_at: ts + Duration::days(7),
                revoked_at: Some(ts),
                created_at: ts,
            })
            .await
            .unwrap();
        }

        let active = tx
            .list_active_sessions_for_user(heavy_user.id, sess_now + Duration::minutes(10))
            .await
            .unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].id, old_active_id);

        assert!(tx.delete_user(heavy_user.id).await.unwrap());
        tx.commit().await.unwrap();
    }

    // 20. Unicode case-insensitive user search with accurate total and pagination (#16).
    {
        let uni_now = now + Duration::hours(14);
        let mut tx = storage.begin().await.unwrap();
        let names = ["Ирина", "ирина", "ИРИНА", "Алексей"];
        let mut created_ids = Vec::new();
        for (idx, display) in names.iter().enumerate() {
            let ts = uni_now + Duration::seconds(idx as i64);
            let mut u = sample_user(ts, &format!("uni-{idx}-{suffix}"));
            u.display_name = Some((*display).to_owned());
            let created = tx.create_user(&u).await.unwrap();
            created_ids.push(created.id);
        }

        let page1 = tx
            .list_users(&idwick_core::ports::UserListFilter {
                query: Some("Ирина".into()),
                role: None,
                status: None,
                now: None,
                limit: 2,
                offset: 0,
            })
            .await
            .unwrap();
        assert_eq!(
            page1.total, 3,
            "Unicode search must match Ирина, ирина, ИРИНА"
        );
        assert_eq!(page1.items.len(), 2);

        let page2 = tx
            .list_users(&idwick_core::ports::UserListFilter {
                query: Some("Ирина".into()),
                role: None,
                status: None,
                now: None,
                limit: 2,
                offset: 2,
            })
            .await
            .unwrap();
        assert_eq!(page2.total, 3);
        assert_eq!(page2.items.len(), 1);

        for uid in created_ids {
            assert!(tx.delete_user(uid).await.unwrap());
        }
        tx.commit().await.unwrap();
    }

    // 16. Personal Access Tokens (PATs): CRUD, uniqueness, touch_pat_last_used, ownership-scoped
    //     revoke, revoke_all, cascade delete on user deletion, and retention cleanup.
    {
        use idwick_core::domain::PersonalAccessToken;
        use idwick_core::ids::PersonalAccessTokenId;

        let pat_now = now + Duration::hours(5);
        let pat_user_1 = sample_user(pat_now, &format!("pat-u1-{suffix}"));
        let pat_user_2 = sample_user(pat_now, &format!("pat-u2-{suffix}"));

        let mut tx = storage.begin().await.unwrap();
        tx.create_user(&pat_user_1).await.unwrap();
        tx.create_user(&pat_user_2).await.unwrap();

        let pat_active = PersonalAccessToken {
            id: PersonalAccessTokenId::new_at(pat_now),
            user_id: pat_user_1.id,
            name: "CI Deploy".to_owned(),
            token_prefix: "idw_pat_aaaa1111".to_owned(),
            token_hash: SecretString::from(format!("pat-hash-active-{suffix}")),
            scopes: vec!["profile".to_owned(), "api:read".to_owned()],
            expires_at: Some(pat_now + Duration::days(30)),
            last_used_at: None,
            last_used_ip: None,
            created_at: pat_now,
            revoked_at: None,
        };
        let pat_expired = PersonalAccessToken {
            id: PersonalAccessTokenId::new_at(pat_now + Duration::seconds(1)),
            user_id: pat_user_1.id,
            name: "Old Expired".to_owned(),
            token_prefix: "idw_pat_bbbb2222".to_owned(),
            token_hash: SecretString::from(format!("pat-hash-expired-{suffix}")),
            scopes: vec!["profile".to_owned()],
            expires_at: Some(pat_now - Duration::days(10)),
            last_used_at: None,
            last_used_ip: None,
            created_at: pat_now - Duration::days(40),
            revoked_at: None,
        };
        let pat_other_user = PersonalAccessToken {
            id: PersonalAccessTokenId::new_at(pat_now + Duration::seconds(2)),
            user_id: pat_user_2.id,
            name: "User 2 Token".to_owned(),
            token_prefix: "idw_pat_cccc3333".to_owned(),
            token_hash: SecretString::from(format!("pat-hash-u2-{suffix}")),
            scopes: vec!["email".to_owned()],
            expires_at: None,
            last_used_at: None,
            last_used_ip: None,
            created_at: pat_now,
            revoked_at: None,
        };

        tx.create_pat(&pat_active).await.unwrap();
        tx.create_pat(&pat_expired).await.unwrap();
        tx.create_pat(&pat_other_user).await.unwrap();

        let by_hash = tx
            .find_pat_by_hash(&format!("pat-hash-active-{suffix}"))
            .await
            .unwrap()
            .expect("PAT must be found by hash");
        assert_eq!(by_hash.id, pat_active.id);
        assert_eq!(by_hash.scopes, vec!["profile", "api:read"]);

        assert_eq!(
            tx.count_active_pats_for_user(pat_user_1.id, pat_now)
                .await
                .unwrap(),
            1
        );
        assert_eq!(tx.list_pats_for_user(pat_user_1.id).await.unwrap().len(), 2);

        let touch_ts = pat_now + Duration::minutes(10);
        tx.touch_pat_last_used(pat_active.id, touch_ts, Some("203.0.113.42"))
            .await
            .unwrap();
        let touched = tx.find_pat_by_id(pat_active.id).await.unwrap().unwrap();
        assert_eq!(touched.last_used_at, Some(touch_ts));
        assert_eq!(touched.last_used_ip.as_deref(), Some("203.0.113.42"));

        // Cross-user revoke must return false and leave token intact.
        assert!(
            !tx.revoke_pat(pat_active.id, pat_user_2.id, touch_ts)
                .await
                .unwrap()
        );
        // Owner revoke succeeds once, then idempotently returns false.
        assert!(
            tx.revoke_pat(pat_active.id, pat_user_1.id, touch_ts)
                .await
                .unwrap()
        );
        assert!(
            !tx.revoke_pat(pat_active.id, pat_user_1.id, touch_ts)
                .await
                .unwrap()
        );
        assert_eq!(
            tx.count_active_pats_for_user(pat_user_1.id, pat_now)
                .await
                .unwrap(),
            0
        );
        tx.commit().await.unwrap();

        // Retention cleanup prunes PATs expired/revoked longer than audit_retention.
        let report = storage
            .cleanup_expired(pat_now, Duration::days(5))
            .await
            .unwrap();
        assert!(
            report.expired_personal_access_tokens >= 1,
            "expired PAT older than retention window must be pruned"
        );

        // Cascade delete on user deletion removes remaining PATs.
        let mut tx = storage.begin().await.unwrap();
        assert!(tx.delete_user(pat_user_2.id).await.unwrap());
        assert!(
            tx.find_pat_by_id(pat_other_user.id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(tx.delete_user(pat_user_1.id).await.unwrap());
        tx.commit().await.unwrap();
    }

    // 14. MCP OAuth 2.1: allowed_resources, DCR client lifecycle, DCR Initial Access Tokens,
    //     refresh token resource binding, and retention cleanup.
    {
        let mcp_now = OffsetDateTime::from_unix_timestamp(1_760_600_000).unwrap();
        let active_dcr_id = ClientId::new(format!("dcr-active-{suffix}")).unwrap();
        let expired_dcr_id = ClientId::new(format!("dcr-expired-{suffix}")).unwrap();
        let active_dcr = OAuthClient {
            client_id: active_dcr_id.clone(),
            name: "MCP Active DCR Client".into(),
            client_secret_hash: None,
            redirect_uris: vec!["http://127.0.0.1:8765/callback".into()],
            post_logout_redirect_uris: Vec::new(),
            allowed_scopes: vec!["openid".into(), "profile".into()],
            allowed_grants: vec!["authorization_code".into(), "refresh_token".into()],
            signing_algorithm: SigningAlgorithm::EdDsa,
            is_public: true,
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            custom_claims_config: None,
            default_max_age_secs: None,
            default_acr_values: Vec::new(),
            require_pushed_authorization_requests: false,
            allow_pat_introspection: false,
            allowed_resources: vec!["https://mcp.example.com".into()],
            dynamically_registered: true,
            dcr_expires_at: Some(mcp_now + Duration::days(30)),
            created_at: mcp_now,
            updated_at: mcp_now,
        };
        let expired_dcr = OAuthClient {
            client_id: expired_dcr_id.clone(),
            name: "MCP Expired DCR Client".into(),
            dcr_expires_at: Some(mcp_now - Duration::hours(1)),
            ..active_dcr.clone()
        };

        let iat_limited = idwick_core::domain::DcrInitialAccessToken {
            id: idwick_core::ids::DcrInitialAccessTokenId::new_at(mcp_now),
            name: "CI MCP Token".into(),
            token_prefix: "idw_dcr_11223344".into(),
            token_hash: SecretString::from(format!("dcr-iat-limited-{suffix}")),
            created_by: None,
            max_uses: Some(2),
            uses_count: 0,
            expires_at: Some(mcp_now + Duration::days(7)),
            revoked_at: None,
            created_at: mcp_now,
            last_used_at: None,
        };
        let iat_old_expired = idwick_core::domain::DcrInitialAccessToken {
            id: idwick_core::ids::DcrInitialAccessTokenId::new_at(mcp_now - Duration::days(20)),
            name: "Old Expired IAT".into(),
            token_prefix: "idw_dcr_deadbeef".into(),
            token_hash: SecretString::from(format!("dcr-iat-expired-{suffix}")),
            created_by: None,
            max_uses: None,
            uses_count: 0,
            expires_at: Some(mcp_now - Duration::days(10)),
            revoked_at: None,
            created_at: mcp_now - Duration::days(20),
            last_used_at: None,
        };

        let mut tx = storage.begin().await.unwrap();
        let created_active = tx.create_oauth_client(&active_dcr).await.unwrap();
        assert_eq!(
            created_active.allowed_resources,
            vec!["https://mcp.example.com"]
        );
        assert!(created_active.dynamically_registered);
        assert_eq!(
            created_active.dcr_expires_at,
            Some(mcp_now + Duration::days(30))
        );
        tx.create_oauth_client(&expired_dcr).await.unwrap();

        assert_eq!(tx.count_active_dcr_clients(mcp_now).await.unwrap(), 1);
        let extended_exp = mcp_now + Duration::days(45);
        tx.touch_dcr_client_expiry(&active_dcr_id, extended_exp, mcp_now + Duration::minutes(1))
            .await
            .unwrap();
        let touched_client = tx.find_oauth_client(&active_dcr_id).await.unwrap().unwrap();
        assert_eq!(touched_client.dcr_expires_at, Some(extended_exp));

        // DCR Initial Access Token lifecycle + atomic max_uses consumption.
        tx.create_dcr_token(&iat_limited).await.unwrap();
        tx.create_dcr_token(&iat_old_expired).await.unwrap();
        assert!(
            tx.find_dcr_token_by_id(iat_limited.id)
                .await
                .unwrap()
                .is_some()
        );
        assert!(tx.list_dcr_tokens().await.unwrap().len() >= 2);

        let use1 = tx
            .consume_dcr_token(iat_limited.token_hash.expose_secret(), mcp_now)
            .await
            .unwrap()
            .expect("first consume must succeed");
        assert_eq!(use1.uses_count, 1);
        let use2 = tx
            .consume_dcr_token(
                iat_limited.token_hash.expose_secret(),
                mcp_now + Duration::seconds(5),
            )
            .await
            .unwrap()
            .expect("second consume must succeed");
        assert_eq!(use2.uses_count, 2);
        assert!(
            tx.consume_dcr_token(
                iat_limited.token_hash.expose_secret(),
                mcp_now + Duration::seconds(10)
            )
            .await
            .unwrap()
            .is_none(),
            "third consume beyond max_uses=2 must return None"
        );
        assert!(
            tx.revoke_dcr_token(iat_limited.id, mcp_now + Duration::seconds(15))
                .await
                .unwrap()
        );
        assert!(
            !tx.revoke_dcr_token(iat_limited.id, mcp_now + Duration::seconds(20))
                .await
                .unwrap()
        );
        tx.commit().await.unwrap();

        // Retention cleanup prunes expired DCR clients immediately and old expired DCR tokens.
        let report = storage
            .cleanup_expired(mcp_now, Duration::days(5))
            .await
            .unwrap();
        assert!(report.expired_dcr_clients >= 1);
        assert!(report.expired_dcr_tokens >= 1);

        let mut tx = storage.begin().await.unwrap();
        assert!(
            tx.find_oauth_client(&expired_dcr_id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            tx.find_oauth_client(&active_dcr_id)
                .await
                .unwrap()
                .is_some()
        );
        assert!(tx.delete_oauth_client(&active_dcr_id).await.unwrap());
        tx.commit().await.unwrap();
    }

    // ------------------------------------------------------------------
    // Unified MCP Gateway Server Registry (`McpServerRepo`)
    // ------------------------------------------------------------------
    {
        use idwick_core::domain::{McpAuthType, McpServer};
        use idwick_core::ids::McpServerId;

        let gw_now = OffsetDateTime::from_unix_timestamp(1_770_000_000).unwrap();
        let slug_a = format!("srv_a_{}", &suffix[..8.min(suffix.len())]).to_ascii_lowercase();
        let slug_b = format!("srv_b_{}", &suffix[..8.min(suffix.len())]).to_ascii_lowercase();

        let srv_a = McpServer {
            id: McpServerId::new_at(gw_now),
            slug: slug_a.clone(),
            name: "Docs MCP".to_owned(),
            upstream_url: "https://docs-mcp.example.com/mcp".to_owned(),
            auth_type: McpAuthType::BearerStatic,
            kek_version: Some(1),
            encrypted_credentials: Some(vec![1, 2, 3, 4, 5]),
            enabled: true,
            timeout_secs: 30,
            allowed_roles: vec!["admin".to_owned(), "user".to_owned()],
            allowed_tools: vec!["search".to_owned()],
            denied_tools: vec!["delete_all".to_owned()],
            created_at: gw_now,
            updated_at: gw_now,
        };
        let srv_b = McpServer {
            id: McpServerId::new_at(gw_now + Duration::seconds(1)),
            slug: slug_b.clone(),
            name: "Public MCP".to_owned(),
            upstream_url: "https://public-mcp.example.com/mcp".to_owned(),
            auth_type: McpAuthType::None,
            kek_version: None,
            encrypted_credentials: None,
            enabled: false,
            timeout_secs: 15,
            allowed_roles: vec![],
            allowed_tools: vec![],
            denied_tools: vec![],
            created_at: gw_now + Duration::seconds(1),
            updated_at: gw_now + Duration::seconds(1),
        };

        let mut tx = storage.begin().await.unwrap();
        tx.create_mcp_server(&srv_a).await.unwrap();
        tx.create_mcp_server(&srv_b).await.unwrap();
        tx.commit().await.unwrap();

        // Duplicate slug must return Conflict (run in its own transaction so PostgreSQL
        // does not leave the outer transaction in aborted 25P02 state).
        let mut dup = srv_b.clone();
        dup.id = McpServerId::new_at(gw_now + Duration::seconds(2));
        dup.slug = slug_a.clone();
        let mut tx_dup = storage.begin().await.unwrap();
        assert!(matches!(
            tx_dup.create_mcp_server(&dup).await,
            Err(CoreError::Conflict(_))
        ));
        tx_dup.rollback().await.unwrap();

        let mut tx = storage.begin().await.unwrap();
        let fetched_id = tx.find_mcp_server_by_id(srv_a.id).await.unwrap().unwrap();
        assert_eq!(fetched_id, srv_a);
        let fetched_slug = tx.find_mcp_server_by_slug(&slug_b).await.unwrap().unwrap();
        assert_eq!(fetched_slug, srv_b);

        let all = tx.list_mcp_servers().await.unwrap();
        assert!(all.iter().any(|s| s.id == srv_a.id));
        assert!(all.iter().any(|s| s.id == srv_b.id));

        let mut updated = srv_a.clone();
        updated.name = "Docs MCP Updated".to_owned();
        updated.enabled = false;
        updated.timeout_secs = 45;
        updated.updated_at = gw_now + Duration::seconds(10);
        assert!(tx.update_mcp_server(&updated).await.unwrap());
        assert_eq!(
            tx.find_mcp_server_by_id(srv_a.id).await.unwrap().unwrap(),
            updated
        );

        assert!(tx.delete_mcp_server(srv_a.id).await.unwrap());
        assert!(!tx.delete_mcp_server(srv_a.id).await.unwrap());
        assert!(tx.find_mcp_server_by_id(srv_a.id).await.unwrap().is_none());
        assert!(tx.delete_mcp_server(srv_b.id).await.unwrap());
        tx.commit().await.unwrap();
    }

    // ------------------------------------------------------------------
    // Unified MCP Access Bundles (`McpAccessBundleRepo`) &
    // Per-User Delegated OAuth Connections (`UserMcpConnectionRepo`)
    // ------------------------------------------------------------------
    {
        use idwick_core::domain::{McpAccessBundle, McpAuthType, McpServer, UserMcpConnection};
        use idwick_core::ids::{McpAccessBundleId, McpServerId, UserMcpConnectionId};

        let gw_now = OffsetDateTime::from_unix_timestamp(1_770_100_000).unwrap();
        let srv_slug = format!("oauth_srv_{}", &suffix[..8.min(suffix.len())]).to_ascii_lowercase();
        let bundle_slug_a =
            format!("bnd_a_{}", &suffix[..8.min(suffix.len())]).to_ascii_lowercase();
        let bundle_slug_b =
            format!("bnd_b_{}", &suffix[..8.min(suffix.len())]).to_ascii_lowercase();

        let srv = McpServer {
            id: McpServerId::new_at(gw_now),
            slug: srv_slug,
            name: "Delegated GitHub MCP".to_owned(),
            upstream_url: "https://github-mcp.example.com/mcp".to_owned(),
            auth_type: McpAuthType::OauthDelegated,
            kek_version: None,
            encrypted_credentials: None,
            enabled: true,
            timeout_secs: 30,
            allowed_roles: vec![],
            allowed_tools: vec![],
            denied_tools: vec![],
            created_at: gw_now,
            updated_at: gw_now,
        };

        let bundle_a = McpAccessBundle {
            id: McpAccessBundleId::new_at(gw_now),
            slug: bundle_slug_a.clone(),
            name: "Engineering Read-Only".to_owned(),
            description: Some("Read-only tools for engineers".to_owned()),
            enabled: true,
            server_ids: vec![srv.id],
            allowed_roles: vec!["user".to_owned()],
            allowed_user_ids: vec![user.id],
            allow_tools: vec!["read_*".to_owned()],
            deny_tools: vec!["delete_*".to_owned()],
            step_up_tools: vec!["deploy_*".to_owned()],
            created_at: gw_now,
            updated_at: gw_now,
        };
        let bundle_b = McpAccessBundle {
            id: McpAccessBundleId::new_at(gw_now + Duration::seconds(1)),
            slug: bundle_slug_b.clone(),
            name: "Disabled Bundle".to_owned(),
            description: None,
            enabled: false,
            server_ids: vec![],
            allowed_roles: vec![],
            allowed_user_ids: vec![],
            allow_tools: vec![],
            deny_tools: vec![],
            step_up_tools: vec![],
            created_at: gw_now + Duration::seconds(1),
            updated_at: gw_now + Duration::seconds(1),
        };

        let mut tx = storage.begin().await.unwrap();
        tx.create_mcp_server(&srv).await.unwrap();
        tx.create_mcp_access_bundle(&bundle_a).await.unwrap();
        tx.create_mcp_access_bundle(&bundle_b).await.unwrap();
        tx.commit().await.unwrap();

        // Duplicate bundle slug must return Conflict in its own transaction + rollback.
        let mut dup_bundle = bundle_b.clone();
        dup_bundle.id = McpAccessBundleId::new_at(gw_now + Duration::seconds(2));
        dup_bundle.slug = bundle_slug_a.clone();
        let mut tx_dup = storage.begin().await.unwrap();
        assert!(matches!(
            tx_dup.create_mcp_access_bundle(&dup_bundle).await,
            Err(CoreError::Conflict(_))
        ));
        tx_dup.rollback().await.unwrap();

        let mut tx = storage.begin().await.unwrap();
        assert_eq!(
            tx.find_mcp_access_bundle_by_id(bundle_a.id)
                .await
                .unwrap()
                .unwrap(),
            bundle_a
        );
        assert_eq!(
            tx.find_mcp_access_bundle_by_slug(&bundle_slug_b)
                .await
                .unwrap()
                .unwrap(),
            bundle_b
        );
        let all_bundles = tx.list_mcp_access_bundles().await.unwrap();
        assert!(all_bundles.iter().any(|b| b.id == bundle_a.id));
        assert!(all_bundles.iter().any(|b| b.id == bundle_b.id));

        let mut updated_bundle = bundle_a.clone();
        updated_bundle.name = "Engineering Updated".to_owned();
        updated_bundle.step_up_tools = vec!["deploy_*".to_owned(), "admin_*".to_owned()];
        updated_bundle.updated_at = gw_now + Duration::seconds(5);
        assert!(tx.update_mcp_access_bundle(&updated_bundle).await.unwrap());
        assert_eq!(
            tx.find_mcp_access_bundle_by_id(bundle_a.id)
                .await
                .unwrap()
                .unwrap(),
            updated_bundle
        );

        // Per-user delegated OAuth connection CRUD + upsert semantics.
        let conn = UserMcpConnection {
            id: UserMcpConnectionId::new_at(gw_now),
            user_id: user.id,
            mcp_server_id: srv.id,
            kek_version: 1,
            encrypted_credentials: vec![10, 20, 30, 40],
            external_account_label: Some("alice@github".to_owned()),
            expires_at: Some(gw_now + Duration::hours(1)),
            created_at: gw_now,
            updated_at: gw_now,
        };
        tx.upsert_user_mcp_connection(&conn).await.unwrap();
        assert_eq!(
            tx.find_user_mcp_connection(user.id, srv.id)
                .await
                .unwrap()
                .unwrap(),
            conn
        );

        let mut refreshed_conn = conn.clone();
        refreshed_conn.id = UserMcpConnectionId::new_at(gw_now + Duration::seconds(3));
        refreshed_conn.encrypted_credentials = vec![50, 60, 70, 80];
        refreshed_conn.external_account_label = Some("alice-work@github".to_owned());
        refreshed_conn.updated_at = gw_now + Duration::seconds(3);
        tx.upsert_user_mcp_connection(&refreshed_conn)
            .await
            .unwrap();
        let after_upsert = tx
            .find_user_mcp_connection(user.id, srv.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after_upsert.id, conn.id);
        assert_eq!(after_upsert.encrypted_credentials, vec![50, 60, 70, 80]);
        assert_eq!(
            after_upsert.external_account_label.as_deref(),
            Some("alice-work@github")
        );

        let user_conns = tx.list_user_mcp_connections(user.id).await.unwrap();
        assert_eq!(user_conns.len(), 1);
        assert_eq!(user_conns[0].mcp_server_id, srv.id);

        // Paginated global listing (`list_all_user_mcp_connections`) returns deterministic order.
        let all_page = tx.list_all_user_mcp_connections(10, 0).await.unwrap();
        assert!(all_page.total >= 1);
        assert!(
            all_page
                .items
                .iter()
                .any(|c| c.user_id == user.id && c.mcp_server_id == srv.id)
        );
        let past_end = tx
            .list_all_user_mcp_connections(10, all_page.total)
            .await
            .unwrap();
        assert!(past_end.items.is_empty());
        assert_eq!(past_end.total, all_page.total);

        assert!(
            tx.delete_user_mcp_connection(user.id, srv.id)
                .await
                .unwrap()
        );
        assert!(
            !tx.delete_user_mcp_connection(user.id, srv.id)
                .await
                .unwrap()
        );
        assert!(
            tx.find_user_mcp_connection(user.id, srv.id)
                .await
                .unwrap()
                .is_none()
        );

        assert!(tx.delete_mcp_access_bundle(bundle_a.id).await.unwrap());
        assert!(!tx.delete_mcp_access_bundle(bundle_a.id).await.unwrap());
        assert!(tx.delete_mcp_access_bundle(bundle_b.id).await.unwrap());
        assert!(tx.delete_mcp_server(srv.id).await.unwrap());
        tx.commit().await.unwrap();
    }
}
