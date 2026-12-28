use std::process::Command;

use idwick_core::secrets::SecretString;
use idwick_crypto::{KekFormat, generate_master_key, parse_master_key};

#[test]
fn generate_master_key_outputs_valid_unique_hex_and_base64_keys() {
    let hex1 = generate_master_key(KekFormat::Hex).unwrap();
    let hex2 = generate_master_key(KekFormat::Hex).unwrap();
    let b64 = generate_master_key(KekFormat::Base64).unwrap();

    let parsed1 = parse_master_key(&hex1).unwrap();
    let parsed2 = parse_master_key(&hex2).unwrap();
    let _parsed_b64 = parse_master_key(&b64).unwrap();

    assert_ne!(
        idwick_core::ExposeSecret::expose_secret(&parsed1),
        idwick_core::ExposeSecret::expose_secret(&parsed2),
        "generated KEKs must be cryptographically random and unique"
    );
}

#[test]
fn cli_keys_generate_kek_produces_parseable_hex_and_base64() {
    let bin = env!("CARGO_BIN_EXE_idwick");

    let hex_out = Command::new(bin)
        .args(["keys", "generate-kek"])
        .output()
        .unwrap();
    assert!(
        hex_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&hex_out.stderr)
    );
    let hex_key = String::from_utf8(hex_out.stdout).unwrap();
    let hex_trimmed = hex_key.trim();
    assert_eq!(hex_trimmed.len(), 64);
    assert!(parse_master_key(&SecretString::from(hex_trimmed.to_owned())).is_ok());

    let b64_out = Command::new(bin)
        .args(["keys", "generate-kek", "--format", "base64"])
        .output()
        .unwrap();
    assert!(
        b64_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&b64_out.stderr)
    );
    let b64_key = String::from_utf8(b64_out.stdout).unwrap();
    let b64_trimmed = b64_key.trim();
    assert_eq!(b64_trimmed.len(), 44);
    assert!(parse_master_key(&SecretString::from(b64_trimmed.to_owned())).is_ok());
}

#[test]
fn cli_doctor_fails_fast_without_leaking_secret_values() {
    let bin = env!("CARGO_BIN_EXE_idwick");
    let sentinel_secret = "super-secret-invalid-kek-value-never-log";

    let out = Command::new(bin)
        .arg("doctor")
        .env_clear()
        .env(
            "DATABASE_URL",
            "postgres://idwick:db-secret-pass@127.0.0.1:1/idwick",
        )
        .env("VALKEY_URL", "redis://:cache-secret-pass@127.0.0.1:1")
        .env("MASTER_ENCRYPTION_KEY", sentinel_secret)
        .output()
        .unwrap();

    assert!(
        !out.status.success(),
        "doctor must fail when MASTER_ENCRYPTION_KEY is invalid"
    );

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!combined.contains(sentinel_secret));
    assert!(!combined.contains("db-secret-pass"));
    assert!(!combined.contains("cache-secret-pass"));
}

#[tokio::test]
async fn cli_admin_promote_demote_enforces_last_admin_and_writes_audit_log() {
    use idwick_core::clock::{Clock, FakeClock};
    use idwick_core::domain::{User, UserRole};
    use idwick_core::ids::UserId;
    use idwick_core::ports::{AuditLogFilter, Storage};
    use idwick_server::cli::change_user_role_cli;
    use idwick_storage::MemoryStorage;
    use serde_json::json;
    use time::OffsetDateTime;

    let clock = FakeClock::new(OffsetDateTime::from_unix_timestamp(1_750_000_000).unwrap());
    let storage = MemoryStorage::new();
    let now = clock.now();

    let alice = User {
        id: UserId::new_at(now),
        username: Some("alice".to_owned()),
        display_name: None,
        avatar_url: None,
        email: Some("Alice@Example.com".to_owned()),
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
    let bob = User {
        id: UserId::new_at(now),
        username: Some("bob".to_owned()),
        display_name: None,
        avatar_url: None,
        email: Some("bob@example.com".to_owned()),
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
    let mut tx = storage.begin().await.unwrap();
    tx.create_user(&alice).await.unwrap();
    tx.create_user(&bob).await.unwrap();
    tx.commit().await.unwrap();

    // Promote Alice by case-insensitive email
    let res = change_user_role_cli(&storage, &clock, "alice@example.com", UserRole::Admin)
        .await
        .unwrap();
    assert_eq!(res.user_id, alice.id);
    assert_eq!(res.old_role, UserRole::User);
    assert_eq!(res.new_role, UserRole::Admin);

    // Demoting Alice when she is the sole admin must fail
    let err = change_user_role_cli(
        &storage,
        &clock,
        &alice.id.as_uuid().to_string(),
        UserRole::User,
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("last remaining administrator"),
        "unexpected error: {err}"
    );

    // Promote Bob by UUID, then demote Alice succeeds
    change_user_role_cli(
        &storage,
        &clock,
        &bob.id.as_uuid().to_string(),
        UserRole::Admin,
    )
    .await
    .unwrap();
    let demoted = change_user_role_cli(&storage, &clock, "alice@example.com", UserRole::User)
        .await
        .unwrap();
    assert_eq!(demoted.new_role, UserRole::User);

    // Verify transactional audit logs were persisted
    let mut tx = storage.begin().await.unwrap();
    let logs = tx
        .list_audit_logs(&AuditLogFilter {
            limit: 20,
            ..Default::default()
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(logs.total, 3);
    assert!(
        logs.items
            .iter()
            .any(|e| e.event_type == "admin.role_promoted")
    );
    assert!(
        logs.items
            .iter()
            .any(|e| e.event_type == "admin.role_demoted")
    );
}

#[test]
fn cli_serve_dev_refuses_non_loopback_or_production_issuer() {
    use idwick_server::cli::validate_dev_mode_safety;

    assert!(validate_dev_mode_safety("127.0.0.1", "http://127.0.0.1:8080", false).is_ok());
    assert!(validate_dev_mode_safety("localhost", "http://localhost:8080", false).is_ok());
    assert!(validate_dev_mode_safety("0.0.0.0", "http://127.0.0.1:8080", false).is_err());
    assert!(validate_dev_mode_safety("127.0.0.1", "https://auth.example.com", false).is_err());
    assert!(validate_dev_mode_safety("0.0.0.0", "https://auth.example.com", true).is_ok());

    // End-to-end binary invocation check
    let bin = env!("CARGO_BIN_EXE_idwick");
    let out = Command::new(bin)
        .args(["serve", "--dev"])
        .env_clear()
        .env("OIDC_ISSUER", "https://auth.example.com")
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "idwick serve --dev must refuse production https:// issuer"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("refusing to start --dev mode"),
        "unexpected stderr: {stderr}"
    );
}

#[tokio::test]
async fn dev_sandbox_seed_and_mock_provider_create_admin_session() {
    use idwick_core::clock::FakeClock;
    use idwick_core::domain::UserRole;
    use idwick_core::ids::ClientId;
    use idwick_core::ports::{
        IdentityProvider, ProviderAuthCompleteRequest, ProviderAuthStartRequest, Storage,
    };
    use idwick_providers::DevMockProvider;
    use idwick_server::cli::{DEV_SANDBOX_CLIENT_ID, seed_dev_sandbox};
    use idwick_storage::MemoryStorage;
    use time::OffsetDateTime;

    let clock = FakeClock::new(OffsetDateTime::from_unix_timestamp(1_750_000_000).unwrap());
    let storage = MemoryStorage::new();

    let admin_id = seed_dev_sandbox(&storage, &clock).await.unwrap();
    // Idempotent second call returns same dev admin
    let admin_id_2 = seed_dev_sandbox(&storage, &clock).await.unwrap();
    assert_eq!(admin_id, admin_id_2);

    let mut tx = storage.begin().await.unwrap();
    let client = tx
        .find_oauth_client(&ClientId::new(DEV_SANDBOX_CLIENT_ID).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(client.is_public);
    let user = tx.find_user_by_id(admin_id).await.unwrap().unwrap();
    assert_eq!(user.role, UserRole::Admin);
    tx.commit().await.unwrap();

    let provider = DevMockProvider::new();
    let start = provider
        .start_auth(&ProviderAuthStartRequest {
            redirect_uri: "http://127.0.0.1:8080/api/v1/auth/dev/callback".to_owned(),
            state: "st-1".to_owned(),
            nonce: "n-1".to_owned(),
            code_challenge: "cc-1".to_owned(),
            prompt: None,
        })
        .await
        .unwrap();
    assert!(start.authorization_url.contains("state=st-1"));

    let ext = provider
        .complete_auth(&ProviderAuthCompleteRequest {
            code: SecretString::from("dev-admin".to_owned()),
            redirect_uri: "http://127.0.0.1:8080/api/v1/auth/dev/callback".to_owned(),
            code_verifier: SecretString::from("v".to_owned()),
            expected_nonce: "n-1".to_owned(),
        })
        .await
        .unwrap();
    assert_eq!(ext.provider, "dev");
    assert_eq!(ext.provider_user_id, "dev-admin");
}

#[test]
fn cli_keys_rotate_accepts_alg_flag_with_eddsa_es256_rs256() {
    let bin = env!("CARGO_BIN_EXE_idwick");

    let help_out = Command::new(bin)
        .args(["keys", "rotate", "--help"])
        .output()
        .unwrap();
    assert!(
        help_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&help_out.stderr)
    );
    let help_text = String::from_utf8(help_out.stdout).unwrap();
    assert!(
        help_text.contains("--alg"),
        "expected --alg flag in `idwick keys rotate --help`, got:\n{help_text}"
    );
    for alg in ["eddsa", "es256", "rs256"] {
        assert!(
            help_text.contains(alg),
            "expected `{alg}` value in `idwick keys rotate --help`, got:\n{help_text}"
        );
    }

    // Invalid algorithm value must be rejected by CLI argument parsing.
    let invalid_out = Command::new(bin)
        .args(["keys", "rotate", "--alg", "hs256"])
        .output()
        .unwrap();
    assert!(
        !invalid_out.status.success(),
        "idwick keys rotate --alg hs256 must fail"
    );
    let stderr = String::from_utf8_lossy(&invalid_out.stderr);
    assert!(
        stderr.contains("invalid value") || stderr.contains("possible values"),
        "expected clap validation error for invalid --alg, got: {stderr}"
    );
}

#[tokio::test]
async fn keys_rotate_for_es256_and_rs256_rotates_target_alg_and_writes_audit_log() {
    use std::sync::Arc;

    use idwick_core::clock::{Clock, FakeClock};
    use idwick_core::ports::{AuditLogFilter, KeyCipher, Storage};
    use idwick_crypto::{AesGcmCipher, KeyManager, KeyRotationPolicy, SigningAlgorithm};
    use idwick_storage::MemoryStorage;
    use time::{Duration, OffsetDateTime};

    const TEST_KEK_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    let storage = Arc::new(MemoryStorage::new());
    let fake_clock = Arc::new(FakeClock::new(
        OffsetDateTime::from_unix_timestamp(1_767_225_600).unwrap(),
    ));
    let clock: Arc<dyn Clock> = fake_clock.clone();
    let cipher: Arc<dyn KeyCipher> =
        Arc::new(AesGcmCipher::from_single_key(1, &SecretString::from(TEST_KEK_HEX)).unwrap());
    let policy = KeyRotationPolicy::from_secs(SigningAlgorithm::EdDsa, 3600, 600, 60).unwrap();
    let key_manager = KeyManager::new(storage.clone(), cipher, clock, policy);

    let initial_keys = key_manager.bootstrap().await.unwrap();
    assert_eq!(initial_keys.len(), 3);
    let initial_eddsa_kid = initial_keys
        .iter()
        .find(|k| k.algorithm == "EdDSA")
        .unwrap()
        .kid
        .clone();
    let initial_es256_kid = initial_keys
        .iter()
        .find(|k| k.algorithm == "ES256")
        .unwrap()
        .kid
        .clone();
    let initial_rs256_kid = initial_keys
        .iter()
        .find(|k| k.algorithm == "RS256")
        .unwrap()
        .kid
        .clone();

    fake_clock.advance(Duration::seconds(10));
    let es256_rot = key_manager
        .rotate_for(SigningAlgorithm::Es256)
        .await
        .unwrap();
    assert_eq!(
        es256_rot.previous_active_kid,
        Some(initial_es256_kid.clone())
    );
    assert_ne!(es256_rot.new_active_kid, initial_es256_kid);

    fake_clock.advance(Duration::seconds(10));
    let rs256_rot = key_manager
        .rotate_for(SigningAlgorithm::Rs256)
        .await
        .unwrap();
    assert_eq!(
        rs256_rot.previous_active_kid,
        Some(initial_rs256_kid.clone())
    );
    assert_ne!(rs256_rot.new_active_kid, initial_rs256_kid);

    // EdDSA active key must remain untouched.
    let mut tx = storage.begin().await.unwrap();
    let current_eddsa = tx.find_active_signing_key("EdDSA").await.unwrap().unwrap();
    assert_eq!(current_eddsa.kid, initial_eddsa_kid);

    let current_es256 = tx.find_active_signing_key("ES256").await.unwrap().unwrap();
    assert_eq!(current_es256.kid, es256_rot.new_active_kid);

    let current_rs256 = tx.find_active_signing_key("RS256").await.unwrap().unwrap();
    assert_eq!(current_rs256.kid, rs256_rot.new_active_kid);

    // Verify `keys.signing_key_rotated` audit log entries for ES256 and RS256.
    let logs = tx
        .list_audit_logs(&AuditLogFilter {
            event_type: Some("keys.signing_key_rotated".to_owned()),
            limit: 20,
            ..Default::default()
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();

    assert_eq!(logs.total, 2);
    let es_log = logs
        .items
        .iter()
        .find(|entry| entry.metadata["algorithm"] == "ES256")
        .expect("missing ES256 keys.signing_key_rotated audit log entry");
    assert_eq!(
        es_log.metadata["new_active_kid"],
        es256_rot.new_active_kid.as_str()
    );
    assert_eq!(
        es_log.metadata["previous_active_kid"],
        initial_es256_kid.as_str()
    );

    let rs_log = logs
        .items
        .iter()
        .find(|entry| entry.metadata["algorithm"] == "RS256")
        .expect("missing RS256 keys.signing_key_rotated audit log entry");
    assert_eq!(
        rs_log.metadata["new_active_kid"],
        rs256_rot.new_active_kid.as_str()
    );
    assert_eq!(
        rs_log.metadata["previous_active_kid"],
        initial_rs256_kid.as_str()
    );
}
