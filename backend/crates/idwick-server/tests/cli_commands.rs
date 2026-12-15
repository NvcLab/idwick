#![allow(clippy::unwrap_used, clippy::expect_used)]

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
