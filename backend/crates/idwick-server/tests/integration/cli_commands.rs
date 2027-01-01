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
async fn dev_auto_port_falls_back_when_requested_port_is_occupied() {
    use idwick_server::cli::bind_listener_with_auto_port;

    let blocker = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let occupied_port = blocker.local_addr().unwrap().port();

    // Without auto_fallback, binding an occupied port must fail.
    assert!(
        bind_listener_with_auto_port("127.0.0.1", occupied_port, false)
            .await
            .is_err()
    );

    // With auto_fallback (used by `serve --dev`), a free loopback port is selected automatically.
    let (listener, actual_port) = bind_listener_with_auto_port("127.0.0.1", occupied_port, true)
        .await
        .unwrap();
    assert_ne!(actual_port, occupied_port);
    assert!(listener.local_addr().unwrap().ip().is_loopback());

    // Explicit port 0 also selects a free loopback port.
    let (ephemeral_listener, ephemeral_port) = bind_listener_with_auto_port("127.0.0.1", 0, false)
        .await
        .unwrap();
    assert_ne!(ephemeral_port, 0);
    assert!(ephemeral_listener.local_addr().unwrap().ip().is_loopback());

    drop(blocker);
}

#[test]
fn rewrite_dev_issuer_port_updates_only_loopback_http_issuers() {
    use idwick_server::cli::rewrite_dev_issuer_port;

    assert_eq!(
        rewrite_dev_issuer_port("http://127.0.0.1:8080", 8081),
        "http://127.0.0.1:8081"
    );
    assert_eq!(
        rewrite_dev_issuer_port("http://localhost:8080/", 9091),
        "http://localhost:9091"
    );
    assert_eq!(
        rewrite_dev_issuer_port("https://auth.example.com", 8081),
        "https://auth.example.com"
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

fn parse_dotenv_pairs(content: &str) -> Vec<(String, String)> {
    content
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return None;
            }
            let (k, v) = trimmed.split_once('=')?;
            let unquoted = v
                .trim()
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or_else(|| v.trim());
            Some((k.trim().to_owned(), unquoted.to_owned()))
        })
        .collect()
}

#[test]
fn cli_init_non_interactive_and_extended_doctor_on_sqlite() {
    let bin = env!("CARGO_BIN_EXE_idwick");
    let tmp = std::env::temp_dir().join(format!("idwick-cli-init-e2e-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&tmp).unwrap();

    let config_path = tmp.join("config.yml");
    let env_path = tmp.join(".env");
    let db_path = tmp.join("data").join("idwick.db");
    let db_url = format!("sqlite://{}", db_path.display());

    let init_out = Command::new(bin)
        .args([
            "--config",
            config_path.to_str().unwrap(),
            "init",
            "--non-interactive",
            "--backend",
            "sqlite",
            "--issuer",
            "http://127.0.0.1:8080",
            "--database-url",
            &db_url,
            "--env-file",
            env_path.to_str().unwrap(),
        ])
        .env_clear()
        .output()
        .unwrap();

    assert!(
        init_out.status.success(),
        "idwick init failed: stdout={} stderr={}",
        String::from_utf8_lossy(&init_out.stdout),
        String::from_utf8_lossy(&init_out.stderr)
    );
    assert!(config_path.is_file());
    assert!(env_path.is_file());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&env_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, ".env file must have 0600 permissions");
    }

    let env_body = std::fs::read_to_string(&env_path).unwrap();
    let env_pairs = parse_dotenv_pairs(&env_body);
    let combined_init = format!(
        "{}{}",
        String::from_utf8_lossy(&init_out.stdout),
        String::from_utf8_lossy(&init_out.stderr)
    );

    for secret_key in ["MASTER_ENCRYPTION_KEY", "COOKIE_SECRET", "CSRF_SECRET"] {
        let secret_val = env_pairs
            .iter()
            .find(|(k, _)| k == secret_key)
            .map(|(_, v)| v.as_str())
            .expect("generated secret key missing from .env");
        assert!(secret_val.len() >= 32);
        assert!(
            !combined_init.contains(secret_val),
            "idwick init must never echo {secret_key} to stdout/stderr"
        );
    }

    // Re-running without --force must fail
    let second_init = Command::new(bin)
        .args([
            "--config",
            config_path.to_str().unwrap(),
            "init",
            "--non-interactive",
            "--env-file",
            env_path.to_str().unwrap(),
        ])
        .env_clear()
        .output()
        .unwrap();
    assert!(!second_init.status.success());

    // Run extended `idwick doctor --json` with the generated config.yml + .env
    let mut doctor_cmd = Command::new(bin);
    doctor_cmd
        .args([
            "--config",
            config_path.to_str().unwrap(),
            "doctor",
            "--json",
        ])
        .env_clear();
    for (k, v) in &env_pairs {
        doctor_cmd.env(k, v);
    }
    let doctor_out = doctor_cmd.output().unwrap();
    assert!(
        doctor_out.status.success(),
        "idwick doctor --json failed: stdout={} stderr={}",
        String::from_utf8_lossy(&doctor_out.stdout),
        String::from_utf8_lossy(&doctor_out.stderr)
    );

    let report: serde_json::Value = serde_json::from_slice(&doctor_out.stdout).unwrap();
    assert_eq!(report["failures"], 0);
    let check_names: Vec<&str> = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["name"].as_str())
        .collect();
    for expected in [
        "config",
        "posture.issuer_https",
        "posture.topology",
        "storage.sqlite_dir",
        "storage",
        "crypto.kek",
        "crypto.jwks",
        "cache",
        "smtp",
        "geoip",
    ] {
        assert!(
            check_names.contains(&expected),
            "missing expected doctor check '{expected}' in {check_names:?}"
        );
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cli_client_create_and_list_on_sqlite_wal() {
    let bin = env!("CARGO_BIN_EXE_idwick");
    let tmp = std::env::temp_dir().join(format!("idwick-cli-client-e2e-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&tmp).unwrap();

    let db_path = tmp.join("idwick.db");
    let db_url = format!("sqlite://{}", db_path.display());
    let kek = generate_master_key(KekFormat::Hex).unwrap();

    // Create a confidential client
    let create_conf = Command::new(bin)
        .args([
            "client",
            "create",
            "--client-id",
            "my-backend",
            "--name",
            "My Backend",
            "--confidential",
            "--redirect-uri",
            "https://app.example.com/callback",
            "--scope",
            "openid",
            "--scope",
            "email",
            "--grant",
            "authorization_code",
            "--grant",
            "refresh_token",
        ])
        .env_clear()
        .env("DATABASE_URL", &db_url)
        .env("CACHE_BACKEND", "memory")
        .env("OIDC_ISSUER", "https://auth.example.com")
        .env(
            "MASTER_ENCRYPTION_KEY",
            idwick_core::ExposeSecret::expose_secret(&kek),
        )
        .output()
        .unwrap();

    assert!(
        create_conf.status.success(),
        "client create failed: stderr={}",
        String::from_utf8_lossy(&create_conf.stderr)
    );
    let conf_stdout = String::from_utf8(create_conf.stdout).unwrap();
    assert!(conf_stdout.contains("OIDC_ISSUER=https://auth.example.com"));
    assert!(conf_stdout.contains("OIDC_CLIENT_ID=my-backend"));
    assert!(conf_stdout.contains("OIDC_CLIENT_SECRET="));
    assert!(conf_stdout.contains("OIDC_REDIRECT_URI=https://app.example.com/callback"));

    // Create a public preset client (opencloud)
    let create_pub = Command::new(bin)
        .args([
            "client",
            "create",
            "--preset",
            "opencloud",
            "--app-url",
            "https://files.example.com",
        ])
        .env_clear()
        .env("DATABASE_URL", &db_url)
        .env("CACHE_BACKEND", "memory")
        .env("OIDC_ISSUER", "https://auth.example.com")
        .env(
            "MASTER_ENCRYPTION_KEY",
            idwick_core::ExposeSecret::expose_secret(&kek),
        )
        .output()
        .unwrap();
    assert!(
        create_pub.status.success(),
        "preset client create failed: stderr={}",
        String::from_utf8_lossy(&create_pub.stderr)
    );
    let pub_stdout = String::from_utf8(create_pub.stdout).unwrap();
    assert!(pub_stdout.contains("OIDC_CLIENT_ID=opencloud-web"));
    assert!(!pub_stdout.contains("OIDC_CLIENT_SECRET="));

    // List clients as table
    let list_table = Command::new(bin)
        .args(["client", "list"])
        .env_clear()
        .env("DATABASE_URL", &db_url)
        .env("CACHE_BACKEND", "memory")
        .env("OIDC_ISSUER", "https://auth.example.com")
        .env(
            "MASTER_ENCRYPTION_KEY",
            idwick_core::ExposeSecret::expose_secret(&kek),
        )
        .output()
        .unwrap();
    assert!(list_table.status.success());
    let table_stdout = String::from_utf8(list_table.stdout).unwrap();
    assert!(table_stdout.contains("my-backend"));
    assert!(table_stdout.contains("opencloud-web"));
    assert!(table_stdout.contains("confidential"));
    assert!(table_stdout.contains("public"));

    // List clients as JSON (must never contain secret hashes)
    let list_json = Command::new(bin)
        .args(["client", "list", "--json"])
        .env_clear()
        .env("DATABASE_URL", &db_url)
        .env("CACHE_BACKEND", "memory")
        .env("OIDC_ISSUER", "https://auth.example.com")
        .env(
            "MASTER_ENCRYPTION_KEY",
            idwick_core::ExposeSecret::expose_secret(&kek),
        )
        .output()
        .unwrap();
    assert!(list_json.status.success());
    let json_stdout = String::from_utf8(list_json.stdout).unwrap();
    assert!(!json_stdout.contains("client_secret_hash"));
    let parsed: Vec<serde_json::Value> = serde_json::from_str(&json_stdout).unwrap();
    assert_eq!(parsed.len(), 2);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn cli_token_inspect_local_and_verified_against_jwks() {
    use axum::routing::get;
    use axum::{Json, Router};
    use idwick_core::ids::KeyId;
    use idwick_crypto::{JwkSet, SigningAlgorithm, generate_ed25519_keypair, sign_jwt};
    use serde_json::json;

    let bin = env!("CARGO_BIN_EXE_idwick");
    let kid = KeyId::new("cli-inspect-kid").unwrap();
    let (pub_jwk, priv_key) = generate_ed25519_keypair(&kid).unwrap();

    // Start a tiny local HTTP server exposing /.well-known/jwks.json
    let jwks = JwkSet {
        keys: vec![pub_jwk],
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");
    let app = Router::new().route(
        "/.well-known/jwks.json",
        get(move || {
            let body = jwks.clone();
            async move { Json(body) }
        }),
    );
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let now_ts = time::OffsetDateTime::now_utc().unix_timestamp();
    let claims = json!({
        "sub": "user-42",
        "iss": issuer,
        "aud": "my-app",
        "scope": "openid profile",
        "iat": now_ts - 10,
        "exp": now_ts + 600,
    });
    let jwt = sign_jwt(&kid, SigningAlgorithm::EdDsa, &priv_key, &claims).unwrap();

    // 1. Local unverified inspect
    let local_out = Command::new(bin)
        .args(["token", "inspect", &jwt, "--json"])
        .output()
        .unwrap();
    assert!(
        local_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&local_out.stderr)
    );
    let local_json: serde_json::Value = serde_json::from_slice(&local_out.stdout).unwrap();
    assert_eq!(local_json["signature_status"], "unverified");
    assert_eq!(local_json["sub"], "user-42");
    assert_eq!(local_json["scope"], "openid profile");
    assert_eq!(local_json["expiration_status"], "valid");
    assert!(
        !String::from_utf8_lossy(&local_out.stdout).contains(&jwt),
        "raw JWT must not be echoed in output"
    );

    // 2. Verified inspect against local JWKS via --issuer
    let bin_path = bin.to_owned();
    let jwt_clone = jwt.clone();
    let issuer_clone = issuer.clone();
    let verified_out = tokio::task::spawn_blocking(move || {
        Command::new(bin_path)
            .args([
                "token",
                "inspect",
                &jwt_clone,
                "--issuer",
                &issuer_clone,
                "--json",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        verified_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&verified_out.stderr)
    );
    let verified_json: serde_json::Value = serde_json::from_slice(&verified_out.stdout).unwrap();
    assert_eq!(verified_json["signature_status"], "verified");

    server.abort();
}
