//! Security and end-to-end integration tests for Issue #163 & Issue #239:
//! - Zero-downtime `idwick keys rotate-kek` across all 8 KEK-encrypted stores + `idwick doctor`
//! - Declarative non-secret `idwick config export` and validated atomic `idwick config import`
//!   (including v0.9 OAuthClient PAR/PAT/MCP resource indicators & governance settings)
//!
//! Runs against BOTH `MemoryStorage` and real temp-file `SqliteStorage` (WAL), plus
//! subprocess binary E2E tests via `CARGO_BIN_EXE_idwick`.

use std::collections::{BTreeMap, HashMap};
#[cfg(feature = "sqlite")]
use std::process::Command;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use idwick_core::ExposeSecret;
use idwick_core::clock::{Clock, FakeClock};
use idwick_core::domain::{
    AccountDeletionMode, CustomClaimMapping, CustomClaimSource, CustomClaimsConfig,
    DEFAULT_OUTBOX_MAX_ATTEMPTS, DcrMode, McpAuthType, McpServer, OAuthClient,
    OUTBOX_TOPIC_EMAIL_INVITE, OUTBOX_TOPIC_SECURITY_ALERT_NEW_LOGIN, OUTBOX_TOPIC_WEBHOOK,
    OutboxEvent, OutboxStatus, RegistrationInvite, RegistrationMode, Session, SigningAlgorithm,
    SmtpTlsMode, StoredEmailSmtpConfig, StoredGovernanceSettings, TelegramBot, User,
    UserAccountStatus, UserCredential, UserMcpConnection, UserRole, WebhookEndpoint,
};
use idwick_core::ids::{
    ClientId, CredentialId, InviteId, McpServerId, OutboxEventId, SessionId, TelegramBotId, UserId,
    UserMcpConnectionId, WebhookEndpointId,
};
use idwick_core::ports::{AuditLogFilter, KeyCipher, Storage};
use idwick_core::secrets::{SecretBox, SecretString};
use idwick_crypto::{
    AesGcmCipher, JwtValidation, KeyManager, KeyRotationPolicy, decrypt_totp_secret,
    encrypt_totp_secret, generate_totp_code_at, generate_totp_secret, hash_client_secret,
    jwt_algorithm, verify_client_secret_hash, verify_totp_code_at,
};
use idwick_server::cli::{
    CONFIG_SCHEMA_VERSION, ConfigExportFormat, ConfigImportOptions, KekRotateOptions,
    ResourceDiffAction, export_config_cli, format_kek_doctor_status, format_kek_rotate_report,
    import_config_cli_with_env, inspect_kek_state, rotate_kek_cli, serialize_config,
    write_secrets_file_atomic,
};
use idwick_storage::MemoryStorage;
#[cfg(feature = "sqlite")]
use idwick_storage::SqliteStorage;
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// Programmatic dummy 256-bit hex KEKs (avoids high-entropy static literals for gitleaks hygiene).
fn dummy_kek(ch: char) -> SecretString {
    SecretString::from(ch.to_string().repeat(64))
}

fn build_cipher_v1() -> AesGcmCipher {
    AesGcmCipher::from_single_key(1, &dummy_kek('a')).unwrap()
}

fn build_cipher_v2_with_v1() -> AesGcmCipher {
    let mut keys = BTreeMap::new();
    keys.insert(1, dummy_kek('a'));
    keys.insert(2, dummy_kek('b'));
    AesGcmCipher::from_versioned_keys(2, &keys).unwrap()
}

fn build_cipher_v2_only() -> AesGcmCipher {
    AesGcmCipher::from_single_key(2, &dummy_kek('b')).unwrap()
}

#[cfg(feature = "sqlite")]
struct TempSqliteDb {
    dir: std::path::PathBuf,
    db_path: std::path::PathBuf,
}

#[cfg(feature = "sqlite")]
impl TempSqliteDb {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("idwick-ops-cli-{label}-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("idwick.db");
        Self { dir, db_path }
    }

    fn url(&self) -> String {
        format!("sqlite://{}", self.db_path.display())
    }
}

#[cfg(feature = "sqlite")]
impl Drop for TempSqliteDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct TestClaims {
    sub: String,
    exp: usize,
}

async fn run_kek_rotation_suite(storage: Arc<dyn Storage>) {
    let now = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
    let clock = Arc::new(FakeClock::new(now));
    let cipher_v1: Arc<dyn KeyCipher> = Arc::new(build_cipher_v1());

    // 1. Seed signing_keys (active EdDSA + verify_only ES256) under KEK v1.
    let policy = KeyRotationPolicy::from_secs(SigningAlgorithm::EdDsa, 900, 300, 60).unwrap();
    let km_v1 = KeyManager::new(
        Arc::clone(&storage),
        Arc::clone(&cipher_v1),
        Arc::clone(&clock) as Arc<dyn Clock>,
        policy,
    );
    km_v1.bootstrap().await.unwrap();
    km_v1.rotate_for(SigningAlgorithm::Es256).await.unwrap();

    // 2. Seed telegram_bots under KEK v1.
    let tg_token_plain = "123456:TEST_BOT_TOKEN_V1";
    let (tg_v, tg_ct) = cipher_v1.encrypt(tg_token_plain.as_bytes()).unwrap();
    assert_eq!(tg_v, 1);
    let tg_bot = TelegramBot {
        bot_id: TelegramBotId::new("ops-bot").unwrap(),
        bot_username: "ops_test_bot".to_owned(),
        kek_version: tg_v,
        bot_token_encrypted: tg_ct,
        enabled: true,
        created_at: now,
        updated_at: now,
    };

    // 3. Seed email_smtp_config with encrypted password under KEK v1.
    let smtp_pass_plain = "smtp-super-secret-pass-v1";
    let (smtp_v, smtp_ct) = cipher_v1.encrypt(smtp_pass_plain.as_bytes()).unwrap();
    let smtp_cfg = StoredEmailSmtpConfig {
        enabled: true,
        host: "smtp.example.com".to_owned(),
        port: 587,
        username: Some("mailer".to_owned()),
        kek_version: Some(smtp_v),
        password_encrypted: Some(smtp_ct),
        tls_mode: SmtpTlsMode::Starttls,
        from_address: "noreply@example.com".to_owned(),
        from_name: Some("Idwick Ops".to_owned()),
        timeout_secs: 10,
        magic_link_enabled: true,
        otp_enabled: true,
        updated_at: now,
    };

    // 4. Seed 2 webhook_endpoints under KEK v1.
    let wh_secret_1 = "whsec_test_endpoint_one";
    let wh_secret_2 = "whsec_test_endpoint_two";
    let (wh1_v, wh1_ct) = cipher_v1.encrypt(wh_secret_1.as_bytes()).unwrap();
    let (wh2_v, wh2_ct) = cipher_v1.encrypt(wh_secret_2.as_bytes()).unwrap();
    let wh1 = WebhookEndpoint {
        id: WebhookEndpointId::new_at(now),
        url: "https://hooks.example.com/one".to_owned(),
        events: vec!["user.created".to_owned()],
        signing_secret_encrypted: wh1_ct,
        kek_version: wh1_v,
        enabled: true,
        created_at: now,
        updated_at: now,
    };
    let wh2 = WebhookEndpoint {
        id: WebhookEndpointId::new_at(now + Duration::seconds(1)),
        url: "https://hooks.example.com/two".to_owned(),
        events: vec!["user.deleted".to_owned()],
        signing_secret_encrypted: wh2_ct,
        kek_version: wh2_v,
        enabled: true,
        created_at: now + Duration::seconds(1),
        updated_at: now + Duration::seconds(1),
    };

    // 5. Seed 3 users + 3 TOTP credentials under KEK v1 (tests pagination & batching with batch_size=2).
    let mut totp_seeds = Vec::new();
    let mut totp_cred_ids = Vec::new();
    let mut seeded_user_ids = Vec::new();
    let totp_last_used = now - Duration::minutes(5);
    {
        let mut tx = storage.begin().await.unwrap();
        tx.create_telegram_bot(&tg_bot).await.unwrap();
        tx.upsert_email_smtp_config(&smtp_cfg).await.unwrap();
        tx.create_webhook_endpoint(&wh1).await.unwrap();
        tx.create_webhook_endpoint(&wh2).await.unwrap();

        for idx in 0..3 {
            let ts = now + Duration::seconds(i64::from(idx));
            let uid = UserId::new_at(ts);
            seeded_user_ids.push(uid);
            tx.create_user(&User {
                id: uid,
                username: Some(format!("totp_user_{idx}")),
                display_name: None,
                avatar_url: None,
                email: Some(format!("totp{idx}@example.com")),
                email_verified_at: Some(ts),
                role: UserRole::User,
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
                created_at: ts,
                updated_at: ts,
            })
            .await
            .unwrap();

            let seed = generate_totp_secret().unwrap();
            let blob = encrypt_totp_secret(cipher_v1.as_ref(), &seed).unwrap();
            let cid = CredentialId::new_at(ts);
            tx.create_credential(&UserCredential {
                id: cid,
                user_id: uid,
                kind: "totp".to_owned(),
                external_id: Some(format!("totp:{uid}")),
                label: Some(format!("Authenticator {idx}")),
                transports: vec![],
                backup_eligible: None,
                backup_state: None,
                secret_data: SecretBox::new(blob.into_boxed_slice()),
                created_at: ts,
                last_used_at: Some(totp_last_used),
            })
            .await
            .unwrap();
            totp_seeds.push(seed);
            totp_cred_ids.push(cid);
        }

        // 6. Seed outbox_events:
        //    - email.invite (pending + dead_letter)
        //    - security_alert.new_login (pending + processing + dead_letter)
        //    - non-KEK webhook.deliver (must be ignored safely)
        let invite_code_pending = "INVITE-CODE-PENDING-V1";
        let invite_code_dead = "INVITE-CODE-DEAD-V1";
        let alert_tok_pending = "REVOKE-TOK-PENDING-V1";
        let alert_tok_proc = "REVOKE-TOK-PROC-V1";
        let alert_tok_dead = "REVOKE-TOK-DEAD-V1";

        let (_, inv_p_ct) = cipher_v1.encrypt(invite_code_pending.as_bytes()).unwrap();
        let (_, inv_d_ct) = cipher_v1.encrypt(invite_code_dead.as_bytes()).unwrap();
        let (_, alt_p_ct) = cipher_v1.encrypt(alert_tok_pending.as_bytes()).unwrap();
        let (_, alt_pr_ct) = cipher_v1.encrypt(alert_tok_proc.as_bytes()).unwrap();
        let (_, alt_d_ct) = cipher_v1.encrypt(alert_tok_dead.as_bytes()).unwrap();

        let events = vec![
            (
                OutboxEventId::new_at(now + Duration::seconds(10)),
                OUTBOX_TOPIC_EMAIL_INVITE,
                OutboxStatus::Pending,
                0,
                json!({
                    "invite_id": Uuid::now_v7(),
                    "to": "invitee1@example.com",
                    "code_encrypted": BASE64_STANDARD.encode(&inv_p_ct),
                    "kek_version": 1,
                }),
            ),
            (
                OutboxEventId::new_at(now + Duration::seconds(11)),
                OUTBOX_TOPIC_EMAIL_INVITE,
                OutboxStatus::DeadLetter,
                5,
                json!({
                    "invite_id": Uuid::now_v7(),
                    "to": "invitee2@example.com",
                    "code_encrypted": BASE64_STANDARD.encode(&inv_d_ct),
                    "kek_version": 1,
                }),
            ),
            (
                OutboxEventId::new_at(now + Duration::seconds(12)),
                OUTBOX_TOPIC_SECURITY_ALERT_NEW_LOGIN,
                OutboxStatus::Pending,
                0,
                json!({
                    "channel": "email",
                    "user_id": Uuid::now_v7(),
                    "session_id": Uuid::now_v7(),
                    "revoke_token_encrypted": BASE64_STANDARD.encode(&alt_p_ct),
                    "kek_version": 1,
                }),
            ),
            (
                OutboxEventId::new_at(now + Duration::seconds(13)),
                OUTBOX_TOPIC_SECURITY_ALERT_NEW_LOGIN,
                OutboxStatus::Processing,
                1,
                json!({
                    "channel": "telegram",
                    "user_id": Uuid::now_v7(),
                    "session_id": Uuid::now_v7(),
                    "revoke_token_encrypted": BASE64_STANDARD.encode(&alt_pr_ct),
                    "kek_version": 1,
                }),
            ),
            (
                OutboxEventId::new_at(now + Duration::seconds(14)),
                OUTBOX_TOPIC_SECURITY_ALERT_NEW_LOGIN,
                OutboxStatus::DeadLetter,
                5,
                json!({
                    "channel": "email",
                    "user_id": Uuid::now_v7(),
                    "session_id": Uuid::now_v7(),
                    "revoke_token_encrypted": BASE64_STANDARD.encode(&alt_d_ct),
                    "kek_version": 1,
                }),
            ),
            (
                OutboxEventId::new_at(now + Duration::seconds(15)),
                OUTBOX_TOPIC_WEBHOOK,
                OutboxStatus::Pending,
                0,
                json!({"event_type": "user.created", "data": {}}),
            ),
        ];

        for (id, topic, status, attempts, payload) in events {
            tx.enqueue_outbox_event(&OutboxEvent {
                id,
                topic: topic.to_owned(),
                payload,
                status,
                attempts,
                max_attempts: DEFAULT_OUTBOX_MAX_ATTEMPTS,
                next_attempt_at: now,
                last_error: None,
                created_at: now,
                delivered_at: None,
            })
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    // 7. Seed 2 encrypted MCP gateway servers (KEK v1) + 1 unencrypted (`auth_type = None`).
    let mcp_srv1_plain = r#"{"type":"bearer_static","token":"mcp-static-bearer-secret-1"}"#;
    let mcp_srv2_plain = r#"{"type":"header_static","header_name":"X-Api-Key","header_value":"mcp-header-secret-2"}"#;
    let (mcp1_v, mcp1_ct) = cipher_v1.encrypt(mcp_srv1_plain.as_bytes()).unwrap();
    let (mcp2_v, mcp2_ct) = cipher_v1.encrypt(mcp_srv2_plain.as_bytes()).unwrap();
    let mcp_srv1_id = McpServerId::new_at(now + Duration::seconds(20));
    let mcp_srv2_id = McpServerId::new_at(now + Duration::seconds(21));
    let mcp_srv_delegated_id = McpServerId::new_at(now + Duration::seconds(22));

    // 8. Seed 3 per-user delegated OAuth MCP connections under KEK v1 (tests batching with batch_size=2).
    let mcp_conn_plains = [
        r#"{"access_token":"user-mcp-oauth-tok-0","refresh_token":"user-mcp-rt-0"}"#,
        r#"{"access_token":"user-mcp-oauth-tok-1","refresh_token":"user-mcp-rt-1"}"#,
        r#"{"access_token":"user-mcp-oauth-tok-2","refresh_token":"user-mcp-rt-2"}"#,
    ];
    {
        let mut tx = storage.begin().await.unwrap();
        tx.create_mcp_server(&McpServer {
            id: mcp_srv1_id,
            slug: "docs-srv".to_owned(),
            name: "Docs MCP".to_owned(),
            upstream_url: "https://mcp-docs.example.com/mcp".to_owned(),
            auth_type: McpAuthType::BearerStatic,
            kek_version: Some(mcp1_v),
            encrypted_credentials: Some(mcp1_ct),
            enabled: true,
            timeout_secs: 30,
            allowed_roles: Vec::new(),
            allowed_tools: Vec::new(),
            denied_tools: Vec::new(),
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();
        tx.create_mcp_server(&McpServer {
            id: mcp_srv2_id,
            slug: "ops-srv".to_owned(),
            name: "Ops MCP".to_owned(),
            upstream_url: "https://mcp-ops.example.com/mcp".to_owned(),
            auth_type: McpAuthType::HeaderStatic,
            kek_version: Some(mcp2_v),
            encrypted_credentials: Some(mcp2_ct),
            enabled: true,
            timeout_secs: 30,
            allowed_roles: Vec::new(),
            allowed_tools: Vec::new(),
            denied_tools: Vec::new(),
            created_at: now + Duration::seconds(1),
            updated_at: now + Duration::seconds(1),
        })
        .await
        .unwrap();
        tx.create_mcp_server(&McpServer {
            id: mcp_srv_delegated_id,
            slug: "github-delegated".to_owned(),
            name: "GitHub Delegated MCP".to_owned(),
            upstream_url: "https://mcp-github.example.com/mcp".to_owned(),
            auth_type: McpAuthType::OauthDelegated,
            kek_version: None,
            encrypted_credentials: None,
            enabled: true,
            timeout_secs: 30,
            allowed_roles: Vec::new(),
            allowed_tools: Vec::new(),
            denied_tools: Vec::new(),
            created_at: now + Duration::seconds(2),
            updated_at: now + Duration::seconds(2),
        })
        .await
        .unwrap();

        for (idx, (uid, plain)) in seeded_user_ids
            .iter()
            .zip(mcp_conn_plains.iter())
            .enumerate()
        {
            let ts = now + Duration::seconds(30 + i64::try_from(idx).unwrap());
            let (cv, cct) = cipher_v1.encrypt(plain.as_bytes()).unwrap();
            tx.upsert_user_mcp_connection(&UserMcpConnection {
                id: UserMcpConnectionId::new_at(ts),
                user_id: *uid,
                mcp_server_id: mcp_srv_delegated_id,
                kek_version: cv,
                encrypted_credentials: cct,
                external_account_label: Some(format!("user-{idx}@github")),
                expires_at: Some(ts + Duration::hours(1)),
                created_at: ts,
                updated_at: ts,
            })
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    // Step A: `doctor` inspection under active KEK v2 reports all 8 legacy stores.
    let pre_doctor = inspect_kek_state(storage.as_ref(), 2).await.unwrap();
    assert_eq!(pre_doctor.active_kek_version, 2);
    assert_eq!(pre_doctor.legacy_counts.signing_keys, 4);
    assert_eq!(pre_doctor.legacy_counts.telegram_bots, 1);
    assert_eq!(pre_doctor.legacy_counts.email_smtp_config, 1);
    assert_eq!(pre_doctor.legacy_counts.webhook_endpoints, 2);
    assert_eq!(pre_doctor.legacy_counts.totp_credentials, 3);
    assert_eq!(pre_doctor.legacy_counts.outbox_events_active, 3);
    assert_eq!(pre_doctor.legacy_counts.outbox_events_dead_letter, 2);
    assert_eq!(pre_doctor.legacy_counts.mcp_gateway_servers, 2);
    assert_eq!(pre_doctor.legacy_counts.user_mcp_connections, 3);
    assert_eq!(pre_doctor.legacy_versions_found, vec![1]);
    assert_eq!(pre_doctor.dead_letter_versions_found, vec![1]);
    assert!(!pre_doctor.safe_to_remove_previous_keks);
    assert!(format_kek_doctor_status(&pre_doctor).contains("[WARN]"));

    // Step B: Missing decryption KEK v1 fails cleanly without mutating or leaking secrets.
    let cipher_v2_only = build_cipher_v2_only();
    let missing_err = rotate_kek_cli(
        storage.as_ref(),
        &cipher_v2_only,
        clock.as_ref(),
        &KekRotateOptions::default(),
    )
    .await
    .unwrap_err();
    let missing_msg = format!("{missing_err:#}");
    assert!(
        missing_msg.contains("1") && missing_msg.contains("PREVIOUS_MASTER_ENCRYPTION_KEYS"),
        "expected missing kek_version 1 error, got: {missing_msg}"
    );
    assert!(!missing_msg.contains(&"a".repeat(64)));
    assert!(!missing_msg.contains(&"b".repeat(64)));

    // Step C: Invalid batch_size == 0 rejected.
    let cipher_v2_v1 = build_cipher_v2_with_v1();
    assert!(
        rotate_kek_cli(
            storage.as_ref(),
            &cipher_v2_v1,
            clock.as_ref(),
            &KekRotateOptions {
                dry_run: false,
                batch_size: 0,
                reencrypt_dead_letter: false,
            },
        )
        .await
        .is_err()
    );

    // Step D: Dry-run reports planned counts and mutates 0 rows + 0 audit logs.
    let dry_report = rotate_kek_cli(
        storage.as_ref(),
        &cipher_v2_v1,
        clock.as_ref(),
        &KekRotateOptions {
            dry_run: true,
            batch_size: 2,
            reencrypt_dead_letter: false,
        },
    )
    .await
    .unwrap();
    assert!(dry_report.dry_run);
    assert_eq!(dry_report.rotated.total_active(), 19);
    assert_eq!(dry_report.rotated.mcp_gateway_servers, 2);
    assert_eq!(dry_report.rotated.user_mcp_connections, 3);
    assert_eq!(dry_report.rotated.outbox_events_dead_letter, 0);
    assert_eq!(dry_report.remaining_legacy.total_active(), 0);
    assert_eq!(dry_report.remaining_legacy.outbox_events_dead_letter, 2);
    assert!(!dry_report.safe_to_remove_previous_keks);

    // Confirm nothing changed in storage after dry-run.
    let after_dry = inspect_kek_state(storage.as_ref(), 2).await.unwrap();
    assert_eq!(after_dry.legacy_counts, pre_doctor.legacy_counts);

    // Step E: Live rotation (active stores only, batch_size=2).
    let live_report = rotate_kek_cli(
        storage.as_ref(),
        &cipher_v2_v1,
        clock.as_ref(),
        &KekRotateOptions {
            dry_run: false,
            batch_size: 2,
            reencrypt_dead_letter: false,
        },
    )
    .await
    .unwrap();
    assert!(!live_report.dry_run);
    assert_eq!(live_report.rotated.signing_keys, 4);
    assert_eq!(live_report.rotated.telegram_bots, 1);
    assert_eq!(live_report.rotated.email_smtp_config, 1);
    assert_eq!(live_report.rotated.webhook_endpoints, 2);
    assert_eq!(live_report.rotated.totp_credentials, 3);
    assert_eq!(live_report.rotated.outbox_events_active, 3);
    assert_eq!(live_report.rotated.outbox_events_dead_letter, 0);
    assert_eq!(live_report.rotated.mcp_gateway_servers, 2);
    assert_eq!(live_report.rotated.user_mcp_connections, 3);
    assert_eq!(live_report.remaining_legacy.total_active(), 0);
    assert_eq!(live_report.remaining_legacy.outbox_events_dead_letter, 2);
    assert!(!live_report.safe_to_remove_previous_keks);

    // Output formatting and JSON serialization must contain zero plaintext secrets.
    let rendered_text = format_kek_rotate_report(&live_report);
    let rendered_json = serde_json::to_string_pretty(&live_report).unwrap();
    for forbidden in [
        tg_token_plain,
        smtp_pass_plain,
        wh_secret_1,
        wh_secret_2,
        "INVITE-CODE-PENDING-V1",
        "REVOKE-TOK-PENDING-V1",
        "mcp-static-bearer-secret-1",
        "mcp-header-secret-2",
        "user-mcp-oauth-tok-0",
        "user-mcp-rt-1",
    ] {
        assert!(!rendered_text.contains(forbidden));
        assert!(!rendered_json.contains(forbidden));
    }

    // Step F: Rotate remaining dead_letter rows explicitly (--reencrypt-dead-letter).
    let dl_report = rotate_kek_cli(
        storage.as_ref(),
        &cipher_v2_v1,
        clock.as_ref(),
        &KekRotateOptions {
            dry_run: false,
            batch_size: 1,
            reencrypt_dead_letter: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(dl_report.rotated.total_active(), 0);
    assert_eq!(dl_report.rotated.outbox_events_dead_letter, 2);
    assert_eq!(dl_report.remaining_legacy.total_all(), 0);
    assert!(dl_report.safe_to_remove_previous_keks);

    // Step G: Re-running is 100% idempotent (0 rows updated, no extra audit log).
    let idem_report = rotate_kek_cli(
        storage.as_ref(),
        &cipher_v2_v1,
        clock.as_ref(),
        &KekRotateOptions {
            dry_run: false,
            batch_size: 200,
            reencrypt_dead_letter: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(idem_report.rotated.total_all(), 0);
    assert_eq!(idem_report.remaining_legacy.total_all(), 0);
    assert!(idem_report.safe_to_remove_previous_keks);

    // `doctor` now reports [OK] with 0 legacy rows!
    let post_doctor = inspect_kek_state(storage.as_ref(), 2).await.unwrap();
    assert_eq!(post_doctor.legacy_counts.total_all(), 0);
    assert!(post_doctor.safe_to_remove_previous_keks);
    assert!(format_kek_doctor_status(&post_doctor).contains("[OK]"));

    // Step H: Remove KEK v1 completely — prove ALL 6 stores work with ONLY KEK v2!
    let cipher_v2_arc: Arc<dyn KeyCipher> = Arc::new(build_cipher_v2_only());
    let km_v2 = KeyManager::new(
        Arc::clone(&storage),
        Arc::clone(&cipher_v2_arc),
        Arc::clone(&clock) as Arc<dyn Clock>,
        policy,
    );

    // 1. JWT signing + verification under KEK v2 only.
    let claims = TestClaims {
        sub: "user-123".to_owned(),
        exp: usize::try_from(OffsetDateTime::now_utc().unix_timestamp() + 900).unwrap(),
    };
    let jwt = km_v2.sign_jwt(&claims).await.unwrap();
    let mut validation = JwtValidation::new(jwt_algorithm(SigningAlgorithm::EdDsa));
    validation.validate_aud = false;
    let verified = km_v2
        .verify_jwt::<TestClaims>(&jwt, &validation)
        .await
        .unwrap();
    assert_eq!(verified.claims.sub, "user-123");

    // 2-6. Verify Telegram, SMTP, Webhooks, TOTP, Outbox, and Audit logs under KEK v2 only.
    let mut tx = storage.begin().await.unwrap();

    let bot = tx
        .find_telegram_bot(&TelegramBotId::new("ops-bot").unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bot.kek_version, 2);
    let decrypted_tg = cipher_v2_arc
        .decrypt(bot.kek_version, &bot.bot_token_encrypted)
        .unwrap();
    assert_eq!(decrypted_tg.expose_secret(), tg_token_plain.as_bytes());

    let smtp = tx.get_email_smtp_config().await.unwrap().unwrap();
    assert_eq!(smtp.kek_version, Some(2));
    let decrypted_smtp = cipher_v2_arc
        .decrypt(
            smtp.kek_version.unwrap(),
            smtp.password_encrypted.as_ref().unwrap(),
        )
        .unwrap();
    assert_eq!(decrypted_smtp.expose_secret(), smtp_pass_plain.as_bytes());

    let webhooks = tx.list_webhook_endpoints().await.unwrap();
    assert_eq!(webhooks.len(), 2);
    let mut decrypted_wh = Vec::new();
    for ep in &webhooks {
        assert_eq!(ep.kek_version, 2);
        let plain = cipher_v2_arc
            .decrypt(ep.kek_version, &ep.signing_secret_encrypted)
            .unwrap();
        decrypted_wh.push(String::from_utf8(plain.expose_secret().to_vec()).unwrap());
    }
    decrypted_wh.sort();
    assert_eq!(
        decrypted_wh,
        vec![wh_secret_1.to_owned(), wh_secret_2.to_owned()]
    );

    let unix_ts = u64::try_from(now.unix_timestamp()).unwrap();
    for (cid, orig_seed) in totp_cred_ids.iter().zip(totp_seeds.iter()) {
        let cred = tx
            .find_credential_by_id_for_update(*cid)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cred.last_used_at, Some(totp_last_used));
        let decrypted_seed =
            decrypt_totp_secret(cipher_v2_arc.as_ref(), cred.secret_data.expose_secret()).unwrap();
        assert_eq!(decrypted_seed.expose_secret(), orig_seed.expose_secret());
        let code = generate_totp_code_at(orig_seed, unix_ts).unwrap();
        assert!(
            verify_totp_code_at(&decrypted_seed, &code, unix_ts, None)
                .unwrap()
                .is_some()
        );
    }

    let outbox_all = tx
        .list_outbox_events(&idwick_core::ports::OutboxListFilter {
            limit: 50,
            ..Default::default()
        })
        .await
        .unwrap();
    let mut recovered_outbox = Vec::new();
    for ev in &outbox_all.items {
        let field = match ev.topic.as_str() {
            OUTBOX_TOPIC_EMAIL_INVITE => "code_encrypted",
            OUTBOX_TOPIC_SECURITY_ALERT_NEW_LOGIN => "revoke_token_encrypted",
            _ => continue,
        };
        assert_eq!(ev.payload["kek_version"], 2);
        let raw_ct = BASE64_STANDARD
            .decode(ev.payload[field].as_str().unwrap())
            .unwrap();
        let plain = cipher_v2_arc.decrypt(2, &raw_ct).unwrap();
        recovered_outbox.push((
            ev.status,
            String::from_utf8(plain.expose_secret().to_vec()).unwrap(),
        ));
    }
    recovered_outbox.sort_by(|a, b| a.1.cmp(&b.1));
    assert_eq!(
        recovered_outbox,
        vec![
            (OutboxStatus::DeadLetter, "INVITE-CODE-DEAD-V1".to_owned()),
            (OutboxStatus::Pending, "INVITE-CODE-PENDING-V1".to_owned()),
            (OutboxStatus::DeadLetter, "REVOKE-TOK-DEAD-V1".to_owned()),
            (OutboxStatus::Pending, "REVOKE-TOK-PENDING-V1".to_owned()),
            (OutboxStatus::Processing, "REVOKE-TOK-PROC-V1".to_owned()),
        ]
    );

    // 7. Verify MCP gateway servers under KEK v2 only.
    let srv1 = tx
        .find_mcp_server_by_id(mcp_srv1_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(srv1.kek_version, Some(2));
    let dec_srv1 = cipher_v2_arc
        .decrypt(2, srv1.encrypted_credentials.as_ref().unwrap())
        .unwrap();
    assert_eq!(dec_srv1.expose_secret(), mcp_srv1_plain.as_bytes());

    let srv2 = tx
        .find_mcp_server_by_id(mcp_srv2_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(srv2.kek_version, Some(2));
    let dec_srv2 = cipher_v2_arc
        .decrypt(2, srv2.encrypted_credentials.as_ref().unwrap())
        .unwrap();
    assert_eq!(dec_srv2.expose_secret(), mcp_srv2_plain.as_bytes());

    let srv_delegated = tx
        .find_mcp_server_by_id(mcp_srv_delegated_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(srv_delegated.kek_version, None);
    assert_eq!(srv_delegated.encrypted_credentials, None);

    // 8. Verify per-user MCP connections under KEK v2 only.
    for (uid, orig_plain) in seeded_user_ids.iter().zip(mcp_conn_plains.iter()) {
        let conn = tx
            .find_user_mcp_connection(*uid, mcp_srv_delegated_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(conn.kek_version, 2);
        let dec_conn = cipher_v2_arc
            .decrypt(conn.kek_version, &conn.encrypted_credentials)
            .unwrap();
        assert_eq!(dec_conn.expose_secret(), orig_plain.as_bytes());
    }

    // Audit log contains `keys.kek_rotated` entries with zero plaintext secrets.
    let audit_logs = tx
        .list_audit_logs(&AuditLogFilter {
            event_type: Some("keys.kek_rotated".to_owned()),
            limit: 20,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(audit_logs.total, 2); // Pass 1 (active) + Pass 2 (dead_letter); Pass 3 (idempotent) skipped
    for entry in &audit_logs.items {
        let meta_str = serde_json::to_string(&entry.metadata).unwrap();
        assert!(!meta_str.contains(tg_token_plain));
        assert!(!meta_str.contains(smtp_pass_plain));
        assert!(!meta_str.contains(wh_secret_1));
        assert!(!meta_str.contains("mcp-static-bearer-secret-1"));
        assert!(!meta_str.contains("user-mcp-oauth-tok-0"));
    }
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn kek_rotation_all_eight_stores_memory() {
    run_kek_rotation_suite(Arc::new(MemoryStorage::new())).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn kek_rotation_all_eight_stores_sqlite_wal() {
    let tmp = TempSqliteDb::new("kek-rot");
    let sqlite = SqliteStorage::connect(&tmp.url(), 4, std::time::Duration::from_secs(5))
        .await
        .unwrap();
    sqlite.migrate().await.unwrap();
    let storage: Arc<dyn Storage> = Arc::new(sqlite);
    run_kek_rotation_suite(storage).await;
}

async fn run_config_export_import_suite(storage: Arc<dyn Storage>) {
    let now = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
    let clock = FakeClock::new(now);
    let cipher = build_cipher_v1();

    // Seed protected non-config entities (user, session, signing key, telegram bot, invite)
    // to prove export omits them and `--prune` NEVER touches them.
    let user_id = UserId::new_at(now);
    let session_id = SessionId::new_at(now);
    let existing_secret =
        SecretString::from("existing-confidential-secret-never-export".to_owned());
    let existing_secret_hash = hash_client_secret(&existing_secret);
    let smtp_pass = "existing-smtp-pass-never-export";
    let (smtp_kv, smtp_ct) = cipher.encrypt(smtp_pass.as_bytes()).unwrap();
    let wh_secret = "whsec_existing_secret_never_export";
    let (wh_kv, wh_ct) = cipher.encrypt(wh_secret.as_bytes()).unwrap();
    let (tg_kv, tg_ct) = cipher.encrypt(b"999999:TG_NEVER_EXPORT").unwrap();

    {
        let mut tx = storage.begin().await.unwrap();
        tx.create_user(&User {
            id: user_id,
            username: Some("alice_pii".to_owned()),
            display_name: Some("Alice Private".to_owned()),
            avatar_url: None,
            email: Some("alice.private@example.com".to_owned()),
            email_verified_at: Some(now),
            role: UserRole::Admin,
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
        })
        .await
        .unwrap();
        tx.create_session(&Session {
            id: session_id,
            user_id,
            session_hash: SecretString::from("session-hash-never-export".to_owned()),
            user_agent: Some("TestBrowser".to_owned()),
            ip_address: Some("198.51.100.10".to_owned()),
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
        })
        .await
        .unwrap();
        tx.create_telegram_bot(&TelegramBot {
            bot_id: TelegramBotId::new("keep-bot").unwrap(),
            bot_username: "keep_bot".to_owned(),
            kek_version: tg_kv,
            bot_token_encrypted: tg_ct,
            enabled: true,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();
        tx.create_invite(&RegistrationInvite {
            id: InviteId::new_at(now),
            code_hash: "invite-hash-keep".to_owned(),
            code_prefix: "INVKEEP1".to_owned(),
            bound_email: Some("secret-invitee@example.com".to_owned()),
            max_uses: 1,
            uses_count: 0,
            note: None,
            created_by: Some(user_id),
            expires_at: None,
            revoked_at: None,
            created_at: now,
        })
        .await
        .unwrap();

        // Seed 2 OAuth clients out of alphabetical order to verify deterministic sorting.
        tx.create_oauth_client(&OAuthClient {
            client_id: ClientId::new("zeta-native").unwrap(),
            name: "Zeta Mobile".to_owned(),
            client_secret_hash: None,
            redirect_uris: vec!["com.example.zeta:/oauth2redirect".to_owned()],
            post_logout_redirect_uris: vec!["https://zeta.example.com/logged-out".to_owned()],
            allowed_scopes: vec!["openid".to_owned(), "profile".to_owned()],
            allowed_grants: vec!["authorization_code".to_owned(), "refresh_token".to_owned()],
            signing_algorithm: SigningAlgorithm::Es256,
            is_public: true,
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            custom_claims_config: None,
            default_max_age_secs: Some(300),
            default_acr_values: vec!["urn:idwick:aal:2".to_owned()],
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
        tx.create_oauth_client(&OAuthClient {
            client_id: ClientId::new("alpha-web").unwrap(),
            name: "Alpha Web".to_owned(),
            client_secret_hash: Some(existing_secret_hash.clone()),
            redirect_uris: vec!["https://alpha.example.com/callback".to_owned()],
            post_logout_redirect_uris: vec!["https://alpha.example.com/".to_owned()],
            allowed_scopes: vec!["openid".to_owned(), "email".to_owned()],
            allowed_grants: vec!["authorization_code".to_owned(), "refresh_token".to_owned()],
            signing_algorithm: SigningAlgorithm::EdDsa,
            is_public: false,
            backchannel_logout_uri: Some("https://alpha.example.com/bcl".to_owned()),
            backchannel_logout_session_required: true,
            custom_claims_config: Some(CustomClaimsConfig {
                include_roles_without_scope: false,
                include_global_role: true,
                mappings: vec![CustomClaimMapping {
                    claim: "dept".to_owned(),
                    source: CustomClaimSource::Preference {
                        key: "org.dept".to_owned(),
                    },
                    targets: vec![idwick_core::domain::ClaimTarget::IdToken],
                    required_scope: Some("profile".to_owned()),
                }],
            }),
            default_max_age_secs: None,
            default_acr_values: vec![],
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

        tx.upsert_governance_settings(&StoredGovernanceSettings {
            registration_mode: RegistrationMode::InviteOnly,
            allowed_email_domains: vec!["example.com".to_owned()],
            allow_existing_users_outside_domains: true,
            sensitive_action_max_age_secs: 600,
            security_alerts_enabled: true,
            security_alerts_revoke_link_ttl_secs: 86_400,
            security_alerts_cooldown_secs: 300,
            privacy_data_export_enabled: true,
            privacy_account_deletion_mode: AccountDeletionMode::GracePeriod,
            privacy_deletion_grace_period_days: 14,
            pat_enabled: true,
            pat_max_active_per_user: 50,
            pat_max_ttl_days: 365,
            pat_allow_non_expiring: false,
            pat_custom_scopes: vec!["api:read".to_owned()],
            mcp_dcr_mode: idwick_core::domain::DcrMode::Disabled,
            mcp_dcr_max_active_clients: 100,
            mcp_dcr_idle_ttl_days: 30,
            mcp_dcr_rate_limit_per_hour: 10,
            mcp_protected_resource_metadata_enabled: true,
            updated_at: now,
        })
        .await
        .unwrap();

        tx.upsert_email_smtp_config(&StoredEmailSmtpConfig {
            enabled: true,
            host: "smtp.example.com".to_owned(),
            port: 587,
            username: Some("postmaster".to_owned()),
            kek_version: Some(smtp_kv),
            password_encrypted: Some(smtp_ct),
            tls_mode: SmtpTlsMode::Starttls,
            from_address: "auth@example.com".to_owned(),
            from_name: Some("Idwick".to_owned()),
            timeout_secs: 15,
            magic_link_enabled: true,
            otp_enabled: true,
            updated_at: now,
        })
        .await
        .unwrap();

        tx.create_webhook_endpoint(&WebhookEndpoint {
            id: WebhookEndpointId::new_at(now),
            url: "https://hooks.example.com/events".to_owned(),
            events: vec!["user.created".to_owned(), "session.revoked".to_owned()],
            signing_secret_encrypted: wh_ct,
            kek_version: wh_kv,
            enabled: true,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();

        tx.commit().await.unwrap();
    }

    // 1. Export: deterministic order + ZERO secrets/hashes/PII.
    let exported = export_config_cli(storage.as_ref()).await.unwrap();
    assert_eq!(exported.schema_version, CONFIG_SCHEMA_VERSION);
    let client_ids: Vec<&str> = exported
        .oauth_clients
        .iter()
        .map(|c| c.client_id.as_str())
        .collect();
    assert_eq!(client_ids, vec!["alpha-web", "zeta-native"]);
    assert_eq!(exported.webhook_endpoints.len(), 1);
    assert!(exported.governance_settings.is_some());
    assert!(exported.email_smtp.is_some());

    let yaml_doc = serialize_config(&exported, ConfigExportFormat::Yaml).unwrap();
    let json_doc = serialize_config(&exported, ConfigExportFormat::Json).unwrap();
    for doc in [&yaml_doc, &json_doc] {
        for forbidden in [
            existing_secret.expose_secret(),
            existing_secret_hash.expose_secret(),
            smtp_pass,
            wh_secret,
            "alice_pii",
            "alice.private@example.com",
            "session-hash-never-export",
            "TG_NEVER_EXPORT",
            "secret-invitee@example.com",
            "client_secret_hash",
            "password_encrypted",
            "signing_secret_encrypted",
        ] {
            assert!(
                !doc.contains(forbidden),
                "exported config must NEVER contain '{forbidden}'"
            );
        }
    }

    // 2. Round-trip dry-run & live import of exported YAML -> all resources unchanged!
    let empty_env = |_: &str| None;
    let roundtrip_dry = import_config_cli_with_env(
        storage.as_ref(),
        &cipher,
        &clock,
        &yaml_doc,
        Some(ConfigExportFormat::Yaml),
        &ConfigImportOptions {
            dry_run: true,
            ..Default::default()
        },
        empty_env,
    )
    .await
    .unwrap();
    assert!(
        roundtrip_dry
            .oauth_clients
            .iter()
            .all(|d| d.action == ResourceDiffAction::Unchanged)
    );
    assert!(
        roundtrip_dry
            .webhook_endpoints
            .iter()
            .all(|d| d.action == ResourceDiffAction::Unchanged)
    );
    assert_eq!(
        roundtrip_dry.governance_settings,
        Some(ResourceDiffAction::Unchanged)
    );
    assert_eq!(
        roundtrip_dry.email_smtp,
        Some(ResourceDiffAction::Unchanged)
    );

    // 3. Fail-closed checks: unknown field, bad schema_version, SSRF, wildcard redirect,
    //    missing secret for new confidential client / webhook.
    let bad_docs = [
        // Wrong schema version
        "schema_version: 99\noauth_clients: []\n",
        // Unknown top-level field (deny_unknown_fields)
        "schema_version: 1\ntypo_field: true\n",
        // Wildcard redirect URI
        "schema_version: 1\noauth_clients:\n  - client_id: bad-wild\n    name: Bad\n    is_public: true\n    redirect_uris: ['https://app.example.com/*']\n",
        // Non-http post_logout_redirect_uri
        "schema_version: 1\noauth_clients:\n  - client_id: bad-logout\n    name: Bad\n    is_public: true\n    redirect_uris: ['https://app.example.com/cb']\n    post_logout_redirect_uris: ['com.example.app:/logout']\n",
        // SSRF backchannel_logout_uri
        "schema_version: 1\noauth_clients:\n  - client_id: bad-bcl\n    name: Bad\n    is_public: true\n    redirect_uris: ['https://app.example.com/cb']\n    backchannel_logout_uri: 'http://127.0.0.1:8080/bcl'\n",
        // SSRF webhook URL (cloud metadata)
        "schema_version: 1\nwebhook_endpoints:\n  - url: 'http://169.254.169.254/latest/meta-data'\n    events: ['user.created']\n",
        // SSRF SMTP host
        "schema_version: 1\nemail_smtp:\n  enabled: true\n  host: '169.254.169.254'\n  port: 587\n  from_address: 'a@example.com'\n",
        // Fail-closed: new confidential client without client_secret_env
        "schema_version: 1\noauth_clients:\n  - client_id: new-conf-no-secret\n    name: Conf\n    is_public: false\n    redirect_uris: ['https://conf.example.com/cb']\n",
        // Fail-closed: new webhook without signing_secret_env
        "schema_version: 1\nwebhook_endpoints:\n  - url: 'https://hooks.example.com/new-no-sec'\n    events: ['user.created']\n",
    ];
    for bad in bad_docs {
        let res = import_config_cli_with_env(
            storage.as_ref(),
            &cipher,
            &clock,
            bad,
            Some(ConfigExportFormat::Yaml),
            &ConfigImportOptions::default(),
            empty_env,
        )
        .await;
        assert!(res.is_err(), "expected validation failure for:\n{bad}");
    }

    // 4. Update existing confidential client + SMTP + webhook WITHOUT wiping secrets,
    //    AND create new client + webhook from `*_env` vars!
    let mut env_map: HashMap<&str, &str> = HashMap::new();
    env_map.insert("NEW_CLIENT_SECRET", "env-supplied-client-secret-42");
    env_map.insert("NEW_WEBHOOK_SECRET", "whsec_env_supplied_secret_42");
    let env_fn = |k: &str| env_map.get(k).map(|v| (*v).to_owned());

    let update_and_env_yaml = r#"
schema_version: 1
oauth_clients:
  - client_id: alpha-web
    name: Alpha Web Renamed
    is_public: false
    redirect_uris:
      - https://alpha.example.com/callback
    post_logout_redirect_uris:
      - https://alpha.example.com/
    allowed_scopes:
      - openid
      - email
      - profile
    allowed_grants:
      - authorization_code
      - refresh_token
    signing_algorithm: EdDSA
    backchannel_logout_uri: https://alpha.example.com/bcl
    backchannel_logout_session_required: true
  - client_id: env-client
    name: Env Client
    is_public: false
    redirect_uris:
      - https://env.example.com/cb
    allowed_scopes:
      - openid
    allowed_grants:
      - authorization_code
    client_secret_env: NEW_CLIENT_SECRET
email_smtp:
  enabled: true
  host: smtp.example.com
  port: 587
  tls_mode: starttls
  username: postmaster
  from_address: auth@example.com
  from_name: Idwick Updated
  timeout_secs: 20
webhook_endpoints:
  - url: https://hooks.example.com/events
    events:
      - user.created
    enabled: false
  - url: https://hooks.example.com/env-hook
    events:
      - user.deleted
    enabled: true
    signing_secret_env: NEW_WEBHOOK_SECRET
"#;

    let env_report = import_config_cli_with_env(
        storage.as_ref(),
        &cipher,
        &clock,
        update_and_env_yaml,
        Some(ConfigExportFormat::Yaml),
        &ConfigImportOptions::default(),
        env_fn,
    )
    .await
    .unwrap();
    assert!(env_report.generated_secrets.is_empty());

    {
        let mut tx = storage.begin().await.unwrap();
        // Existing alpha-web updated name, kept exact client_secret_hash!
        let alpha = tx
            .find_oauth_client(&ClientId::new("alpha-web").unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(alpha.name, "Alpha Web Renamed");
        assert_eq!(
            alpha.client_secret_hash.as_ref().unwrap().expose_secret(),
            existing_secret_hash.expose_secret()
        );

        // Unlisted zeta-native is STILL present (additive default, prune=false)!
        assert!(
            tx.find_oauth_client(&ClientId::new("zeta-native").unwrap())
                .await
                .unwrap()
                .is_some()
        );

        // New env-client hashed NEW_CLIENT_SECRET cleanly!
        let env_client = tx
            .find_oauth_client(&ClientId::new("env-client").unwrap())
            .await
            .unwrap()
            .unwrap();
        assert!(verify_client_secret_hash(
            &SecretString::from("env-supplied-client-secret-42".to_owned()),
            env_client.client_secret_hash.as_ref().unwrap()
        ));

        // Existing SMTP updated from_name while keeping password_encrypted intact!
        let smtp = tx.get_email_smtp_config().await.unwrap().unwrap();
        assert_eq!(smtp.from_name.as_deref(), Some("Idwick Updated"));
        let plain_smtp = cipher
            .decrypt(
                smtp.kek_version.unwrap(),
                smtp.password_encrypted.as_ref().unwrap(),
            )
            .unwrap();
        assert_eq!(plain_smtp.expose_secret(), smtp_pass.as_bytes());

        // Existing webhook preserved signing_secret_encrypted; new webhook encrypted NEW_WEBHOOK_SECRET!
        let hooks = tx.list_webhook_endpoints().await.unwrap();
        assert_eq!(hooks.len(), 2);
        let orig_hook = hooks
            .iter()
            .find(|h| h.url == "https://hooks.example.com/events")
            .unwrap();
        assert!(!orig_hook.enabled);
        assert_eq!(orig_hook.events, vec!["user.created"]);
        let orig_wh_plain = cipher
            .decrypt(orig_hook.kek_version, &orig_hook.signing_secret_encrypted)
            .unwrap();
        assert_eq!(orig_wh_plain.expose_secret(), wh_secret.as_bytes());

        let new_hook = hooks
            .iter()
            .find(|h| h.url == "https://hooks.example.com/env-hook")
            .unwrap();
        let new_wh_plain = cipher
            .decrypt(new_hook.kek_version, &new_hook.signing_secret_encrypted)
            .unwrap();
        assert_eq!(
            new_wh_plain.expose_secret(),
            b"whsec_env_supplied_secret_42"
        );
        tx.commit().await.unwrap();
    }

    // 5. `--generate-missing-secrets` + `--prune` (dry-run first, then live + 0600 secrets file).
    let gen_and_prune_json = r#"{
  "schema_version": 1,
  "oauth_clients": [
    {
      "client_id": "gen-client",
      "name": "Generated Client",
      "is_public": false,
      "redirect_uris": ["https://gen.example.com/cb"],
      "allowed_scopes": ["openid"],
      "allowed_grants": ["authorization_code"]
    }
  ],
  "webhook_endpoints": [
    {
      "url": "https://hooks.example.com/generated",
      "events": ["user.created"],
      "enabled": true
    }
  ]
}"#;

    let dry_prune = import_config_cli_with_env(
        storage.as_ref(),
        &cipher,
        &clock,
        gen_and_prune_json,
        Some(ConfigExportFormat::Json),
        &ConfigImportOptions {
            dry_run: true,
            prune: true,
            generate_missing_secrets: true,
            allow_private_ips: false,
        },
        empty_env,
    )
    .await
    .unwrap();
    assert!(dry_prune.generated_secrets.is_empty());
    assert!(dry_prune.oauth_clients.iter().any(|d| d.id == "gen-client"
        && d.action == ResourceDiffAction::Create
        && d.secret_generated));
    assert!(
        dry_prune
            .oauth_clients
            .iter()
            .any(|d| d.id == "alpha-web" && d.action == ResourceDiffAction::Prune)
    );

    let live_prune = import_config_cli_with_env(
        storage.as_ref(),
        &cipher,
        &clock,
        gen_and_prune_json,
        Some(ConfigExportFormat::Json),
        &ConfigImportOptions {
            dry_run: false,
            prune: true,
            generate_missing_secrets: true,
            allow_private_ips: false,
        },
        empty_env,
    )
    .await
    .unwrap();
    assert_eq!(live_prune.generated_secrets.oauth_clients.len(), 1);
    assert_eq!(live_prune.generated_secrets.webhook_endpoints.len(), 1);
    let gen_client_secret = live_prune
        .generated_secrets
        .oauth_clients
        .get("gen-client")
        .unwrap();
    let gen_wh_secret = live_prune
        .generated_secrets
        .webhook_endpoints
        .get("https://hooks.example.com/generated")
        .unwrap();
    assert!(gen_wh_secret.expose_secret().starts_with("whsec_"));

    // Write secrets file atomically and verify 0600 permissions on Unix.
    let tmp_dir = std::env::temp_dir().join(format!("idwick-sec-out-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let secrets_path = tmp_dir.join("secrets.json");
    write_secrets_file_atomic(&secrets_path, &live_prune.generated_secrets).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&secrets_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "secrets-out file MUST have 0600 permissions");
    }
    let secrets_raw = std::fs::read_to_string(&secrets_path).unwrap();
    assert!(secrets_raw.contains(gen_client_secret.expose_secret()));
    assert!(secrets_raw.contains(gen_wh_secret.expose_secret()));
    let _ = std::fs::remove_dir_all(&tmp_dir);

    // Verify pruned clients/webhooks were removed, generated secrets verify, AND
    // users/sessions/telegram_bots/invites/audit_logs were NEVER touched!
    {
        let mut tx = storage.begin().await.unwrap();
        let clients = tx.list_oauth_clients().await.unwrap();
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].client_id.as_str(), "gen-client");
        assert!(verify_client_secret_hash(
            gen_client_secret,
            clients[0].client_secret_hash.as_ref().unwrap()
        ));

        let hooks = tx.list_webhook_endpoints().await.unwrap();
        assert_eq!(hooks.len(), 1);
        assert_eq!(hooks[0].url, "https://hooks.example.com/generated");
        let wh_plain = cipher
            .decrypt(hooks[0].kek_version, &hooks[0].signing_secret_encrypted)
            .unwrap();
        assert_eq!(
            wh_plain.expose_secret(),
            gen_wh_secret.expose_secret().as_bytes()
        );

        // Non-config tables untouched!
        assert!(tx.find_user_by_id(user_id).await.unwrap().is_some());
        assert!(tx.find_session_by_id(session_id).await.unwrap().is_some());
        assert_eq!(tx.list_telegram_bots().await.unwrap().len(), 1);

        // `config.imported` audit logs recorded with zero secrets!
        let logs = tx
            .list_audit_logs(&AuditLogFilter {
                event_type: Some("config.imported".to_owned()),
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(logs.total, 2);
        for entry in &logs.items {
            let meta = serde_json::to_string(&entry.metadata).unwrap();
            assert!(!meta.contains(gen_client_secret.expose_secret()));
            assert!(!meta.contains(gen_wh_secret.expose_secret()));
            assert!(!meta.contains("env-supplied-client-secret-42"));
        }
        tx.commit().await.unwrap();
    }
}

#[tokio::test]
async fn config_export_import_security_memory() {
    run_config_export_import_suite(Arc::new(MemoryStorage::new())).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn config_export_import_security_sqlite_wal() {
    let tmp = TempSqliteDb::new("cfg-io");
    let sqlite = SqliteStorage::connect(&tmp.url(), 4, std::time::Duration::from_secs(5))
        .await
        .unwrap();
    sqlite.migrate().await.unwrap();
    let storage: Arc<dyn Storage> = Arc::new(sqlite);
    run_config_export_import_suite(storage).await;
}

async fn run_v09_config_roundtrip_suite(source: Arc<dyn Storage>, target: Arc<dyn Storage>) {
    let now = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(now));
    let cipher = build_cipher_v1();

    let client_id = ClientId::new("mcp-par-pat-client").unwrap();
    let orig_secret = SecretString::from("orig-secret-v09".to_owned());
    let seeded_client = OAuthClient {
        client_id: client_id.clone(),
        name: "MCP PAR + PAT Client".to_owned(),
        client_secret_hash: Some(hash_client_secret(&orig_secret)),
        redirect_uris: vec!["https://app.example.com/callback".to_owned()],
        post_logout_redirect_uris: vec!["https://app.example.com/logout".to_owned()],
        allowed_scopes: vec![
            "openid".to_owned(),
            "profile".to_owned(),
            "mcp:tools".to_owned(),
        ],
        allowed_grants: vec!["authorization_code".to_owned(), "refresh_token".to_owned()],
        signing_algorithm: SigningAlgorithm::EdDsa,
        is_public: false,
        backchannel_logout_uri: None,
        backchannel_logout_session_required: false,
        custom_claims_config: None,
        default_max_age_secs: Some(600),
        default_acr_values: vec!["urn:idwick:aal:2".to_owned()],
        require_pushed_authorization_requests: true,
        allow_pat_introspection: true,
        allowed_resources: vec![
            "https://mcp.example.com/api".to_owned(),
            "https://api.example.com".to_owned(),
        ],
        dynamically_registered: false,
        dcr_expires_at: None,
        created_at: now,
        updated_at: now,
    };

    let seeded_gov = StoredGovernanceSettings {
        registration_mode: RegistrationMode::InviteOnly,
        allowed_email_domains: vec!["example.com".to_owned()],
        allow_existing_users_outside_domains: false,
        sensitive_action_max_age_secs: 180,
        security_alerts_enabled: true,
        security_alerts_revoke_link_ttl_secs: 7200,
        security_alerts_cooldown_secs: 120,
        privacy_data_export_enabled: true,
        privacy_account_deletion_mode: AccountDeletionMode::GracePeriod,
        privacy_deletion_grace_period_days: 7,
        pat_enabled: false,
        pat_max_active_per_user: 15,
        pat_max_ttl_days: 90,
        pat_allow_non_expiring: true,
        pat_custom_scopes: vec!["mcp:tools".to_owned(), "read:docs".to_owned()],
        mcp_dcr_mode: DcrMode::InitialAccessToken,
        mcp_dcr_max_active_clients: 42,
        mcp_dcr_idle_ttl_days: 14,
        mcp_dcr_rate_limit_per_hour: 25,
        mcp_protected_resource_metadata_enabled: false,
        updated_at: now,
    };

    {
        let mut tx = source.begin().await.unwrap();
        tx.create_oauth_client(&seeded_client).await.unwrap();
        tx.upsert_governance_settings(&seeded_gov).await.unwrap();
        tx.commit().await.unwrap();
    }

    let exported = export_config_cli(source.as_ref()).await.unwrap();
    assert_eq!(exported.schema_version, CONFIG_SCHEMA_VERSION);
    let yaml = serialize_config(&exported, ConfigExportFormat::Yaml).unwrap();

    // Import into clean target storage (with generate_missing_secrets for the confidential client).
    let report1 = import_config_cli_with_env(
        target.as_ref(),
        &cipher,
        clock.as_ref(),
        &yaml,
        Some(ConfigExportFormat::Yaml),
        &ConfigImportOptions {
            generate_missing_secrets: true,
            ..Default::default()
        },
        |_| None,
    )
    .await
    .unwrap();
    assert!(
        report1
            .oauth_clients
            .iter()
            .any(|i| i.action == ResourceDiffAction::Create)
    );
    assert_eq!(
        report1.governance_settings,
        Some(ResourceDiffAction::Create)
    );

    // Verify exact round-trip of all v0.9 OAuthClient & GovernanceSettings fields.
    {
        let mut tx = target.begin().await.unwrap();
        let imported_client = tx.find_oauth_client(&client_id).await.unwrap().unwrap();
        assert!(imported_client.require_pushed_authorization_requests);
        assert!(imported_client.allow_pat_introspection);
        assert_eq!(
            imported_client.allowed_resources,
            vec![
                "https://mcp.example.com/api".to_owned(),
                "https://api.example.com".to_owned()
            ]
        );
        assert!(!imported_client.dynamically_registered);

        let imported_gov = tx.get_governance_settings().await.unwrap().unwrap();
        assert!(!imported_gov.pat_enabled);
        assert_eq!(imported_gov.pat_max_active_per_user, 15);
        assert_eq!(imported_gov.pat_max_ttl_days, 90);
        assert!(imported_gov.pat_allow_non_expiring);
        assert_eq!(
            imported_gov.pat_custom_scopes,
            vec!["mcp:tools".to_owned(), "read:docs".to_owned()]
        );
        assert_eq!(imported_gov.mcp_dcr_mode, DcrMode::InitialAccessToken);
        assert_eq!(imported_gov.mcp_dcr_max_active_clients, 42);
        assert_eq!(imported_gov.mcp_dcr_idle_ttl_days, 14);
        assert_eq!(imported_gov.mcp_dcr_rate_limit_per_hour, 25);
        assert!(!imported_gov.mcp_protected_resource_metadata_enabled);
        tx.commit().await.unwrap();
    }

    // Re-importing the exact same YAML must be 100% idempotent (all Unchanged).
    let report2 = import_config_cli_with_env(
        target.as_ref(),
        &cipher,
        clock.as_ref(),
        &yaml,
        Some(ConfigExportFormat::Yaml),
        &ConfigImportOptions::default(),
        |_| None,
    )
    .await
    .unwrap();
    assert!(
        report2
            .oauth_clients
            .iter()
            .all(|i| i.action == ResourceDiffAction::Unchanged),
        "expected idempotent client re-import, got: {:?}",
        report2.oauth_clients
    );
    assert_eq!(
        report2.governance_settings,
        Some(ResourceDiffAction::Unchanged)
    );
}

#[tokio::test]
async fn config_export_import_v09_fields_roundtrip_memory() {
    run_v09_config_roundtrip_suite(
        Arc::new(MemoryStorage::new()),
        Arc::new(MemoryStorage::new()),
    )
    .await;
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn config_export_import_v09_fields_roundtrip_sqlite_wal() {
    let tmp_src = TempSqliteDb::new("cfg-v09-src");
    let tmp_dst = TempSqliteDb::new("cfg-v09-dst");
    let src = SqliteStorage::connect(&tmp_src.url(), 4, std::time::Duration::from_secs(5))
        .await
        .unwrap();
    src.migrate().await.unwrap();
    let dst = SqliteStorage::connect(&tmp_dst.url(), 4, std::time::Duration::from_secs(5))
        .await
        .unwrap();
    dst.migrate().await.unwrap();
    run_v09_config_roundtrip_suite(Arc::new(src), Arc::new(dst)).await;
}

#[cfg(feature = "sqlite")]
#[test]
fn cli_binary_end_to_end_sqlite_rotate_kek_doctor_and_config_io() {
    let bin = env!("CARGO_BIN_EXE_idwick");
    let tmp = TempSqliteDb::new("bin-e2e");
    let db_url = tmp.url();
    let kek_v1 = "a".repeat(64);
    let kek_v2 = "b".repeat(64);

    let import_yaml_path = tmp.dir.join("seed.yaml");
    let export_json_path = tmp.dir.join("exported.json");
    let secrets_out_path = tmp.dir.join("generated-secrets.json");

    std::fs::write(
        &import_yaml_path,
        r#"schema_version: 1
oauth_clients:
  - client_id: bin-app
    name: Binary E2E App
    is_public: false
    redirect_uris:
      - https://app.example.com/callback
    allowed_scopes:
      - openid
      - profile
    allowed_grants:
      - authorization_code
webhook_endpoints:
  - url: https://hooks.example.com/bin-e2e
    events:
      - user.created
    enabled: true
"#,
    )
    .unwrap();

    // 1. Import config under KEK v1 with --generate-missing-secrets and --secrets-out.
    let imp_out = Command::new(bin)
        .args([
            "config",
            "import",
            import_yaml_path.to_str().unwrap(),
            "--generate-missing-secrets",
            "--secrets-out",
            secrets_out_path.to_str().unwrap(),
        ])
        .env_clear()
        .env("DATABASE_URL", &db_url)
        .env("MASTER_ENCRYPTION_KEY", &kek_v1)
        .env("KEK_VERSION", "1")
        .output()
        .unwrap();
    assert!(
        imp_out.status.success(),
        "config import failed: stdout={} stderr={}",
        String::from_utf8_lossy(&imp_out.stdout),
        String::from_utf8_lossy(&imp_out.stderr)
    );
    assert!(secrets_out_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&secrets_out_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 2. Export config as JSON to file and confirm zero secret leakage.
    let exp_out = Command::new(bin)
        .args([
            "config",
            "export",
            "--format",
            "json",
            "--output",
            export_json_path.to_str().unwrap(),
        ])
        .env_clear()
        .env("DATABASE_URL", &db_url)
        .output()
        .unwrap();
    assert!(
        exp_out.status.success(),
        "config export failed: stderr={}",
        String::from_utf8_lossy(&exp_out.stderr)
    );
    let exported_json = std::fs::read_to_string(&export_json_path).unwrap();
    assert!(exported_json.contains("\"bin-app\""));
    assert!(exported_json.contains("https://hooks.example.com/bin-e2e"));
    assert!(!exported_json.contains("whsec_"));

    // 3. `doctor` under KEK_VERSION=2 + PREVIOUS_MASTER_ENCRYPTION_KEYS=1:<v1> warns about legacy webhook row.
    let doc_warn = Command::new(bin)
        .arg("doctor")
        .env_clear()
        .env("DATABASE_URL", &db_url)
        .env("OIDC_ISSUER", "https://auth.example.com")
        .env("MASTER_ENCRYPTION_KEY", &kek_v2)
        .env("KEK_VERSION", "2")
        .env("PREVIOUS_MASTER_ENCRYPTION_KEYS", format!("1:{kek_v1}"))
        .output()
        .unwrap();
    assert!(
        doc_warn.status.success(),
        "doctor failed: stderr={}",
        String::from_utf8_lossy(&doc_warn.stderr)
    );
    let doc_warn_stdout = String::from_utf8_lossy(&doc_warn.stdout);
    assert!(
        doc_warn_stdout.contains("[WARN]") && doc_warn_stdout.contains("webhook_endpoints=1"),
        "expected legacy KEK warning in doctor output, got:\n{doc_warn_stdout}"
    );

    // 4. `keys rotate-kek --json` re-encrypts to KEK v2 cleanly.
    let rot_out = Command::new(bin)
        .args(["keys", "rotate-kek", "--batch-size", "10", "--json"])
        .env_clear()
        .env("DATABASE_URL", &db_url)
        .env("MASTER_ENCRYPTION_KEY", &kek_v2)
        .env("KEK_VERSION", "2")
        .env("PREVIOUS_MASTER_ENCRYPTION_KEYS", format!("1:{kek_v1}"))
        .output()
        .unwrap();
    assert!(
        rot_out.status.success(),
        "rotate-kek failed: stderr={}",
        String::from_utf8_lossy(&rot_out.stderr)
    );
    let rot_json: serde_json::Value = serde_json::from_slice(&rot_out.stdout).unwrap();
    assert_eq!(rot_json["active_kek_version"], 2);
    assert_eq!(rot_json["rotated"]["webhook_endpoints"], 1);
    assert_eq!(rot_json["safe_to_remove_previous_keks"], true);

    // 5. `doctor` with ONLY KEK v2 (no PREVIOUS_MASTER_ENCRYPTION_KEYS) reports [OK]!
    let doc_ok = Command::new(bin)
        .arg("doctor")
        .env_clear()
        .env("DATABASE_URL", &db_url)
        .env("OIDC_ISSUER", "https://auth.example.com")
        .env("MASTER_ENCRYPTION_KEY", &kek_v2)
        .env("KEK_VERSION", "2")
        .output()
        .unwrap();
    assert!(
        doc_ok.status.success(),
        "doctor post-rotation failed: stderr={}",
        String::from_utf8_lossy(&doc_ok.stderr)
    );
    let doc_ok_stdout = String::from_utf8_lossy(&doc_ok.stdout);
    assert!(
        doc_ok_stdout
            .contains("[OK] KEK encryption posture: all encrypted rows use active kek_version=2"),
        "expected clean KEK doctor status, got:\n{doc_ok_stdout}"
    );
}
