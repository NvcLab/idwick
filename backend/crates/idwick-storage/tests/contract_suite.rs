#![allow(clippy::unwrap_used, clippy::expect_used)]

mod contracts;

use std::sync::Arc;
use std::time::Duration;

use idwick_core::clock::{Clock, FakeClock};
#[cfg(any(feature = "postgres", feature = "sqlite"))]
use idwick_core::domain::{DEFAULT_OAUTH_GRANTS, OAuthClient, SigningAlgorithm};
use idwick_core::events::{
    SessionEventPublisher, SessionInvalidationEvent, SessionInvalidationReason,
};
#[cfg(any(feature = "postgres", feature = "sqlite"))]
use idwick_core::ids::ClientId;
use idwick_core::ids::SessionId;
use idwick_core::ports::CacheStore;
#[cfg(any(feature = "postgres", feature = "sqlite"))]
use idwick_core::ports::Storage;
#[cfg(feature = "postgres")]
use idwick_storage::PostgresStorage;
#[cfg(feature = "sqlite")]
use idwick_storage::SqliteStorage;
use idwick_storage::{
    MemoryCache, MemoryStorage, RetentionCleanupConfig, ValkeyCache, spawn_retention_cleanup_task,
};
use time::OffsetDateTime;
use tokio::sync::{broadcast, watch};
#[cfg(any(feature = "postgres", feature = "sqlite"))]
use tokio::task::JoinSet;
use uuid::Uuid;

#[tokio::test]
async fn memory_cache_passes_contract_suite() {
    let cache = Arc::new(MemoryCache::new());
    contracts::cache::run_cache_contract_suite(cache).await;
}

#[tokio::test]
async fn memory_cache_deterministic_clock_ttl_for_get_del() {
    let start = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
    let clock = Arc::new(FakeClock::new(start));
    let cache = MemoryCache::with_clock(clock.clone());

    cache
        .set_ex("auth_code:det", "secret-code", Duration::from_secs(60))
        .await
        .unwrap();

    clock.advance(time::Duration::seconds(61));
    assert_eq!(cache.get_del("auth_code:det").await.unwrap(), None);
}

#[tokio::test]
async fn memory_storage_passes_contract_suite() {
    let storage = Arc::new(MemoryStorage::new());
    contracts::storage::run_storage_contract_suite(storage).await;
}

#[tokio::test]
async fn retention_cleanup_worker_shuts_down_gracefully() {
    let storage = Arc::new(MemoryStorage::new());
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(OffsetDateTime::UNIX_EPOCH));
    let (tx, rx) = watch::channel(false);

    let handle = spawn_retention_cleanup_task(
        storage,
        clock,
        RetentionCleanupConfig::from_days_and_interval(90, Duration::from_secs(60)),
        rx,
    );

    tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("retention worker should stop promptly")
        .unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_VALKEY_URL pointing to a live Valkey/Redis instance"]
async fn valkey_cache_passes_contract_suite() {
    let valkey_url =
        std::env::var("TEST_VALKEY_URL").expect("TEST_VALKEY_URL must be set for Valkey test");
    let cache = Arc::new(
        ValkeyCache::connect(&valkey_url, Duration::from_secs(5))
            .await
            .expect("Valkey should connect"),
    );
    cache
        .health_check()
        .await
        .expect("Valkey should pass health check");

    contracts::cache::run_cache_contract_suite(cache.clone()).await;

    // Verify real TTL expiration on Valkey.
    let ttl_key = format!("contract:ttl:{}", Uuid::now_v7());
    cache
        .set_ex(&ttl_key, "ephemeral", Duration::from_millis(150))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(cache.get(&ttl_key).await.unwrap(), None);

    // Verify real Valkey Pub/Sub fan-out for SessionInvalidationEvent.
    let (event_tx, mut event_rx) = broadcast::channel(16);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let sub_handle = cache.spawn_session_events_subscriber(event_tx, shutdown_rx);
    tokio::time::sleep(Duration::from_millis(150)).await;

    let expected = SessionInvalidationEvent::SessionRevoked {
        session_id: SessionId::new(),
        reason: SessionInvalidationReason::Revoked,
    };
    cache
        .publish_session_invalidation(&expected)
        .await
        .expect("Valkey PUBLISH should succeed");

    let received = tokio::time::timeout(Duration::from_secs(3), event_rx.recv())
        .await
        .expect("Valkey subscriber should receive published event promptly")
        .expect("broadcast channel should remain open");
    assert_eq!(received, expected);

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), sub_handle).await;

    cache.quit().await;
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn sqlite_storage_passes_contract_suite() {
    let temp_dir = std::env::temp_dir().join(format!("idwick-sqlite-test-{}", Uuid::now_v7()));
    let db_path = temp_dir.join("nested").join("idwick.db");
    let db_url = format!("sqlite://{}", db_path.display());

    let storage = Arc::new(
        SqliteStorage::connect(&db_url, 4, Duration::from_secs(5))
            .await
            .expect("sqlite storage should connect and create parent dirs"),
    );

    // Concurrent startup migration simulation.
    let mut migrate_set = JoinSet::new();
    for _ in 0..4 {
        let st = Arc::clone(&storage);
        migrate_set.spawn(async move { st.migrate().await });
    }
    while let Some(res) = migrate_set.join_next().await {
        res.unwrap().unwrap();
    }

    // Concurrent declarative oauth_clients sync under single-writer BEGIN IMMEDIATE discipline.
    let now = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
    let sync_client = OAuthClient {
        client_id: ClientId::new(format!("sqlite-concurrent-sync-{}", Uuid::now_v7())).unwrap(),
        name: "SQLite Concurrent Sync Client".into(),
        client_secret_hash: None,
        redirect_uris: vec!["https://sync.example.com/cb".into()],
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
        created_at: now,
        updated_at: now,
    };
    let mut sync_set = JoinSet::new();
    for _ in 0..4 {
        let st = Arc::clone(&storage);
        let client = sync_client.clone();
        sync_set.spawn(async move { st.sync_oauth_clients(&[client]).await });
    }
    while let Some(res) = sync_set.join_next().await {
        assert_eq!(res.unwrap().unwrap(), 1);
    }

    contracts::storage::run_storage_contract_suite(storage.clone()).await;
    storage.close().await;
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn sqlite_upgrade_path_v08_to_v09_preserves_data_and_applies_defaults() {
    use idwick_core::ExposeSecret;
    use idwick_core::domain::{
        DcrMode, McpAuthType, McpServer, RegistrationMode, UserMcpConnection, UserRole,
    };
    use idwick_core::ids::{IdentityId, KeyId, McpServerId, UserId, UserMcpConnectionId};
    use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
    use std::str::FromStr;

    let temp_dir =
        std::env::temp_dir().join(format!("idwick-sqlite-upgrade-v08-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let db_path = temp_dir.join("idwick.db");
    let db_url = format!("sqlite://{}", db_path.display());

    // 1. Bootstrap a fresh SQLite WAL DB with ONLY migration 0001_initial_v08.sql,
    //    matching sqlx's exact `_sqlx_migrations` table & checksum so `SqliteStorage::migrate()`
    //    later upgrades it cleanly through 0002..0006.
    let migrator = sqlx::migrate!("./migrations_sqlite");
    let v08_mig = &migrator.migrations[0];
    assert_eq!(v08_mig.version, 1);

    let now = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
    let now_us = i64::try_from(now.unix_timestamp_nanos() / 1_000).unwrap();
    let expires_us =
        i64::try_from((now + time::Duration::hours(24)).unix_timestamp_nanos() / 1_000).unwrap();

    let user_id = UserId::new_at(now);
    let identity_id = IdentityId::new_at(now);
    let session_id = SessionId::new_at(now);
    let client_id = ClientId::new("legacy-v08-app").unwrap();
    let key_id = KeyId::new("v08-ed25519-key-1").unwrap();

    {
        let opts = SqliteConnectOptions::from_str(&db_url)
            .unwrap()
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .foreign_keys(true);
        let raw_pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .unwrap();

        sqlx::raw_sql(
            r#"
            CREATE TABLE IF NOT EXISTS _sqlx_migrations (
                version BIGINT PRIMARY KEY,
                description TEXT NOT NULL,
                installed_on TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                success BOOLEAN NOT NULL,
                checksum BLOB NOT NULL,
                execution_time BIGINT NOT NULL
            );
            "#,
        )
        .execute(&raw_pool)
        .await
        .unwrap();

        sqlx::raw_sql(include_str!("../migrations_sqlite/0001_initial_v08.sql"))
            .execute(&raw_pool)
            .await
            .unwrap();

        sqlx::query(
            r#"
            INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time)
            VALUES (?1, ?2, 1, ?3, 1)
            "#,
        )
        .bind(v08_mig.version)
        .bind(v08_mig.description.as_ref())
        .bind(v08_mig.checksum.as_ref())
        .execute(&raw_pool)
        .await
        .unwrap();

        // 2. Seed realistic v0.8 records using strictly v0.8 columns.
        sqlx::query(
            r#"
            INSERT INTO users (id, username, display_name, email, email_verified_at, role, status, locale, preferences, created_at, updated_at)
            VALUES (?1, 'v08_alice', 'Alice v0.8', 'alice@v08.example.com', ?2, 'admin', 'active', 'en', '{}', ?2, ?2)
            "#,
        )
        .bind(user_id.as_uuid().to_string())
        .bind(now_us)
        .execute(&raw_pool)
        .await
        .unwrap();

        sqlx::query(
            r#"
            INSERT INTO user_identities (id, user_id, provider, provider_user_id, metadata, linked_at)
            VALUES (?1, ?2, 'github', 'gh-12345', '{"login":"alice"}', ?3)
            "#,
        )
        .bind(identity_id.as_uuid().to_string())
        .bind(user_id.as_uuid().to_string())
        .bind(now_us)
        .execute(&raw_pool)
        .await
        .unwrap();

        sqlx::query(
            r#"
            INSERT INTO sessions (id, user_id, session_hash, user_agent, ip_address, amr, auth_time, acr, last_seen_at, expires_at, created_at)
            VALUES (?1, ?2, 'v08-session-hash-abc', 'idwick-v08-browser', '127.0.0.1', '["pwd"]', ?3, 'urn:idwick:aal:1', ?3, ?4, ?3)
            "#,
        )
        .bind(session_id.as_uuid().to_string())
        .bind(user_id.as_uuid().to_string())
        .bind(now_us)
        .bind(expires_us)
        .execute(&raw_pool)
        .await
        .unwrap();

        sqlx::query(
            r#"
            INSERT INTO oauth_clients (client_id, name, redirect_uris, post_logout_redirect_uris, allowed_scopes, allowed_grants, signing_algorithm, is_public, created_at, updated_at)
            VALUES (?1, 'Legacy v0.8 App', '["https://legacy.example.com/cb"]', '[]', '["openid","profile"]', '["authorization_code","refresh_token"]', 'EdDSA', 1, ?2, ?2)
            "#,
        )
        .bind(client_id.as_str())
        .bind(now_us)
        .execute(&raw_pool)
        .await
        .unwrap();

        sqlx::query(
            r#"
            INSERT INTO signing_keys (kid, algorithm, kek_version, public_jwk, private_key_encrypted, status, created_at)
            VALUES (?1, 'EdDSA', 1, '{"kty":"OKP","crv":"Ed25519","x":"AAAA"}', X'01020304', 'active', ?2)
            "#,
        )
        .bind(key_id.as_str())
        .bind(now_us)
        .execute(&raw_pool)
        .await
        .unwrap();

        sqlx::query(
            r#"
            INSERT INTO governance_settings (id, registration_mode, allowed_email_domains, allow_existing_users_outside_domains, sensitive_action_max_age_secs, security_alerts_enabled, security_alerts_revoke_link_ttl_secs, security_alerts_cooldown_secs, privacy_data_export_enabled, privacy_account_deletion_mode, privacy_deletion_grace_period_days, updated_at)
            VALUES ('default', 'invite_only', '["v08.example.com"]', 1, 300, 1, 86400, 300, 1, 'disabled', 14, ?1)
            "#,
        )
        .bind(now_us)
        .execute(&raw_pool)
        .await
        .unwrap();

        raw_pool.close().await;
    }

    // 3. Upgrade the v0.8 SQLite WAL database through all v0.9 migrations (0002..0006).
    let storage = SqliteStorage::connect(&db_url, 4, Duration::from_secs(5))
        .await
        .expect("SqliteStorage should connect to upgraded v0.8 database");
    storage
        .migrate()
        .await
        .expect("v0.8 -> v0.9 migrations (0002..0006) must apply cleanly");

    // 4. Verify all seeded v0.8 records are readable and have sensible v0.9 defaults.
    let mut tx = storage.begin().await.unwrap();

    let user = tx.find_user_by_id(user_id).await.unwrap().unwrap();
    assert_eq!(user.username.as_deref(), Some("v08_alice"));
    assert_eq!(user.email.as_deref(), Some("alice@v08.example.com"));
    assert_eq!(user.role, UserRole::Admin);

    let ident = tx
        .find_identity_by_provider("github", "gh-12345")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ident.id, identity_id);
    assert_eq!(ident.user_id, user_id);

    let sess = tx.find_session_by_id(session_id).await.unwrap().unwrap();
    assert_eq!(sess.user_id, user_id);
    assert_eq!(sess.session_hash.expose_secret(), "v08-session-hash-abc");

    let client = tx.find_oauth_client(&client_id).await.unwrap().unwrap();
    assert_eq!(client.name, "Legacy v0.8 App");
    assert!(client.is_public);
    assert!(!client.require_pushed_authorization_requests);
    assert!(!client.allow_pat_introspection);
    assert!(client.allowed_resources.is_empty());
    assert!(!client.dynamically_registered);
    assert!(client.dcr_expires_at.is_none());

    let sk = tx.find_signing_key(&key_id).await.unwrap().unwrap();
    assert_eq!(sk.kek_version, 1);
    assert_eq!(sk.private_key_encrypted, vec![1, 2, 3, 4]);

    let gov = tx.get_governance_settings().await.unwrap().unwrap();
    assert_eq!(gov.registration_mode, RegistrationMode::InviteOnly);
    assert!(gov.pat_enabled);
    assert_eq!(gov.pat_max_active_per_user, 50);
    assert_eq!(gov.pat_max_ttl_days, 365);
    assert!(!gov.pat_allow_non_expiring);
    assert!(gov.pat_custom_scopes.is_empty());
    assert_eq!(gov.mcp_dcr_mode, DcrMode::Disabled);
    assert_eq!(gov.mcp_dcr_max_active_clients, 100);
    assert_eq!(gov.mcp_dcr_idle_ttl_days, 30);
    assert_eq!(gov.mcp_dcr_rate_limit_per_hour, 10);
    assert!(gov.mcp_protected_resource_metadata_enabled);

    // 5. Verify new v0.9 MCP tables work seamlessly against upgraded v0.8 users.
    let srv_id = McpServerId::new_at(now);
    tx.create_mcp_server(&McpServer {
        id: srv_id,
        slug: "post-upgrade-mcp".to_owned(),
        name: "Post-Upgrade MCP".to_owned(),
        upstream_url: "https://mcp.example.com/mcp".to_owned(),
        auth_type: McpAuthType::OauthDelegated,
        kek_version: None,
        encrypted_credentials: None,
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
    tx.upsert_user_mcp_connection(&UserMcpConnection {
        id: UserMcpConnectionId::new_at(now),
        user_id,
        mcp_server_id: srv_id,
        kek_version: 1,
        encrypted_credentials: vec![9, 8, 7, 6],
        external_account_label: Some("alice@mcp".to_owned()),
        expires_at: None,
        created_at: now,
        updated_at: now,
    })
    .await
    .unwrap();
    let conn = tx
        .find_user_mcp_connection(user_id, srv_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(conn.encrypted_credentials, vec![9, 8, 7, 6]);
    tx.commit().await.unwrap();

    storage.close().await;
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[cfg(feature = "postgres")]
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to a live PostgreSQL 16+ instance"]
async fn postgres_storage_passes_contract_suite_and_advisory_locks() {
    let db_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for PostgreSQL test");
    let storage = Arc::new(
        PostgresStorage::connect(&db_url, 10, Duration::from_secs(5))
            .await
            .unwrap(),
    );

    // Concurrent rolling-deploy simulation: 4 instances running migrate() simultaneously under pg_advisory_lock.
    let mut migrate_set = JoinSet::new();
    for _ in 0..4 {
        let st = Arc::clone(&storage);
        migrate_set.spawn(async move { st.migrate().await });
    }
    while let Some(res) = migrate_set.join_next().await {
        res.unwrap().unwrap();
    }

    // Concurrent declarative oauth_clients sync under pg_advisory_lock.
    let now = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
    let sync_client = OAuthClient {
        client_id: ClientId::new(format!("concurrent-sync-{}", Uuid::now_v7())).unwrap(),
        name: "Concurrent Sync Client".into(),
        client_secret_hash: None,
        redirect_uris: vec!["https://sync.example.com/cb".into()],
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
        created_at: now,
        updated_at: now,
    };
    let mut sync_set = JoinSet::new();
    for _ in 0..4 {
        let st = Arc::clone(&storage);
        let client = sync_client.clone();
        sync_set.spawn(async move { st.sync_oauth_clients(&[client]).await });
    }
    while let Some(res) = sync_set.join_next().await {
        assert_eq!(res.unwrap().unwrap(), 1);
    }

    contracts::storage::run_storage_contract_suite(storage.clone()).await;
    storage.close().await;
}
