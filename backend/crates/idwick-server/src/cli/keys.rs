//! Zero-downtime KEK rotation (`idwick keys rotate-kek`) and KEK encryption posture
//! inspection (`idwick doctor`).
//!
//! Covers all 8 KEK-encrypted stores in bounded, idempotent `UnitOfWork` batches:
//! 1. `signing_keys` (`private_key_encrypted`, `kek_version`)
//! 2. `telegram_bots` (`bot_token_encrypted`, `kek_version`)
//! 3. `email_smtp_config` (`password_encrypted`, `kek_version` when non-null)
//! 4. `webhook_endpoints` (`signing_secret_encrypted`, `kek_version`)
//! 5. `user_credentials` (`kind = 'totp'` encrypted JSON envelope in `secret_data`)
//! 6. `outbox_events` (`email.invite` and `security_alert.new_login` encrypted JSON payloads;
//!    active `pending`/`processing` rows by default, `dead_letter` rows when `--reencrypt-dead-letter`)
//! 7. `mcp_gateway_servers` (`encrypted_credentials`, `kek_version` when non-null)
//! 8. `user_mcp_connections` (`encrypted_credentials`, `kek_version`)

use std::collections::BTreeSet;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use idwick_core::ExposeSecret;
use idwick_core::clock::Clock;
use idwick_core::domain::{
    AuditLogEntry, OUTBOX_TOPIC_EMAIL_INVITE, OUTBOX_TOPIC_SECURITY_ALERT_NEW_LOGIN, OutboxEvent,
    OutboxStatus,
};
use idwick_core::ids::{
    AuditLogId, CredentialId, KeyId, McpServerId, OutboxEventId, TelegramBotId, UserId,
    WebhookEndpointId,
};
use idwick_core::ports::{KeyCipher, OutboxListFilter, Storage};
use idwick_crypto::{decrypt_totp_secret, encrypt_totp_secret, totp_secret_kek_version};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// Default transaction batch size for `idwick keys rotate-kek`.
pub const DEFAULT_KEK_ROTATE_BATCH_SIZE: usize = 200;

const TOTP_CREDENTIAL_KIND: &str = "totp";
const SCAN_PAGE_SIZE: u32 = 200;
const ENCRYPTED_OUTBOX_TOPICS: [&str; 2] = [
    OUTBOX_TOPIC_EMAIL_INVITE,
    OUTBOX_TOPIC_SECURITY_ALERT_NEW_LOGIN,
];

/// Per-store counts of KEK-encrypted rows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KekStoreCounts {
    pub signing_keys: u64,
    pub telegram_bots: u64,
    pub email_smtp_config: u64,
    pub webhook_endpoints: u64,
    pub totp_credentials: u64,
    pub outbox_events_active: u64,
    pub outbox_events_dead_letter: u64,
    pub mcp_gateway_servers: u64,
    pub user_mcp_connections: u64,
}

impl KekStoreCounts {
    /// Total rows across the 8 active stores (excluding `dead_letter` outbox rows).
    #[must_use]
    pub const fn total_active(&self) -> u64 {
        self.signing_keys
            + self.telegram_bots
            + self.email_smtp_config
            + self.webhook_endpoints
            + self.totp_credentials
            + self.outbox_events_active
            + self.mcp_gateway_servers
            + self.user_mcp_connections
    }

    /// Total rows across all 8 stores including `dead_letter` outbox rows.
    #[must_use]
    pub const fn total_all(&self) -> u64 {
        self.total_active() + self.outbox_events_dead_letter
    }
}

/// Summary of rows still encrypted under non-active KEK versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KekInspectionReport {
    pub active_kek_version: i16,
    pub legacy_counts: KekStoreCounts,
    pub legacy_versions_found: Vec<i16>,
    pub dead_letter_versions_found: Vec<i16>,
    pub safe_to_remove_previous_keks: bool,
}

/// Options controlling `idwick keys rotate-kek`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KekRotateOptions {
    pub dry_run: bool,
    pub batch_size: usize,
    pub reencrypt_dead_letter: bool,
}

impl Default for KekRotateOptions {
    fn default() -> Self {
        Self {
            dry_run: false,
            batch_size: DEFAULT_KEK_ROTATE_BATCH_SIZE,
            reencrypt_dead_letter: false,
        }
    }
}

/// Structured machine-readable report returned by `idwick keys rotate-kek`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KekRotateReport {
    pub active_kek_version: i16,
    pub dry_run: bool,
    pub batch_size: usize,
    pub reencrypt_dead_letter: bool,
    pub rotated: KekStoreCounts,
    pub remaining_legacy: KekStoreCounts,
    pub safe_to_remove_previous_keks: bool,
}

fn outbox_encrypted_field(topic: &str) -> Option<&'static str> {
    match topic {
        OUTBOX_TOPIC_EMAIL_INVITE => Some("code_encrypted"),
        OUTBOX_TOPIC_SECURITY_ALERT_NEW_LOGIN => Some("revoke_token_encrypted"),
        _ => None,
    }
}

fn extract_outbox_kek_version(event: &OutboxEvent) -> anyhow::Result<i16> {
    let raw = event
        .payload
        .get("kek_version")
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "outbox event {} (topic='{}') is missing integer 'kek_version' field",
                event.id,
                event.topic
            )
        })?;
    let version = i16::try_from(raw).map_err(|_| {
        anyhow::anyhow!(
            "outbox event {} (topic='{}') has out-of-range kek_version {raw}",
            event.id,
            event.topic
        )
    })?;
    if version <= 0 {
        anyhow::bail!(
            "outbox event {} (topic='{}') has invalid kek_version {version}",
            event.id,
            event.topic
        );
    }
    Ok(version)
}

/// Inspects all 8 KEK-encrypted stores and counts rows whose `kek_version != active_kek_version`.
pub async fn inspect_kek_state(
    storage: &dyn Storage,
    active_kek_version: i16,
) -> anyhow::Result<KekInspectionReport> {
    if active_kek_version <= 0 {
        anyhow::bail!("active_kek_version must be greater than zero");
    }

    let mut counts = KekStoreCounts::default();
    let mut active_versions = BTreeSet::new();
    let mut dead_letter_versions = BTreeSet::new();

    let mut tx = storage
        .begin()
        .await
        .map_err(|err| anyhow::anyhow!("failed to start KEK inspection transaction: {err}"))?;

    // 1. signing_keys
    let signing_keys = tx
        .list_signing_keys()
        .await
        .map_err(|err| anyhow::anyhow!("failed to list signing_keys: {err}"))?;
    for key in signing_keys {
        if key.kek_version != active_kek_version {
            counts.signing_keys = counts.signing_keys.saturating_add(1);
            active_versions.insert(key.kek_version);
        }
    }

    // 2. telegram_bots
    let bots = tx
        .list_telegram_bots()
        .await
        .map_err(|err| anyhow::anyhow!("failed to list telegram_bots: {err}"))?;
    for bot in bots {
        if bot.kek_version != active_kek_version {
            counts.telegram_bots = counts.telegram_bots.saturating_add(1);
            active_versions.insert(bot.kek_version);
        }
    }

    // 3. email_smtp_config
    if let Some(smtp) = tx
        .get_email_smtp_config()
        .await
        .map_err(|err| anyhow::anyhow!("failed to load email_smtp_config: {err}"))?
        && smtp.password_encrypted.is_some()
    {
        match smtp.kek_version {
            Some(v) if v == active_kek_version => {}
            Some(v) => {
                counts.email_smtp_config = 1;
                active_versions.insert(v);
            }
            None => {
                anyhow::bail!(
                    "email_smtp_config has encrypted password data but missing kek_version"
                );
            }
        }
    }

    // 4. webhook_endpoints
    let webhooks = tx
        .list_webhook_endpoints()
        .await
        .map_err(|err| anyhow::anyhow!("failed to list webhook_endpoints: {err}"))?;
    for ep in webhooks {
        if ep.kek_version != active_kek_version {
            counts.webhook_endpoints = counts.webhook_endpoints.saturating_add(1);
            active_versions.insert(ep.kek_version);
        }
    }

    // 5. user_credentials (kind = 'totp')
    let mut cred_offset = 0u64;
    loop {
        let page = tx
            .list_credentials_by_kind(TOTP_CREDENTIAL_KIND, SCAN_PAGE_SIZE, cred_offset)
            .await
            .map_err(|err| anyhow::anyhow!("failed to scan TOTP credentials: {err}"))?;
        if page.items.is_empty() {
            break;
        }
        let page_len = u64::try_from(page.items.len()).unwrap_or(0);
        for cred in &page.items {
            let v = totp_secret_kek_version(cred.secret_data.expose_secret()).map_err(|err| {
                anyhow::anyhow!(
                    "failed to read KEK version for TOTP credential {}: {err}",
                    cred.id
                )
            })?;
            if v != active_kek_version {
                counts.totp_credentials = counts.totp_credentials.saturating_add(1);
                active_versions.insert(v);
            }
        }
        cred_offset = cred_offset.saturating_add(page_len);
        if cred_offset >= page.total {
            break;
        }
    }

    // 6. outbox_events (email.invite & security_alert.new_login)
    for topic in ENCRYPTED_OUTBOX_TOPICS {
        for status in [
            OutboxStatus::Pending,
            OutboxStatus::Processing,
            OutboxStatus::DeadLetter,
        ] {
            let mut offset = 0u64;
            loop {
                let page = tx
                    .list_outbox_events(&OutboxListFilter {
                        status: Some(status),
                        topic: Some(topic.to_owned()),
                        limit: SCAN_PAGE_SIZE,
                        offset,
                    })
                    .await
                    .map_err(|err| {
                        anyhow::anyhow!(
                            "failed to scan outbox_events (topic='{topic}', status='{status}'): {err}"
                        )
                    })?;
                if page.items.is_empty() {
                    break;
                }
                let page_len = u64::try_from(page.items.len()).unwrap_or(0);
                for ev in &page.items {
                    let v = extract_outbox_kek_version(ev)?;
                    if v != active_kek_version {
                        if status == OutboxStatus::DeadLetter {
                            counts.outbox_events_dead_letter =
                                counts.outbox_events_dead_letter.saturating_add(1);
                            dead_letter_versions.insert(v);
                        } else {
                            counts.outbox_events_active =
                                counts.outbox_events_active.saturating_add(1);
                            active_versions.insert(v);
                        }
                    }
                }
                offset = offset.saturating_add(page_len);
                if offset >= page.total {
                    break;
                }
            }
        }
    }

    // 7. mcp_gateway_servers (encrypted_credentials when non-null)
    let mcp_servers = tx
        .list_mcp_servers()
        .await
        .map_err(|err| anyhow::anyhow!("failed to list mcp_gateway_servers: {err}"))?;
    for server in mcp_servers {
        if server.encrypted_credentials.is_some() {
            match server.kek_version {
                Some(v) if v == active_kek_version => {}
                Some(v) => {
                    counts.mcp_gateway_servers = counts.mcp_gateway_servers.saturating_add(1);
                    active_versions.insert(v);
                }
                None => {
                    anyhow::bail!(
                        "mcp_gateway_server '{}' has encrypted credentials but missing kek_version",
                        server.slug
                    );
                }
            }
        }
    }

    // 8. user_mcp_connections (per-user delegated OAuth credentials)
    let mut mcp_conn_offset = 0u64;
    loop {
        let page = tx
            .list_all_user_mcp_connections(SCAN_PAGE_SIZE, mcp_conn_offset)
            .await
            .map_err(|err| anyhow::anyhow!("failed to scan user_mcp_connections: {err}"))?;
        if page.items.is_empty() {
            break;
        }
        let page_len = u64::try_from(page.items.len()).unwrap_or(0);
        for conn in &page.items {
            if conn.kek_version != active_kek_version {
                counts.user_mcp_connections = counts.user_mcp_connections.saturating_add(1);
                active_versions.insert(conn.kek_version);
            }
        }
        mcp_conn_offset = mcp_conn_offset.saturating_add(page_len);
        if mcp_conn_offset >= page.total {
            break;
        }
    }

    tx.commit()
        .await
        .map_err(|err| anyhow::anyhow!("failed to finish KEK inspection transaction: {err}"))?;

    let safe_to_remove_previous_keks = counts.total_all() == 0;
    Ok(KekInspectionReport {
        active_kek_version,
        legacy_counts: counts,
        legacy_versions_found: active_versions.into_iter().collect(),
        dead_letter_versions_found: dead_letter_versions.into_iter().collect(),
        safe_to_remove_previous_keks,
    })
}

/// Re-encrypts all legacy-KEK rows across all 8 KEK-encrypted stores in bounded, idempotent
/// `UnitOfWork` batches using `cipher`'s active KEK version.
pub async fn rotate_kek_cli(
    storage: &dyn Storage,
    cipher: &dyn KeyCipher,
    clock: &dyn Clock,
    opts: &KekRotateOptions,
) -> anyhow::Result<KekRotateReport> {
    if opts.batch_size == 0 {
        anyhow::bail!("--batch-size must be at least 1");
    }

    let active_kek_version = cipher.active_kek_version();
    if active_kek_version <= 0 {
        anyhow::bail!("active KEK version must be greater than zero");
    }

    // Pre-flight inspection: verify every required legacy KEK version is loaded in KeyRing
    // BEFORE mutating a single row.
    let preflight = inspect_kek_state(storage, active_kek_version).await?;
    let mut required_versions: BTreeSet<i16> =
        preflight.legacy_versions_found.iter().copied().collect();
    if opts.reencrypt_dead_letter {
        required_versions.extend(preflight.dead_letter_versions_found.iter().copied());
    }
    let missing_versions: Vec<i16> = required_versions
        .into_iter()
        .filter(|v| !cipher.has_kek_version(*v))
        .collect();
    if !missing_versions.is_empty() {
        let formatted: Vec<String> = missing_versions.iter().map(i16::to_string).collect();
        anyhow::bail!(
            "missing decryption KEK version(s) [{}] in KeyRing; configure PREVIOUS_MASTER_ENCRYPTION_KEYS (or crypto.previous_encryption_keys) before rotating",
            formatted.join(", ")
        );
    }

    if opts.dry_run {
        let mut planned = preflight.legacy_counts;
        let mut remaining = KekStoreCounts::default();
        if !opts.reencrypt_dead_letter {
            remaining.outbox_events_dead_letter = planned.outbox_events_dead_letter;
            planned.outbox_events_dead_letter = 0;
        }
        return Ok(KekRotateReport {
            active_kek_version,
            dry_run: true,
            batch_size: opts.batch_size,
            reencrypt_dead_letter: opts.reencrypt_dead_letter,
            rotated: planned,
            remaining_legacy: remaining,
            safe_to_remove_previous_keks: remaining.total_all() == 0,
        });
    }

    let signing_keys =
        rotate_signing_keys(storage, cipher, active_kek_version, opts.batch_size).await?;
    let telegram_bots =
        rotate_telegram_bots(storage, cipher, clock, active_kek_version, opts.batch_size).await?;
    let email_smtp_config =
        rotate_email_smtp_config(storage, cipher, clock, active_kek_version).await?;
    let webhook_endpoints =
        rotate_webhook_endpoints(storage, cipher, clock, active_kek_version, opts.batch_size)
            .await?;
    let totp_credentials =
        rotate_totp_credentials(storage, cipher, active_kek_version, opts.batch_size).await?;
    let outbox_events_active = rotate_outbox_events_for_statuses(
        storage,
        cipher,
        active_kek_version,
        opts.batch_size,
        &[OutboxStatus::Pending, OutboxStatus::Processing],
    )
    .await?;
    let outbox_events_dead_letter = if opts.reencrypt_dead_letter {
        rotate_outbox_events_for_statuses(
            storage,
            cipher,
            active_kek_version,
            opts.batch_size,
            &[OutboxStatus::DeadLetter],
        )
        .await?
    } else {
        0
    };

    let mcp_gateway_servers =
        rotate_mcp_gateway_servers(storage, cipher, clock, active_kek_version, opts.batch_size)
            .await?;
    let user_mcp_connections =
        rotate_user_mcp_connections(storage, cipher, clock, active_kek_version, opts.batch_size)
            .await?;

    let rotated = KekStoreCounts {
        signing_keys,
        telegram_bots,
        email_smtp_config,
        webhook_endpoints,
        totp_credentials,
        outbox_events_active,
        outbox_events_dead_letter,
        mcp_gateway_servers,
        user_mcp_connections,
    };

    // Post-rotation verification across all 8 stores.
    let post = inspect_kek_state(storage, active_kek_version).await?;

    // Record durable audit log entry with safe per-table counts (zero secret material).
    if rotated.total_all() > 0 {
        let now = clock.now();
        let mut tx = storage
            .begin()
            .await
            .map_err(|err| anyhow::anyhow!("failed to start audit transaction: {err}"))?;
        tx.insert_audit_log(&AuditLogEntry {
            id: AuditLogId::new_at(now),
            user_id: None,
            event_type: "keys.kek_rotated".to_owned(),
            ip_address: None,
            user_agent: Some("idwick-cli".to_owned()),
            metadata: json!({
                "source": "cli",
                "active_kek_version": active_kek_version,
                "batch_size": opts.batch_size,
                "reencrypt_dead_letter": opts.reencrypt_dead_letter,
                "rotated": rotated,
                "remaining_legacy": post.legacy_counts,
                "safe_to_remove_previous_keks": post.safe_to_remove_previous_keks,
            }),
            created_at: now,
        })
        .await
        .map_err(|err| anyhow::anyhow!("failed to write keys.kek_rotated audit log: {err}"))?;
        tx.commit()
            .await
            .map_err(|err| anyhow::anyhow!("failed to commit keys.kek_rotated audit log: {err}"))?;
    }

    Ok(KekRotateReport {
        active_kek_version,
        dry_run: false,
        batch_size: opts.batch_size,
        reencrypt_dead_letter: opts.reencrypt_dead_letter,
        rotated,
        remaining_legacy: post.legacy_counts,
        safe_to_remove_previous_keks: post.safe_to_remove_previous_keks,
    })
}

async fn rotate_signing_keys(
    storage: &dyn Storage,
    cipher: &dyn KeyCipher,
    active_kek_version: i16,
    batch_size: usize,
) -> anyhow::Result<u64> {
    let candidate_kids: Vec<KeyId> = {
        let mut tx = storage
            .begin()
            .await
            .map_err(|err| anyhow::anyhow!("failed to read signing_keys: {err}"))?;
        let keys = tx
            .list_signing_keys()
            .await
            .map_err(|err| anyhow::anyhow!("failed to list signing_keys: {err}"))?;
        tx.commit()
            .await
            .map_err(|err| anyhow::anyhow!("failed to close signing_keys read tx: {err}"))?;
        keys.into_iter()
            .filter(|k| k.kek_version != active_kek_version)
            .map(|k| k.kid)
            .collect()
    };

    let mut count = 0u64;
    for chunk in candidate_kids.chunks(batch_size) {
        let mut tx = storage
            .begin()
            .await
            .map_err(|err| anyhow::anyhow!("failed to begin signing_keys batch tx: {err}"))?;
        tx.lock_signing_keys()
            .await
            .map_err(|err| anyhow::anyhow!("failed to lock signing_keys: {err}"))?;

        for kid in chunk {
            let Some(key) = tx
                .find_signing_key(kid)
                .await
                .map_err(|err| anyhow::anyhow!("failed to reload signing key '{kid}': {err}"))?
            else {
                continue;
            };
            if key.kek_version == active_kek_version {
                continue;
            }
            let plaintext = cipher
                .decrypt(key.kek_version, &key.private_key_encrypted)
                .map_err(|err| {
                    anyhow::anyhow!(
                        "failed to decrypt signing key '{kid}' (kek_version={}): {err}",
                        key.kek_version
                    )
                })?;
            let (new_version, new_ciphertext) =
                cipher.encrypt(plaintext.expose_secret()).map_err(|err| {
                    anyhow::anyhow!("failed to re-encrypt signing key '{kid}': {err}")
                })?;
            tx.update_signing_key_encryption(kid, new_version, &new_ciphertext)
                .await
                .map_err(|err| anyhow::anyhow!("failed to update signing key '{kid}': {err}"))?;
            count = count.saturating_add(1);
        }

        tx.commit()
            .await
            .map_err(|err| anyhow::anyhow!("failed to commit signing_keys batch tx: {err}"))?;
    }
    Ok(count)
}

async fn rotate_telegram_bots(
    storage: &dyn Storage,
    cipher: &dyn KeyCipher,
    clock: &dyn Clock,
    active_kek_version: i16,
    batch_size: usize,
) -> anyhow::Result<u64> {
    let candidate_ids: Vec<TelegramBotId> = {
        let mut tx = storage
            .begin()
            .await
            .map_err(|err| anyhow::anyhow!("failed to read telegram_bots: {err}"))?;
        let bots = tx
            .list_telegram_bots()
            .await
            .map_err(|err| anyhow::anyhow!("failed to list telegram_bots: {err}"))?;
        tx.commit()
            .await
            .map_err(|err| anyhow::anyhow!("failed to close telegram_bots read tx: {err}"))?;
        bots.into_iter()
            .filter(|b| b.kek_version != active_kek_version)
            .map(|b| b.bot_id)
            .collect()
    };

    let mut count = 0u64;
    for chunk in candidate_ids.chunks(batch_size) {
        let now = clock.now();
        let mut tx = storage
            .begin()
            .await
            .map_err(|err| anyhow::anyhow!("failed to begin telegram_bots batch tx: {err}"))?;

        for bot_id in chunk {
            let Some(mut bot) = tx
                .find_telegram_bot_for_update(bot_id)
                .await
                .map_err(|err| {
                    anyhow::anyhow!("failed to reload telegram bot '{bot_id}': {err}")
                })?
            else {
                continue;
            };
            if bot.kek_version == active_kek_version {
                continue;
            }
            let plaintext = cipher
                .decrypt(bot.kek_version, &bot.bot_token_encrypted)
                .map_err(|err| {
                    anyhow::anyhow!(
                        "failed to decrypt telegram bot '{bot_id}' (kek_version={}): {err}",
                        bot.kek_version
                    )
                })?;
            let (new_version, new_ciphertext) =
                cipher.encrypt(plaintext.expose_secret()).map_err(|err| {
                    anyhow::anyhow!("failed to re-encrypt telegram bot '{bot_id}': {err}")
                })?;
            bot.kek_version = new_version;
            bot.bot_token_encrypted = new_ciphertext;
            bot.updated_at = now;
            tx.update_telegram_bot(&bot).await.map_err(|err| {
                anyhow::anyhow!("failed to update telegram bot '{bot_id}': {err}")
            })?;
            count = count.saturating_add(1);
        }

        tx.commit()
            .await
            .map_err(|err| anyhow::anyhow!("failed to commit telegram_bots batch tx: {err}"))?;
    }
    Ok(count)
}

async fn rotate_email_smtp_config(
    storage: &dyn Storage,
    cipher: &dyn KeyCipher,
    clock: &dyn Clock,
    active_kek_version: i16,
) -> anyhow::Result<u64> {
    let mut tx = storage
        .begin()
        .await
        .map_err(|err| anyhow::anyhow!("failed to begin email_smtp_config tx: {err}"))?;

    let Some(mut cfg) = tx
        .get_email_smtp_config()
        .await
        .map_err(|err| anyhow::anyhow!("failed to load email_smtp_config: {err}"))?
    else {
        tx.commit()
            .await
            .map_err(|err| anyhow::anyhow!("failed to close email_smtp_config tx: {err}"))?;
        return Ok(0);
    };

    let Some(ciphertext) = cfg.password_encrypted.as_deref() else {
        tx.commit()
            .await
            .map_err(|err| anyhow::anyhow!("failed to close email_smtp_config tx: {err}"))?;
        return Ok(0);
    };

    let old_version = cfg.kek_version.ok_or_else(|| {
        anyhow::anyhow!("email_smtp_config has encrypted password data but missing kek_version")
    })?;
    if old_version == active_kek_version {
        tx.commit()
            .await
            .map_err(|err| anyhow::anyhow!("failed to close email_smtp_config tx: {err}"))?;
        return Ok(0);
    }

    let plaintext = cipher.decrypt(old_version, ciphertext).map_err(|err| {
        anyhow::anyhow!(
            "failed to decrypt email_smtp_config password (kek_version={old_version}): {err}"
        )
    })?;
    let (new_version, new_ciphertext) = cipher
        .encrypt(plaintext.expose_secret())
        .map_err(|err| anyhow::anyhow!("failed to re-encrypt email_smtp_config password: {err}"))?;

    cfg.kek_version = Some(new_version);
    cfg.password_encrypted = Some(new_ciphertext);
    cfg.updated_at = clock.now();
    tx.upsert_email_smtp_config(&cfg)
        .await
        .map_err(|err| anyhow::anyhow!("failed to update email_smtp_config: {err}"))?;
    tx.commit()
        .await
        .map_err(|err| anyhow::anyhow!("failed to commit email_smtp_config tx: {err}"))?;
    Ok(1)
}

async fn rotate_webhook_endpoints(
    storage: &dyn Storage,
    cipher: &dyn KeyCipher,
    clock: &dyn Clock,
    active_kek_version: i16,
    batch_size: usize,
) -> anyhow::Result<u64> {
    let candidate_ids: Vec<WebhookEndpointId> = {
        let mut tx = storage
            .begin()
            .await
            .map_err(|err| anyhow::anyhow!("failed to read webhook_endpoints: {err}"))?;
        let endpoints = tx
            .list_webhook_endpoints()
            .await
            .map_err(|err| anyhow::anyhow!("failed to list webhook_endpoints: {err}"))?;
        tx.commit()
            .await
            .map_err(|err| anyhow::anyhow!("failed to close webhook_endpoints read tx: {err}"))?;
        endpoints
            .into_iter()
            .filter(|ep| ep.kek_version != active_kek_version)
            .map(|ep| ep.id)
            .collect()
    };

    let mut count = 0u64;
    for chunk in candidate_ids.chunks(batch_size) {
        let now = clock.now();
        let mut tx = storage
            .begin()
            .await
            .map_err(|err| anyhow::anyhow!("failed to begin webhook_endpoints batch tx: {err}"))?;

        for id in chunk {
            let Some(mut ep) = tx
                .find_webhook_endpoint_for_update(*id)
                .await
                .map_err(|err| anyhow::anyhow!("failed to reload webhook endpoint {id}: {err}"))?
            else {
                continue;
            };
            if ep.kek_version == active_kek_version {
                continue;
            }
            let plaintext = cipher
                .decrypt(ep.kek_version, &ep.signing_secret_encrypted)
                .map_err(|err| {
                    anyhow::anyhow!(
                        "failed to decrypt webhook endpoint {id} (kek_version={}): {err}",
                        ep.kek_version
                    )
                })?;
            let (new_version, new_ciphertext) =
                cipher.encrypt(plaintext.expose_secret()).map_err(|err| {
                    anyhow::anyhow!("failed to re-encrypt webhook endpoint {id}: {err}")
                })?;
            ep.kek_version = new_version;
            ep.signing_secret_encrypted = new_ciphertext;
            ep.updated_at = now;
            tx.update_webhook_endpoint(&ep)
                .await
                .map_err(|err| anyhow::anyhow!("failed to update webhook endpoint {id}: {err}"))?;
            count = count.saturating_add(1);
        }

        tx.commit()
            .await
            .map_err(|err| anyhow::anyhow!("failed to commit webhook_endpoints batch tx: {err}"))?;
    }
    Ok(count)
}

async fn rotate_totp_credentials(
    storage: &dyn Storage,
    cipher: &dyn KeyCipher,
    active_kek_version: i16,
    batch_size: usize,
) -> anyhow::Result<u64> {
    let mut candidate_ids: Vec<CredentialId> = Vec::new();
    {
        let mut tx = storage
            .begin()
            .await
            .map_err(|err| anyhow::anyhow!("failed to scan TOTP credentials: {err}"))?;
        let mut offset = 0u64;
        loop {
            let page = tx
                .list_credentials_by_kind(TOTP_CREDENTIAL_KIND, SCAN_PAGE_SIZE, offset)
                .await
                .map_err(|err| anyhow::anyhow!("failed to list TOTP credentials: {err}"))?;
            if page.items.is_empty() {
                break;
            }
            let page_len = u64::try_from(page.items.len()).unwrap_or(0);
            for cred in &page.items {
                let v =
                    totp_secret_kek_version(cred.secret_data.expose_secret()).map_err(|err| {
                        anyhow::anyhow!(
                            "failed to inspect KEK version on TOTP credential {}: {err}",
                            cred.id
                        )
                    })?;
                if v != active_kek_version {
                    candidate_ids.push(cred.id);
                }
            }
            offset = offset.saturating_add(page_len);
            if offset >= page.total {
                break;
            }
        }
        tx.commit()
            .await
            .map_err(|err| anyhow::anyhow!("failed to close TOTP scan tx: {err}"))?;
    }

    let mut count = 0u64;
    for chunk in candidate_ids.chunks(batch_size) {
        let mut tx = storage
            .begin()
            .await
            .map_err(|err| anyhow::anyhow!("failed to begin TOTP batch tx: {err}"))?;

        for cred_id in chunk {
            let Some(cred) = tx
                .find_credential_by_id_for_update(*cred_id)
                .await
                .map_err(|err| {
                    anyhow::anyhow!("failed to reload TOTP credential {cred_id}: {err}")
                })?
            else {
                continue;
            };
            let current_v =
                totp_secret_kek_version(cred.secret_data.expose_secret()).map_err(|err| {
                    anyhow::anyhow!(
                        "failed to inspect KEK version on TOTP credential {cred_id}: {err}"
                    )
                })?;
            if current_v == active_kek_version {
                continue;
            }
            let secret = decrypt_totp_secret(cipher, cred.secret_data.expose_secret()).map_err(
                |err| {
                    anyhow::anyhow!(
                        "failed to decrypt TOTP credential {cred_id} (kek_version={current_v}): {err}"
                    )
                },
            )?;
            let new_blob = encrypt_totp_secret(cipher, &secret).map_err(|err| {
                anyhow::anyhow!("failed to re-encrypt TOTP credential {cred_id}: {err}")
            })?;
            tx.update_credential_secret_data(*cred_id, &new_blob)
                .await
                .map_err(|err| {
                    anyhow::anyhow!("failed to update TOTP credential {cred_id}: {err}")
                })?;
            count = count.saturating_add(1);
        }

        tx.commit()
            .await
            .map_err(|err| anyhow::anyhow!("failed to commit TOTP batch tx: {err}"))?;
    }

    Ok(count)
}

async fn rotate_outbox_events_for_statuses(
    storage: &dyn Storage,
    cipher: &dyn KeyCipher,
    active_kek_version: i16,
    batch_size: usize,
    statuses: &[OutboxStatus],
) -> anyhow::Result<u64> {
    let mut candidate_ids: Vec<OutboxEventId> = Vec::new();
    {
        let mut tx = storage
            .begin()
            .await
            .map_err(|err| anyhow::anyhow!("failed to scan outbox_events: {err}"))?;
        for topic in ENCRYPTED_OUTBOX_TOPICS {
            for &status in statuses {
                let mut offset = 0u64;
                loop {
                    let page = tx
                        .list_outbox_events(&OutboxListFilter {
                            status: Some(status),
                            topic: Some(topic.to_owned()),
                            limit: SCAN_PAGE_SIZE,
                            offset,
                        })
                        .await
                        .map_err(|err| {
                            anyhow::anyhow!(
                                "failed to list outbox_events (topic='{topic}', status='{status}'): {err}"
                            )
                        })?;
                    if page.items.is_empty() {
                        break;
                    }
                    let page_len = u64::try_from(page.items.len()).unwrap_or(0);
                    for ev in &page.items {
                        let v = extract_outbox_kek_version(ev)?;
                        if v != active_kek_version {
                            candidate_ids.push(ev.id);
                        }
                    }
                    offset = offset.saturating_add(page_len);
                    if offset >= page.total {
                        break;
                    }
                }
            }
        }
        tx.commit()
            .await
            .map_err(|err| anyhow::anyhow!("failed to close outbox scan tx: {err}"))?;
    }

    let mut count = 0u64;
    for chunk in candidate_ids.chunks(batch_size) {
        let mut tx = storage
            .begin()
            .await
            .map_err(|err| anyhow::anyhow!("failed to begin outbox batch tx: {err}"))?;

        for id in chunk {
            let Some(ev) = tx
                .find_outbox_event(*id)
                .await
                .map_err(|err| anyhow::anyhow!("failed to reload outbox event {id}: {err}"))?
            else {
                continue;
            };
            let Some(cipher_field) = outbox_encrypted_field(&ev.topic) else {
                continue;
            };
            let current_v = extract_outbox_kek_version(&ev)?;
            if current_v == active_kek_version {
                continue;
            }
            let encoded_ct = ev
                .payload
                .get(cipher_field)
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "outbox event {id} (topic='{}') is missing string field '{cipher_field}'",
                        ev.topic
                    )
                })?;
            let raw_ct = BASE64_STANDARD.decode(encoded_ct).map_err(|err| {
                anyhow::anyhow!(
                    "outbox event {id} (topic='{}') has invalid base64 in '{cipher_field}': {err}",
                    ev.topic
                )
            })?;
            let plaintext = cipher.decrypt(current_v, &raw_ct).map_err(|err| {
                anyhow::anyhow!(
                    "failed to decrypt outbox event {id} (topic='{}', kek_version={current_v}): {err}",
                    ev.topic
                )
            })?;
            let (new_version, new_ct) =
                cipher.encrypt(plaintext.expose_secret()).map_err(|err| {
                    anyhow::anyhow!(
                        "failed to re-encrypt outbox event {id} (topic='{}'): {err}",
                        ev.topic
                    )
                })?;

            let mut updated_payload = ev.payload.clone();
            let obj = updated_payload
                .as_object_mut()
                .ok_or_else(|| anyhow::anyhow!("outbox event {id} payload is not a JSON object"))?;
            obj.insert(
                cipher_field.to_owned(),
                serde_json::Value::String(BASE64_STANDARD.encode(&new_ct)),
            );
            obj.insert("kek_version".to_owned(), json!(new_version));

            tx.update_outbox_payload(*id, &updated_payload)
                .await
                .map_err(|err| anyhow::anyhow!("failed to update outbox event {id}: {err}"))?;
            count = count.saturating_add(1);
        }

        tx.commit()
            .await
            .map_err(|err| anyhow::anyhow!("failed to commit outbox batch tx: {err}"))?;
    }

    Ok(count)
}

async fn rotate_mcp_gateway_servers(
    storage: &dyn Storage,
    cipher: &dyn KeyCipher,
    clock: &dyn Clock,
    active_kek_version: i16,
    batch_size: usize,
) -> anyhow::Result<u64> {
    let candidate_ids: Vec<McpServerId> = {
        let mut tx = storage
            .begin()
            .await
            .map_err(|err| anyhow::anyhow!("failed to read mcp_gateway_servers: {err}"))?;
        let servers = tx
            .list_mcp_servers()
            .await
            .map_err(|err| anyhow::anyhow!("failed to list mcp_gateway_servers: {err}"))?;
        tx.commit()
            .await
            .map_err(|err| anyhow::anyhow!("failed to close mcp_gateway_servers read tx: {err}"))?;
        servers
            .into_iter()
            .filter(|s| {
                s.encrypted_credentials.is_some()
                    && s.kek_version.is_some_and(|v| v != active_kek_version)
            })
            .map(|s| s.id)
            .collect()
    };

    let mut count = 0u64;
    for chunk in candidate_ids.chunks(batch_size) {
        let now = clock.now();
        let mut tx = storage.begin().await.map_err(|err| {
            anyhow::anyhow!("failed to begin mcp_gateway_servers batch tx: {err}")
        })?;

        for server_id in chunk {
            let Some(mut server) = tx.find_mcp_server_by_id(*server_id).await.map_err(|err| {
                anyhow::anyhow!("failed to reload mcp server '{server_id}': {err}")
            })?
            else {
                continue;
            };
            let Some(ciphertext) = server.encrypted_credentials.as_deref() else {
                continue;
            };
            let old_version = server.kek_version.ok_or_else(|| {
                anyhow::anyhow!(
                    "mcp_gateway_server '{}' has encrypted credentials but missing kek_version",
                    server.slug
                )
            })?;
            if old_version == active_kek_version {
                continue;
            }
            let plaintext = cipher.decrypt(old_version, ciphertext).map_err(|err| {
                anyhow::anyhow!(
                    "failed to decrypt mcp_gateway_server '{}' credentials (kek_version={old_version}): {err}",
                    server.slug
                )
            })?;
            let (new_version, new_ciphertext) =
                cipher.encrypt(plaintext.expose_secret()).map_err(|err| {
                    anyhow::anyhow!(
                        "failed to re-encrypt mcp_gateway_server '{}' credentials: {err}",
                        server.slug
                    )
                })?;
            server.kek_version = Some(new_version);
            server.encrypted_credentials = Some(new_ciphertext);
            server.updated_at = now;
            tx.update_mcp_server(&server).await.map_err(|err| {
                anyhow::anyhow!(
                    "failed to update mcp_gateway_server '{}': {err}",
                    server.slug
                )
            })?;
            count = count.saturating_add(1);
        }

        tx.commit().await.map_err(|err| {
            anyhow::anyhow!("failed to commit mcp_gateway_servers batch tx: {err}")
        })?;
    }
    Ok(count)
}

async fn rotate_user_mcp_connections(
    storage: &dyn Storage,
    cipher: &dyn KeyCipher,
    clock: &dyn Clock,
    active_kek_version: i16,
    batch_size: usize,
) -> anyhow::Result<u64> {
    let candidate_keys: Vec<(UserId, McpServerId)> = {
        let mut tx = storage
            .begin()
            .await
            .map_err(|err| anyhow::anyhow!("failed to read user_mcp_connections: {err}"))?;
        let mut keys = Vec::new();
        let mut offset = 0u64;
        loop {
            let page = tx
                .list_all_user_mcp_connections(SCAN_PAGE_SIZE, offset)
                .await
                .map_err(|err| anyhow::anyhow!("failed to scan user_mcp_connections: {err}"))?;
            if page.items.is_empty() {
                break;
            }
            let page_len = u64::try_from(page.items.len()).unwrap_or(0);
            for conn in page.items {
                if conn.kek_version != active_kek_version {
                    keys.push((conn.user_id, conn.mcp_server_id));
                }
            }
            offset = offset.saturating_add(page_len);
            if offset >= page.total {
                break;
            }
        }
        tx.commit().await.map_err(|err| {
            anyhow::anyhow!("failed to close user_mcp_connections read tx: {err}")
        })?;
        keys
    };

    let mut count = 0u64;
    for chunk in candidate_keys.chunks(batch_size) {
        let now = clock.now();
        let mut tx = storage.begin().await.map_err(|err| {
            anyhow::anyhow!("failed to begin user_mcp_connections batch tx: {err}")
        })?;

        for &(user_id, mcp_server_id) in chunk {
            let Some(mut conn) = tx
                .find_user_mcp_connection(user_id, mcp_server_id)
                .await
                .map_err(|err| {
                    anyhow::anyhow!(
                        "failed to reload user_mcp_connection (user={user_id}, server={mcp_server_id}): {err}"
                    )
                })?
            else {
                continue;
            };
            if conn.kek_version == active_kek_version {
                continue;
            }
            let plaintext = cipher
                .decrypt(conn.kek_version, &conn.encrypted_credentials)
                .map_err(|err| {
                    anyhow::anyhow!(
                        "failed to decrypt user_mcp_connection {} (kek_version={}): {err}",
                        conn.id,
                        conn.kek_version
                    )
                })?;
            let (new_version, new_ciphertext) =
                cipher.encrypt(plaintext.expose_secret()).map_err(|err| {
                    anyhow::anyhow!(
                        "failed to re-encrypt user_mcp_connection {}: {err}",
                        conn.id
                    )
                })?;
            conn.kek_version = new_version;
            conn.encrypted_credentials = new_ciphertext;
            conn.updated_at = now;
            tx.upsert_user_mcp_connection(&conn).await.map_err(|err| {
                anyhow::anyhow!("failed to update user_mcp_connection {}: {err}", conn.id)
            })?;
            count = count.saturating_add(1);
        }

        tx.commit().await.map_err(|err| {
            anyhow::anyhow!("failed to commit user_mcp_connections batch tx: {err}")
        })?;
    }
    Ok(count)
}

/// Formats a human-readable line for `idwick doctor` reporting KEK rotation status.
#[must_use]
pub fn format_kek_doctor_status(report: &KekInspectionReport) -> String {
    let c = &report.legacy_counts;
    if c.total_all() == 0 {
        format!(
            "[OK] KEK encryption posture: all encrypted rows use active kek_version={}",
            report.active_kek_version
        )
    } else {
        format!(
            "[WARN] KEK encryption posture: legacy KEK rows remain (active kek_version={}, active_legacy_versions={:?}, dead_letter_legacy_versions={:?}): signing_keys={}, telegram_bots={}, email_smtp_config={}, webhook_endpoints={}, totp_credentials={}, outbox_events_active={}, outbox_events_dead_letter={}, mcp_gateway_servers={}, user_mcp_connections={} — run `idwick keys rotate-kek` before removing old KEKs",
            report.active_kek_version,
            report.legacy_versions_found,
            report.dead_letter_versions_found,
            c.signing_keys,
            c.telegram_bots,
            c.email_smtp_config,
            c.webhook_endpoints,
            c.totp_credentials,
            c.outbox_events_active,
            c.outbox_events_dead_letter,
            c.mcp_gateway_servers,
            c.user_mcp_connections,
        )
    }
}

/// Formats a human-readable summary of `idwick keys rotate-kek` (zero secret material).
#[must_use]
pub fn format_kek_rotate_report(report: &KekRotateReport) -> String {
    let mode = if report.dry_run { "DRY-RUN" } else { "APPLIED" };
    let r = &report.rotated;
    let rem = &report.remaining_legacy;
    let verb = if report.dry_run {
        "Would rotate"
    } else {
        "Rotated"
    };
    let mut lines = vec![
        format!(
            "[{mode}] KEK rotation to active kek_version={} (batch_size={}, reencrypt_dead_letter={})",
            report.active_kek_version, report.batch_size, report.reencrypt_dead_letter
        ),
        format!(
            "  {verb}: signing_keys={}, telegram_bots={}, email_smtp_config={}, webhook_endpoints={}, totp_credentials={}, outbox_events_active={}, outbox_events_dead_letter={}, mcp_gateway_servers={}, user_mcp_connections={} (total={})",
            r.signing_keys,
            r.telegram_bots,
            r.email_smtp_config,
            r.webhook_endpoints,
            r.totp_credentials,
            r.outbox_events_active,
            r.outbox_events_dead_letter,
            r.mcp_gateway_servers,
            r.user_mcp_connections,
            r.total_all(),
        ),
        format!(
            "  Remaining legacy KEK rows: active={}, dead_letter={}",
            rem.total_active(),
            rem.outbox_events_dead_letter,
        ),
    ];

    if report.safe_to_remove_previous_keks {
        lines.push(
            "  Status: SAFE to remove old KEK(s) from PREVIOUS_MASTER_ENCRYPTION_KEYS.".to_owned(),
        );
    } else if rem.total_active() == 0 && rem.outbox_events_dead_letter > 0 {
        lines.push(format!(
            "  Status: NOT YET SAFE to remove old KEK(s) — {} dead_letter outbox event(s) still reference legacy KEK(s); re-run with --reencrypt-dead-letter if you intend to retry them.",
            rem.outbox_events_dead_letter
        ));
    } else {
        lines.push(
            "  Status: NOT YET SAFE to remove old KEK(s) — legacy rows still remain.".to_owned(),
        );
    }

    lines.join("\n")
}
