pub mod client;
pub mod config_io;
pub mod doctor;
pub mod init;
pub mod keys;
pub mod token;

use idwick_core::clock::Clock;
use idwick_core::domain::{AuditLogEntry, OAuthClient, User, UserIdentity, UserRole};
use idwick_core::ids::{AuditLogId, ClientId, IdentityId, UserId};
use idwick_core::ports::Storage;
use idwick_providers::{DEV_MOCK_ADMIN_EMAIL, DEV_MOCK_ADMIN_SUBJECT, DEV_MOCK_PROVIDER_ID};
use serde_json::json;
use url::Url;
use uuid::Uuid;

pub use client::{
    CliCreateClientInput, CliCreateClientResult, CliOAuthClientSummary, create_oauth_client_cli,
    format_client_create_env_snippet, format_client_list_table, list_oauth_clients_cli,
};
pub use config_io::{
    CONFIG_SCHEMA_VERSION, ConfigExportFormat, ConfigImportOptions, ConfigImportReport,
    DeclarativeInstanceConfig, ExportedEmailSmtpConfig, ExportedGovernanceSettings,
    ExportedOAuthClient, ExportedWebhookEndpoint, GeneratedSecretsOutput, ResourceDiffAction,
    ResourceDiffItem, export_config_cli, format_import_report, import_config_cli,
    import_config_cli_with_env, parse_declarative_config, serialize_config,
    write_secrets_file_atomic, write_text_file_atomic_0600,
};
pub use doctor::{
    DoctorCheck, DoctorReport, DoctorStatus, check_cache_health, check_geoip_status,
    check_kek_and_jwks_health, check_production_posture, check_smtp_readiness,
    check_sqlite_directory_permissions, format_doctor_report, load_db_smtp_config_for_doctor,
};
pub use init::{
    DEFAULT_INIT_ISSUER, DEFAULT_POSTGRES_URL, DEFAULT_SQLITE_URL, DEFAULT_VALKEY_URL, InitOptions,
    InitResult, InitStorageBackend, format_init_summary, normalize_issuer_url, prompt_init_options,
    run_init_wizard,
};
pub use keys::{
    DEFAULT_KEK_ROTATE_BATCH_SIZE, KekInspectionReport, KekRotateOptions, KekRotateReport,
    KekStoreCounts, format_kek_doctor_status, format_kek_rotate_report, inspect_kek_state,
    rotate_kek_cli,
};
pub use token::{
    ExpirationStatus, SignatureStatus, TokenInspectReport, format_token_inspect_report,
    inspect_jwt_local, inspect_jwt_with_issuer,
};

/// Pre-seeded public PKCE OIDC client ID available in `idwick serve --dev`.
pub const DEV_SANDBOX_CLIENT_ID: &str = "idwick-dev-client";

/// Result of a CLI `idwick admin promote` or `idwick admin demote` operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminRoleChangeResult {
    pub user_id: UserId,
    pub email: Option<String>,
    pub old_role: UserRole,
    pub new_role: UserRole,
}

/// Promotes or demotes a user by UUID or email inside a single `UnitOfWork` transaction,
/// enforcing last-admin protection and writing a durable `audit_logs` entry.
pub async fn change_user_role_cli(
    storage: &dyn Storage,
    clock: &dyn Clock,
    identifier: &str,
    target_role: UserRole,
) -> anyhow::Result<AdminRoleChangeResult> {
    let trimmed = identifier.trim();
    if trimmed.is_empty() {
        anyhow::bail!("user identifier (UUID or email) must not be empty");
    }

    let now = clock.now();
    let mut tx = storage
        .begin()
        .await
        .map_err(|err| anyhow::anyhow!("failed to start transaction: {err}"))?;

    tx.lock_admin_role_changes()
        .await
        .map_err(|err| anyhow::anyhow!("failed to acquire admin role lock: {err}"))?;

    let mut target = if let Ok(uuid) = Uuid::parse_str(trimmed) {
        tx.find_user_by_id_for_update(UserId::from_uuid(uuid))
            .await
            .map_err(|err| anyhow::anyhow!("{err}"))?
            .ok_or_else(|| anyhow::anyhow!("user '{uuid}' not found"))?
    } else {
        let matches = tx
            .find_users_by_email(trimmed)
            .await
            .map_err(|err| anyhow::anyhow!("{err}"))?;
        match matches.as_slice() {
            [] => anyhow::bail!("no user found with email '{trimmed}'"),
            [only] => tx
                .find_user_by_id_for_update(only.id)
                .await
                .map_err(|err| anyhow::anyhow!("{err}"))?
                .ok_or_else(|| anyhow::anyhow!("user '{}' not found", only.id))?,
            many => {
                let ids: Vec<String> = many.iter().map(|u| u.id.as_uuid().to_string()).collect();
                anyhow::bail!(
                    "multiple users share email '{trimmed}' ({}); re-run with an explicit user UUID",
                    ids.join(", ")
                );
            }
        }
    };

    let old_role = target.role;
    if old_role == UserRole::Admin && target_role != UserRole::Admin {
        let admin_count = tx
            .count_admins()
            .await
            .map_err(|err| anyhow::anyhow!("{err}"))?;
        if admin_count <= 1 {
            if let Err(err) = tx.rollback().await {
                tracing::warn!(error = %err, "failed to rollback role change transaction");
            }
            anyhow::bail!("cannot demote the last remaining administrator");
        }
    }

    target.role = target_role;
    target.updated_at = now;

    let updated = tx
        .update_user(&target)
        .await
        .map_err(|err| anyhow::anyhow!("{err}"))?;

    let event_type = match target_role {
        UserRole::Admin => "admin.role_promoted",
        UserRole::User => "admin.role_demoted",
    };

    tx.insert_audit_log(&AuditLogEntry {
        id: AuditLogId::new_at(now),
        user_id: Some(updated.id),
        event_type: event_type.to_owned(),
        ip_address: None,
        user_agent: Some("idwick-cli".to_owned()),
        metadata: json!({
            "source": "cli",
            "old_role": old_role.as_str(),
            "new_role": target_role.as_str(),
        }),
        created_at: now,
    })
    .await
    .map_err(|err| anyhow::anyhow!("{err}"))?;

    tx.commit()
        .await
        .map_err(|err| anyhow::anyhow!("failed to commit role change: {err}"))?;

    Ok(AdminRoleChangeResult {
        user_id: updated.id,
        email: updated.email,
        old_role,
        new_role: updated.role,
    })
}

pub(crate) fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Refuses to start `idwick serve --dev` when non-loopback bind host or production/HTTPS
/// non-loopback issuer is detected, unless `allow_unsafe_dev_bind` is explicitly enabled.
pub fn validate_dev_mode_safety(
    bind_host: &str,
    issuer: &str,
    allow_unsafe_dev_bind: bool,
) -> anyhow::Result<()> {
    if allow_unsafe_dev_bind {
        return Ok(());
    }

    if !is_loopback_host(bind_host) {
        anyhow::bail!(
            "refusing to start --dev mode on non-loopback bind host '{bind_host}'; \
             bind to 127.0.0.1/localhost or pass --allow-unsafe-dev-bind explicitly"
        );
    }

    let parsed = Url::parse(issuer)
        .map_err(|_| anyhow::anyhow!("invalid oidc.issuer '{issuer}' in --dev mode"))?;
    let issuer_host = parsed.host_str().unwrap_or("");
    if parsed.scheme() != "http" || !is_loopback_host(issuer_host) {
        anyhow::bail!(
            "refusing to start --dev mode with production/non-loopback issuer '{issuer}'; \
             use an http://localhost or http://127.0.0.1 issuer or pass --allow-unsafe-dev-bind explicitly"
        );
    }

    Ok(())
}

/// Curated list of preferred local loopback ports probed by `idwick serve --dev`
/// when the default port is busy or when `--port 0` (auto) is requested.
pub const DEV_PREFERRED_PORTS: &[u16] = &[8080, 8081, 8088, 8480, 8888, 9080];

/// Formats a `host:port` bind string, bracketing IPv6 literals when needed.
fn format_host_port(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

/// Binds a TCP listener on `(host, requested_port)` with optional automatic free-port selection.
///
/// - When `requested_port == 0`, probes [`DEV_PREFERRED_PORTS`] first and falls back to an
///   OS-assigned ephemeral port (`(host, 0)`).
/// - When `auto_fallback` is `true` and binding `requested_port` fails with `AddrInUse` or
///   `PermissionDenied` (common on Windows when Hyper-V / WSL reserves port ranges), probes
///   [`DEV_PREFERRED_PORTS`] and then falls back to an OS-assigned ephemeral port.
pub async fn bind_listener_with_auto_port(
    host: &str,
    requested_port: u16,
    auto_fallback: bool,
) -> anyhow::Result<(tokio::net::TcpListener, u16)> {
    use std::io::ErrorKind;

    if requested_port != 0 {
        let addr = format_host_port(host, requested_port);
        match tokio::net::TcpListener::bind(&addr).await {
            Ok(listener) => {
                let actual_port = listener.local_addr()?.port();
                return Ok((listener, actual_port));
            }
            Err(err)
                if auto_fallback
                    && matches!(
                        err.kind(),
                        ErrorKind::AddrInUse | ErrorKind::PermissionDenied
                    ) =>
            {
                // Fall through to preferred local port probing.
            }
            Err(err) => {
                return Err(anyhow::Error::new(err)
                    .context(format!("failed to bind TCP listener on {addr}")));
            }
        }
    }

    for &candidate in DEV_PREFERRED_PORTS {
        if candidate == requested_port {
            continue;
        }
        let addr = format_host_port(host, candidate);
        if let Ok(listener) = tokio::net::TcpListener::bind(&addr).await {
            let actual_port = listener.local_addr()?.port();
            return Ok((listener, actual_port));
        }
    }

    let ephemeral_addr = format_host_port(host, 0);
    let listener = tokio::net::TcpListener::bind(&ephemeral_addr)
        .await
        .map_err(|err| {
            anyhow::Error::new(err).context(format!(
                "failed to bind ephemeral TCP listener on {ephemeral_addr}"
            ))
        })?;
    let actual_port = listener.local_addr()?.port();
    Ok((listener, actual_port))
}

/// Rewrites the port of a loopback `http://` OIDC issuer URL (e.g. `http://127.0.0.1:8080`)
/// to match the actual bound local port in `--dev` mode. Non-loopback or HTTPS issuers are
/// returned unchanged.
#[must_use]
pub fn rewrite_dev_issuer_port(issuer: &str, actual_port: u16) -> String {
    let Ok(mut parsed) = Url::parse(issuer) else {
        return issuer.to_owned();
    };
    let host = parsed.host_str().unwrap_or("");
    if parsed.scheme() != "http" || !is_loopback_host(host) {
        return issuer.to_owned();
    }
    if parsed.set_port(Some(actual_port)).is_err() {
        return issuer.to_owned();
    }
    parsed.as_str().trim_end_matches('/').to_owned()
}

/// Idempotently seeds the pre-configured dev OIDC client and dev admin user for `idwick serve --dev`.
pub async fn seed_dev_sandbox(storage: &dyn Storage, clock: &dyn Clock) -> anyhow::Result<UserId> {
    seed_dev_sandbox_for_port(storage, clock, 8080).await
}

/// Idempotently seeds the pre-configured dev OIDC client and dev admin user for `idwick serve --dev`
/// with redirect URIs matching `port` (in addition to standard local ports).
pub async fn seed_dev_sandbox_for_port(
    storage: &dyn Storage,
    clock: &dyn Clock,
    port: u16,
) -> anyhow::Result<UserId> {
    let now = clock.now();
    let client_id = ClientId::new(DEV_SANDBOX_CLIENT_ID)
        .map_err(|err| anyhow::anyhow!("invalid dev client id: {err}"))?;
    let mut redirect_uris = vec![
        "http://localhost:3000/callback".to_owned(),
        "http://127.0.0.1:3000/callback".to_owned(),
        format!("http://localhost:{port}/callback"),
        format!("http://127.0.0.1:{port}/callback"),
        format!("http://localhost:{port}/admin/tester"),
        format!("http://127.0.0.1:{port}/admin/tester"),
    ];
    if port != 8080 {
        redirect_uris.push("http://localhost:8080/callback".to_owned());
        redirect_uris.push("http://127.0.0.1:8080/callback".to_owned());
    }
    let dev_client = OAuthClient {
        client_id,
        name: "Dev Sandbox Client".to_owned(),
        client_secret_hash: None,
        redirect_uris,
        post_logout_redirect_uris: vec![
            "http://localhost:3000".to_owned(),
            "http://127.0.0.1:3000".to_owned(),
        ],
        allowed_scopes: vec![
            "openid".to_owned(),
            "profile".to_owned(),
            "email".to_owned(),
            "roles".to_owned(),
        ],
        allowed_grants: idwick_core::domain::DEFAULT_OAUTH_GRANTS
            .iter()
            .map(|g| (*g).to_owned())
            .collect(),
        signing_algorithm: idwick_core::domain::SigningAlgorithm::EdDsa,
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

    let mut tx = storage
        .begin()
        .await
        .map_err(|err| anyhow::anyhow!("{err}"))?;

    tx.upsert_oauth_client(&dev_client)
        .await
        .map_err(|err| anyhow::anyhow!("{err}"))?;

    let user_id = if let Some(existing) = tx
        .find_identity_by_provider(DEV_MOCK_PROVIDER_ID, DEV_MOCK_ADMIN_SUBJECT)
        .await
        .map_err(|err| anyhow::anyhow!("{err}"))?
    {
        existing.user_id
    } else {
        let uid = UserId::new_at(now);
        let dev_user = User {
            id: uid,
            username: Some("dev-admin".to_owned()),
            display_name: Some("Dev Admin".to_owned()),
            avatar_url: None,
            email: Some(DEV_MOCK_ADMIN_EMAIL.to_owned()),
            email_verified_at: Some(now),
            role: UserRole::Admin,
            status: idwick_core::domain::UserAccountStatus::Active,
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
        tx.create_user(&dev_user)
            .await
            .map_err(|err| anyhow::anyhow!("{err}"))?;
        tx.create_identity(&UserIdentity {
            id: IdentityId::new_at(now),
            user_id: uid,
            provider: DEV_MOCK_PROVIDER_ID.to_owned(),
            provider_user_id: DEV_MOCK_ADMIN_SUBJECT.to_owned(),
            metadata: json!({ "sandbox": true }),
            linked_at: now,
        })
        .await
        .map_err(|err| anyhow::anyhow!("{err}"))?;
        uid
    };

    tx.commit().await.map_err(|err| anyhow::anyhow!("{err}"))?;
    Ok(user_id)
}
