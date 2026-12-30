//! Transactional PostgreSQL Outbox, SSRF-guarded HTTP delivery, HMAC-SHA256 Webhooks,
//! OIDC Back-Channel Logout 1.0, and optional Audit Log Export (Webhook / RFC 5424 Syslog).

pub mod dispatcher;
pub mod ssrf;
pub mod syslog;

pub use dispatcher::{DispatchBatchReport, OutboxDispatcher, spawn_outbox_dispatcher_task};
pub use ssrf::{
    build_ssrf_safe_http_client, is_blocked_ip, resolve_and_validate_outbound_host,
    resolve_and_validate_outbound_url, validate_outbound_host, validate_outbound_url,
};
pub use syslog::{format_rfc5424_syslog, send_rfc5424_syslog};

use idwick_core::CoreError;
use idwick_core::domain::{
    AuditLogEntry, DEFAULT_OUTBOX_MAX_ATTEMPTS, OUTBOX_TOPIC_AUDIT_EXPORT, OUTBOX_TOPIC_WEBHOOK,
    OutboxEvent, OutboxStatus,
};
use idwick_core::ids::OutboxEventId;
use idwick_core::ports::UnitOfWork;
use serde_json::{Value, json};
use time::OffsetDateTime;

use crate::config::AuditExportConfig;

/// Enqueues signed webhook delivery events inside the active `UnitOfWork` SQL transaction for
/// every enabled `webhook_endpoints` row subscribed to `event_type`.
pub async fn enqueue_webhook_event(
    tx: &mut dyn UnitOfWork,
    event_type: &str,
    data: Value,
    now: OffsetDateTime,
) -> Result<usize, CoreError> {
    enqueue_webhook_event_with_max_attempts(tx, event_type, data, DEFAULT_OUTBOX_MAX_ATTEMPTS, now)
        .await
}

/// Enqueues signed webhook delivery events inside the active `UnitOfWork` SQL transaction using
/// an explicit `max_attempts` budget (from `runtime.outbound.outbox_max_attempts`).
pub async fn enqueue_webhook_event_with_max_attempts(
    tx: &mut dyn UnitOfWork,
    event_type: &str,
    data: Value,
    max_attempts: u32,
    now: OffsetDateTime,
) -> Result<usize, CoreError> {
    let endpoints = tx.list_enabled_webhooks_for_event(event_type).await?;
    if endpoints.is_empty() {
        return Ok(0);
    }

    let occurred_at = now
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    let max_attempts = max_attempts.max(1);

    for endpoint in &endpoints {
        tx.enqueue_outbox_event(&OutboxEvent {
            id: OutboxEventId::new_at(now),
            topic: OUTBOX_TOPIC_WEBHOOK.to_owned(),
            payload: json!({
                "endpoint_id": endpoint.id.as_uuid(),
                "event": event_type,
                "data": data,
                "occurred_at": occurred_at,
            }),
            status: OutboxStatus::Pending,
            attempts: 0,
            max_attempts,
            next_attempt_at: now,
            last_error: None,
            created_at: now,
            delivered_at: None,
        })
        .await?;
    }

    Ok(endpoints.len())
}

/// Enqueues an `audit.export` outbox event inside `tx` when `audit_export.enabled` is `true`.
///
/// When disabled (the default), this is a zero-cost no-op producing zero outbox rows and zero
/// outbound network traffic.
pub async fn enqueue_audit_export_if_enabled(
    tx: &mut dyn UnitOfWork,
    audit_export: &AuditExportConfig,
    entry: &AuditLogEntry,
    now: OffsetDateTime,
) -> Result<(), CoreError> {
    enqueue_audit_export_with_max_attempts(
        tx,
        audit_export,
        entry,
        DEFAULT_OUTBOX_MAX_ATTEMPTS,
        now,
    )
    .await
}

/// Enqueues an `audit.export` outbox event inside `tx` using an explicit `max_attempts` budget
/// (from `runtime.outbound.outbox_max_attempts`).
pub async fn enqueue_audit_export_with_max_attempts(
    tx: &mut dyn UnitOfWork,
    audit_export: &AuditExportConfig,
    entry: &AuditLogEntry,
    max_attempts: u32,
    now: OffsetDateTime,
) -> Result<(), CoreError> {
    if !audit_export.enabled {
        return Ok(());
    }

    let payload = serde_json::to_value(entry).map_err(|err| {
        CoreError::Internal(format!("failed to serialize audit log export: {err}"))
    })?;

    tx.enqueue_outbox_event(&OutboxEvent {
        id: OutboxEventId::new_at(now),
        topic: OUTBOX_TOPIC_AUDIT_EXPORT.to_owned(),
        payload,
        status: OutboxStatus::Pending,
        attempts: 0,
        max_attempts: max_attempts.max(1),
        next_attempt_at: now,
        last_error: None,
        created_at: now,
        delivered_at: None,
    })
    .await?;

    Ok(())
}
