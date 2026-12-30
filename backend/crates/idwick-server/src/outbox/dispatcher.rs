//! Bounded background outbox dispatcher using `SELECT ... FOR UPDATE SKIP LOCKED`,
//! exponential backoff with jitter, dead-letter transitions, and SSRF-safe delivery.

use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use idwick_core::clock::Clock;
use idwick_core::domain::{
    AuditLogEntry, DEFAULT_OUTBOX_MAX_ATTEMPTS, OUTBOX_TOPIC_AUDIT_EXPORT,
    OUTBOX_TOPIC_BACKCHANNEL_LOGOUT, OUTBOX_TOPIC_EMAIL_ACCOUNT_DELETION_SCHEDULED,
    OUTBOX_TOPIC_EMAIL_INVITE, OUTBOX_TOPIC_SECURITY_ALERT_NEW_LOGIN, OUTBOX_TOPIC_WEBHOOK,
    OutboxEvent, SigningAlgorithm,
};
use idwick_core::ids::{ClientId, UserId, WebhookEndpointId};
use idwick_core::ports::{EmailMessage, EmailSender, Storage};
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_core::{CoreError, GeoIpLookup, NoopGeoIpLookup};
use idwick_crypto::{KeyManager, hmac_sha256};
use idwick_oidc::{build_logout_token_claims, sign_logout_token};
#[cfg(feature = "provider-telegram")]
use idwick_providers::TelegramBotApiClient;
use idwick_providers::{
    EmailLocale, render_account_deletion_scheduled, render_new_login_alert,
    render_registration_invite,
};
#[cfg(feature = "email-smtp")]
use idwick_providers::{SmtpEmailConfig, SmtpEmailSender};
use serde::Deserialize;
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::sync::{Notify, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::MissedTickBehavior;
use uuid::Uuid;

/// Maximum number of outbox events delivered concurrently within a single dispatcher batch.
const OUTBOX_DISPATCH_CONCURRENCY: usize = 8;

#[derive(Debug, Clone, Copy)]
enum DispatchEventOutcome {
    Delivered,
    Retried,
    DeadLettered,
}

use crate::config::{AuditExportSink, EmailProviderKind, OutboundConfig, RuntimeConfig};
use crate::observability::Metrics;
use crate::observability::metrics::OutboxDeliveryStatusLabel;
use crate::outbox::ssrf::{build_ssrf_safe_http_client, resolve_and_validate_outbound_url};
use crate::outbox::syslog::{format_rfc5424_syslog, send_rfc5424_syslog};

/// Outcome summary of a single `OutboxDispatcher::process_batch` execution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DispatchBatchReport {
    pub claimed: usize,
    pub delivered: usize,
    pub retried: usize,
    pub dead_lettered: usize,
}

#[derive(Debug, Deserialize)]
struct BackchannelLogoutPayload {
    client_id: String,
    user_id: Uuid,
    sid: Option<Uuid>,
    backchannel_logout_uri: String,
    #[serde(default)]
    signing_algorithm: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WebhookDeliveryPayload {
    endpoint_id: Uuid,
    event: String,
    data: Value,
    #[serde(default)]
    occurred_at: Option<String>,
}

#[derive(Deserialize)]
struct InviteEmailPayload {
    to: String,
    #[serde(default)]
    locale: Option<String>,
    code_encrypted: String,
    kek_version: i16,
    #[serde(default, with = "time::serde::rfc3339::option")]
    expires_at: Option<OffsetDateTime>,
}

struct TelegramSecurityAlertContext<'a> {
    chat_id: i64,
    locale: EmailLocale,
    payload: &'a SecurityAlertNewLoginPayload,
    location: Option<&'a str>,
    occurred_display: &'a str,
    revoke_url: &'a str,
}

#[derive(Deserialize)]
struct SecurityAlertNewLoginPayload {
    #[serde(default)]
    channel: Option<String>,
    user_id: Uuid,
    device_summary: String,
    ip_address: String,
    sign_in_method: String,
    occurred_at: String,
    #[serde(default)]
    locale: Option<String>,
    revoke_token_encrypted: String,
    kek_version: i16,
}

#[derive(Deserialize)]
struct AccountDeletionScheduledEmailPayload {
    to: String,
    #[serde(default)]
    locale: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    scheduled_deletion_at: OffsetDateTime,
}

/// Computes `v1=<hex-hmac-sha256(timestamp.body)>` using `aws-lc-rs`.
#[must_use]
pub fn compute_webhook_signature(secret: &SecretString, timestamp: &str, body: &str) -> String {
    let mut signed_input = String::with_capacity(timestamp.len() + 1 + body.len());
    signed_input.push_str(timestamp);
    signed_input.push('.');
    signed_input.push_str(body);
    let mac = hmac_sha256(secret.expose_secret().as_bytes(), signed_input.as_bytes());
    format!("v1={}", base16ct::lower::encode_string(&mac))
}

/// Computes exponential backoff delay with deterministic bounded jitter (`0..=20%` of base delay)
/// derived from the event ID and attempt count so retries spread across replicas while remaining
/// deterministic in tests.
#[must_use]
pub fn compute_backoff_delay(cfg: &OutboundConfig, event_id: Uuid, attempt: u32) -> time::Duration {
    let base = cfg.outbox_base_backoff_secs.max(1);
    let max_secs = cfg.outbox_max_backoff_secs.max(base);
    let exp_shift = attempt.saturating_sub(1).min(20);
    let raw_secs = base
        .saturating_mul(1_u64.checked_shl(exp_shift).unwrap_or(u64::MAX))
        .min(max_secs);

    // Deterministic jitter in [0, raw_secs / 5] derived from event UUID bytes and attempt.
    let bytes = event_id.as_bytes();
    let seed = u64::from(bytes[14])
        .wrapping_shl(8)
        .wrapping_add(u64::from(bytes[15]))
        .wrapping_add(u64::from(attempt));
    let jitter_cap = (raw_secs / 5).max(1);
    let jitter = if raw_secs >= 5 { seed % jitter_cap } else { 0 };
    let total = raw_secs.saturating_add(jitter).min(max_secs);
    time::Duration::seconds(i64::try_from(total).unwrap_or(3600))
}

/// Bounded transactional outbox dispatcher.
#[derive(Clone)]
pub struct OutboxDispatcher {
    storage: Arc<dyn Storage>,
    clock: Arc<dyn Clock>,
    key_manager: Arc<KeyManager>,
    runtime_config: Arc<ArcSwap<RuntimeConfig>>,
    metrics: Arc<Metrics>,
    geoip: Arc<dyn GeoIpLookup>,
}

impl OutboxDispatcher {
    #[must_use]
    pub fn new(
        storage: Arc<dyn Storage>,
        clock: Arc<dyn Clock>,
        key_manager: Arc<KeyManager>,
        runtime_config: Arc<ArcSwap<RuntimeConfig>>,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            storage,
            clock,
            key_manager,
            runtime_config,
            metrics,
            geoip: Arc::new(NoopGeoIpLookup),
        }
    }

    /// Attaches an optional offline [`GeoIpLookup`] provider for enriching login security alerts.
    #[must_use]
    pub fn with_geoip(mut self, geoip: Arc<dyn GeoIpLookup>) -> Self {
        self.geoip = geoip;
        self
    }

    /// Claims up to `outbound.outbox_batch_size` due events via `SELECT ... FOR UPDATE SKIP LOCKED`
    /// and delivers them outside the database transaction with bounded concurrency.
    pub async fn process_batch(&self) -> Result<DispatchBatchReport, CoreError> {
        let runtime = self.runtime_config.load_full();
        let now = self.clock.now();
        let batch_size = runtime.outbound.outbox_batch_size.clamp(1, 200);

        let claimed = {
            let mut tx = self.storage.begin().await?;
            let items = tx.claim_due_outbox_events(now, batch_size).await?;
            tx.commit().await?;
            items
        };

        let mut report = DispatchBatchReport {
            claimed: claimed.len(),
            ..Default::default()
        };

        let mut join_set = JoinSet::new();
        let mut first_error: Option<CoreError> = None;

        for event in claimed {
            if join_set.len() >= OUTBOX_DISPATCH_CONCURRENCY
                && let Some(joined) = join_set.join_next().await
            {
                record_joined_outcome(joined, &mut report, &mut first_error);
            }
            let dispatcher = self.clone();
            let rt = Arc::clone(&runtime);
            join_set.spawn(async move { dispatcher.process_claimed_event(event, &rt).await });
        }

        while let Some(joined) = join_set.join_next().await {
            record_joined_outcome(joined, &mut report, &mut first_error);
        }

        // Update queue depth gauge.
        if let Ok(mut tx) = self.storage.begin().await {
            if let Ok(counts) = tx.count_outbox_by_status().await {
                self.metrics.set_outbox_queue_depth(counts.pending);
            }
            let _ = tx.commit().await;
        }

        if let Some(err) = first_error {
            return Err(err);
        }

        Ok(report)
    }

    async fn process_claimed_event(
        &self,
        event: OutboxEvent,
        runtime: &RuntimeConfig,
    ) -> Result<DispatchEventOutcome, CoreError> {
        let delivery_result = self.deliver_event(&event, runtime).await;
        let finish_now = self.clock.now();

        match delivery_result {
            Ok(()) => {
                let mut tx = self.storage.begin().await?;
                tx.mark_outbox_delivered(event.id, finish_now).await?;
                tx.commit().await?;
                self.metrics
                    .record_outbox_delivery(&event.topic, OutboxDeliveryStatusLabel::Delivered);
                Ok(DispatchEventOutcome::Delivered)
            }
            Err(err_msg) => {
                let next_attempts = event.attempts.saturating_add(1);
                let effective_max_attempts = if event.max_attempts == DEFAULT_OUTBOX_MAX_ATTEMPTS {
                    runtime.outbound.outbox_max_attempts.max(1)
                } else {
                    event.max_attempts.max(1)
                };
                let dead_letter = next_attempts >= effective_max_attempts;
                let delay =
                    compute_backoff_delay(&runtime.outbound, event.id.as_uuid(), next_attempts);
                let next_attempt_at = finish_now + delay;

                let mut tx = self.storage.begin().await?;
                tx.mark_outbox_failed(
                    event.id,
                    next_attempts,
                    next_attempt_at,
                    dead_letter,
                    &err_msg,
                )
                .await?;
                tx.commit().await?;

                if dead_letter {
                    self.metrics.record_outbox_delivery(
                        &event.topic,
                        OutboxDeliveryStatusLabel::DeadLetter,
                    );
                    tracing::warn!(
                        outbox_id = %event.id,
                        topic = %event.topic,
                        attempts = next_attempts,
                        "outbox event moved to dead_letter"
                    );
                    Ok(DispatchEventOutcome::DeadLettered)
                } else {
                    self.metrics
                        .record_outbox_delivery(&event.topic, OutboxDeliveryStatusLabel::Retry);
                    tracing::debug!(
                        outbox_id = %event.id,
                        topic = %event.topic,
                        attempts = next_attempts,
                        "outbox event scheduled for retry"
                    );
                    Ok(DispatchEventOutcome::Retried)
                }
            }
        }
    }

    async fn deliver_event(
        &self,
        event: &OutboxEvent,
        runtime: &RuntimeConfig,
    ) -> Result<(), String> {
        match event.topic.as_str() {
            OUTBOX_TOPIC_BACKCHANNEL_LOGOUT => {
                self.deliver_backchannel_logout(event, runtime).await
            }
            OUTBOX_TOPIC_WEBHOOK => self.deliver_webhook(event, runtime).await,
            OUTBOX_TOPIC_AUDIT_EXPORT => self.deliver_audit_export(event, runtime).await,
            OUTBOX_TOPIC_EMAIL_INVITE => self.deliver_invite_email(event, runtime).await,
            OUTBOX_TOPIC_SECURITY_ALERT_NEW_LOGIN => {
                self.deliver_security_alert_new_login(event, runtime).await
            }
            OUTBOX_TOPIC_EMAIL_ACCOUNT_DELETION_SCHEDULED => {
                self.deliver_account_deletion_scheduled_email(event, runtime)
                    .await
            }
            other => Err(format!("unknown outbox topic '{other}'")),
        }
    }

    async fn deliver_backchannel_logout(
        &self,
        event: &OutboxEvent,
        runtime: &RuntimeConfig,
    ) -> Result<(), String> {
        let payload: BackchannelLogoutPayload = serde_json::from_value(event.payload.clone())
            .map_err(|_| "malformed backchannel logout outbox payload".to_owned())?;

        let client_id = ClientId::new(&payload.client_id)
            .map_err(|_| "invalid client_id in backchannel logout payload".to_owned())?;
        let algorithm = payload
            .signing_algorithm
            .as_deref()
            .and_then(|s| s.parse::<SigningAlgorithm>().ok())
            .unwrap_or(SigningAlgorithm::EdDsa);

        let now = self.clock.now();
        let claims = build_logout_token_claims(
            &runtime.oidc.issuer,
            UserId::from_uuid(payload.user_id),
            &client_id,
            payload.sid.map(|s| s.to_string()),
            now,
        );
        let logout_token = sign_logout_token(&self.key_manager, algorithm, &claims)
            .await
            .map_err(|err| format!("failed to sign logout_token: {err}"))?;

        let (url, addrs) = resolve_and_validate_outbound_url(
            &payload.backchannel_logout_uri,
            runtime.outbound.allow_private_ips,
        )
        .await
        .map_err(|err| err.to_string())?;

        let client = build_ssrf_safe_http_client(
            &url,
            &addrs,
            Duration::from_secs(runtime.outbound.connect_timeout_secs.max(1)),
            Duration::from_secs(runtime.outbound.request_timeout_secs.max(1)),
        )
        .map_err(|err| err.to_string())?;

        let response = client
            .post(url)
            .form(&[("logout_token", logout_token.as_str())])
            .send()
            .await
            .map_err(|err| format!("back-channel logout HTTP request failed: {err}"))?;

        let status = response.status();
        if status.is_success() {
            Ok(())
        } else if status.is_redirection() {
            Err(format!(
                "back-channel logout endpoint returned redirect HTTP {} (redirects are forbidden)",
                status.as_u16()
            ))
        } else {
            Err(format!(
                "back-channel logout endpoint returned HTTP {}",
                status.as_u16()
            ))
        }
    }

    async fn deliver_webhook(
        &self,
        event: &OutboxEvent,
        runtime: &RuntimeConfig,
    ) -> Result<(), String> {
        let payload: WebhookDeliveryPayload = serde_json::from_value(event.payload.clone())
            .map_err(|_| "malformed webhook outbox payload".to_owned())?;

        let endpoint_id = WebhookEndpointId::from_uuid(payload.endpoint_id);
        let endpoint = {
            let mut tx = self
                .storage
                .begin()
                .await
                .map_err(|err| format!("storage error loading webhook endpoint: {err}"))?;
            let found = tx
                .find_webhook_endpoint(endpoint_id)
                .await
                .map_err(|err| format!("storage error finding webhook endpoint: {err}"))?;
            tx.commit()
                .await
                .map_err(|err| format!("storage commit error: {err}"))?;
            found
        };

        let Some(endpoint) = endpoint else {
            // Endpoint was deleted; treat delivery as complete so it does not loop forever.
            return Ok(());
        };
        if !endpoint.enabled {
            return Ok(());
        }

        let secret_bytes = self
            .key_manager
            .cipher()
            .decrypt(endpoint.kek_version, &endpoint.signing_secret_encrypted)
            .map_err(|_| "failed to decrypt webhook signing secret".to_owned())?;
        let secret_str = String::from_utf8(secret_bytes.expose_secret().to_vec())
            .map_err(|_| "decrypted webhook signing secret is not valid UTF-8".to_owned())?;
        let secret = SecretString::from(secret_str);

        let now = self.clock.now();
        let timestamp = now.unix_timestamp().to_string();
        let occurred_at = payload.occurred_at.unwrap_or_else(|| {
            now.format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default()
        });
        let body = serde_json::to_string(&json!({
            "id": event.id.as_uuid(),
            "event": payload.event,
            "timestamp": occurred_at,
            "data": payload.data,
        }))
        .map_err(|_| "failed to serialize webhook body".to_owned())?;

        let signature = compute_webhook_signature(&secret, &timestamp, &body);

        let (url, addrs) =
            resolve_and_validate_outbound_url(&endpoint.url, runtime.outbound.allow_private_ips)
                .await
                .map_err(|err| err.to_string())?;

        let client = build_ssrf_safe_http_client(
            &url,
            &addrs,
            Duration::from_secs(runtime.outbound.connect_timeout_secs.max(1)),
            Duration::from_secs(runtime.outbound.request_timeout_secs.max(1)),
        )
        .map_err(|err| err.to_string())?;

        let response = client
            .post(url)
            .header("Content-Type", "application/json")
            .header("X-Idwick-Event", &payload.event)
            .header("X-Idwick-Delivery", event.id.to_string())
            .header("X-Idwick-Timestamp", &timestamp)
            .header("X-Idwick-Signature", &signature)
            .body(body)
            .send()
            .await
            .map_err(|err| format!("webhook HTTP delivery failed: {err}"))?;

        let status = response.status();
        if status.is_success() {
            Ok(())
        } else if status.is_redirection() {
            Err(format!(
                "webhook endpoint returned redirect HTTP {} (redirects are forbidden)",
                status.as_u16()
            ))
        } else {
            Err(format!(
                "webhook endpoint returned HTTP {}",
                status.as_u16()
            ))
        }
    }

    async fn deliver_audit_export(
        &self,
        event: &OutboxEvent,
        runtime: &RuntimeConfig,
    ) -> Result<(), String> {
        if !runtime.audit_export.enabled {
            return Ok(());
        }

        let entry: AuditLogEntry = serde_json::from_value(event.payload.clone())
            .map_err(|_| "malformed audit.export outbox payload".to_owned())?;

        match runtime.audit_export.sink {
            AuditExportSink::Webhook => {
                let target_url = runtime.audit_export.webhook.url.trim();
                if target_url.is_empty() {
                    return Err("audit_export.webhook.url is not configured".to_owned());
                }
                let (url, addrs) = resolve_and_validate_outbound_url(
                    target_url,
                    runtime.outbound.allow_private_ips,
                )
                .await
                .map_err(|err| err.to_string())?;

                let client = build_ssrf_safe_http_client(
                    &url,
                    &addrs,
                    Duration::from_secs(runtime.outbound.connect_timeout_secs.max(1)),
                    Duration::from_secs(runtime.outbound.request_timeout_secs.max(1)),
                )
                .map_err(|err| err.to_string())?;

                let now = self.clock.now();
                let timestamp = now.unix_timestamp().to_string();
                let body = serde_json::to_string(&entry)
                    .map_err(|_| "failed to serialize audit log export body".to_owned())?;

                let mut req = client
                    .post(url)
                    .header("Content-Type", "application/json")
                    .header("X-Idwick-Event", "audit.log")
                    .header("X-Idwick-Delivery", event.id.to_string())
                    .header("X-Idwick-Timestamp", &timestamp);

                if !runtime
                    .audit_export
                    .webhook
                    .signing_secret
                    .expose_secret()
                    .is_empty()
                {
                    let sig = compute_webhook_signature(
                        &runtime.audit_export.webhook.signing_secret,
                        &timestamp,
                        &body,
                    );
                    req = req.header("X-Idwick-Signature", sig);
                }

                let response = req
                    .body(body)
                    .send()
                    .await
                    .map_err(|err| format!("audit export webhook request failed: {err}"))?;

                let status = response.status();
                if status.is_success() {
                    Ok(())
                } else {
                    Err(format!(
                        "audit export webhook returned HTTP {}",
                        status.as_u16()
                    ))
                }
            }
            AuditExportSink::Syslog => {
                let message = format_rfc5424_syslog(&entry, &runtime.audit_export.syslog);
                send_rfc5424_syslog(
                    &message,
                    &runtime.audit_export.syslog,
                    runtime.outbound.allow_private_ips,
                    Duration::from_secs(runtime.outbound.request_timeout_secs.max(1)),
                )
                .await
                .map_err(|err| err.to_string())
            }
        }
    }

    async fn deliver_invite_email(
        &self,
        event: &OutboxEvent,
        runtime: &RuntimeConfig,
    ) -> Result<(), String> {
        let payload: InviteEmailPayload = serde_json::from_value(event.payload.clone())
            .map_err(|_| "malformed invite email outbox payload".to_owned())?;

        let ciphertext = BASE64_STANDARD
            .decode(&payload.code_encrypted)
            .map_err(|_| "invalid base64 invite ciphertext in outbox payload".to_owned())?;
        let decrypted = self
            .key_manager
            .cipher()
            .decrypt(payload.kek_version, &ciphertext)
            .map_err(|err| format!("failed to decrypt invite code: {err}"))?;
        let raw_code = SecretString::from(
            std::str::from_utf8(decrypted.expose_secret())
                .map_err(|_| "decrypted invite code is not valid UTF-8".to_owned())?
                .to_owned(),
        );

        let sender = self
            .resolve_email_sender(runtime)
            .await?
            .ok_or_else(|| "email delivery is disabled or not configured".to_owned())?;

        let invite_url = format!(
            "{}?invite={}",
            runtime.oidc.endpoint("/login"),
            raw_code.expose_secret()
        );
        let expires_display = payload.expires_at.map(|ts| {
            let fmt = time::format_description::parse_borrowed::<2>(
                "[year]-[month]-[day] [hour]:[minute]",
            );
            match fmt {
                Ok(desc) => ts.format(&desc).unwrap_or_else(|_| ts.to_string()),
                Err(_) => ts.to_string(),
            }
        });
        let locale = EmailLocale::from_hint(payload.locale.as_deref());
        let rendered = render_registration_invite(
            locale,
            &runtime.branding.name,
            raw_code.expose_secret(),
            &invite_url,
            expires_display.as_deref(),
        );

        sender
            .send(EmailMessage {
                to: payload.to,
                subject: rendered.subject,
                text_body: rendered.text_body,
                html_body: Some(rendered.html_body),
            })
            .await
            .map_err(|err| format!("invite email delivery failed: {err}"))
    }

    async fn deliver_account_deletion_scheduled_email(
        &self,
        event: &OutboxEvent,
        runtime: &RuntimeConfig,
    ) -> Result<(), String> {
        let payload: AccountDeletionScheduledEmailPayload =
            serde_json::from_value(event.payload.clone()).map_err(|_| {
                "malformed account deletion scheduled email outbox payload".to_owned()
            })?;

        let sender = self
            .resolve_email_sender(runtime)
            .await?
            .ok_or_else(|| "email delivery is disabled or not configured".to_owned())?;
        let cancel_url = runtime.oidc.endpoint("/profile");
        let scheduled_display = time::format_description::parse_borrowed::<2>(
            "[year]-[month]-[day] [hour]:[minute] UTC",
        )
        .ok()
        .and_then(|desc| payload.scheduled_deletion_at.format(&desc).ok())
        .unwrap_or_else(|| payload.scheduled_deletion_at.to_string());
        let locale = EmailLocale::from_hint(payload.locale.as_deref());
        let rendered = render_account_deletion_scheduled(
            locale,
            &runtime.branding.name,
            &scheduled_display,
            &cancel_url,
        );

        sender
            .send(EmailMessage {
                to: payload.to,
                subject: rendered.subject,
                text_body: rendered.text_body,
                html_body: Some(rendered.html_body),
            })
            .await
            .map_err(|err| format!("account deletion scheduled email delivery failed: {err}"))
    }

    async fn deliver_security_alert_new_login(
        &self,
        event: &OutboxEvent,
        runtime: &RuntimeConfig,
    ) -> Result<(), String> {
        let payload: SecurityAlertNewLoginPayload =
            serde_json::from_value(event.payload.clone())
                .map_err(|_| "malformed security alert outbox payload".to_owned())?;

        let ciphertext = BASE64_STANDARD
            .decode(&payload.revoke_token_encrypted)
            .map_err(|_| "invalid base64 revoke token ciphertext in outbox payload".to_owned())?;
        let decrypted = self
            .key_manager
            .cipher()
            .decrypt(payload.kek_version, &ciphertext)
            .map_err(|err| format!("failed to decrypt security alert revoke token: {err}"))?;
        let raw_token = SecretString::from(
            std::str::from_utf8(decrypted.expose_secret())
                .map_err(|_| "decrypted security alert revoke token is not valid UTF-8".to_owned())?
                .to_owned(),
        );

        let user_id = UserId::from_uuid(payload.user_id);
        let (user, prefs, identities) = {
            let mut tx = self
                .storage
                .begin()
                .await
                .map_err(|err| format!("storage begin failed: {err}"))?;
            let user = tx
                .find_user_by_id(user_id)
                .await
                .map_err(|err| format!("failed to load alert target user: {err}"))?;
            let prefs = tx
                .get_alert_preferences(user_id)
                .await
                .map_err(|err| format!("failed to load user alert preferences: {err}"))?;
            let identities = tx
                .list_identities_for_user(user_id)
                .await
                .map_err(|err| format!("failed to load user identities: {err}"))?;
            tx.commit()
                .await
                .map_err(|err| format!("storage commit failed: {err}"))?;
            (user, prefs, identities)
        };

        let Some(user) = user else {
            return Ok(());
        };

        let email_enabled = prefs.as_ref().is_none_or(|p| p.new_login_email);
        let telegram_enabled = prefs.as_ref().is_none_or(|p| p.new_login_telegram);
        let locale = EmailLocale::from_hint(payload.locale.as_deref().or(user.locale.as_deref()));
        let location_locale = payload
            .locale
            .as_deref()
            .or(user.locale.as_deref())
            .or(Some(locale.as_str()));
        let resolved_location = crate::geoip::lookup_ip_label(
            self.geoip.as_ref(),
            Some(payload.ip_address.as_str()),
            location_locale,
        );
        let occurred_display = time::OffsetDateTime::parse(
            &payload.occurred_at,
            &time::format_description::well_known::Rfc3339,
        )
        .ok()
        .and_then(|ts| {
            let fmt = time::format_description::parse_borrowed::<2>(
                "[year]-[month]-[day] [hour]:[minute] UTC",
            )
            .ok()?;
            ts.format(&fmt).ok()
        })
        .unwrap_or_else(|| payload.occurred_at.clone());
        let revoke_url = format!(
            "{}?token={}",
            runtime.oidc.endpoint("/security/revoke-session"),
            raw_token.expose_secret()
        );

        let target_channel = payload.channel.as_deref().unwrap_or("all");
        let mut errors: Vec<String> = Vec::new();

        if matches!(target_channel, "all" | "email")
            && email_enabled
            && user.email_verified_at.is_some()
            && let Some(ref target_email) = user.email
        {
            match self.resolve_email_sender(runtime).await {
                Ok(Some(sender)) => {
                    let rendered = render_new_login_alert(
                        locale,
                        &runtime.branding.name,
                        &payload.device_summary,
                        &payload.ip_address,
                        resolved_location.as_deref(),
                        &occurred_display,
                        &payload.sign_in_method,
                        &revoke_url,
                    );
                    if let Err(err) = sender
                        .send(EmailMessage {
                            to: target_email.clone(),
                            subject: rendered.subject,
                            text_body: rendered.text_body,
                            html_body: Some(rendered.html_body),
                        })
                        .await
                    {
                        errors.push(format!("email alert delivery failed: {err}"));
                    }
                }
                Ok(None) => {
                    tracing::debug!(
                        user_id = %user_id,
                        "skipping email security alert because email delivery is disabled or not configured"
                    );
                }
                Err(err) => {
                    errors.push(format!("failed to resolve email sender: {err}"));
                }
            }
        }

        if matches!(target_channel, "all" | "telegram")
            && telegram_enabled
            && let Some(tg_ident) = identities.iter().find(|i| i.provider == "telegram")
            && let Ok(chat_id) = tg_ident.provider_user_id.trim().parse::<i64>()
            && let Err(err) = self
                .deliver_telegram_security_alert(
                    runtime,
                    TelegramSecurityAlertContext {
                        chat_id,
                        locale,
                        payload: &payload,
                        location: resolved_location.as_deref(),
                        occurred_display: &occurred_display,
                        revoke_url: &revoke_url,
                    },
                )
                .await
        {
            errors.push(err);
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    async fn deliver_telegram_security_alert(
        &self,
        runtime: &RuntimeConfig,
        alert: TelegramSecurityAlertContext<'_>,
    ) -> Result<(), String> {
        let TelegramSecurityAlertContext {
            chat_id,
            locale,
            payload,
            location,
            occurred_display,
            revoke_url,
        } = alert;
        #[cfg(not(feature = "provider-telegram"))]
        {
            let _ = (
                runtime,
                chat_id,
                locale,
                payload,
                location,
                occurred_display,
                revoke_url,
            );
            tracing::debug!("skipping telegram security alert: provider-telegram feature disabled");
            Ok(())
        }

        #[cfg(feature = "provider-telegram")]
        {
            let bot = {
                let mut tx = self
                    .storage
                    .begin()
                    .await
                    .map_err(|err| format!("storage begin failed: {err}"))?;
                let found =
                    if let Some(default_id) = runtime.telegram.default_widget_bot_id.as_ref() {
                        tx.find_telegram_bot(default_id)
                            .await
                            .map_err(|err| format!("failed to load default telegram bot: {err}"))?
                            .filter(|b| b.enabled)
                    } else {
                        tx.list_telegram_bots()
                            .await
                            .map_err(|err| format!("failed to list telegram bots: {err}"))?
                            .into_iter()
                            .find(|b| b.enabled)
                    };
                tx.commit()
                    .await
                    .map_err(|err| format!("storage commit failed: {err}"))?;
                found
            };

            let Some(bot) = bot else {
                tracing::debug!(
                    "skipping telegram security alert because no enabled Telegram bot is configured"
                );
                return Ok(());
            };

            let raw_token = self
                .key_manager
                .cipher()
                .decrypt(bot.kek_version, &bot.bot_token_encrypted)
                .map_err(|err| format!("failed to decrypt telegram bot token: {err}"))?;
            let token_str = std::str::from_utf8(raw_token.expose_secret())
                .map_err(|_| "decrypted telegram bot token is not valid UTF-8".to_owned())?;
            let bot_token = SecretString::from(token_str.to_owned());

            let client = match runtime.telegram.bot_api_client.as_ref() {
                Some(existing) => existing.clone(),
                None => TelegramBotApiClient::new(&runtime.telegram.api_base_url)
                    .map_err(|err| format!("invalid telegram api_base_url: {err}"))?,
            };

            let clean_location = location.map(str::trim).filter(|s| !s.is_empty());
            let (text, button_label) = match locale {
                EmailLocale::En => {
                    let loc_line = clean_location
                        .map(|loc| format!("\nLocation: {loc}"))
                        .unwrap_or_default();
                    (
                        format!(
                            "New sign-in to your {} account\n\nDevice: {}\nIP: {}{}\nTime: {}\nMethod: {}\n\nIf this wasn't you, revoke this session:\n{}",
                            runtime.branding.name,
                            payload.device_summary,
                            payload.ip_address,
                            loc_line,
                            occurred_display,
                            payload.sign_in_method,
                            revoke_url
                        ),
                        "This wasn't me — revoke session",
                    )
                }
                EmailLocale::Ru => {
                    let loc_line = clean_location
                        .map(|loc| format!("\nМестоположение: {loc}"))
                        .unwrap_or_default();
                    (
                        format!(
                            "Новый вход в ваш аккаунт {}\n\nУстройство: {}\nIP: {}{}\nВремя: {}\nСпособ входа: {}\n\nЕсли это были не вы, отзовите сессию:\n{}",
                            runtime.branding.name,
                            payload.device_summary,
                            payload.ip_address,
                            loc_line,
                            occurred_display,
                            payload.sign_in_method,
                            revoke_url
                        ),
                        "Это был не я — отозвать сессию",
                    )
                }
            };

            client
                .send_security_alert_message(
                    &bot_token,
                    chat_id,
                    &text,
                    Some(button_label),
                    Some(revoke_url),
                )
                .await
                .map_err(|err| format!("telegram alert delivery failed: {err}"))
        }
    }

    async fn resolve_email_sender(
        &self,
        runtime: &RuntimeConfig,
    ) -> Result<Option<Arc<dyn EmailSender>>, String> {
        let db_cfg = {
            let mut tx = self
                .storage
                .begin()
                .await
                .map_err(|err| format!("storage begin failed: {err}"))?;
            let cfg = tx
                .get_email_smtp_config()
                .await
                .map_err(|err| format!("failed to load SMTP config: {err}"))?;
            tx.commit()
                .await
                .map_err(|err| format!("storage commit failed: {err}"))?;
            cfg
        };

        if let Some(cfg) = db_cfg {
            if !cfg.enabled {
                return Ok(None);
            }
            #[cfg(not(feature = "email-smtp"))]
            {
                let _ = cfg;
                return Err("SMTP email support is not compiled into this binary".to_owned());
            }
            #[cfg(feature = "email-smtp")]
            {
                let password = match (cfg.kek_version, cfg.password_encrypted.as_deref()) {
                    (Some(kek_version), Some(ciphertext)) => {
                        let decrypted = self
                            .key_manager
                            .cipher()
                            .decrypt(kek_version, ciphertext)
                            .map_err(|err| format!("failed to decrypt SMTP password: {err}"))?;
                        let pass_str = std::str::from_utf8(decrypted.expose_secret())
                            .map_err(|_| "decrypted SMTP password is not valid UTF-8".to_owned())?;
                        Some(SecretString::from(pass_str.to_owned()))
                    }
                    _ => None,
                };
                let smtp_cfg = SmtpEmailConfig {
                    host: cfg.host,
                    port: cfg.port,
                    username: cfg.username,
                    password,
                    tls_mode: cfg.tls_mode,
                    from_address: cfg.from_address,
                    from_name: cfg.from_name,
                    timeout_secs: cfg.timeout_secs,
                };
                let sender = SmtpEmailSender::new(&smtp_cfg)
                    .map_err(|err| format!("invalid SMTP configuration: {err}"))?;
                return Ok(Some(Arc::new(sender)));
            }
        }

        match runtime.email.provider {
            EmailProviderKind::None => Ok(None),
            EmailProviderKind::Smtp | EmailProviderKind::DevLog => {
                Ok(Some(Arc::clone(&runtime.email.sender)))
            }
        }
    }
}

fn record_joined_outcome(
    joined: Result<Result<DispatchEventOutcome, CoreError>, tokio::task::JoinError>,
    report: &mut DispatchBatchReport,
    first_error: &mut Option<CoreError>,
) {
    match joined {
        Ok(Ok(DispatchEventOutcome::Delivered)) => report.delivered += 1,
        Ok(Ok(DispatchEventOutcome::Retried)) => report.retried += 1,
        Ok(Ok(DispatchEventOutcome::DeadLettered)) => report.dead_lettered += 1,
        Ok(Err(err)) => {
            if first_error.is_none() {
                *first_error = Some(err);
            }
        }
        Err(join_err) => {
            tracing::warn!(error = %join_err, "outbox delivery task failed to join");
            if first_error.is_none() {
                *first_error = Some(CoreError::Internal(format!(
                    "outbox delivery task join error: {join_err}"
                )));
            }
        }
    }
}

/// Spawns the bounded background outbox dispatcher loop. Wakes immediately on `wake` notifications
/// (for instant Back-Channel Logout and webhook delivery) as well as periodic `poll_interval` ticks,
/// and exits cleanly when `shutdown` becomes `true`.
pub fn spawn_outbox_dispatcher_task(
    dispatcher: OutboxDispatcher,
    poll_interval: Duration,
    wake: Arc<Notify>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(poll_interval.max(Duration::from_millis(100)));
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    if let Err(err) = dispatcher.process_batch().await {
                        tracing::warn!(error = %err, "outbox dispatcher batch failed");
                    }
                }
                () = wake.notified() => {
                    if let Err(err) = dispatcher.process_batch().await {
                        tracing::warn!(error = %err, "outbox dispatcher wake batch failed");
                    }
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        tracing::debug!("outbox dispatcher received shutdown signal");
                        break;
                    }
                }
            }
        }
    })
}
