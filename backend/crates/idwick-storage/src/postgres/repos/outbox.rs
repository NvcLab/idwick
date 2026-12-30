use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::domain::{
    MAX_OUTBOX_ERROR_LEN, OutboxEvent, OutboxStatus, OutboxStatusCounts, WebhookEndpoint,
};
use idwick_core::ids::{OutboxEventId, WebhookEndpointId};
use idwick_core::ports::{OutboxListFilter, OutboxRepo, Paginated, WebhookEndpointRepo};
use sqlx::types::Json;
use time::OffsetDateTime;

use crate::postgres::PostgresUnitOfWork;
use crate::postgres::rows::{OutboxEventRow, WebhookEndpointRow, map_sqlx_error};

fn truncate_outbox_error(raw: &str) -> String {
    if raw.len() <= MAX_OUTBOX_ERROR_LEN {
        return raw.to_owned();
    }
    let mut end = MAX_OUTBOX_ERROR_LEN;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    raw[..end].to_owned()
}

#[async_trait]
impl OutboxRepo for PostgresUnitOfWork {
    async fn enqueue_outbox_event(
        &mut self,
        event: &OutboxEvent,
    ) -> Result<OutboxEvent, CoreError> {
        let attempts = i32::try_from(event.attempts)
            .map_err(|_| CoreError::InvalidInput("outbox attempts out of range".into()))?;
        let max_attempts = i32::try_from(event.max_attempts.max(1))
            .map_err(|_| CoreError::InvalidInput("outbox max_attempts out of range".into()))?;
        let last_error = event.last_error.as_deref().map(truncate_outbox_error);

        let row = sqlx::query_as::<_, OutboxEventRow>(
            r#"
            INSERT INTO outbox_events (
                id, topic, payload, status, attempts, max_attempts,
                next_attempt_at, last_error, created_at, delivered_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
            RETURNING
                id, topic, payload, status, attempts, max_attempts,
                next_attempt_at, last_error, created_at, delivered_at
            "#,
        )
        .bind(event.id.as_uuid())
        .bind(&event.topic)
        .bind(Json(&event.payload))
        .bind(event.status.as_str())
        .bind(attempts)
        .bind(max_attempts)
        .bind(event.next_attempt_at)
        .bind(last_error)
        .bind(event.created_at)
        .bind(event.delivered_at)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "enqueue_outbox_event"))?;

        OutboxEvent::try_from(row)
    }

    async fn claim_due_outbox_events(
        &mut self,
        now: OffsetDateTime,
        limit: u32,
    ) -> Result<Vec<OutboxEvent>, CoreError> {
        const OUTBOX_LEASE_SECS: i64 = 120;
        let limit_i64 = i64::from(limit.clamp(1, 500));
        let lease_until = now + time::Duration::seconds(OUTBOX_LEASE_SECS);
        let rows = sqlx::query_as::<_, OutboxEventRow>(
            r#"
            WITH claimed AS (
                SELECT id
                FROM outbox_events
                WHERE (status = 'pending' AND next_attempt_at <= $1)
                   OR (status = 'processing' AND next_attempt_at <= $1)
                ORDER BY next_attempt_at ASC, created_at ASC
                LIMIT $2
                FOR UPDATE SKIP LOCKED
            )
            UPDATE outbox_events o
            SET status = 'processing',
                next_attempt_at = $3
            FROM claimed
            WHERE o.id = claimed.id
            RETURNING
                o.id, o.topic, o.payload, o.status, o.attempts, o.max_attempts,
                o.next_attempt_at, o.last_error, o.created_at, o.delivered_at
            "#,
        )
        .bind(now)
        .bind(limit_i64)
        .bind(lease_until)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "claim_due_outbox_events"))?;

        rows.into_iter().map(OutboxEvent::try_from).collect()
    }

    async fn mark_outbox_delivered(
        &mut self,
        id: OutboxEventId,
        delivered_at: OffsetDateTime,
    ) -> Result<bool, CoreError> {
        let res = sqlx::query(
            r#"
            UPDATE outbox_events
            SET status = 'delivered', delivered_at = $2, last_error = NULL
            WHERE id = $1 AND status = 'processing'
            "#,
        )
        .bind(id.as_uuid())
        .bind(delivered_at)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "mark_outbox_delivered"))?;

        Ok(res.rows_affected() > 0)
    }

    async fn mark_outbox_failed(
        &mut self,
        id: OutboxEventId,
        attempts: u32,
        next_attempt_at: OffsetDateTime,
        dead_letter: bool,
        last_error: &str,
    ) -> Result<bool, CoreError> {
        let attempts_i32 = i32::try_from(attempts)
            .map_err(|_| CoreError::InvalidInput("outbox attempts out of range".into()))?;
        let status = if dead_letter {
            OutboxStatus::DeadLetter.as_str()
        } else {
            OutboxStatus::Pending.as_str()
        };
        let sanitized_error = truncate_outbox_error(last_error);

        let res = sqlx::query(
            r#"
            UPDATE outbox_events
            SET status = $2, attempts = $3, next_attempt_at = $4, last_error = $5
            WHERE id = $1 AND status = 'processing'
            "#,
        )
        .bind(id.as_uuid())
        .bind(status)
        .bind(attempts_i32)
        .bind(next_attempt_at)
        .bind(sanitized_error)
        .execute(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "mark_outbox_failed"))?;

        Ok(res.rows_affected() > 0)
    }

    async fn retry_outbox_event(
        &mut self,
        id: OutboxEventId,
        now: OffsetDateTime,
    ) -> Result<Option<OutboxEvent>, CoreError> {
        let row = sqlx::query_as::<_, OutboxEventRow>(
            r#"
            UPDATE outbox_events
            SET status = 'pending', attempts = 0, next_attempt_at = $2, last_error = NULL, delivered_at = NULL
            WHERE id = $1 AND status IN ('dead_letter', 'pending')
            RETURNING
                id, topic, payload, status, attempts, max_attempts,
                next_attempt_at, last_error, created_at, delivered_at
            "#,
        )
        .bind(id.as_uuid())
        .bind(now)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "retry_outbox_event"))?;

        row.map(OutboxEvent::try_from).transpose()
    }

    async fn find_outbox_event(
        &mut self,
        id: OutboxEventId,
    ) -> Result<Option<OutboxEvent>, CoreError> {
        let row = sqlx::query_as::<_, OutboxEventRow>(
            r#"
            SELECT
                id, topic, payload, status, attempts, max_attempts,
                next_attempt_at, last_error, created_at, delivered_at
            FROM outbox_events
            WHERE id = $1
            "#,
        )
        .bind(id.as_uuid())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_outbox_event"))?;

        row.map(OutboxEvent::try_from).transpose()
    }

    async fn list_outbox_events(
        &mut self,
        filter: &OutboxListFilter,
    ) -> Result<Paginated<OutboxEvent>, CoreError> {
        let status_str = filter.status.map(|s| s.as_str().to_owned());
        let topic_str = filter.topic.as_deref();
        let limit_i64 = i64::from(filter.limit.clamp(1, 200));
        let offset_i64 = i64::try_from(filter.offset).unwrap_or(i64::MAX);

        let total: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM outbox_events
            WHERE ($1::TEXT IS NULL OR status = $1)
              AND ($2::TEXT IS NULL OR topic = $2)
            "#,
        )
        .bind(status_str.as_deref())
        .bind(topic_str)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "count_outbox_events"))?;

        let rows = sqlx::query_as::<_, OutboxEventRow>(
            r#"
            SELECT
                id, topic, payload, status, attempts, max_attempts,
                next_attempt_at, last_error, created_at, delivered_at
            FROM outbox_events
            WHERE ($1::TEXT IS NULL OR status = $1)
              AND ($2::TEXT IS NULL OR topic = $2)
            ORDER BY created_at DESC, id DESC
            LIMIT $3 OFFSET $4
            "#,
        )
        .bind(status_str.as_deref())
        .bind(topic_str)
        .bind(limit_i64)
        .bind(offset_i64)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_outbox_events"))?;

        let items = rows
            .into_iter()
            .map(OutboxEvent::try_from)
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Paginated {
            items,
            total: u64::try_from(total).unwrap_or(0),
        })
    }

    async fn update_outbox_payload(
        &mut self,
        id: OutboxEventId,
        payload: &serde_json::Value,
    ) -> Result<bool, CoreError> {
        let res = sqlx::query("UPDATE outbox_events SET payload = $2 WHERE id = $1")
            .bind(id.as_uuid())
            .bind(Json(payload))
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlx_error(&err, "update_outbox_payload"))?;

        Ok(res.rows_affected() > 0)
    }

    async fn count_outbox_by_status(&mut self) -> Result<OutboxStatusCounts, CoreError> {
        let rows: Vec<(String, i64)> = sqlx::query_as(
            r#"
            SELECT status, COUNT(*)
            FROM outbox_events
            GROUP BY status
            "#,
        )
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "count_outbox_by_status"))?;

        let mut counts = OutboxStatusCounts::default();
        for (status, count) in rows {
            let val = u64::try_from(count).unwrap_or(0);
            match status.as_str() {
                "pending" => counts.pending = val,
                "processing" => counts.processing = val,
                "delivered" => counts.delivered = val,
                "dead_letter" => counts.dead_letter = val,
                _ => {}
            }
        }
        Ok(counts)
    }
}

#[async_trait]
impl WebhookEndpointRepo for PostgresUnitOfWork {
    async fn create_webhook_endpoint(
        &mut self,
        endpoint: &WebhookEndpoint,
    ) -> Result<WebhookEndpoint, CoreError> {
        let row = sqlx::query_as::<_, WebhookEndpointRow>(
            r#"
            INSERT INTO webhook_endpoints (
                id, url, events, signing_secret_encrypted, kek_version, enabled, created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            RETURNING
                id, url, events, signing_secret_encrypted, kek_version, enabled, created_at, updated_at
            "#,
        )
        .bind(endpoint.id.as_uuid())
        .bind(&endpoint.url)
        .bind(&endpoint.events)
        .bind(&endpoint.signing_secret_encrypted)
        .bind(endpoint.kek_version)
        .bind(endpoint.enabled)
        .bind(endpoint.created_at)
        .bind(endpoint.updated_at)
        .fetch_one(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "create_webhook_endpoint"))?;

        Ok(WebhookEndpoint::from(row))
    }

    async fn find_webhook_endpoint(
        &mut self,
        id: WebhookEndpointId,
    ) -> Result<Option<WebhookEndpoint>, CoreError> {
        let row = sqlx::query_as::<_, WebhookEndpointRow>(
            r#"
            SELECT
                id, url, events, signing_secret_encrypted, kek_version, enabled, created_at, updated_at
            FROM webhook_endpoints
            WHERE id = $1
            "#,
        )
        .bind(id.as_uuid())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_webhook_endpoint"))?;

        Ok(row.map(WebhookEndpoint::from))
    }

    async fn find_webhook_endpoint_for_update(
        &mut self,
        id: WebhookEndpointId,
    ) -> Result<Option<WebhookEndpoint>, CoreError> {
        let row = sqlx::query_as::<_, WebhookEndpointRow>(
            r#"
            SELECT
                id, url, events, signing_secret_encrypted, kek_version, enabled, created_at, updated_at
            FROM webhook_endpoints
            WHERE id = $1
            FOR UPDATE
            "#,
        )
        .bind(id.as_uuid())
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "find_webhook_endpoint_for_update"))?;

        Ok(row.map(WebhookEndpoint::from))
    }

    async fn list_webhook_endpoints(&mut self) -> Result<Vec<WebhookEndpoint>, CoreError> {
        let rows = sqlx::query_as::<_, WebhookEndpointRow>(
            r#"
            SELECT
                id, url, events, signing_secret_encrypted, kek_version, enabled, created_at, updated_at
            FROM webhook_endpoints
            ORDER BY created_at DESC, id DESC
            "#,
        )
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_webhook_endpoints"))?;

        Ok(rows.into_iter().map(WebhookEndpoint::from).collect())
    }

    async fn count_webhook_endpoints(&mut self) -> Result<u64, CoreError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM webhook_endpoints")
            .fetch_one(self.conn())
            .await
            .map_err(|err| map_sqlx_error(&err, "count_webhook_endpoints"))?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    async fn list_enabled_webhooks_for_event(
        &mut self,
        event_type: &str,
    ) -> Result<Vec<WebhookEndpoint>, CoreError> {
        let rows = sqlx::query_as::<_, WebhookEndpointRow>(
            r#"
            SELECT
                id, url, events, signing_secret_encrypted, kek_version, enabled, created_at, updated_at
            FROM webhook_endpoints
            WHERE enabled = TRUE AND $1 = ANY(events)
            ORDER BY created_at ASC, id ASC
            "#,
        )
        .bind(event_type)
        .fetch_all(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "list_enabled_webhooks_for_event"))?;

        Ok(rows.into_iter().map(WebhookEndpoint::from).collect())
    }

    async fn update_webhook_endpoint(
        &mut self,
        endpoint: &WebhookEndpoint,
    ) -> Result<WebhookEndpoint, CoreError> {
        let row = sqlx::query_as::<_, WebhookEndpointRow>(
            r#"
            UPDATE webhook_endpoints
            SET
                url = $2,
                events = $3,
                signing_secret_encrypted = $4,
                kek_version = $5,
                enabled = $6,
                updated_at = $7
            WHERE id = $1
            RETURNING
                id, url, events, signing_secret_encrypted, kek_version, enabled, created_at, updated_at
            "#,
        )
        .bind(endpoint.id.as_uuid())
        .bind(&endpoint.url)
        .bind(&endpoint.events)
        .bind(&endpoint.signing_secret_encrypted)
        .bind(endpoint.kek_version)
        .bind(endpoint.enabled)
        .bind(endpoint.updated_at)
        .fetch_optional(self.conn())
        .await
        .map_err(|err| map_sqlx_error(&err, "update_webhook_endpoint"))?
        .ok_or_else(|| CoreError::NotFound(format!("webhook endpoint {}", endpoint.id)))?;

        Ok(WebhookEndpoint::from(row))
    }

    async fn delete_webhook_endpoint(&mut self, id: WebhookEndpointId) -> Result<bool, CoreError> {
        let res = sqlx::query("DELETE FROM webhook_endpoints WHERE id = $1")
            .bind(id.as_uuid())
            .execute(self.conn())
            .await
            .map_err(|err| map_sqlx_error(&err, "delete_webhook_endpoint"))?;

        Ok(res.rows_affected() > 0)
    }
}
