use std::collections::BTreeMap;

use idwick_core::domain::{
    AuditLogEntry, DEFAULT_OUTBOX_MAX_ATTEMPTS, OAuthClient, OUTBOX_TOPIC_BACKCHANNEL_LOGOUT,
    OUTBOX_TOPIC_WEBHOOK, OidcClientSession, OutboxEvent, OutboxStatus,
};
use idwick_core::events::DomainEvent;
use idwick_core::ids::{AuditLogId, ClientId, OutboxEventId, UserId};
use idwick_core::ports::UnitOfWork;
use idwick_core::secrets::{ExposeSecret, SecretString};
use idwick_crypto::sha256_hex;
use serde_json::json;
use time::OffsetDateTime;

use crate::config::OidcConfig;
use crate::error::OidcError;
use crate::tokens::verify_id_token_hint;
use crate::validation::{append_query_params, match_exact_redirect_uri};

use super::{LogoutOutcome, LogoutRequest, OidcService, RequestContext};

impl OidcService {
    /// Handles `GET /oauth/logout` (OIDC RP-Initiated Logout 1.0).
    pub async fn logout(
        &self,
        cfg: &OidcConfig,
        req: LogoutRequest,
        session_token: Option<&SecretString>,
        ctx: &RequestContext,
    ) -> Result<LogoutOutcome, OidcError> {
        let now = self.clock.now();

        let hint_claims = match req.id_token_hint.as_ref() {
            Some(hint) if !hint.expose_secret().trim().is_empty() => Some(
                verify_id_token_hint(&self.key_manager, hint.expose_secret(), &cfg.issuer).await?,
            ),
            _ => None,
        };

        let resolved_client_id = if let Some(ref claims) = hint_claims {
            if let Some(ref explicit_cid) = req.client_id
                && explicit_cid != &claims.aud
            {
                return Err(OidcError::InvalidRequest(
                    "client_id does not match id_token_hint audience".into(),
                ));
            }
            Some(
                ClientId::new(&claims.aud)
                    .map_err(|_| OidcError::InvalidRequest("invalid id_token_hint aud".into()))?,
            )
        } else if let Some(ref explicit_cid) = req.client_id {
            Some(
                ClientId::new(explicit_cid)
                    .map_err(|_| OidcError::InvalidRequest("invalid client_id".into()))?,
            )
        } else {
            None
        };

        let mut tx = self.storage.begin().await?;

        // Validate post_logout_redirect_uri strictly BEFORE mutating session or redirecting.
        let redirect_url = if let Some(ref requested_uri) = req.post_logout_redirect_uri {
            let client_id = resolved_client_id.as_ref().ok_or_else(|| {
                OidcError::InvalidRequest(
                    "post_logout_redirect_uri requires id_token_hint or client_id".into(),
                )
            })?;
            let client = tx
                .find_oauth_client(client_id)
                .await?
                .ok_or_else(|| OidcError::InvalidRequest("unknown client_id".into()))?;

            let parsed = match_exact_redirect_uri(
                requested_uri,
                &client.post_logout_redirect_uris,
                "post_logout_redirect_uri",
            )?;
            if let Some(ref st) = req.state {
                Some(append_query_params(&parsed, &[("state", st.as_str())]))
            } else {
                Some(parsed.into())
            }
        } else {
            None
        };

        let mut revoked_event: Option<(idwick_core::ids::SessionId, UserId)> = None;
        let mut enqueued_outbox_events = 0usize;
        let mut session_mismatched = false;
        if let Some(raw_session) = session_token {
            let hash = sha256_hex(raw_session.expose_secret());
            if let Some(session) = tx.find_session_by_hash(&hash).await? {
                let matches_hint = hint_claims
                    .as_ref()
                    .is_none_or(|c| c.sub == session.user_id.to_string());
                if !matches_hint {
                    session_mismatched = true;
                } else if tx.revoke_session(session.id, now).await? {
                    let revoked_client_sessions = tx
                        .revoke_client_sessions_for_sso_session(session.id, now)
                        .await?;
                    enqueued_outbox_events += enqueue_backchannel_logout_outbox_events(
                        tx.as_mut(),
                        &revoked_client_sessions,
                        now,
                    )
                    .await?;
                    let webhook_endpoints = tx
                        .list_enabled_webhooks_for_event("session.revoked")
                        .await?;
                    for endpoint in webhook_endpoints {
                        tx.enqueue_outbox_event(&OutboxEvent {
                            id: OutboxEventId::new_at(now),
                            topic: OUTBOX_TOPIC_WEBHOOK.to_owned(),
                            payload: json!({
                                "endpoint_id": endpoint.id.as_uuid(),
                                "event": "session.revoked",
                                "data": {
                                    "session_id": session.id.as_uuid(),
                                    "user_id": session.user_id.as_uuid(),
                                    "source": "oidc.logout",
                                },
                                "occurred_at": now.format(&time::format_description::well_known::Rfc3339).unwrap_or_default(),
                            }),
                            status: OutboxStatus::Pending,
                            attempts: 0,
                            max_attempts: DEFAULT_OUTBOX_MAX_ATTEMPTS,
                            next_attempt_at: now,
                            last_error: None,
                            created_at: now,
                            delivered_at: None,
                        })
                        .await?;
                        enqueued_outbox_events += 1;
                    }
                    tx.insert_audit_log(&AuditLogEntry {
                        id: AuditLogId::new_at(now),
                        user_id: Some(session.user_id),
                        event_type: "oidc.logout".into(),
                        ip_address: ctx.ip_address.clone(),
                        user_agent: ctx.user_agent.clone(),
                        metadata: json!({
                            "session_id": session.id.to_string(),
                            "client_id": resolved_client_id.as_ref().map(ClientId::as_str),
                        }),
                        created_at: now,
                    })
                    .await?;
                    revoked_event = Some((session.id, session.user_id));
                }
            }
        }

        tx.commit().await?;

        if let Some((session_id, user_id)) = revoked_event {
            if let Err(err) = self
                .events
                .publish(DomainEvent::SessionRevoked {
                    session_id,
                    user_id,
                    occurred_at: now,
                })
                .await
            {
                tracing::warn!(error = %err, "failed to publish SessionRevoked domain event");
            }
            tracing::info!(session_id = %session_id, user_id = %user_id, "revoked session on OIDC logout");
        }

        Ok(LogoutOutcome {
            redirect_url,
            clear_session_cookie: !session_mismatched,
            revoked_session_id: revoked_event.map(|(session_id, _)| session_id),
            enqueued_outbox_events,
        })
    }
}

/// Enqueues transactional `oidc.backchannel_logout` outbox events inside `tx` for every revoked
/// `OidcClientSession` whose OAuth client has a `backchannel_logout_uri` configured.
///
/// Deduplicates by `(client_id, sid)` so each client session receives one notification.
/// Never blocks on outbound HTTP delivery; the background outbox dispatcher signs and delivers
/// each `logout_token` asynchronously with retry and backoff.
pub async fn enqueue_backchannel_logout_outbox_events(
    tx: &mut dyn UnitOfWork,
    revoked_client_sessions: &[OidcClientSession],
    now: OffsetDateTime,
) -> Result<usize, idwick_core::CoreError> {
    let mut enqueued = 0usize;
    let mut client_cache: BTreeMap<String, Option<OAuthClient>> = BTreeMap::new();

    for cs in revoked_client_sessions {
        let client_opt = if let Some(cached) = client_cache.get(cs.client_id.as_str()) {
            cached.as_ref()
        } else {
            let loaded = tx.find_oauth_client(&cs.client_id).await?;
            client_cache.insert(cs.client_id.as_str().to_owned(), loaded);
            client_cache
                .get(cs.client_id.as_str())
                .and_then(|opt| opt.as_ref())
        };

        let Some(client) = client_opt else {
            continue;
        };
        let Some(ref uri) = client.backchannel_logout_uri else {
            continue;
        };

        tx.enqueue_outbox_event(&OutboxEvent {
            id: OutboxEventId::new_at(now),
            topic: OUTBOX_TOPIC_BACKCHANNEL_LOGOUT.to_owned(),
            payload: json!({
                "client_id": client.client_id.as_str(),
                "user_id": cs.user_id.as_uuid(),
                "sid": cs.sid.as_uuid(),
                "backchannel_logout_uri": uri,
                "backchannel_logout_session_required": client.backchannel_logout_session_required,
                "signing_algorithm": client.signing_algorithm.as_str(),
            }),
            status: OutboxStatus::Pending,
            attempts: 0,
            max_attempts: DEFAULT_OUTBOX_MAX_ATTEMPTS,
            next_attempt_at: now,
            last_error: None,
            created_at: now,
            delivered_at: None,
        })
        .await?;
        enqueued += 1;
    }

    Ok(enqueued)
}
