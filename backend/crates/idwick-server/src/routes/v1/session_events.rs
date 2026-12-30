//! Real-time Server-Sent Events (SSE) endpoint (`GET /api/v1/auth/session/events`) for instant
//! session kickout notifications.

use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, HeaderName};
use axum::http::{HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures_util::Stream;
use idwick_core::domain::UserAccountStatus;
use idwick_core::events::SessionInvalidationReason;
use idwick_core::ids::{SessionId, UserId};
use serde_json::json;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::mpsc;

use crate::http::problem::ApiProblem;
use crate::http::session::AllowPendingDeletionSession;
use crate::session_events::{SseConnectionGuard, SseLimitExceeded};
use crate::state::AppState;

const SSE_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(25);
const SSE_CHANNEL_BUFFER: usize = 16;

/// Wraps an `mpsc::Receiver` with the RAII [`SseConnectionGuard`] so that dropping the HTTP body
/// stream synchronously releases the connection slot on disconnect or cancellation.
struct GuardedSseStream {
    rx: mpsc::Receiver<Result<Event, Infallible>>,
    _guard: SseConnectionGuard,
}

impl Stream for GuardedSseStream {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

/// Checks persistent storage to determine whether `(user_id, session_id)` has already been
/// invalidated (used both immediately after subscribing to close the race window and upon
/// `broadcast::RecvError::Lagged`).
///
/// Propagates storage errors as `Err` so callers treat transient database failures as
/// inconclusive instead of emitting false `session_revoked` kickouts.
async fn check_session_invalidation_in_storage(
    state: &AppState,
    user_id: UserId,
    session_id: SessionId,
) -> Result<Option<SessionInvalidationReason>, idwick_core::CoreError> {
    let now = state.clock.now();
    let mut tx = state.storage.begin().await?;
    let session = tx.find_session_by_id(session_id).await?;
    let user = tx.find_user_by_id(user_id).await?;
    let _ = tx.commit().await;

    let Some(user) = user else {
        return Ok(Some(SessionInvalidationReason::Revoked));
    };

    match user.effective_status(now) {
        UserAccountStatus::Active | UserAccountStatus::PendingDeletion => {}
        UserAccountStatus::Suspended => return Ok(Some(SessionInvalidationReason::Suspended)),
        UserAccountStatus::Banned => return Ok(Some(SessionInvalidationReason::Banned)),
    }

    match session {
        Some(s) if s.revoked_at.is_none() && s.expires_at > now => Ok(None),
        _ => Ok(Some(SessionInvalidationReason::Revoked)),
    }
}

fn build_revoked_event(reason: SessionInvalidationReason) -> Event {
    let payload = json!({ "reason": reason.as_str() }).to_string();
    Event::default().event("session_revoked").data(payload)
}

/// Streams real-time session invalidation events (`text/event-stream`) for the authenticated
/// browser session so idle SPA tabs are kicked out within <1 second of revocation or moderation.
#[utoipa::path(
    get,
    path = "/api/v1/auth/session/events",
    tag = "Auth",
    security(("cookie_auth" = [])),
    responses(
        (
            status = 200,
            description = "Server-Sent Events stream emitting `ready` and `session_revoked` frames",
            content_type = "text/event-stream",
            body = String
        ),
        (status = 401, description = "Not authenticated or session revoked", body = ApiProblem, content_type = "application/problem+json"),
        (status = 403, description = "Account suspended or banned", body = ApiProblem, content_type = "application/problem+json"),
        (status = 429, description = "Too many concurrent SSE connections", body = ApiProblem, content_type = "application/problem+json"),
    )
)]
pub async fn stream_session_events(
    State(state): State<AppState>,
    auth: AllowPendingDeletionSession,
) -> Result<Response, ApiProblem> {
    let session_id = auth.session.id;
    let user_id = auth.user.id;

    let guard = state
        .session_events
        .acquire_sse_slot(session_id)
        .map_err(|limit| {
            let detail = match limit {
                SseLimitExceeded::PerSession => {
                    "too many concurrent session event streams open for this session"
                }
                SseLimitExceeded::Global => {
                    "server session event stream capacity reached; please retry later"
                }
            };
            let mut problem = ApiProblem::new(
                StatusCode::TOO_MANY_REQUESTS,
                "sse_connection_limit_exceeded",
                detail,
            );
            problem.retry_after_secs = std::num::NonZeroU64::new(5);
            problem
        })?;

    // Subscribe BEFORE the post-auth DB verification so zero invalidation events can be missed
    // in the race window between `AuthenticatedSession` extraction and subscription.
    let mut bus_rx = state.session_events.subscribe();
    let mut shutdown_rx = state.session_events.shutdown_receiver();

    let (tx, rx) = mpsc::channel::<Result<Event, Infallible>>(SSE_CHANNEL_BUFFER);
    let task_state = state.clone();

    tokio::spawn(async move {
        if *shutdown_rx.borrow() {
            return;
        }

        // Close the race window if revocation landed right before `subscribe()`.
        match check_session_invalidation_in_storage(&task_state, user_id, session_id).await {
            Ok(Some(reason)) => {
                let _ = tx.send(Ok(build_revoked_event(reason))).await;
                return;
            }
            Ok(None) => {}
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    session_id = %session_id,
                    "transient storage error during initial SSE session verification; keeping stream open"
                );
            }
        }

        let ready_payload = json!({ "session_id": session_id.as_uuid() }).to_string();
        let ready_event = Event::default().event("ready").data(ready_payload);
        if tx.send(Ok(ready_event)).await.is_err() {
            return;
        }

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                () = tx.closed() => {
                    break;
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                recv = bus_rx.recv() => {
                    match recv {
                        Ok(event) => {
                            if let Some(reason) = event.affects(user_id, session_id) {
                                let _ = tx.send(Ok(build_revoked_event(reason))).await;
                                break;
                            }
                        }
                        Err(RecvError::Lagged(skipped)) => {
                            tracing::debug!(
                                skipped,
                                session_id = %session_id,
                                "SSE receiver lagged; re-verifying session state in storage"
                            );
                            match check_session_invalidation_in_storage(
                                &task_state,
                                user_id,
                                session_id,
                            )
                            .await
                            {
                                Ok(Some(reason)) => {
                                    let _ = tx.send(Ok(build_revoked_event(reason))).await;
                                    break;
                                }
                                Ok(None) => {}
                                Err(err) => {
                                    tracing::warn!(
                                        error = %err,
                                        session_id = %session_id,
                                        "transient storage error during lagged SSE session verification; keeping stream open"
                                    );
                                }
                            }
                        }
                        Err(RecvError::Closed) => {
                            break;
                        }
                    }
                }
            }
        }
    });

    let stream = GuardedSseStream { rx, _guard: guard };
    let sse = Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(SSE_KEEP_ALIVE_INTERVAL)
            .text("keep-alive"),
    );

    let mut response = sse.into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );

    Ok(response)
}
