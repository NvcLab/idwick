//! Real-time session invalidation hub with bounded SSE connection guardrails.
//!
//! Fans out [`SessionInvalidationEvent`] locally via `tokio::sync::broadcast` and, when a
//! distributed transport such as `ValkeyCache` is configured, publishes over Valkey Pub/Sub
//! (`idwick:session_events`) so every replica immediately notifies its connected SSE clients.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use idwick_core::events::{SessionEventPublisher, SessionInvalidationEvent};
use idwick_core::ids::SessionId;
use tokio::sync::{broadcast, watch};

/// Maximum concurrent SSE streams allowed per active SSO session (e.g. open browser tabs).
pub const MAX_SSE_PER_SESSION: usize = 5;

/// Maximum total concurrent SSE streams allowed per server instance.
pub const MAX_SSE_GLOBAL: usize = 10_000;

/// Broadcast channel buffer capacity before slow receivers observe `Lagged` and re-check storage.
const DEFAULT_BROADCAST_CAPACITY: usize = 4_096;

/// Reason an SSE stream slot could not be acquired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SseLimitExceeded {
    PerSession,
    Global,
}

/// RAII guard holding one SSE connection slot in [`SessionEventHub`].
///
/// Automatically decrements both the per-session and global active connection counters when
/// dropped (on client disconnect, stream completion, cancellation, or shutdown).
pub struct SseConnectionGuard {
    hub: Arc<SessionEventHub>,
    session_id: SessionId,
}

impl Drop for SseConnectionGuard {
    fn drop(&mut self) {
        self.hub.release_sse_slot(self.session_id);
    }
}

/// Process-local fan-out and anti-DoS connection tracker for real-time session invalidations.
pub struct SessionEventHub {
    tx: broadcast::Sender<SessionInvalidationEvent>,
    remote_publisher: Option<Arc<dyn SessionEventPublisher>>,
    shutdown_rx: watch::Receiver<bool>,
    // Retained only when constructed standalone (e.g. `in_memory()` in tests) so `shutdown_rx`
    // does not immediately observe a closed channel.
    shutdown_tx: Option<watch::Sender<bool>>,
    global_connections: AtomicUsize,
    per_session: Mutex<HashMap<SessionId, usize>>,
    max_per_session: usize,
    max_global: usize,
}

impl SessionEventHub {
    /// Creates an in-process hub with default limits (`MAX_SSE_PER_SESSION`, `MAX_SSE_GLOBAL`)
    /// and no remote pub/sub publisher (suitable for `--dev` single-node mode and tests).
    #[must_use]
    pub fn in_memory() -> Self {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (tx, _) = broadcast::channel(DEFAULT_BROADCAST_CAPACITY);
        Self {
            tx,
            remote_publisher: None,
            shutdown_rx,
            shutdown_tx: Some(shutdown_tx),
            global_connections: AtomicUsize::new(0),
            per_session: Mutex::new(HashMap::new()),
            max_per_session: MAX_SSE_PER_SESSION,
            max_global: MAX_SSE_GLOBAL,
        }
    }

    /// Creates a hub with explicit connection limits, optional remote pub/sub publisher (e.g.,
    /// `ValkeyCache`), and an external server shutdown watch receiver.
    ///
    /// Also returns a cloned `broadcast::Sender` so a background Valkey Pub/Sub subscriber task
    /// can inject remote invalidation events directly into local SSE streams.
    #[must_use]
    pub fn with_config(
        max_per_session: usize,
        max_global: usize,
        remote_publisher: Option<Arc<dyn SessionEventPublisher>>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> (Self, broadcast::Sender<SessionInvalidationEvent>) {
        let (tx, _) = broadcast::channel(DEFAULT_BROADCAST_CAPACITY);
        let sender_clone = tx.clone();
        let hub = Self {
            tx,
            remote_publisher,
            shutdown_rx,
            shutdown_tx: None,
            global_connections: AtomicUsize::new(0),
            per_session: Mutex::new(HashMap::new()),
            max_per_session: max_per_session.max(1),
            max_global: max_global.max(1),
        };
        (hub, sender_clone)
    }

    /// Publishes an invalidation event to all local SSE subscribers immediately and, if a remote
    /// pub/sub backend is configured, broadcasts it across replicas on a best-effort basis.
    ///
    /// Must only be called AFTER the corresponding database revocation transaction commits.
    pub async fn publish(&self, event: SessionInvalidationEvent) {
        // Always fan out locally first so this replica kicks out local SSE clients in <1ms even
        // during transient Valkey reconnections.
        let _ = self.tx.send(event.clone());

        if let Some(ref remote) = self.remote_publisher
            && let Err(err) = remote.publish_session_invalidation(&event).await
        {
            tracing::warn!(
                error = %err,
                "failed to publish session invalidation event to distributed pub/sub (DB revocation already committed)"
            );
        }
    }

    /// Subscribes to the local invalidation broadcast stream.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<SessionInvalidationEvent> {
        self.tx.subscribe()
    }

    /// Returns a cloned watch receiver that transitions to `true` on graceful server shutdown.
    #[must_use]
    pub fn shutdown_receiver(&self) -> watch::Receiver<bool> {
        self.shutdown_rx.clone()
    }

    /// Triggers shutdown for standalone hubs created via [`Self::in_memory`] (primarily tests).
    pub fn trigger_shutdown(&self) {
        if let Some(ref tx) = self.shutdown_tx {
            let _ = tx.send(true);
        }
    }

    /// Attempts to reserve an SSE connection slot for `session_id` under both global and
    /// per-session anti-DoS caps.
    pub fn acquire_sse_slot(
        self: &Arc<Self>,
        session_id: SessionId,
    ) -> Result<SseConnectionGuard, SseLimitExceeded> {
        let mut per_session = self
            .per_session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let current_global = self.global_connections.load(Ordering::SeqCst);
        if current_global >= self.max_global {
            return Err(SseLimitExceeded::Global);
        }

        let entry = per_session.entry(session_id).or_insert(0);
        if *entry >= self.max_per_session {
            if *entry == 0 {
                per_session.remove(&session_id);
            }
            return Err(SseLimitExceeded::PerSession);
        }

        *entry += 1;
        self.global_connections.fetch_add(1, Ordering::SeqCst);

        Ok(SseConnectionGuard {
            hub: Arc::clone(self),
            session_id,
        })
    }

    fn release_sse_slot(&self, session_id: SessionId) {
        let mut per_session = self
            .per_session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(count) = per_session.get_mut(&session_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                per_session.remove(&session_id);
            }
        }
        self.global_connections.fetch_sub(1, Ordering::SeqCst);
    }

    /// Returns the total number of active SSE connections currently tracked by this instance.
    #[must_use]
    pub fn active_connections(&self) -> usize {
        self.global_connections.load(Ordering::SeqCst)
    }

    /// Returns the number of active SSE connections tracked for `session_id`.
    #[must_use]
    pub fn active_connections_for_session(&self, session_id: SessionId) -> usize {
        self.per_session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&session_id)
            .copied()
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use idwick_core::CoreError;
    use idwick_core::events::SessionInvalidationReason;

    struct FailingPublisher;

    #[async_trait]
    impl SessionEventPublisher for FailingPublisher {
        async fn publish_session_invalidation(
            &self,
            _event: &SessionInvalidationEvent,
        ) -> Result<(), CoreError> {
            Err(CoreError::Cache("simulated valkey blip".into()))
        }
    }

    #[tokio::test]
    async fn publish_fans_out_locally_even_when_remote_publisher_fails() {
        let (_tx, rx) = watch::channel(false);
        let (hub, _sender) =
            SessionEventHub::with_config(5, 100, Some(Arc::new(FailingPublisher)), rx);
        let mut sub = hub.subscribe();
        let event = SessionInvalidationEvent::SessionRevoked {
            session_id: SessionId::new(),
            reason: SessionInvalidationReason::Revoked,
        };
        hub.publish(event.clone()).await;
        let received = sub.recv().await.ok();
        assert_eq!(received, Some(event));
    }

    #[test]
    fn sse_connection_limits_and_raii_cleanup() {
        let (_tx, rx) = watch::channel(false);
        let (hub, _sender) = SessionEventHub::with_config(2, 3, None, rx);
        let hub = Arc::new(hub);
        let s1 = SessionId::new();
        let s2 = SessionId::new();

        let g1 = hub.acquire_sse_slot(s1).ok();
        let g2 = hub.acquire_sse_slot(s1).ok();
        assert!(g1.is_some());
        assert!(g2.is_some());
        assert_eq!(hub.active_connections_for_session(s1), 2);
        assert_eq!(
            hub.acquire_sse_slot(s1).err(),
            Some(SseLimitExceeded::PerSession)
        );

        let g3 = hub.acquire_sse_slot(s2).ok();
        assert!(g3.is_some());
        assert_eq!(hub.active_connections(), 3);
        assert_eq!(
            hub.acquire_sse_slot(s2).err(),
            Some(SseLimitExceeded::Global)
        );

        drop(g1);
        assert_eq!(hub.active_connections(), 2);
        assert_eq!(hub.active_connections_for_session(s1), 1);

        drop(g2);
        drop(g3);
        assert_eq!(hub.active_connections(), 0);
        assert_eq!(hub.active_connections_for_session(s1), 0);
    }
}
