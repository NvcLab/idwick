use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::CoreError;
use crate::ids::{ClientId, SessionId, TokenFamilyId, UserId};

/// Typed in-process domain events published by core services.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DomainEvent {
    UserCreated {
        user_id: UserId,
        #[serde(with = "time::serde::rfc3339")]
        occurred_at: OffsetDateTime,
    },
    LoginSucceeded {
        user_id: UserId,
        session_id: SessionId,
        provider: String,
        #[serde(with = "time::serde::rfc3339")]
        occurred_at: OffsetDateTime,
    },
    RefreshTokenReused {
        user_id: UserId,
        family_id: TokenFamilyId,
        #[serde(with = "time::serde::rfc3339")]
        occurred_at: OffsetDateTime,
    },
    SessionRevoked {
        session_id: SessionId,
        user_id: UserId,
        #[serde(with = "time::serde::rfc3339")]
        occurred_at: OffsetDateTime,
    },
    ClientUpdated {
        client_id: ClientId,
        #[serde(with = "time::serde::rfc3339")]
        occurred_at: OffsetDateTime,
    },
}

/// Port for subscribing to domain events (e.g., `AuditSubscriber`, `MetricsSubscriber`).
///
/// Subscribers are expected to handle errors internally or log them without breaking
/// core authentication flows unless explicitly required.
#[async_trait]
pub trait EventSubscriber: Send + Sync {
    async fn handle(&self, event: &DomainEvent) -> Result<(), CoreError>;
}

/// Port for publishing typed domain events without coupling subscribers into core services.
#[async_trait]
pub trait EventBus: Send + Sync {
    async fn publish(&self, event: DomainEvent) -> Result<(), CoreError>;
}

/// No-op event bus useful when no subscribers are wired.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopEventBus;

#[async_trait]
impl EventBus for NoopEventBus {
    async fn publish(&self, _event: DomainEvent) -> Result<(), CoreError> {
        Ok(())
    }
}

/// In-memory recording event bus for unit and contract tests.
#[derive(Debug, Default, Clone)]
pub struct RecordingEventBus {
    events: Arc<RwLock<Vec<DomainEvent>>>,
}

impl RecordingEventBus {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn snapshot(&self) -> Vec<DomainEvent> {
        self.events
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_else(|poisoned| poisoned.into_inner().clone())
    }
}

#[async_trait]
impl EventBus for RecordingEventBus {
    async fn publish(&self, event: DomainEvent) -> Result<(), CoreError> {
        let mut guard = self
            .events
            .write()
            .map_err(|_| CoreError::Internal("event bus lock poisoned".into()))?;
        guard.push(event);
        Ok(())
    }
}
