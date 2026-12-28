use std::fmt;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::CoreError;
use crate::domain::UserAccountStatus;
use crate::ids::{ClientId, SessionId, TokenFamilyId, UserId};

/// Valkey/Redis Pub/Sub channel used to broadcast real-time session invalidations across replicas.
pub const SESSION_EVENTS_CHANNEL: &str = "idwick:session_events";

/// Machine-readable reason why an active SSO session was invalidated in real time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionInvalidationReason {
    Revoked,
    Suspended,
    Banned,
    PendingDeletion,
    PasswordChanged,
    ImpersonationEnded,
}

impl SessionInvalidationReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Revoked => "revoked",
            Self::Suspended => "suspended",
            Self::Banned => "banned",
            Self::PendingDeletion => "pending_deletion",
            Self::PasswordChanged => "password_changed",
            Self::ImpersonationEnded => "impersonation_ended",
        }
    }
}

impl fmt::Display for SessionInvalidationReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Real-time session invalidation event distributed via Valkey Pub/Sub or in-process broadcast.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SessionInvalidationEvent {
    SessionRevoked {
        session_id: SessionId,
        reason: SessionInvalidationReason,
    },
    UserSessionsRevoked {
        user_id: UserId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        except_session_id: Option<SessionId>,
        reason: SessionInvalidationReason,
    },
    UserStatusChanged {
        user_id: UserId,
        status: UserAccountStatus,
    },
}

impl SessionInvalidationEvent {
    /// Returns the invalidation reason if this event terminates `(user_id, session_id)`.
    #[must_use]
    pub fn affects(
        &self,
        user_id: UserId,
        session_id: SessionId,
    ) -> Option<SessionInvalidationReason> {
        match self {
            Self::SessionRevoked {
                session_id: target_session,
                reason,
            } => (*target_session == session_id).then_some(*reason),
            Self::UserSessionsRevoked {
                user_id: target_user,
                except_session_id,
                reason,
            } => {
                if *target_user == user_id && *except_session_id != Some(session_id) {
                    Some(*reason)
                } else {
                    None
                }
            }
            Self::UserStatusChanged {
                user_id: target_user,
                status,
            } => {
                if *target_user != user_id {
                    return None;
                }
                match status {
                    UserAccountStatus::Active => None,
                    UserAccountStatus::Suspended => Some(SessionInvalidationReason::Suspended),
                    UserAccountStatus::Banned => Some(SessionInvalidationReason::Banned),
                    UserAccountStatus::PendingDeletion => {
                        Some(SessionInvalidationReason::PendingDeletion)
                    }
                }
            }
        }
    }
}

/// Port for publishing real-time `SessionInvalidationEvent` payloads to a distributed pub/sub
/// transport (e.g., Valkey Pub/Sub). Publishing is best-effort and must never abort committed DB
/// revocations.
#[async_trait]
pub trait SessionEventPublisher: Send + Sync {
    async fn publish_session_invalidation(
        &self,
        event: &SessionInvalidationEvent,
    ) -> Result<(), CoreError>;
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_invalidation_event_affects_matching_targets() {
        let user_a = UserId::new();
        let user_b = UserId::new();
        let sess_1 = SessionId::new();
        let sess_2 = SessionId::new();

        let single = SessionInvalidationEvent::SessionRevoked {
            session_id: sess_1,
            reason: SessionInvalidationReason::Revoked,
        };
        assert_eq!(
            single.affects(user_a, sess_1),
            Some(SessionInvalidationReason::Revoked)
        );
        assert_eq!(single.affects(user_a, sess_2), None);

        let others = SessionInvalidationEvent::UserSessionsRevoked {
            user_id: user_a,
            except_session_id: Some(sess_1),
            reason: SessionInvalidationReason::PasswordChanged,
        };
        assert_eq!(others.affects(user_a, sess_1), None);
        assert_eq!(
            others.affects(user_a, sess_2),
            Some(SessionInvalidationReason::PasswordChanged)
        );
        assert_eq!(others.affects(user_b, sess_2), None);

        let all_user = SessionInvalidationEvent::UserSessionsRevoked {
            user_id: user_a,
            except_session_id: None,
            reason: SessionInvalidationReason::Revoked,
        };
        assert_eq!(
            all_user.affects(user_a, sess_1),
            Some(SessionInvalidationReason::Revoked)
        );

        let suspended = SessionInvalidationEvent::UserStatusChanged {
            user_id: user_a,
            status: UserAccountStatus::Suspended,
        };
        assert_eq!(
            suspended.affects(user_a, sess_1),
            Some(SessionInvalidationReason::Suspended)
        );
        assert_eq!(suspended.affects(user_b, sess_1), None);

        let banned = SessionInvalidationEvent::UserStatusChanged {
            user_id: user_a,
            status: UserAccountStatus::Banned,
        };
        assert_eq!(
            banned.affects(user_a, sess_1),
            Some(SessionInvalidationReason::Banned)
        );

        let reactivated = SessionInvalidationEvent::UserStatusChanged {
            user_id: user_a,
            status: UserAccountStatus::Active,
        };
        assert_eq!(reactivated.affects(user_a, sess_1), None);
    }

    #[test]
    fn session_invalidation_event_json_roundtrip() {
        let ev = SessionInvalidationEvent::UserSessionsRevoked {
            user_id: UserId::new(),
            except_session_id: Some(SessionId::new()),
            reason: SessionInvalidationReason::PasswordChanged,
        };
        let encoded = serde_json::to_string(&ev).ok();
        assert!(encoded.is_some());
        let decoded: Option<SessionInvalidationEvent> = encoded
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok());
        assert_eq!(decoded, Some(ev));
    }
}
