//! Core domain models, Newtype IDs, ports, events, clock abstraction, and error types for idwick.
//!
//! This crate intentionally has zero database or HTTP transport dependencies.

pub mod clock;
pub mod domain;
pub mod errors;
pub mod events;
pub mod ids;
pub mod ports;
pub mod secrets;

pub use clock::{Clock, FakeClock, SystemClock};
pub use errors::CoreError;
pub use events::{DomainEvent, EventBus, EventSubscriber, NoopEventBus, RecordingEventBus};
pub use ids::{
    AuditLogId, ClientId, CredentialId, IdentityId, KeyId, RefreshTokenId, SessionId,
    TelegramBotId, TokenFamilyId, UserId,
};
pub use secrets::{ExposeSecret, SecretBox, SecretString};
