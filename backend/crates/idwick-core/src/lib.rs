//! Core domain models, Newtype IDs, ports, events, clock abstraction, and error types for idwick.
//!
//! This crate intentionally has zero database or HTTP transport dependencies.

pub mod clock;
pub mod domain;
pub mod errors;
pub mod events;
pub mod geoip;
pub mod ids;
pub mod ports;
pub mod secrets;

pub use clock::{Clock, FakeClock, SystemClock};
pub use errors::CoreError;
pub use events::{
    DomainEvent, EventBus, EventSubscriber, NoopEventBus, RecordingEventBus,
    SESSION_EVENTS_CHANNEL, SessionEventPublisher, SessionInvalidationEvent,
    SessionInvalidationReason,
};
pub use geoip::{GeoIpLookup, GeoIpMetadata, GeoLocation, NoopGeoIpLookup};
pub use ids::{
    AuditLogId, ClientId, ClientSessionId, CredentialId, IdentityId, InviteId, InviteRedemptionId,
    KeyId, KnownDeviceId, McpAccessBundleId, McpServerId, OutboxEventId, PersonalAccessTokenId,
    RefreshTokenId, SessionId, TelegramBotId, TokenFamilyId, UserId, UserMcpConnectionId,
    WebhookEndpointId,
};
pub use secrets::{ExposeSecret, SecretBox, SecretString};
