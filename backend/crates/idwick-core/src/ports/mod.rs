use std::time::Duration;

use async_trait::async_trait;

use crate::CoreError;
use crate::domain::AuditEvent;
use crate::secrets::SecretBox;

/// Transactional unit of work ensuring multi-table mutations commit atomically.
///
/// As domain repositories are added in v0.1+, transactional repository traits
/// compose onto `UnitOfWork` (as supertraits) so `idwick-oidc` and core services
/// execute atomic multi-table operations without knowing the concrete storage driver.
#[async_trait]
pub trait UnitOfWork: Send {
    async fn commit(self: Box<Self>) -> Result<(), CoreError>;
    async fn rollback(self: Box<Self>) -> Result<(), CoreError>;
}

/// Persistent storage port (implemented by PostgreSQL and in-memory adapters).
#[async_trait]
pub trait Storage: Send + Sync {
    async fn begin(&self) -> Result<Box<dyn UnitOfWork>, CoreError>;
    async fn health_check(&self) -> Result<(), CoreError>;
}

/// Ephemeral key-value cache store port (implemented by Valkey/Redis and in-memory adapters).
#[async_trait]
pub trait CacheStore: Send + Sync {
    async fn get(&self, key: &str) -> Result<Option<String>, CoreError>;
    async fn set_ex(&self, key: &str, value: &str, ttl: Duration) -> Result<(), CoreError>;
    async fn delete(&self, key: &str) -> Result<(), CoreError>;
    async fn health_check(&self) -> Result<(), CoreError>;
}

/// Envelope cipher for encrypting private signing keys at rest with versioned KEKs.
///
/// Decrypted key material is always returned inside `SecretBox<[u8]>` so it is
/// redacted in debug output and zeroized on drop.
pub trait KeyCipher: Send + Sync {
    fn encrypt(&self, plaintext: &[u8]) -> Result<(i16, Vec<u8>), CoreError>;
    fn decrypt(&self, kek_version: i16, ciphertext: &[u8]) -> Result<SecretBox<[u8]>, CoreError>;
}

/// Pluggable external or local identity provider port.
#[async_trait]
pub trait IdentityProvider: Send + Sync {
    fn id(&self) -> &str;
    fn display_name(&self) -> &str;
}

/// Pluggable credential factor port (passkey, password, TOTP, etc.).
#[async_trait]
pub trait CredentialFactor: Send + Sync {
    fn kind(&self) -> &'static str;
}

/// Audit event sink port.
#[async_trait]
pub trait AuditSink: Send + Sync {
    async fn record(&self, event: AuditEvent) -> Result<(), CoreError>;
}

/// Outbound email message passed to pluggable `EmailSender` adapters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailMessage {
    pub to: String,
    pub subject: String,
    pub text_body: String,
    pub html_body: Option<String>,
}

/// Pluggable transactional email sender port (SMTP, Resend, SES, or no-op/memory in tests).
#[async_trait]
pub trait EmailSender: Send + Sync {
    async fn send(&self, message: EmailMessage) -> Result<(), CoreError>;
}
