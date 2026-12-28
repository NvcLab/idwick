//! Storage and cache adapters for idwick.
//!
//! - `postgres`: PostgreSQL 16+ adapter using `sqlx`.
//! - `valkey`: RESP-compatible Valkey/Redis adapter using `redis` (`redis-rs`).
//! - `memory`: Fast, Docker-free in-memory adapters for unit and contract tests.
//! - `retention`: Periodic background retention cleanup worker.

pub mod memory;
pub mod postgres;
pub mod retention;
pub mod valkey;

pub use memory::{MemoryCache, MemoryStorage};
pub use postgres::PostgresStorage;
pub use retention::{RetentionCleanupConfig, spawn_retention_cleanup_task};
pub use valkey::ValkeyCache;
