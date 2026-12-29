//! Storage and cache adapters for idwick.
//!
//! - `postgres`: PostgreSQL 16+ adapter using `sqlx`.
//! - `sqlite`: Embedded single-file SQLite WAL adapter using `sqlx` (bundled `libsqlite3-sys`).
//! - `valkey`: RESP-compatible Valkey/Redis adapter using `redis` (`redis-rs`).
//! - `memory`: Fast, Docker-free in-memory adapters for unit and contract tests.
//! - `retention`: Periodic background retention cleanup worker.

pub mod memory;
#[cfg(feature = "postgres")]
pub mod postgres;
pub mod retention;
#[cfg(feature = "sqlite")]
pub mod sqlite;
pub mod valkey;

pub use memory::{MemoryCache, MemoryStorage};
#[cfg(feature = "postgres")]
pub use postgres::PostgresStorage;
pub use retention::{RetentionCleanupConfig, spawn_retention_cleanup_task};
#[cfg(feature = "sqlite")]
pub use sqlite::SqliteStorage;
pub use valkey::ValkeyCache;
