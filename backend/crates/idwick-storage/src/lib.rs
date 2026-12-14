//! Storage and cache adapters for idwick.
//!
//! - `postgres`: PostgreSQL 16+ adapter using `sqlx`.
//! - `valkey`: RESP-compatible Valkey/Redis adapter using `fred`.
//! - `memory`: Fast, Docker-free in-memory adapters for unit and contract tests.

pub mod memory;
pub mod postgres;
pub mod valkey;

pub use memory::{MemoryCache, MemoryStorage};
pub use postgres::PostgresStorage;
pub use valkey::ValkeyCache;
