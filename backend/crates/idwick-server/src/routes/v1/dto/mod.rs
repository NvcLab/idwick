mod admin;
mod auth;
mod email_passkey;
mod impersonation;
mod mfa;
mod profile;

use serde::Deserialize;

pub use admin::*;
pub use auth::*;
pub use email_passkey::*;
pub use impersonation::*;
pub use mfa::*;
pub use profile::*;

/// Serde helper for tri-state JSON patch fields:
/// - field omitted -> `None` (no change)
/// - field set to `null` -> `Some(None)` (clear value)
/// - field set to value -> `Some(Some(val))` (update value)
pub fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}
