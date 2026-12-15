//! Pluggable identity providers and runtime `ProviderRegistry` for idwick.

pub mod registry;

#[cfg(feature = "provider-google")]
pub mod google;
#[cfg(feature = "provider-password")]
pub mod password;
#[cfg(feature = "provider-telegram")]
pub mod telegram;
#[cfg(feature = "provider-webauthn")]
pub mod webauthn;

#[cfg(feature = "provider-google")]
pub use google::{GOOGLE_DEFAULT_DISCOVERY_URL, GoogleOidcConfig, GoogleOidcProvider};
pub use registry::ProviderRegistry;
