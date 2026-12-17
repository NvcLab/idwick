//! Pluggable identity providers and runtime `ProviderRegistry` for idwick.

pub mod dev;
pub mod registry;

#[cfg(feature = "provider-google")]
pub mod google;
#[cfg(feature = "provider-password")]
pub mod password;
#[cfg(feature = "provider-telegram")]
pub mod telegram;
#[cfg(feature = "provider-webauthn")]
pub mod webauthn;

pub use dev::{
    DEV_MOCK_ADMIN_EMAIL, DEV_MOCK_ADMIN_SUBJECT, DEV_MOCK_PROVIDER_ID, DevMockProvider,
};
#[cfg(feature = "provider-google")]
pub use google::{GOOGLE_DEFAULT_DISCOVERY_URL, GoogleOidcConfig, GoogleOidcProvider};
pub use registry::ProviderRegistry;
#[cfg(feature = "provider-telegram")]
pub use telegram::{
    DEFAULT_TELEGRAM_AUTH_DATE_MAX_AGE_SECS, TELEGRAM_DEFAULT_API_BASE_URL,
    TELEGRAM_DEFAULT_DISCOVERY_URL, TelegramBotApiClient, TelegramLoginWidgetPayload,
    TelegramOidcConfig, TelegramOidcProvider, validate_telegram_endpoint_url, verify_login_widget,
    verify_mini_app_init_data,
};
