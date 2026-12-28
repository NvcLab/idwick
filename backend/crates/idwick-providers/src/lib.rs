//! Pluggable identity providers and runtime `ProviderRegistry` for idwick.

pub mod dev;
pub mod email;
pub mod registry;

#[cfg(feature = "provider-http")]
pub mod common;

#[cfg(feature = "provider-apple")]
pub mod apple;
#[cfg(feature = "provider-discord")]
pub mod discord;
#[cfg(feature = "provider-github")]
pub mod github;
#[cfg(feature = "provider-google")]
pub mod google;
#[cfg(feature = "provider-oidc")]
pub mod oidc;
#[cfg(feature = "provider-password")]
pub mod password;
#[cfg(feature = "provider-telegram")]
pub mod telegram;
#[cfg(feature = "provider-webauthn")]
pub mod webauthn;

#[cfg(feature = "provider-apple")]
pub use apple::{
    APPLE_DEFAULT_CLIENT_SECRET_TTL_SECS, APPLE_DEFAULT_DISCOVERY_URL,
    APPLE_DEFAULT_TOKEN_AUDIENCE, AppleOidcConfig, AppleOidcProvider,
};
pub use dev::{
    DEV_MOCK_ADMIN_EMAIL, DEV_MOCK_ADMIN_SUBJECT, DEV_MOCK_PROVIDER_ID, DevMockProvider,
};
#[cfg(feature = "provider-discord")]
pub use discord::{
    DISCORD_DEFAULT_API_BASE_URL, DISCORD_DEFAULT_AUTHORIZE_URL, DISCORD_DEFAULT_CDN_BASE_URL,
    DISCORD_DEFAULT_TOKEN_URL, DiscordOAuthConfig, DiscordOAuthProvider,
};
pub use email::{
    DevLogEmailSender, EmailLocale, MemoryEmailSender, NoopEmailSender, RenderedEmail,
    render_account_deletion_scheduled, render_email_otp, render_email_verification,
    render_magic_link, render_mfa_email_otp, render_new_login_alert, render_password_recovery,
    render_password_reset, render_registration_invite, render_smtp_test,
};
#[cfg(feature = "email-smtp")]
pub use email::{SmtpEmailConfig, SmtpEmailSender};
#[cfg(feature = "provider-github")]
pub use github::{
    GITHUB_DEFAULT_API_BASE_URL, GITHUB_DEFAULT_AUTHORIZE_URL, GITHUB_DEFAULT_TOKEN_URL,
    GitHubOAuthConfig, GitHubOAuthProvider,
};
#[cfg(feature = "provider-google")]
pub use google::{GOOGLE_DEFAULT_DISCOVERY_URL, GoogleOidcConfig, GoogleOidcProvider};
#[cfg(feature = "provider-oidc")]
pub use oidc::{
    CustomOidcConfig, CustomOidcProvider, RESERVED_PROVIDER_IDS, validate_custom_oidc_provider_id,
};
#[cfg(feature = "provider-password")]
pub use password::{
    HIBP_DEFAULT_API_BASE_URL, HIBP_DEFAULT_TIMEOUT_SECS, HibpCheckOutcome, HibpClient, HibpConfig,
    PasswordProvider, find_hibp_suffix_count,
};
pub use registry::ProviderRegistry;
#[cfg(feature = "provider-telegram")]
pub use telegram::{
    DEFAULT_TELEGRAM_AUTH_DATE_MAX_AGE_SECS, TELEGRAM_DEFAULT_API_BASE_URL,
    TELEGRAM_DEFAULT_DISCOVERY_URL, TelegramBotApiClient, TelegramLoginWidgetPayload,
    TelegramOidcConfig, TelegramOidcProvider, validate_telegram_endpoint_url, verify_login_widget,
    verify_mini_app_init_data,
};
#[cfg(feature = "provider-webauthn")]
pub use webauthn::{
    PasskeyMetadata, WebAuthnAuthenticationResult, WebAuthnConfig,
    WebAuthnCreationChallengeResponse, WebAuthnCredentialId, WebAuthnDiscoverableAuthentication,
    WebAuthnPasskey, WebAuthnPasskeyAuthentication, WebAuthnPasskeyRegistration, WebAuthnProvider,
    WebAuthnPublicKeyCredential, WebAuthnRegisterPublicKeyCredential,
    WebAuthnRequestChallengeResponse, decode_credential_id, deserialize_passkey,
    encode_credential_id, extract_passkey_metadata, serialize_passkey,
};
