use async_trait::async_trait;
use idwick_core::ports::{IdentityProvider, ProviderKind};

/// Optional Email + Password (Argon2id) + TOTP provider scaffold (full implementation in v0.5).
#[derive(Debug, Default, Clone, Copy)]
pub struct PasswordProvider;

#[async_trait]
impl IdentityProvider for PasswordProvider {
    fn id(&self) -> &str {
        "password"
    }

    fn display_name(&self) -> &str {
        "Email & Password"
    }

    fn kind(&self) -> ProviderKind {
        ProviderKind::Password
    }
}
