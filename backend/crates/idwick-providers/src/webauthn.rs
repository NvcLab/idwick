use async_trait::async_trait;
use idwick_core::ports::{IdentityProvider, ProviderKind};

/// WebAuthn / Passkeys provider scaffold (full implementation in v0.4).
#[derive(Debug, Default, Clone, Copy)]
pub struct WebAuthnProvider;

#[async_trait]
impl IdentityProvider for WebAuthnProvider {
    fn id(&self) -> &str {
        "webauthn"
    }

    fn display_name(&self) -> &str {
        "Passkey"
    }

    fn kind(&self) -> ProviderKind {
        ProviderKind::WebAuthn
    }
}
