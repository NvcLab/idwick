use async_trait::async_trait;
use idwick_core::ports::IdentityProvider;

/// Google OAuth2/OIDC provider scaffold (full implementation in v0.2).
#[derive(Debug, Default, Clone, Copy)]
pub struct GoogleProvider;

#[async_trait]
impl IdentityProvider for GoogleProvider {
    fn id(&self) -> &str {
        "google"
    }

    fn display_name(&self) -> &str {
        "Google"
    }
}
