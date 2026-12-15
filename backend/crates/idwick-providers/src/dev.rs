use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::ports::{
    ExternalIdentity, IdentityProvider, ProviderAuthCompleteRequest, ProviderAuthStart,
    ProviderAuthStartRequest, ProviderKind,
};
use idwick_core::secrets::ExposeSecret;
use serde_json::json;
use url::Url;

/// Canonical provider ID for the local-only `--dev` sandbox mock provider.
pub const DEV_MOCK_PROVIDER_ID: &str = "dev";
/// Canonical external subject ID for the pre-seeded dev admin identity.
pub const DEV_MOCK_ADMIN_SUBJECT: &str = "dev-admin";
/// Canonical email for the pre-seeded dev admin user.
pub const DEV_MOCK_ADMIN_EMAIL: &str = "dev-admin@localhost";

/// Local-only mock identity provider enabled exclusively by `idwick serve --dev`.
///
/// Immediately redirects back to idwick's callback URL with a synthetic authorization code,
/// enabling zero-dependency local OIDC and Admin API testing without external OAuth credentials.
#[derive(Debug, Default, Clone, Copy)]
pub struct DevMockProvider;

impl DevMockProvider {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

#[async_trait]
impl IdentityProvider for DevMockProvider {
    fn id(&self) -> &str {
        DEV_MOCK_PROVIDER_ID
    }

    fn display_name(&self) -> &str {
        "Dev Sandbox"
    }

    fn kind(&self) -> ProviderKind {
        ProviderKind::Dev
    }

    async fn start_auth(
        &self,
        req: &ProviderAuthStartRequest,
    ) -> Result<ProviderAuthStart, CoreError> {
        let mut callback = Url::parse(&req.redirect_uri)
            .map_err(|_| CoreError::InvalidInput("invalid dev provider redirect_uri".into()))?;
        callback
            .query_pairs_mut()
            .append_pair("code", DEV_MOCK_ADMIN_SUBJECT)
            .append_pair("state", &req.state);
        Ok(ProviderAuthStart {
            authorization_url: callback.into(),
        })
    }

    async fn complete_auth(
        &self,
        req: &ProviderAuthCompleteRequest,
    ) -> Result<ExternalIdentity, CoreError> {
        let code = req.code.expose_secret().trim();
        if code.is_empty() {
            return Err(CoreError::Unauthorized("missing dev sandbox code".into()));
        }
        Ok(ExternalIdentity {
            provider: DEV_MOCK_PROVIDER_ID.to_owned(),
            provider_user_id: DEV_MOCK_ADMIN_SUBJECT.to_owned(),
            email: Some(DEV_MOCK_ADMIN_EMAIL.to_owned()),
            email_verified: true,
            display_name: Some("Dev Admin".to_owned()),
            avatar_url: None,
            locale: Some("en".to_owned()),
            metadata: json!({
                "sandbox": true,
            }),
        })
    }
}
