use async_trait::async_trait;
use idwick_core::ports::IdentityProvider;

/// Multi-bot Telegram Mini App + Login Widget provider scaffold (full implementation in v0.3).
#[derive(Debug, Default, Clone, Copy)]
pub struct TelegramProvider;

#[async_trait]
impl IdentityProvider for TelegramProvider {
    fn id(&self) -> &str {
        "telegram"
    }

    fn display_name(&self) -> &str {
        "Telegram"
    }
}
