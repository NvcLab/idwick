mod alerts;
mod credentials;
mod dcr;
mod governance;
mod mcp_gateway;
mod oidc;
mod ops;
mod outbox;
mod pat;
mod sessions;
mod users;

pub(crate) use oidc::UPSERT_OAUTH_CLIENT_SQL;
pub(crate) use ops::UPSERT_TELEGRAM_BOT_SQL;
