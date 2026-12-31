#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
mod common;

mod account_governance_security;
mod admin_api;
mod admin_presets_security;
#[cfg(feature = "provider-google")]
mod auth_profile_sessions;
mod capabilities_and_error_hints;
mod cli_commands;
mod device_flow_security;
mod email_security;
mod forward_auth_and_internal;
#[cfg(all(feature = "geoip", feature = "provider-telegram", feature = "sqlite"))]
mod geoip_security;
mod health_endpoints;
mod jwks_endpoint;
mod mcp_dcr_security;
mod mcp_gateway_security;
#[cfg(all(feature = "provider-password", feature = "provider-webauthn"))]
mod mfa_security;
mod observability;
mod oidc_security;
mod ops_cli_security;
mod outbox_webhooks_security;
mod par_security;
#[cfg(feature = "provider-password")]
mod password_security;
mod pat_security;
#[cfg(feature = "provider-password")]
mod privacy_gdpr_security;
mod providers_and_linking;
mod rbac_impersonation_security;
mod registration_governance_security;
#[cfg(all(feature = "provider-password", feature = "provider-telegram"))]
mod security_alerts_activity;
mod session_kickout_security;
#[cfg(all(feature = "sqlite", feature = "provider-password"))]
mod sqlite_e2e;
#[cfg(feature = "provider-password")]
mod step_up_security;
#[cfg(feature = "provider-telegram")]
mod telegram_security;
mod ui_and_consent;
#[cfg(feature = "provider-webauthn")]
mod webauthn_security;
