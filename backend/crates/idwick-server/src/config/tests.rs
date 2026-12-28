#![allow(clippy::unwrap_used)]

use std::path::Path;

use idwick_core::SecretString;
use time::OffsetDateTime;

use super::env::{load_yaml_value, parse_bool_env};
use super::server::format_host_port;
use super::*;

#[test]
fn parse_bool_env_handles_valid_and_invalid_values() {
    assert!(parse_bool_env("SERVE_UI", "true").unwrap());
    assert!(parse_bool_env("SERVE_UI", "TRUE").unwrap());
    assert!(parse_bool_env("SERVE_UI", "1").unwrap());
    assert!(!parse_bool_env("SERVE_UI", "false").unwrap());
    assert!(!parse_bool_env("SERVE_UI", "0").unwrap());
    assert!(parse_bool_env("SERVE_UI", "maybe").is_err());
}

#[test]
fn missing_config_file_fails_fast() {
    let missing = Path::new("/nonexistent/idwick-missing-config.yml");
    assert!(load_yaml_value(missing).is_err());
}

#[test]
fn yaml_parser_reads_example_config() {
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../config.example.yml");
    let parsed = load_yaml_value(&example).unwrap();
    assert_eq!(parsed["server"]["port"], 8080);
    assert_eq!(parsed["observability"]["log_format"], "json");
    assert_eq!(parsed["retention"]["audit_retention_days"], 90);
}

#[test]
fn declarative_oauth_client_validation_enforces_secret_invariants() {
    let valid_public = DeclarativeOAuthClientConfig {
        client_id: "spa-client".into(),
        name: "SPA".into(),
        client_secret_hash: None,
        redirect_uris: vec!["https://app.example.com/callback".into()],
        post_logout_redirect_uris: vec!["https://app.example.com/logged-out".into()],
        allowed_scopes: vec!["openid".into(), "profile".into()],
        allowed_grants: None,
        signing_algorithm: None,
        is_public: true,
        backchannel_logout_uri: None,
        backchannel_logout_session_required: false,
        custom_claims_config: None,
        default_max_age_secs: None,
        default_acr_values: Vec::new(),
    };
    let domain = valid_public.to_domain(OffsetDateTime::UNIX_EPOCH).unwrap();
    assert_eq!(
        domain.allowed_grants,
        vec!["authorization_code", "refresh_token"]
    );
    assert_eq!(
        domain.signing_algorithm,
        idwick_core::domain::SigningAlgorithm::EdDsa
    );

    let invalid_public_with_secret = DeclarativeOAuthClientConfig {
        client_secret_hash: Some(SecretString::from("argon2id-hash")),
        ..valid_public.clone()
    };
    assert!(
        invalid_public_with_secret
            .to_domain(OffsetDateTime::UNIX_EPOCH)
            .is_err()
    );

    let invalid_confidential_no_secret = DeclarativeOAuthClientConfig {
        is_public: false,
        client_secret_hash: None,
        ..valid_public
    };
    assert!(
        invalid_confidential_no_secret
            .to_domain(OffsetDateTime::UNIX_EPOCH)
            .is_err()
    );
}

#[test]
fn declarative_oauth_client_validates_grants_and_signing_algorithm() {
    let valid_m2m = DeclarativeOAuthClientConfig {
        client_id: "m2m-worker".into(),
        name: "M2M Worker".into(),
        client_secret_hash: Some(SecretString::from(format!("sha256:{}", "a".repeat(64)))),
        redirect_uris: Vec::new(),
        post_logout_redirect_uris: Vec::new(),
        allowed_scopes: vec!["api:read".into()],
        allowed_grants: Some(vec![
            "client_credentials".into(),
            "client_credentials".into(),
        ]),
        signing_algorithm: Some("RS256".into()),
        is_public: false,
        backchannel_logout_uri: None,
        backchannel_logout_session_required: false,
        custom_claims_config: None,
        default_max_age_secs: None,
        default_acr_values: Vec::new(),
    };
    let domain = valid_m2m.to_domain(OffsetDateTime::UNIX_EPOCH).unwrap();
    assert_eq!(domain.allowed_grants, vec!["client_credentials"]);
    assert_eq!(
        domain.signing_algorithm,
        idwick_core::domain::SigningAlgorithm::Rs256
    );
    assert!(domain.redirect_uris.is_empty());

    // Public client cannot enable client_credentials
    let public_m2m = DeclarativeOAuthClientConfig {
        is_public: true,
        client_secret_hash: None,
        ..valid_m2m.clone()
    };
    assert!(public_m2m.to_domain(OffsetDateTime::UNIX_EPOCH).is_err());

    // Unknown grant rejected
    let bad_grant = DeclarativeOAuthClientConfig {
        allowed_grants: Some(vec!["implicit".into()]),
        ..valid_m2m.clone()
    };
    assert!(bad_grant.to_domain(OffsetDateTime::UNIX_EPOCH).is_err());

    // Empty grants rejected
    let empty_grants = DeclarativeOAuthClientConfig {
        allowed_grants: Some(Vec::new()),
        ..valid_m2m.clone()
    };
    assert!(empty_grants.to_domain(OffsetDateTime::UNIX_EPOCH).is_err());

    // Invalid signing algorithm rejected
    let bad_alg = DeclarativeOAuthClientConfig {
        signing_algorithm: Some("HS256".into()),
        ..valid_m2m
    };
    assert!(bad_alg.to_domain(OffsetDateTime::UNIX_EPOCH).is_err());
}

#[test]
fn format_host_port_brackets_ipv6_and_trims_whitespace() {
    assert_eq!(format_host_port(" 127.0.0.1 ", 8080), "127.0.0.1:8080");
    assert_eq!(format_host_port("::1", 8080), "[::1]:8080");
    assert_eq!(format_host_port("[::1]", 9090), "[::1]:9090");
}

#[test]
fn oidc_config_rejects_overflowing_ttls_and_control_char_issuer() {
    assert!(
        OidcConfig::new(
            "https://auth.example.com",
            time::Duration::seconds(i64::MAX / 2),
            time::Duration::seconds(900),
            time::Duration::seconds(3600),
            time::Duration::seconds(60),
        )
        .is_err()
    );
    assert!(OidcConfig::with_defaults("https://auth.example.com\t/path").is_err());
    assert!(idwick_core::ids::ClientId::new(" leading-space").is_err());
    assert!(idwick_core::ids::ClientId::new("bad\nid").is_err());
}
