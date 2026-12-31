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
        require_pushed_authorization_requests: false,
        allow_pat_introspection: false,
        allowed_resources: Vec::new(),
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
        require_pushed_authorization_requests: false,
        allow_pat_introspection: false,
        allowed_resources: Vec::new(),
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

#[test]
fn database_backend_detection_and_cache_resolution_rules() {
    use figment::Figment;
    use figment::providers::Serialized;

    let make_cfg = |db_url: &str, valkey_url: &str, cache_backend: &str, dev_mode: bool| {
        let dummy_kek = "a".repeat(64);
        let yaml = format!(
            r#"
server:
  host: "127.0.0.1"
  port: 8080
  serve_ui: false
  enable_docs: true
database:
  url: "{db_url}"
  max_connections: 10
  connect_timeout_secs: 5
  run_migrations: true
valkey:
  url: "{valkey_url}"
  command_timeout_secs: 3
cache:
  backend: "{cache_backend}"
crypto:
  master_encryption_key: "{dummy_kek}"
  kek_version: 1
  max_token_ttl_secs: 3600
  key_rotation_buffer_secs: 3600
  jwks_cache_ttl_secs: 60
oidc:
  issuer: "https://auth.example.com"
  access_token_ttl_secs: 900
  id_token_ttl_secs: 900
  refresh_token_ttl_secs: 2592000
  auth_code_ttl_secs: 60
  session_ttl_secs: 604800
  session_cookie_name: "idwick_session"
  csrf_cookie_name: "idwick_csrf"
proxy:
  trusted_proxies: []
  client_ip_header: "X-Forwarded-For"
  forward_auth_allowed_origins: []
rate_limit:
  token_max_requests: 30
  token_window_secs: 60
  auth_max_requests: 60
  auth_window_secs: 60
retention:
  audit_retention_days: 90
  cleanup_interval_secs: 3600
observability:
  log_level: "info"
  log_format: "json"
  metrics:
    enabled: false
    host: "127.0.0.1"
    port: 9090
  sentry_traces_sample_rate: 0.0
"#
        );
        let value: serde_json::Value = serde_saphyr::from_str(&yaml).unwrap();
        let mut cfg: AppConfig = Figment::from(Serialized::defaults(value))
            .extract()
            .unwrap();
        cfg.dev_mode = dev_mode;
        cfg
    };

    // SQLite + empty VALKEY_URL + auto => MemoryCache (boots cleanly out of the box when sqlite feature enabled)
    let sqlite_auto = make_cfg("sqlite:///data/idwick.db", "", "auto", false);
    assert_eq!(
        sqlite_auto.database_backend().unwrap(),
        Some(DatabaseBackend::Sqlite)
    );
    assert_eq!(
        sqlite_auto.resolved_cache_backend().unwrap(),
        ResolvedCacheBackend::Memory
    );
    #[cfg(feature = "sqlite")]
    assert!(sqlite_auto.validate().is_ok());
    #[cfg(not(feature = "sqlite"))]
    assert!(sqlite_auto.validate().is_err());

    // SQLite + VALKEY_URL + auto => Valkey (valid hybrid)
    let sqlite_hybrid = make_cfg(
        "sqlite:///data/idwick.db",
        "redis://127.0.0.1:6379",
        "auto",
        false,
    );
    assert_eq!(
        sqlite_hybrid.resolved_cache_backend().unwrap(),
        ResolvedCacheBackend::Valkey
    );

    // SQLite + VALKEY_URL + explicit memory => Memory
    let sqlite_mem = make_cfg(
        "sqlite:///data/idwick.db",
        "redis://127.0.0.1:6379",
        "memory",
        false,
    );
    assert_eq!(
        sqlite_mem.resolved_cache_backend().unwrap(),
        ResolvedCacheBackend::Memory
    );

    // PostgreSQL + empty VALKEY_URL + auto => FAIL FAST
    let pg_no_valkey = make_cfg(
        "postgres://user:pass@localhost:5432/idwick",
        "",
        "auto",
        false,
    );
    assert_eq!(
        pg_no_valkey.database_backend().unwrap(),
        Some(DatabaseBackend::Postgres)
    );
    let err = pg_no_valkey.validate().unwrap_err().to_string();
    assert!(
        err.contains("VALKEY_URL is required with PostgreSQL"),
        "unexpected error: {err}"
    );

    // PostgreSQL + empty VALKEY_URL + explicit CACHE_BACKEND=memory => allowed
    let pg_explicit_mem = make_cfg(
        "postgresql://user:pass@localhost:5432/idwick",
        "",
        "memory",
        false,
    );
    assert_eq!(
        pg_explicit_mem.resolved_cache_backend().unwrap(),
        ResolvedCacheBackend::Memory
    );
    assert!(pg_explicit_mem.validate().is_ok());

    // PostgreSQL + VALKEY_URL + auto => Valkey
    let pg_valkey = make_cfg(
        "postgres://user:pass@localhost:5432/idwick",
        "redis://127.0.0.1:6379",
        "auto",
        false,
    );
    assert_eq!(
        pg_valkey.resolved_cache_backend().unwrap(),
        ResolvedCacheBackend::Valkey
    );
    assert!(pg_valkey.validate().is_ok());

    // Explicit valkey backend with empty URL => FAIL FAST even with SQLite
    let sqlite_forced_valkey = make_cfg("sqlite:///data/idwick.db", "", "valkey", false);
    assert!(sqlite_forced_valkey.resolved_cache_backend().is_err());

    // Unsupported DB scheme => FAIL FAST
    let bad_scheme = make_cfg(
        "mysql://user:pass@localhost:3306/idwick",
        "redis://127.0.0.1:6379",
        "auto",
        false,
    );
    assert!(bad_scheme.validate().is_err());
}
