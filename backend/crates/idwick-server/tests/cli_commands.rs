#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::Command;

use idwick_core::secrets::SecretString;
use idwick_crypto::{KekFormat, generate_master_key, parse_master_key};

#[test]
fn generate_master_key_outputs_valid_unique_hex_and_base64_keys() {
    let hex1 = generate_master_key(KekFormat::Hex).unwrap();
    let hex2 = generate_master_key(KekFormat::Hex).unwrap();
    let b64 = generate_master_key(KekFormat::Base64).unwrap();

    let parsed1 = parse_master_key(&hex1).unwrap();
    let parsed2 = parse_master_key(&hex2).unwrap();
    let _parsed_b64 = parse_master_key(&b64).unwrap();

    assert_ne!(
        idwick_core::ExposeSecret::expose_secret(&parsed1),
        idwick_core::ExposeSecret::expose_secret(&parsed2),
        "generated KEKs must be cryptographically random and unique"
    );
}

#[test]
fn cli_keys_generate_kek_produces_parseable_hex_and_base64() {
    let bin = env!("CARGO_BIN_EXE_idwick");

    let hex_out = Command::new(bin)
        .args(["keys", "generate-kek"])
        .output()
        .unwrap();
    assert!(
        hex_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&hex_out.stderr)
    );
    let hex_key = String::from_utf8(hex_out.stdout).unwrap();
    let hex_trimmed = hex_key.trim();
    assert_eq!(hex_trimmed.len(), 64);
    assert!(parse_master_key(&SecretString::from(hex_trimmed.to_owned())).is_ok());

    let b64_out = Command::new(bin)
        .args(["keys", "generate-kek", "--format", "base64"])
        .output()
        .unwrap();
    assert!(
        b64_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&b64_out.stderr)
    );
    let b64_key = String::from_utf8(b64_out.stdout).unwrap();
    let b64_trimmed = b64_key.trim();
    assert_eq!(b64_trimmed.len(), 44);
    assert!(parse_master_key(&SecretString::from(b64_trimmed.to_owned())).is_ok());
}

#[test]
fn cli_doctor_fails_fast_without_leaking_secret_values() {
    let bin = env!("CARGO_BIN_EXE_idwick");
    let sentinel_secret = "super-secret-invalid-kek-value-never-log";

    let out = Command::new(bin)
        .arg("doctor")
        .env_clear()
        .env(
            "DATABASE_URL",
            "postgres://idwick:db-secret-pass@127.0.0.1:1/idwick",
        )
        .env("VALKEY_URL", "redis://:cache-secret-pass@127.0.0.1:1")
        .env("MASTER_ENCRYPTION_KEY", sentinel_secret)
        .output()
        .unwrap();

    assert!(
        !out.status.success(),
        "doctor must fail when MASTER_ENCRYPTION_KEY is invalid"
    );

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!combined.contains(sentinel_secret));
    assert!(!combined.contains("db-secret-pass"));
    assert!(!combined.contains("cache-secret-pass"));
}
