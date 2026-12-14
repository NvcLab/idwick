//! Secret wrapper re-exports ensuring secrets are always redacted in Debug output
//! and zeroized on drop.

pub use secrecy::{ExposeSecret, SecretBox, SecretString};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_string_debug_is_redacted() {
        let secret = SecretString::from("super-secret-token");
        let debug_output = format!("{secret:?}");
        assert!(!debug_output.contains("super-secret-token"));
        assert!(debug_output.contains("Secret"));
        assert_eq!(secret.expose_secret(), "super-secret-token");
    }
}
