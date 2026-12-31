use idwick_core::domain::McpUpstreamCredentials;
use idwick_core::ports::KeyCipher;
use idwick_core::secrets::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::McpGatewayError;

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum WireCredentials {
    BearerStatic {
        token: String,
    },
    HeaderStatic {
        header_name: String,
        header_value: String,
    },
}

/// Encrypts upstream MCP credentials using `idwick`'s AES-256-GCM versioned KEK cipher.
pub fn encrypt_credentials(
    cipher: &dyn KeyCipher,
    credentials: &McpUpstreamCredentials,
) -> Result<(i16, Vec<u8>), McpGatewayError> {
    let wire = match credentials {
        McpUpstreamCredentials::BearerStatic { token } => WireCredentials::BearerStatic {
            token: token.expose_secret().to_owned(),
        },
        McpUpstreamCredentials::HeaderStatic {
            header_name,
            header_value,
        } => WireCredentials::HeaderStatic {
            header_name: header_name.clone(),
            header_value: header_value.expose_secret().to_owned(),
        },
    };

    let json_bytes = Zeroizing::new(
        serde_json::to_vec(&wire)
            .map_err(|_| McpGatewayError::Credentials("failed to encode credentials".into()))?,
    );

    cipher
        .encrypt(&json_bytes)
        .map_err(|err| McpGatewayError::Credentials(format!("encryption failed: {err}")))
}

/// Decrypts upstream MCP credentials from `kek_version` + AES-256-GCM `ciphertext`.
pub fn decrypt_credentials(
    cipher: &dyn KeyCipher,
    kek_version: i16,
    ciphertext: &[u8],
) -> Result<McpUpstreamCredentials, McpGatewayError> {
    let plaintext = cipher
        .decrypt(kek_version, ciphertext)
        .map_err(|err| McpGatewayError::Credentials(format!("decryption failed: {err}")))?;

    let wire: WireCredentials = serde_json::from_slice(plaintext.expose_secret())
        .map_err(|_| McpGatewayError::Credentials("corrupted credential payload".into()))?;

    match wire {
        WireCredentials::BearerStatic { token } => Ok(McpUpstreamCredentials::BearerStatic {
            token: SecretString::from(token),
        }),
        WireCredentials::HeaderStatic {
            header_name,
            header_value,
        } => Ok(McpUpstreamCredentials::HeaderStatic {
            header_name,
            header_value: SecretString::from(header_value),
        }),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use idwick_crypto::AesGcmCipher;

    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip_bearer_and_header() {
        let key = SecretString::from(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
        );
        let cipher = AesGcmCipher::from_single_key(1, &key).expect("valid test key");

        let bearer = McpUpstreamCredentials::BearerStatic {
            token: SecretString::from("ghp_super_secret_token".to_owned()),
        };
        let (kv, ct) = encrypt_credentials(&cipher, &bearer).expect("encrypt bearer");
        assert_eq!(kv, 1);
        assert!(!ct.windows(16).any(|w| w == b"ghp_super_secret"));

        match decrypt_credentials(&cipher, kv, &ct).expect("decrypt bearer") {
            McpUpstreamCredentials::BearerStatic { token } => {
                assert_eq!(token.expose_secret(), "ghp_super_secret_token");
            }
            McpUpstreamCredentials::HeaderStatic { .. } => unreachable!("expected bearer"),
        }

        let header = McpUpstreamCredentials::HeaderStatic {
            header_name: "X-Api-Key".to_owned(),
            header_value: SecretString::from("sk-live-secret-123".to_owned()),
        };
        let (kv2, ct2) = encrypt_credentials(&cipher, &header).expect("encrypt header");
        match decrypt_credentials(&cipher, kv2, &ct2).expect("decrypt header") {
            McpUpstreamCredentials::HeaderStatic {
                header_name,
                header_value,
            } => {
                assert_eq!(header_name, "X-Api-Key");
                assert_eq!(header_value.expose_secret(), "sk-live-secret-123");
            }
            McpUpstreamCredentials::BearerStatic { .. } => unreachable!("expected header"),
        }
    }
}
