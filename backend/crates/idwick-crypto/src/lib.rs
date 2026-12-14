//! Cryptographic adapters for idwick.
//!
//! Concrete implementations (EdDSA/RS256 JWT & JWKS, AES-256-GCM KEK envelope encryption,
//! PKCE S256, and constant-time HMAC) are introduced in dedicated v0.1+ issues.

pub use idwick_core::ports::KeyCipher;
