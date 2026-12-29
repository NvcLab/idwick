#![no_main]

use idwick_core::secrets::SecretString;
use idwick_crypto::{
    compute_pkce_s256_challenge, hash_client_secret, is_valid_pkce_s256_challenge,
    is_valid_pkce_verifier, verify_client_secret_hash, verify_pkce_s256,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };

    if is_valid_pkce_verifier(raw) {
        let challenge = compute_pkce_s256_challenge(raw);
        assert!(is_valid_pkce_s256_challenge(&challenge));
        assert!(verify_pkce_s256(raw, &challenge));
    }

    if let Some((left, right)) = raw.split_once('\0') {
        let _ = verify_pkce_s256(left, right);
        let secret = SecretString::from(left.to_owned());
        let stored = SecretString::from(right.to_owned());
        let _ = verify_client_secret_hash(&secret, &stored);
    }

    let secret = SecretString::from(raw.to_owned());
    let hashed = hash_client_secret(&secret);
    assert!(verify_client_secret_hash(&secret, &hashed));
});
