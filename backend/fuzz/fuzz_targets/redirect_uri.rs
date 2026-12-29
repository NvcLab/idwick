#![no_main]

use idwick_oidc::{validate_oauth_redirect_uri_syntax, validate_redirect_uri_syntax};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };

    if let Ok(url) = validate_redirect_uri_syntax(raw) {
        assert!(matches!(url.scheme(), "http" | "https"));
        assert!(url.host_str().is_some());
        assert!(url.fragment().is_none());
        assert!(url.username().is_empty());
        assert!(url.password().is_none());
    }

    if let Ok(url) = validate_oauth_redirect_uri_syntax(raw) {
        assert!(url.fragment().is_none());
        assert!(url.username().is_empty());
        assert!(url.password().is_none());
        assert!(
            !matches!(
                url.scheme(),
                "javascript" | "data" | "file" | "blob" | "vbscript"
            ),
            "dangerous single-word scheme must never be accepted"
        );
    }
});
