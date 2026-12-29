#![no_main]

use idwick_core::domain::user_agent::{MAX_USER_AGENT_LEN, parse_user_agent, sanitize_user_agent};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };

    if let Some(sanitized) = sanitize_user_agent(Some(raw)) {
        assert!(sanitized.chars().count() <= MAX_USER_AGENT_LEN);
        assert!(!sanitized.chars().any(char::is_control));
    }

    let parsed = parse_user_agent(Some(raw));
    assert!(parsed.device_summary().chars().count() <= 160);
    let _ = parsed.browser_family();
    let _ = parsed.os_family();
});
