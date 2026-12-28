use serde::{Deserialize, Serialize};

/// Maximum character length preserved for raw `User-Agent` strings.
pub const MAX_USER_AGENT_LEN: usize = 512;

/// Coarse device category derived locally from a `User-Agent` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceType {
    Desktop,
    Mobile,
    Tablet,
    Bot,
    #[default]
    Unknown,
}

impl DeviceType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Desktop => "desktop",
            Self::Mobile => "mobile",
            Self::Tablet => "tablet",
            Self::Bot => "bot",
            Self::Unknown => "unknown",
        }
    }
}

/// Structured, locally parsed summary of a `User-Agent` header.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ParsedUserAgent {
    pub device_type: DeviceType,
    pub browser: Option<String>,
    pub os: Option<String>,
}

impl ParsedUserAgent {
    /// Returns the stable browser family name without version numbers (e.g., `"Chrome 132"` -> `"Chrome"`),
    /// or `"unknown"` when no browser was detected.
    #[must_use]
    pub fn browser_family(&self) -> &str {
        let Some(raw) = self.browser.as_deref() else {
            return "unknown";
        };
        if let Some((prefix, suffix)) = raw.rsplit_once(' ')
            && !suffix.is_empty()
            && suffix.bytes().all(|b| b.is_ascii_digit())
        {
            return prefix;
        }
        raw
    }

    /// Returns the stable OS family name (e.g., `"macOS"`, `"Linux"`, `"iOS"`),
    /// or `"unknown"` when no OS was detected.
    #[must_use]
    pub fn os_family(&self) -> &str {
        self.os.as_deref().unwrap_or("unknown")
    }

    /// Returns a bounded human-readable summary such as `"Chrome 132 on macOS"` or `"Unknown device"`.
    #[must_use]
    pub fn device_summary(&self) -> String {
        let raw = match (self.browser.as_deref(), self.os.as_deref()) {
            (Some(browser), Some(os)) => format!("{browser} on {os}"),
            (Some(browser), None) => browser.to_owned(),
            (None, Some(os)) => os.to_owned(),
            (None, None) => "Unknown device".to_owned(),
        };
        raw.chars().take(160).collect()
    }
}

/// Sanitizes and bounds a raw `User-Agent` header for safe storage and display.
///
/// Strips control characters, trims surrounding whitespace, and truncates to
/// [`MAX_USER_AGENT_LEN`] Unicode scalar values.
#[must_use]
pub fn sanitize_user_agent(raw: Option<&str>) -> Option<String> {
    let raw = raw?;
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_USER_AGENT_LEN)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Deterministically parses a `User-Agent` header into device type, browser, and OS
/// using linear-time substring scanning (no regular expressions, ReDoS-safe, bounded input).
#[must_use]
pub fn parse_user_agent(raw: Option<&str>) -> ParsedUserAgent {
    let Some(sanitized) = sanitize_user_agent(raw) else {
        return ParsedUserAgent::default();
    };
    let lower = sanitized.to_ascii_lowercase();

    let device_type = detect_device_type(&lower);
    let browser = detect_browser(&sanitized, &lower);
    let os = detect_os(&lower);

    ParsedUserAgent {
        device_type,
        browser,
        os,
    }
}

fn detect_device_type(lower: &str) -> DeviceType {
    const BOT_MARKERS: &[&str] = &[
        "bot",
        "crawler",
        "spider",
        "slurp",
        "curl/",
        "wget/",
        "python-requests",
        "python-httpx",
        "go-http-client",
        "axios/",
        "postmanruntime",
        "insomnia/",
        "headlesschrome",
        "playwright",
        "puppeteer",
        "lighthouse",
        "uptimerobot",
        "pingdom",
    ];
    if BOT_MARKERS.iter().any(|m| lower.contains(m)) {
        return DeviceType::Bot;
    }

    if lower.contains("ipad")
        || lower.contains("tablet")
        || lower.contains("kindle")
        || lower.contains("silk/")
        || lower.contains("playbook")
        || (lower.contains("android") && !lower.contains("mobile"))
    {
        return DeviceType::Tablet;
    }

    if lower.contains("iphone")
        || lower.contains("ipod")
        || lower.contains("mobile")
        || lower.contains("android")
        || lower.contains("windows phone")
        || lower.contains("blackberry")
        || lower.contains("opera mini")
        || lower.contains("iemobile")
    {
        return DeviceType::Mobile;
    }

    if lower.contains("windows")
        || lower.contains("macintosh")
        || lower.contains("mac os x")
        || lower.contains("linux")
        || lower.contains("x11")
        || lower.contains("cros")
        || lower.contains("freebsd")
        || lower.contains("openbsd")
        || lower.contains("netbsd")
    {
        return DeviceType::Desktop;
    }

    DeviceType::Unknown
}

fn extract_major_version(original: &str, lower: &str, token: &str) -> Option<String> {
    let idx = lower.find(token)?;
    let rest = &original[idx + token.len()..];
    let digits: String = rest
        .chars()
        .take(6)
        .take_while(char::is_ascii_digit)
        .collect();
    if digits.is_empty() {
        None
    } else {
        Some(digits)
    }
}

fn format_browser(name: &str, major: Option<String>) -> String {
    match major {
        Some(ver) => format!("{name} {ver}"),
        None => name.to_owned(),
    }
}

fn detect_browser(original: &str, lower: &str) -> Option<String> {
    // Priority order matters because Chromium-based browsers include "Chrome" and "Safari".
    const ORDERED_TOKENS: &[(&str, &str)] = &[
        ("edg/", "Edge"),
        ("edga/", "Edge"),
        ("edgios/", "Edge"),
        ("edge/", "Edge"),
        ("opr/", "Opera"),
        ("opera/", "Opera"),
        ("samsungbrowser/", "Samsung Internet"),
        ("yabrowser/", "Yandex Browser"),
        ("vivaldi/", "Vivaldi"),
        ("brave/", "Brave"),
        ("crios/", "Chrome"),
        ("fxios/", "Firefox"),
        ("firefox/", "Firefox"),
        ("headlesschrome/", "Headless Chrome"),
        ("chrome/", "Chrome"),
        ("chromium/", "Chromium"),
        ("curl/", "curl"),
        ("wget/", "wget"),
        ("python-httpx/", "httpx"),
        ("python-requests/", "requests"),
        ("go-http-client/", "Go HTTP"),
    ];

    for (token, name) in ORDERED_TOKENS {
        if lower.contains(token) {
            let major = extract_major_version(original, lower, token);
            return Some(format_browser(name, major));
        }
    }

    if lower.contains("safari/") {
        let major = extract_major_version(original, lower, "version/");
        return Some(format_browser("Safari", major));
    }

    None
}

fn detect_os(lower: &str) -> Option<String> {
    if lower.contains("ipad") {
        return Some("iPadOS".to_owned());
    }
    if lower.contains("iphone") || lower.contains("ipod") {
        return Some("iOS".to_owned());
    }
    if lower.contains("android") {
        return Some("Android".to_owned());
    }
    if lower.contains("windows phone") {
        return Some("Windows Phone".to_owned());
    }
    if lower.contains("windows") {
        return Some("Windows".to_owned());
    }
    if lower.contains("cros") {
        return Some("ChromeOS".to_owned());
    }
    if lower.contains("mac os x") || lower.contains("macintosh") {
        return Some("macOS".to_owned());
    }
    if lower.contains("freebsd") {
        return Some("FreeBSD".to_owned());
    }
    if lower.contains("linux") || lower.contains("x11") {
        return Some("Linux".to_owned());
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_desktop_chrome_on_macos() {
        let ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.36";
        let parsed = parse_user_agent(Some(ua));
        assert_eq!(parsed.device_type, DeviceType::Desktop);
        assert_eq!(parsed.browser.as_deref(), Some("Chrome 132"));
        assert_eq!(parsed.os.as_deref(), Some("macOS"));
        assert_eq!(parsed.browser_family(), "Chrome");
        assert_eq!(parsed.os_family(), "macOS");
        assert_eq!(parsed.device_summary(), "Chrome 132 on macOS");

        let ua_next = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.1.0 Safari/537.36";
        let parsed_next = parse_user_agent(Some(ua_next));
        assert_eq!(parsed_next.browser_family(), "Chrome");
        assert_eq!(parsed_next.os_family(), "macOS");
    }

    #[test]
    fn parses_mobile_safari_on_ios() {
        let ua = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1";
        let parsed = parse_user_agent(Some(ua));
        assert_eq!(parsed.device_type, DeviceType::Mobile);
        assert_eq!(parsed.browser.as_deref(), Some("Safari 18"));
        assert_eq!(parsed.os.as_deref(), Some("iOS"));
    }

    #[test]
    fn parses_mobile_chrome_on_android() {
        let ua = "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.6834.83 Mobile Safari/537.36";
        let parsed = parse_user_agent(Some(ua));
        assert_eq!(parsed.device_type, DeviceType::Mobile);
        assert_eq!(parsed.browser.as_deref(), Some("Chrome 132"));
        assert_eq!(parsed.os.as_deref(), Some("Android"));
    }

    #[test]
    fn parses_tablet_ipad_and_android_tablet() {
        let ipad = "Mozilla/5.0 (iPad; CPU OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1";
        let parsed_ipad = parse_user_agent(Some(ipad));
        assert_eq!(parsed_ipad.device_type, DeviceType::Tablet);
        assert_eq!(parsed_ipad.os.as_deref(), Some("iPadOS"));

        let android_tab = "Mozilla/5.0 (Linux; Android 14; SM-X910) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36";
        let parsed_tab = parse_user_agent(Some(android_tab));
        assert_eq!(parsed_tab.device_type, DeviceType::Tablet);
        assert_eq!(parsed_tab.os.as_deref(), Some("Android"));
    }

    #[test]
    fn parses_edge_and_firefox_on_windows_linux() {
        let edge = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.2903.70";
        let parsed_edge = parse_user_agent(Some(edge));
        assert_eq!(parsed_edge.device_type, DeviceType::Desktop);
        assert_eq!(parsed_edge.browser.as_deref(), Some("Edge 131"));
        assert_eq!(parsed_edge.os.as_deref(), Some("Windows"));

        let ff = "Mozilla/5.0 (X11; Linux x86_64; rv:134.0) Gecko/20100101 Firefox/134.0";
        let parsed_ff = parse_user_agent(Some(ff));
        assert_eq!(parsed_ff.device_type, DeviceType::Desktop);
        assert_eq!(parsed_ff.browser.as_deref(), Some("Firefox 134"));
        assert_eq!(parsed_ff.os.as_deref(), Some("Linux"));
    }

    #[test]
    fn parses_bots_and_sanitizes_malformed_input() {
        let bot = parse_user_agent(Some("curl/8.10.1"));
        assert_eq!(bot.device_type, DeviceType::Bot);
        assert_eq!(bot.browser.as_deref(), Some("curl 8"));

        let huge = format!("Mozilla/5.0 {}\r\n\x00Chrome/132.0", "a".repeat(2000));
        let sanitized = sanitize_user_agent(Some(&huge)).expect("non-empty");
        assert_eq!(sanitized.chars().count(), MAX_USER_AGENT_LEN);
        assert!(!sanitized.chars().any(char::is_control));

        assert_eq!(parse_user_agent(None), ParsedUserAgent::default());
        assert_eq!(
            parse_user_agent(Some("   \r\n  ")),
            ParsedUserAgent::default()
        );
    }
}
