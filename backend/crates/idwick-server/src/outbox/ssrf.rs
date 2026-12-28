//! SSRF protection for outbound webhook, OIDC Back-Channel Logout, and audit export URLs.
//!
//! Security invariants:
//! - Enforces `https://` by default (allows `http://` only when `allow_private_ips = true`).
//! - Blocks loopback, private (RFC 1918 / ULA), link-local, cloud metadata (`169.254.169.254`),
//!   CGNAT, multicast, broadcast, unspecified, and IPv4-mapped IPv6 addresses unless
//!   `outbound.allow_private_ips` is explicitly enabled.
//! - Resolves DNS once and validates EVERY returned IP address, then pins those `SocketAddr`s
//!   into `reqwest::ClientBuilder::resolve_to_addrs` to prevent DNS rebinding attacks.
//! - Disables HTTP redirects (`reqwest::redirect::Policy::none()`) and enforces strict timeouts.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use idwick_core::CoreError;
use idwick_core::domain::MAX_WEBHOOK_URL_LEN;
use rustls::ClientConfig;
use url::{Host, Url};

static SHARED_OUTBOUND_TLS_CONFIG: LazyLock<Result<Arc<ClientConfig>, String>> =
    LazyLock::new(|| {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let cfg = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|err| format!("failed to initialize outbound TLS config: {err}"))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
        Ok(Arc::new(cfg))
    });

/// Returns the process-wide cached `rustls::ClientConfig` backed by `webpki_roots` and `aws-lc-rs`.
pub(crate) fn shared_outbound_tls_config() -> Result<Arc<ClientConfig>, CoreError> {
    SHARED_OUTBOUND_TLS_CONFIG
        .as_ref()
        .map(Arc::clone)
        .map_err(|err| CoreError::Internal(err.clone()))
}

/// Returns `true` if `ip` belongs to a non-global / private / loopback / link-local / metadata range.
#[must_use]
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

#[must_use]
fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    // 0.0.0.0/8 (this network / unspecified)
    if octets[0] == 0 {
        return true;
    }
    // 10.0.0.0/8 (RFC 1918 private)
    if octets[0] == 10 {
        return true;
    }
    // 100.64.0.0/10 (RFC 6598 CGNAT)
    if octets[0] == 100 && (octets[1] & 0b1100_0000) == 64 {
        return true;
    }
    // 127.0.0.0/8 (loopback)
    if octets[0] == 127 {
        return true;
    }
    // 169.254.0.0/16 (link-local & cloud metadata 169.254.169.254)
    if octets[0] == 169 && octets[1] == 254 {
        return true;
    }
    // 172.16.0.0/12 (RFC 1918 private)
    if octets[0] == 172 && (16..=31).contains(&octets[1]) {
        return true;
    }
    // 192.0.0.0/24 (IETF protocol assignments)
    if octets[0] == 192 && octets[1] == 0 && octets[2] == 0 {
        return true;
    }
    // 192.0.2.0/24 (TEST-NET-1)
    if octets[0] == 192 && octets[1] == 0 && octets[2] == 2 {
        return true;
    }
    // 192.168.0.0/16 (RFC 1918 private)
    if octets[0] == 192 && octets[1] == 168 {
        return true;
    }
    // 198.18.0.0/15 (benchmarking)
    if octets[0] == 198 && (18..=19).contains(&octets[1]) {
        return true;
    }
    // 198.51.100.0/24 (TEST-NET-2)
    if octets[0] == 198 && octets[1] == 51 && octets[2] == 100 {
        return true;
    }
    // 203.0.113.0/24 (TEST-NET-3)
    if octets[0] == 203 && octets[1] == 0 && octets[2] == 113 {
        return true;
    }
    // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved / broadcast)
    if octets[0] >= 224 {
        return true;
    }
    false
}

#[must_use]
fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return true;
    }
    // Unwrap IPv4-mapped (::ffff:0:0/96) addresses and check the embedded IPv4 address.
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_blocked_ipv4(v4);
    }
    let segments = ip.segments();
    // IPv4-compatible deprecated prefix (::/96; :: and ::1 already blocked above).
    if segments[0..6] == [0; 6] {
        return true;
    }
    // NAT64 well-known prefix (64:ff9b::/96, RFC 6052).
    if segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2..6] == [0; 4] {
        return true;
    }
    // NAT64 local-use prefix (64:ff9b:1::/48, RFC 8215).
    if segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001 {
        return true;
    }
    // Discard-only prefix (100::/64, RFC 6666).
    if segments[0] == 0x0100 && segments[1..4] == [0; 3] {
        return true;
    }
    // Teredo tunneling prefix (2001::/32, RFC 4380).
    if segments[0] == 0x2001 && segments[1] == 0x0000 {
        return true;
    }
    // Documentation prefix (2001:db8::/32, RFC 3849).
    if segments[0] == 0x2001 && segments[1] == 0x0db8 {
        return true;
    }
    // 6to4 prefix (2002::/16, RFC 3056).
    if segments[0] == 0x2002 {
        return true;
    }
    // Unique local addresses (fc00::/7)
    if (segments[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // Link-local unicast (fe80::/10)
    if (segments[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // Site-local deprecated (fec0::/10)
    if (segments[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    false
}

fn is_blocked_hostname(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower == "metadata.google.internal"
}

/// Synchronously validates a bare hostname or IP literal (e.g. an SMTP host) against outbound SSRF
/// policy (`outbound.allow_private_ips`).
pub fn validate_outbound_host(raw_host: &str, allow_private_ips: bool) -> Result<(), CoreError> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(CoreError::InvalidInput(
            "outbound host must be a non-empty hostname or IP address without whitespace".into(),
        ));
    }

    if allow_private_ips {
        return Ok(());
    }

    let bare = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);

    if let Ok(ip) = bare.parse::<IpAddr>() {
        if is_blocked_ip(ip) {
            return Err(CoreError::InvalidInput(
                "outbound host targets a blocked private, loopback, or link-local IP address"
                    .into(),
            ));
        }
        return Ok(());
    }

    if is_blocked_hostname(bare) {
        return Err(CoreError::InvalidInput(
            "outbound host targets a blocked local/internal hostname".into(),
        ));
    }

    Ok(())
}

/// Validates a bare hostname/IP literal and resolves its DNS records, rejecting any resolved
/// private/loopback/link-local/metadata IP address when `allow_private_ips` is `false`.
pub async fn resolve_and_validate_outbound_host(
    raw_host: &str,
    port: u16,
    allow_private_ips: bool,
) -> Result<Vec<SocketAddr>, CoreError> {
    validate_outbound_host(raw_host, allow_private_ips)?;
    let trimmed = raw_host.trim();
    let bare = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);

    let addrs: Vec<SocketAddr> = if let Ok(ip) = bare.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        tokio::net::lookup_host((bare, port))
            .await
            .map_err(|err| {
                CoreError::InvalidInput(format!(
                    "failed to resolve outbound host '{trimmed}': {err}"
                ))
            })?
            .collect()
    };

    if addrs.is_empty() {
        return Err(CoreError::InvalidInput(format!(
            "outbound host '{trimmed}' resolved to zero IP addresses"
        )));
    }

    if !allow_private_ips {
        for addr in &addrs {
            if is_blocked_ip(addr.ip()) {
                return Err(CoreError::InvalidInput(
                    "outbound host resolved to a blocked private, loopback, or link-local IP address"
                        .into(),
                ));
            }
        }
    }

    Ok(addrs)
}

/// Synchronously validates outbound URL syntax, scheme, credentials, and literal IP/hostname rules.
pub fn validate_outbound_url(raw_url: &str, allow_private_ips: bool) -> Result<Url, CoreError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_WEBHOOK_URL_LEN {
        return Err(CoreError::InvalidInput(format!(
            "outbound URL must be between 1 and {MAX_WEBHOOK_URL_LEN} characters"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(CoreError::InvalidInput(
            "outbound URL must not contain control characters".into(),
        ));
    }

    let parsed = Url::parse(trimmed)
        .map_err(|_| CoreError::InvalidInput("outbound URL is not a valid URL".into()))?;

    match parsed.scheme() {
        "https" => {}
        "http" if allow_private_ips => {}
        "http" => {
            return Err(CoreError::InvalidInput(
                "outbound URL must use https:// (set outbound.allow_private_ips=true to permit http:// for private targets)".into(),
            ));
        }
        other => {
            return Err(CoreError::InvalidInput(format!(
                "outbound URL scheme '{other}' is not permitted"
            )));
        }
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CoreError::InvalidInput(
            "outbound URL must not contain embedded credentials".into(),
        ));
    }

    let Some(host) = parsed.host() else {
        return Err(CoreError::InvalidInput(
            "outbound URL must include a valid host".into(),
        ));
    };

    if !allow_private_ips {
        match host {
            Host::Ipv4(v4) => {
                if is_blocked_ipv4(v4) {
                    return Err(CoreError::InvalidInput(
                        "outbound URL targets a blocked private, loopback, or link-local IPv4 address".into(),
                    ));
                }
            }
            Host::Ipv6(v6) => {
                if is_blocked_ipv6(v6) {
                    return Err(CoreError::InvalidInput(
                        "outbound URL targets a blocked private, loopback, or link-local IPv6 address".into(),
                    ));
                }
            }
            Host::Domain(domain) => {
                if is_blocked_hostname(domain) {
                    return Err(CoreError::InvalidInput(
                        "outbound URL targets a blocked local/internal hostname".into(),
                    ));
                }
            }
        }
    }

    Ok(parsed)
}

/// Validates an outbound URL and resolves its DNS records, rejecting any resolved private/loopback/
/// link-local/metadata IP address when `allow_private_ips` is `false`.
pub async fn resolve_and_validate_outbound_url(
    raw_url: &str,
    allow_private_ips: bool,
) -> Result<(Url, Vec<SocketAddr>), CoreError> {
    let parsed = validate_outbound_url(raw_url, allow_private_ips)?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| CoreError::InvalidInput("outbound URL has no valid port".into()))?;
    let host_str = parsed
        .host_str()
        .ok_or_else(|| CoreError::InvalidInput("outbound URL has no host".into()))?;

    let addrs: Vec<SocketAddr> = match parsed.host() {
        Some(Host::Ipv4(v4)) => vec![SocketAddr::new(IpAddr::V4(v4), port)],
        Some(Host::Ipv6(v6)) => vec![SocketAddr::new(IpAddr::V6(v6), port)],
        Some(Host::Domain(domain)) => tokio::net::lookup_host((domain, port))
            .await
            .map_err(|err| {
                CoreError::InvalidInput(format!(
                    "failed to resolve outbound host '{host_str}': {err}"
                ))
            })?
            .collect(),
        None => {
            return Err(CoreError::InvalidInput(
                "outbound URL must include a valid host".into(),
            ));
        }
    };

    if addrs.is_empty() {
        return Err(CoreError::InvalidInput(format!(
            "outbound host '{host_str}' resolved to zero IP addresses"
        )));
    }

    if !allow_private_ips {
        for addr in &addrs {
            if is_blocked_ip(addr.ip()) {
                return Err(CoreError::InvalidInput(
                    "outbound URL resolved to a blocked private, loopback, or link-local IP address".into(),
                ));
            }
        }
    }

    Ok((parsed, addrs))
}

/// Builds a `reqwest::Client` pinned to the pre-validated `resolved_addrs`, with HTTP redirects
/// disabled (`Policy::none()`) and strict connect/request timeouts.
pub fn build_ssrf_safe_http_client(
    url: &Url,
    resolved_addrs: &[SocketAddr],
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<reqwest::Client, CoreError> {
    let tls_cfg = shared_outbound_tls_config()?;
    let mut builder = reqwest::Client::builder()
        .tls_backend_preconfigured((*tls_cfg).clone())
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
        .user_agent(concat!("idwick/", env!("CARGO_PKG_VERSION")));

    if let Some(Host::Domain(domain)) = url.host() {
        builder = builder.resolve_to_addrs(domain, resolved_addrs);
    }

    builder
        .build()
        .map_err(|err| CoreError::Internal(format!("failed to build outbound HTTP client: {err}")))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn blocks_metadata_loopback_and_private_ips_by_default() {
        for blocked in [
            "https://169.254.169.254/latest/meta-data/",
            "https://127.0.0.1/webhook",
            "https://[::1]/webhook",
            "https://10.0.0.1/webhook",
            "https://172.16.0.1/webhook",
            "https://192.168.1.10/webhook",
            "https://100.64.0.1/webhook",
            "https://[::ffff:169.254.169.254]/latest",
            "https://localhost/webhook",
            "https://metadata.google.internal/computeMetadata/v1/",
            "http://example.com/webhook",
            "ftp://example.com/webhook",
            "https://user:pass@example.com/webhook",
        ] {
            assert!(
                validate_outbound_url(blocked, false).is_err(),
                "expected '{blocked}' to be blocked when allow_private_ips=false"
            );
        }
    }

    #[test]
    fn allows_public_https_by_default_and_private_when_opted_in() {
        assert!(validate_outbound_url("https://hooks.example.com/idwick", false).is_ok());
        assert!(validate_outbound_url("http://127.0.0.1:8081/webhook", true).is_ok());
        assert!(validate_outbound_url("https://[::1]:8443/logout", true).is_ok());
    }

    #[test]
    fn blocks_special_ipv6_translation_and_tunnel_ranges() {
        for blocked in [
            // NAT64 well-known prefix (64:ff9b::/96)
            "https://[64:ff9b::169.254.169.254]/latest",
            "https://[64:ff9b::10.0.0.1]/webhook",
            // NAT64 local-use prefix (64:ff9b:1::/48)
            "https://[64:ff9b:1::127.0.0.1]/webhook",
            "https://[64:ff9b:1:abcd::1]/webhook",
            // IPv4-compatible deprecated (::/96)
            "https://[::127.0.0.1]/webhook",
            "https://[::169.254.169.254]/latest",
            "https://[::10.0.0.1]/webhook",
            // 6to4 (2002::/16)
            "https://[2002:a9fe:a9fe::1]/latest",
            "https://[2002:7f00:0001::1]/webhook",
            // Teredo (2001::/32)
            "https://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/webhook",
            // Discard-only (100::/64)
            "https://[100::1]/webhook",
        ] {
            assert!(
                validate_outbound_url(blocked, false).is_err(),
                "expected '{blocked}' to be blocked by IPv6 SSRF guard"
            );
        }

        // Public global unicast IPv6 (e.g. 2606:4700:4700::1111) remains permitted.
        assert!(validate_outbound_url("https://[2606:4700:4700::1111]/webhook", false).is_ok());
    }

    #[test]
    fn validates_outbound_hosts_for_smtp_and_builds_cached_tls_client() {
        assert!(validate_outbound_host("smtp.example.com", false).is_ok());
        assert!(validate_outbound_host("127.0.0.1", false).is_err());
        assert!(validate_outbound_host("localhost", false).is_err());
        assert!(validate_outbound_host("169.254.169.254", false).is_err());
        assert!(validate_outbound_host("[64:ff9b::169.254.169.254]", false).is_err());
        assert!(validate_outbound_host("127.0.0.1", true).is_ok());

        let url = Url::parse("https://hooks.example.com/idwick").unwrap();
        let addrs = [SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            443,
        )];
        let client = build_ssrf_safe_http_client(
            &url,
            &addrs,
            Duration::from_secs(2),
            Duration::from_secs(5),
        );
        assert!(
            client.is_ok(),
            "cached rustls ClientConfig must build cleanly"
        );
    }
}
