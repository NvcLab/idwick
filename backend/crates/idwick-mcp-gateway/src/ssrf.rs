//! Strict SSRF protection for Unified MCP Gateway upstream URLs.
//!
//! Security invariants:
//! - Enforces `https://` by default (`http://` allowed only when `allow_private_upstreams = true`).
//! - Blocks loopback, RFC 1918, link-local, cloud metadata (`169.254.169.254`), CGNAT,
//!   multicast, broadcast, unspecified, ULA, NAT64, and IPv4-mapped IPv6 addresses unless
//!   `allow_private_upstreams = true`.
//! - Resolves DNS once, validates EVERY returned IP, and pins resolved `SocketAddr`s into
//!   `reqwest::ClientBuilder::resolve_to_addrs` to prevent DNS rebinding.
//! - Disables HTTP redirects (`reqwest::redirect::Policy::none()`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use idwick_core::domain::MAX_MCP_SERVER_URL_LEN;
use rustls::ClientConfig;
use url::{Host, Url};

use crate::error::McpGatewayError;

static SHARED_TLS_CONFIG: LazyLock<Result<Arc<ClientConfig>, String>> = LazyLock::new(|| {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|err| format!("failed to initialize MCP gateway TLS config: {err}"))?
    .with_root_certificates(root_store)
    .with_no_client_auth();
    Ok(Arc::new(cfg))
});

fn shared_tls_config() -> Result<Arc<ClientConfig>, McpGatewayError> {
    SHARED_TLS_CONFIG
        .as_ref()
        .map(Arc::clone)
        .map_err(|err| McpGatewayError::UpstreamTransport(err.clone()))
}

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
    octets[0] == 0
        || octets[0] == 10
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
        || octets[0] == 127
        || (octets[0] == 169 && octets[1] == 254)
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
        || (octets[0] == 192 && octets[1] == 168)
        || (octets[0] == 198 && (18..=19).contains(&octets[1]))
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
        || octets[0] >= 224
}

#[must_use]
fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return true;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_blocked_ipv4(v4);
    }
    let segments = ip.segments();
    segments[0..6] == [0; 6]
        || (segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2..6] == [0; 4])
        || (segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001)
        || (segments[0] == 0x0100 && segments[1..4] == [0; 3])
        || (segments[0] == 0x2001 && segments[1] == 0x0000)
        || (segments[0] == 0x2001 && segments[1] == 0x0db8)
        || segments[0] == 0x2002
        || (segments[0] & 0xfe00) == 0xfc00
        || (segments[0] & 0xffc0) == 0xfe80
        || (segments[0] & 0xffc0) == 0xfec0
}

fn is_blocked_hostname(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower == "metadata.google.internal"
}

/// Synchronously validates an upstream MCP URL against syntax, scheme, and SSRF policy.
pub fn validate_upstream_url(
    raw_url: &str,
    allow_private_upstreams: bool,
) -> Result<Url, McpGatewayError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_MCP_SERVER_URL_LEN {
        return Err(McpGatewayError::InvalidUrl(format!(
            "upstream_url must be between 1 and {MAX_MCP_SERVER_URL_LEN} characters"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(McpGatewayError::InvalidUrl(
            "upstream_url must not contain control characters".into(),
        ));
    }

    let parsed = Url::parse(trimmed)
        .map_err(|_| McpGatewayError::InvalidUrl("upstream_url is not a valid URL".into()))?;

    match parsed.scheme() {
        "https" => {}
        "http" if allow_private_upstreams => {}
        "http" => {
            return Err(McpGatewayError::SsrfBlocked(
                "upstream_url must use https:// (enable mcp_gateway.allow_private_upstreams to allow http:// for internal targets)".into(),
            ));
        }
        other => {
            return Err(McpGatewayError::InvalidUrl(format!(
                "upstream_url scheme '{other}' is not permitted"
            )));
        }
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(McpGatewayError::InvalidUrl(
            "upstream_url must not contain embedded credentials".into(),
        ));
    }

    let Some(host) = parsed.host() else {
        return Err(McpGatewayError::InvalidUrl(
            "upstream_url must include a valid host".into(),
        ));
    };

    if !allow_private_upstreams {
        match host {
            Host::Ipv4(v4) if is_blocked_ipv4(v4) => {
                return Err(McpGatewayError::SsrfBlocked(
                    "upstream_url targets a blocked private, loopback, or link-local IPv4 address"
                        .into(),
                ));
            }
            Host::Ipv6(v6) if is_blocked_ipv6(v6) => {
                return Err(McpGatewayError::SsrfBlocked(
                    "upstream_url targets a blocked private, loopback, or link-local IPv6 address"
                        .into(),
                ));
            }
            Host::Domain(domain) if is_blocked_hostname(domain) => {
                return Err(McpGatewayError::SsrfBlocked(
                    "upstream_url targets a blocked local or internal hostname".into(),
                ));
            }
            _ => {}
        }
    }

    Ok(parsed)
}

/// Validates an upstream MCP URL and resolves DNS, rejecting any private/loopback/metadata IP
/// unless `allow_private_upstreams` is `true`.
pub async fn resolve_and_validate_upstream_url(
    raw_url: &str,
    allow_private_upstreams: bool,
) -> Result<(Url, Vec<SocketAddr>), McpGatewayError> {
    let parsed = validate_upstream_url(raw_url, allow_private_upstreams)?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| McpGatewayError::InvalidUrl("upstream_url has no valid port".into()))?;
    let host_str = parsed
        .host_str()
        .ok_or_else(|| McpGatewayError::InvalidUrl("upstream_url has no host".into()))?;

    let addrs: Vec<SocketAddr> = match parsed.host() {
        Some(Host::Ipv4(v4)) => vec![SocketAddr::new(IpAddr::V4(v4), port)],
        Some(Host::Ipv6(v6)) => vec![SocketAddr::new(IpAddr::V6(v6), port)],
        Some(Host::Domain(domain)) => tokio::net::lookup_host((domain, port))
            .await
            .map_err(|err| {
                McpGatewayError::UpstreamTransport(format!(
                    "failed to resolve upstream host '{host_str}': {err}"
                ))
            })?
            .collect(),
        None => {
            return Err(McpGatewayError::InvalidUrl(
                "upstream_url must include a valid host".into(),
            ));
        }
    };

    if addrs.is_empty() {
        return Err(McpGatewayError::UpstreamTransport(format!(
            "upstream host '{host_str}' resolved to zero IP addresses"
        )));
    }

    if !allow_private_upstreams {
        for addr in &addrs {
            if is_blocked_ip(addr.ip()) {
                return Err(McpGatewayError::SsrfBlocked(
                    "upstream host resolved to a blocked private, loopback, or link-local IP address"
                        .into(),
                ));
            }
        }
    }

    Ok((parsed, addrs))
}

/// Builds a DNS-pinned, redirect-disabled `reqwest::Client` for a single validated upstream call.
pub fn build_pinned_client(
    host: &str,
    addrs: &[SocketAddr],
    timeout: Duration,
) -> Result<reqwest::Client, McpGatewayError> {
    let tls_config = shared_tls_config()?;
    let connect_timeout = timeout.min(Duration::from_secs(5));
    reqwest::Client::builder()
        .use_preconfigured_tls((*tls_config).clone())
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(connect_timeout)
        .timeout(timeout)
        .resolve_to_addrs(host, addrs)
        .build()
        .map_err(|err| {
            McpGatewayError::UpstreamTransport(format!("failed to build HTTP client: {err}"))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_private_and_metadata_urls_by_default() {
        assert!(validate_upstream_url("http://mcp.example.com/mcp", false).is_err());
        assert!(validate_upstream_url("https://127.0.0.1/mcp", false).is_err());
        assert!(validate_upstream_url("https://169.254.169.254/latest", false).is_err());
        assert!(validate_upstream_url("https://10.0.0.5/mcp", false).is_err());
        assert!(validate_upstream_url("https://192.168.1.10/mcp", false).is_err());
        assert!(validate_upstream_url("https://[::1]/mcp", false).is_err());
        assert!(validate_upstream_url("https://localhost/mcp", false).is_err());
        assert!(validate_upstream_url("https://metadata.google.internal/", false).is_err());
        assert!(validate_upstream_url("https://user:pass@mcp.example.com/mcp", false).is_err());

        assert!(validate_upstream_url("https://mcp.example.com/mcp", false).is_ok());
        assert!(validate_upstream_url("http://127.0.0.1:8080/mcp", true).is_ok());
    }
}
