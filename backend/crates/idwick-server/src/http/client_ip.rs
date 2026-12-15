//! Trusted-proxy client IP extraction.
//!
//! Enforces explicit `TRUSTED_PROXIES` (CIDR list) + `CLIENT_IP_HEADER` so untrusted
//! peers can never spoof `X-Forwarded-For` to bypass rate limits or poison audit logs.

use std::net::{IpAddr, Ipv4Addr};

use axum::http::HeaderMap;
use ipnet::IpNet;

/// Extracts the effective client IP address for rate limiting and audit logging.
///
/// - If `peer_ip` is `None` or does NOT match any CIDR in `trusted_proxies`, all forwarded
///   headers are ignored and `peer_ip` (or `127.0.0.1` fallback) is returned.
/// - If `peer_ip` matches `trusted_proxies`, `client_ip_header` is parsed:
///   - For `X-Forwarded-For`, entries are walked right-to-left skipping trusted proxy CIDRs
///     and returning the first untrusted client IP.
///   - For single-IP headers (`CF-Connecting-IP`, `X-Real-IP`, etc.), the header is parsed directly.
#[must_use]
pub fn extract_client_ip(
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
    trusted_proxies: &[IpNet],
    client_ip_header: &str,
) -> IpAddr {
    let Some(peer) = peer_ip else {
        return IpAddr::V4(Ipv4Addr::LOCALHOST);
    };

    if !is_trusted_proxy(peer, trusted_proxies) {
        return peer;
    }

    let Some(raw_header) = headers
        .get(client_ip_header)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return peer;
    };

    if client_ip_header.eq_ignore_ascii_case("x-forwarded-for") {
        // Walk right-to-left to prevent client-injected leftmost spoofing.
        // Fail closed on any malformed entry so we never skip past a broken proxy entry
        // into attacker-controlled leftmost values.
        for candidate in raw_header.rsplit(',').map(str::trim) {
            let Ok(ip) = candidate.parse::<IpAddr>() else {
                return peer;
            };
            if !is_trusted_proxy(ip, trusted_proxies) {
                return ip;
            }
        }
        return peer;
    }

    raw_header.parse::<IpAddr>().unwrap_or(peer)
}

fn is_trusted_proxy(ip: IpAddr, trusted_proxies: &[IpNet]) -> bool {
    trusted_proxies.iter().any(|net| net.contains(&ip))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    #[test]
    fn untrusted_peer_cannot_spoof_x_forwarded_for() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.99"));
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        let peer: IpAddr = "203.0.113.5".parse().unwrap();

        assert_eq!(
            extract_client_ip(Some(peer), &headers, &trusted, "X-Forwarded-For"),
            peer
        );
    }

    #[test]
    fn trusted_proxy_walks_xff_right_to_left() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.2.3.4, 198.51.100.77, 10.0.0.5"),
        );
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        let peer: IpAddr = "10.0.0.2".parse().unwrap();

        assert_eq!(
            extract_client_ip(Some(peer), &headers, &trusted, "X-Forwarded-For"),
            "198.51.100.77".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn trusted_proxy_honors_custom_header() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "cf-connecting-ip",
            HeaderValue::from_static("198.51.100.42"),
        );
        let trusted: Vec<IpNet> = vec!["172.16.0.0/12".parse().unwrap()];
        let peer: IpAddr = "172.16.1.10".parse().unwrap();

        assert_eq!(
            extract_client_ip(Some(peer), &headers, &trusted, "CF-Connecting-IP"),
            "198.51.100.42".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn malformed_rightmost_xff_entry_fails_closed_to_peer() {
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        let peer: IpAddr = "10.0.0.2".parse().unwrap();

        for bad_xff in [
            "1.2.3.4, not-an-ip, 10.0.0.5",
            "1.2.3.4, 203.0.113.5:54321, 10.0.0.5",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("x-forwarded-for", HeaderValue::from_str(bad_xff).unwrap());
            assert_eq!(
                extract_client_ip(Some(peer), &headers, &trusted, "X-Forwarded-For"),
                peer,
                "malformed XFF '{bad_xff}' must fail closed to peer IP"
            );
        }
    }
}
