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
    let Some(raw_peer) = peer_ip else {
        return IpAddr::V4(Ipv4Addr::LOCALHOST);
    };
    let peer = raw_peer.to_canonical();

    if !is_trusted_proxy(peer, trusted_proxies) {
        return peer;
    }

    if client_ip_header.eq_ignore_ascii_case("x-forwarded-for") {
        let mut saw_any = false;
        // Walk all X-Forwarded-For headers in reverse (RFC 9110 §5.3: proxies may append
        // a second header rather than comma-merging), and walk each header right-to-left.
        // Fail closed to `peer` on any non-UTF-8 or malformed entry.
        for header_val in headers.get_all(client_ip_header).iter().rev() {
            let Ok(raw_header) = header_val.to_str() else {
                return peer;
            };
            let trimmed = raw_header.trim();
            if trimmed.is_empty() {
                continue;
            }
            saw_any = true;
            for candidate in trimmed.rsplit(',').map(str::trim) {
                let Ok(parsed) = candidate.parse::<IpAddr>() else {
                    return peer;
                };
                let canonical = parsed.to_canonical();
                if !is_trusted_proxy(canonical, trusted_proxies) {
                    return canonical;
                }
            }
        }
        let _ = saw_any;
        return peer;
    }

    // For single-IP headers (CF-Connecting-IP, X-Real-IP, etc.), fail closed if multiple
    // headers are present (ambiguous/spoofed) or if the value is non-UTF-8 / not an IP.
    let mut values = headers.get_all(client_ip_header).iter();
    let Some(first) = values.next() else {
        return peer;
    };
    if values.next().is_some() {
        return peer;
    }
    first
        .to_str()
        .ok()
        .map(str::trim)
        .and_then(|s| s.parse::<IpAddr>().ok())
        .map(|ip| ip.to_canonical())
        .unwrap_or(peer)
}

fn is_trusted_proxy(ip: IpAddr, trusted_proxies: &[IpNet]) -> bool {
    let canonical = ip.to_canonical();
    trusted_proxies
        .iter()
        .any(|net| net.contains(&canonical) || net.contains(&ip))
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

    #[test]
    fn multiple_xff_headers_reads_proxy_appended_rightmost_header_and_canonicalizes_v4_mapped_v6() {
        let mut headers = HeaderMap::new();
        // Attacker sent first X-Forwarded-For; trusted proxy appended a second X-Forwarded-For.
        headers.append("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        headers.append("x-forwarded-for", HeaderValue::from_static("198.51.100.88"));
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        // IPv4-mapped IPv6 peer must match 10.0.0.0/8 after canonicalization.
        let peer: IpAddr = "::ffff:10.0.0.2".parse().unwrap();

        assert_eq!(
            extract_client_ip(Some(peer), &headers, &trusted, "X-Forwarded-For"),
            "198.51.100.88".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn duplicate_single_ip_headers_fail_closed_to_peer() {
        let mut headers = HeaderMap::new();
        headers.append("cf-connecting-ip", HeaderValue::from_static("1.2.3.4"));
        headers.append(
            "cf-connecting-ip",
            HeaderValue::from_static("198.51.100.88"),
        );
        let trusted: Vec<IpNet> = vec!["172.16.0.0/12".parse().unwrap()];
        let peer: IpAddr = "172.16.1.10".parse().unwrap();

        assert_eq!(
            extract_client_ip(Some(peer), &headers, &trusted, "CF-Connecting-IP"),
            peer
        );
    }
}
