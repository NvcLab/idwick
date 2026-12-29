//! Pluggable offline GeoIP enrichment port and domain value types.
//!
//! Intentionally free of database, HTTP, cache, or `.mmdb` parser dependencies.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// Approximate geographic location resolved offline from an IP address.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoLocation {
    pub country_code: Option<String>,
    pub country_name: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
}

fn non_empty_trimmed(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

impl GeoLocation {
    /// Formats a compact human-readable label for UI, exports, and login alerts.
    ///
    /// Precedence:
    /// 1. `"<City>, <CC>"` (e.g. `"Berlin, DE"`)
    /// 2. `"<City>, <Country>"`
    /// 3. `"<Country>"` (e.g. `"Germany"`)
    /// 4. `"<CC>"`
    /// 5. `None`
    #[must_use]
    pub fn display_label(&self) -> Option<String> {
        let city = non_empty_trimmed(self.city.as_deref());
        let country_code = non_empty_trimmed(self.country_code.as_deref());
        let country_name = non_empty_trimmed(self.country_name.as_deref());

        match (city, country_code, country_name) {
            (Some(c), Some(cc), _) => Some(format!("{c}, {cc}")),
            (Some(c), None, Some(name)) => Some(format!("{c}, {name}")),
            (_, _, Some(name)) => Some(name.to_owned()),
            (_, Some(cc), None) => Some(cc.to_owned()),
            (Some(_), None, None) | (None, None, None) => None,
        }
    }
}

/// Optional metadata exposed by an offline GeoIP database for diagnostics (e.g. `idwick doctor`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoIpMetadata {
    pub database_type: String,
    pub build_epoch: u64,
    pub ip_version: u16,
}

/// Read-only pluggable offline IP-to-location lookup port.
pub trait GeoIpLookup: Send + Sync {
    /// Looks up approximate location metadata for `ip` using an optional BCP-47 locale hint
    /// (e.g. `"ru"`, `"ru-RU"`, `"en-US"`).
    ///
    /// Implementations must return `None` for non-global / private IPs and perform zero network I/O.
    fn lookup(&self, ip: IpAddr, locale: Option<&str>) -> Option<GeoLocation>;

    /// Returns database metadata when backed by a loaded offline database.
    fn metadata(&self) -> Option<GeoIpMetadata> {
        None
    }
}

/// Zero-overhead no-op implementation used when GeoIP enrichment is disabled.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopGeoIpLookup;

impl GeoIpLookup for NoopGeoIpLookup {
    fn lookup(&self, _ip: IpAddr, _locale: Option<&str>) -> Option<GeoLocation> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn display_label_follows_precedence_rules() {
        assert_eq!(
            GeoLocation {
                country_code: Some("DE".to_owned()),
                country_name: Some("Germany".to_owned()),
                region: Some("Berlin".to_owned()),
                city: Some("Berlin".to_owned()),
            }
            .display_label()
            .as_deref(),
            Some("Berlin, DE")
        );

        assert_eq!(
            GeoLocation {
                country_code: None,
                country_name: Some("Germany".to_owned()),
                region: None,
                city: Some("Berlin".to_owned()),
            }
            .display_label()
            .as_deref(),
            Some("Berlin, Germany")
        );

        assert_eq!(
            GeoLocation {
                country_code: Some("DE".to_owned()),
                country_name: Some("Germany".to_owned()),
                region: None,
                city: None,
            }
            .display_label()
            .as_deref(),
            Some("Germany")
        );

        assert_eq!(
            GeoLocation {
                country_code: Some("DE".to_owned()),
                country_name: Some("   ".to_owned()),
                region: None,
                city: Some("".to_owned()),
            }
            .display_label()
            .as_deref(),
            Some("DE")
        );

        assert_eq!(GeoLocation::default().display_label(), None);
    }

    #[test]
    fn noop_lookup_returns_none() {
        let lookup = NoopGeoIpLookup;
        assert_eq!(
            lookup.lookup(IpAddr::V4(Ipv4Addr::new(81, 2, 69, 160)), Some("en")),
            None
        );
        assert_eq!(lookup.metadata(), None);
    }
}
