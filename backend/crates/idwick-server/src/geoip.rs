//! Safe pure-Rust offline MaxMind `.mmdb` GeoIP adapter and request helpers.
//!
//! Privacy & safety guarantees:
//! - Uses `maxminddb::Reader::open_readfile` only (zero `unsafe`, zero `mmap`, zero file watchers).
//! - Performs zero outbound HTTP calls and zero automatic database downloads.
//! - Unwraps IPv4-mapped IPv6 (`::ffff:a.b.c.d`) and skips loopback, RFC 1918, link-local,
//!   CGNAT (`100.64.0.0/10`), IPv6 ULA (`fc00::/7`), unspecified, broadcast, and multicast IPs
//!   before querying the database.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use axum::http::HeaderMap;
use axum::http::header::ACCEPT_LANGUAGE;
use idwick_core::{GeoIpLookup, GeoIpMetadata, NoopGeoIpLookup};

/// Normalizes an IP address for GeoIP lookup.
///
/// Unwraps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to canonical IPv4 and returns `None`
/// for non-global / private addresses that must never be looked up.
#[must_use]
pub fn canonicalize_public_ip(ip: IpAddr) -> Option<IpAddr> {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (64..=127).contains(&octets[1]);
            if v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || is_cgnat
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
            {
                None
            } else {
                Some(IpAddr::V4(v4))
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
            {
                None
            } else {
                Some(IpAddr::V6(v6))
            }
        }
    }
}

/// Normalizes a BCP-47 locale hint (e.g. `"ru-RU,ru;q=0.9"` -> `"ru"`, `"en_US"` -> `"en"`).
#[must_use]
pub fn normalize_locale_tag(locale: Option<&str>) -> Option<String> {
    let raw = locale?.split(',').next()?.split(';').next()?.trim();
    if raw.is_empty() {
        return None;
    }
    let normalized = raw.replace('_', "-").to_ascii_lowercase();
    let primary = normalized.split('-').next()?.trim();
    if primary.is_empty() || primary == "*" {
        return None;
    }
    Some(primary.to_owned())
}

/// Extracts the primary language tag from an HTTP `Accept-Language` header, if present.
#[must_use]
pub fn extract_accept_language_tag(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.split(',').next())
        .and_then(|entry| entry.split(';').next())
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "*")
}

/// Parses an optional stored IP string and returns the localized approximate location label.
#[must_use]
pub fn lookup_ip_label(
    geoip: &dyn GeoIpLookup,
    ip_address: Option<&str>,
    locale: Option<&str>,
) -> Option<String> {
    let ip: IpAddr = ip_address?.trim().parse().ok()?;
    geoip.lookup(ip, locale).and_then(|g| g.display_label())
}

/// Formats `GeoIpMetadata` cleanly for `idwick doctor` output.
#[must_use]
pub fn format_geoip_doctor_metadata(meta: &GeoIpMetadata) -> String {
    let date_suffix = i64::try_from(meta.build_epoch)
        .ok()
        .and_then(|ts| time::OffsetDateTime::from_unix_timestamp(ts).ok())
        .and_then(|dt| {
            let fmt = time::format_description::parse_borrowed::<2>("[year]-[month]-[day]").ok()?;
            dt.format(&fmt).ok()
        })
        .map(|d| format!(" ({d})"))
        .unwrap_or_default();
    format!(
        "type={}, ip_version={}, build_epoch={}{}",
        meta.database_type, meta.ip_version, meta.build_epoch, date_suffix
    )
}

#[cfg(feature = "geoip")]
mod mmdb {
    use std::collections::BTreeMap;
    use std::net::IpAddr;
    use std::path::Path;

    use anyhow::Context;
    use idwick_core::{GeoIpLookup, GeoIpMetadata, GeoLocation};
    use maxminddb::Reader;
    use serde::Deserialize;

    use super::{canonicalize_public_ip, normalize_locale_tag};

    #[derive(Debug, Deserialize)]
    struct MmdbRecord<'a> {
        #[serde(borrow)]
        city: Option<MmdbNamed<'a>>,
        #[serde(borrow)]
        subdivisions: Option<Vec<MmdbNamed<'a>>>,
        #[serde(borrow)]
        country: Option<MmdbCountry<'a>>,
        #[serde(borrow)]
        registered_country: Option<MmdbCountry<'a>>,
    }

    #[derive(Debug, Deserialize)]
    struct MmdbNamed<'a> {
        #[serde(borrow)]
        names: Option<BTreeMap<&'a str, &'a str>>,
    }

    #[derive(Debug, Deserialize)]
    struct MmdbCountry<'a> {
        #[serde(borrow)]
        iso_code: Option<&'a str>,
        #[serde(borrow)]
        names: Option<BTreeMap<&'a str, &'a str>>,
    }

    fn resolve_localized_name(
        names: Option<&BTreeMap<&str, &str>>,
        preferred_locale: Option<&str>,
    ) -> Option<String> {
        let map = names?;
        if let Some(tag) = preferred_locale {
            if let Some(exact) = map.get(tag).copied().filter(|s| !s.trim().is_empty()) {
                return Some(exact.trim().to_owned());
            }
            if let Some((_, val)) = map
                .iter()
                .find(|(k, v)| k.eq_ignore_ascii_case(tag) && !v.trim().is_empty())
            {
                return Some(val.trim().to_owned());
            }
        }
        map.get("en")
            .copied()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    }

    /// Safe pure-Rust offline MaxMind `.mmdb` lookup adapter backed by `Reader::open_readfile`.
    pub struct MaxMindGeoIpLookup {
        reader: Reader<Vec<u8>>,
    }

    impl MaxMindGeoIpLookup {
        /// Opens and validates a local `.mmdb` file into memory without `unsafe` or `mmap`.
        pub fn open(path: &Path) -> anyhow::Result<Self> {
            let reader = Reader::open_readfile(path).with_context(|| {
                format!(
                    "failed to open or validate MaxMind .mmdb database at '{}' (verify GEOIP_MMDB_PATH points to a readable, valid .mmdb file)",
                    path.display()
                )
            })?;
            Ok(Self { reader })
        }
    }

    impl GeoIpLookup for MaxMindGeoIpLookup {
        fn lookup(&self, ip: IpAddr, locale: Option<&str>) -> Option<GeoLocation> {
            let canonical_ip = canonicalize_public_ip(ip)?;
            let preferred_locale = normalize_locale_tag(locale);

            let result = self.reader.lookup(canonical_ip).ok()?;
            if !result.has_data() {
                return None;
            }
            let record: MmdbRecord<'_> = result.decode().ok()??;
            let country = record
                .country
                .as_ref()
                .or(record.registered_country.as_ref());

            let country_code = country
                .and_then(|c| c.iso_code)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_uppercase);
            let country_name = country.and_then(|c| {
                resolve_localized_name(c.names.as_ref(), preferred_locale.as_deref())
            });
            let region = record
                .subdivisions
                .as_deref()
                .and_then(|subs| subs.first())
                .and_then(|sub| {
                    resolve_localized_name(sub.names.as_ref(), preferred_locale.as_deref())
                });
            let city = record.city.as_ref().and_then(|c| {
                resolve_localized_name(c.names.as_ref(), preferred_locale.as_deref())
            });

            let location = GeoLocation {
                country_code,
                country_name,
                region,
                city,
            };
            if location.display_label().is_some() {
                Some(location)
            } else {
                None
            }
        }

        fn metadata(&self) -> Option<GeoIpMetadata> {
            let meta = self.reader.metadata();
            Some(GeoIpMetadata {
                database_type: meta.database_type.clone(),
                build_epoch: meta.build_epoch,
                ip_version: meta.ip_version,
            })
        }
    }
}

#[cfg(feature = "geoip")]
pub use mmdb::MaxMindGeoIpLookup;

/// Constructs the configured [`GeoIpLookup`] adapter.
///
/// - When `path` is `None`, returns [`NoopGeoIpLookup`] with zero overhead.
/// - When `path` is `Some(p)` and feature `geoip` is enabled, loads and validates the `.mmdb`
///   database eagerly via `Reader::open_readfile`, failing fast on missing/unreadable/corrupt files.
/// - When `path` is `Some(_)` and feature `geoip` is disabled, fails fast with a clear error.
pub fn build_geoip_lookup(path: Option<&Path>) -> anyhow::Result<Arc<dyn GeoIpLookup>> {
    let Some(path) = path else {
        return Ok(Arc::new(NoopGeoIpLookup));
    };

    #[cfg(feature = "geoip")]
    {
        Ok(Arc::new(MaxMindGeoIpLookup::open(path)?))
    }

    #[cfg(not(feature = "geoip"))]
    {
        anyhow::bail!(
            "geoip.mmdb_path (or GEOIP_MMDB_PATH) is set to '{}', but this idwick binary was compiled without the 'geoip' feature",
            path.display()
        );
    }
}
