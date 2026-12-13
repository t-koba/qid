//! Shared Client ID Metadata Document identifier and retrieval checks.
use crate::util::has_valid_percent_escapes;
use std::{
    net::IpAddr,
    time::{Duration, Instant},
};
use url::Url;

/// Retrieval requires a domain and a byte-exact URL round trip through the HTTP stack.
pub fn source_url(id: &str, address: IpAddr, timeout: Duration, max_bytes: usize) -> Option<Url> {
    let url = identifier(id)?;
    (url.as_str() == id
        && url.domain().is_some()
        && public_unicast(address)
        && max_bytes != 0
        && !timeout.is_zero()
        && Instant::now().checked_add(timeout).is_some())
    .then_some(url)
}

/// Parse a document identifier without requiring its original spelling to be canonical.
pub fn identifier(id: &str) -> Option<Url> {
    let (url, path) = parse_https(id)?;
    (!path.is_empty()
        && !path.split('/').any(|s| {
            matches!(
                s.to_ascii_lowercase().replace("%2e", ".").as_str(),
                "." | ".."
            )
        }))
    .then_some(url)
}

/// Return the original path before WHATWG parsing can erase dot segments.
pub fn parse_https(uri: &str) -> Option<(Url, &str)> {
    let base = uri.split_once('?').map_or(uri, |(base, _)| base);
    let (scheme, rest) = base.split_once("://")?;
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    (scheme.eq_ignore_ascii_case("https")
        && !authority.is_empty()
        && !authority.contains('@')
        && !authority.ends_with(':')
        // RFC 3986 reserves raw brackets for IP literals in the authority.
        && !uri[scheme.len() + 3 + authority.len()..].contains(['[', ']'])
        && uri.is_ascii()
        && has_valid_percent_escapes(uri)
        && !uri
            .bytes()
            .any(|b| !b.is_ascii_graphic() || b"#<>\"{}|\\^`".contains(&b)))
    .then_some(())?;
    Some((Url::parse(uri).ok()?, path))
}

// IANA IPv4/IPv6 Special-Purpose Address Registries (RFC 6890), including
// globally reachable special assignments. Admit IPv6 only in the currently
// allocated global unicast space (2000::/3). Revisit on registry changes.
pub fn public_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !matches!(
            ip.octets(),
            [0 | 10 | 127 | 224.., ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 0, 0 | 2, _]
                | [192, 31, 196, _]
                | [192, 52, 193, _]
                | [192, 88, 99, _]
                | [192, 168, ..]
                | [192, 175, 48, _]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(ip) => {
            matches!(ip.segments(), [0x2000..=0x3fff, ..])
                && !matches!(
                    ip.segments(),
                    [0x2001, 0..=0x1ff | 0xdb8, ..]
                        | [0x2002, ..]
                        | [0x2620, 0x4f, 0x8000, ..]
                        | [0x3fff, 0..=0xfff, ..]
                )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_special_pins() {
        for ip in [
            "0.1.2.3",
            "10.0.0.1",
            "100.127.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "172.31.0.1",
            "192.0.0.9",
            "192.0.2.1",
            "192.31.196.1",
            "192.52.193.1",
            "192.88.99.1",
            "192.168.0.1",
            "192.175.48.1",
            "198.19.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:8.8.8.8",
            "64:ff9b::1",
            "100:0:0:1::1",
            "2001:1ff::1",
            "2001:db8::1",
            "2002::1",
            "2620:4f:8000::1",
            "3fff:fff::1",
            "5f00::1",
            "fc00::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!public_unicast(ip.parse().unwrap()), "{ip}");
        }
    }
}
