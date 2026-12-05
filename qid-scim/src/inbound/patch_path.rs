//! PATCH path comparison (RFC 7644 §§3.5.2, 3.10), not envelope schema IDs.

use crate::ENTERPRISE_USER_SCHEMA;

pub(super) fn canonical(path: &str, names: &[&'static str]) -> Option<&'static str> {
    names
        .iter()
        .copied()
        .find(|name| path.eq_ignore_ascii_case(name))
}

fn strip_prefix<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    let (start, rest) = path.split_at_checked(prefix.len())?;
    start.eq_ignore_ascii_case(prefix).then_some(rest)
}

pub(super) fn qualified_attribute<'a>(path: &'a str, schema: &str) -> Option<&'a str> {
    strip_prefix(path, schema)?.strip_prefix(':')
}

/// A bare schema URN uses RFC 2141 §5 lexical equivalence instead.
pub(super) fn urn_eq(path: &str, schema: &str) -> bool {
    let Some((separator, _)) = schema.match_indices(':').nth(1) else {
        return false;
    };
    let (prefix, nss) = schema.split_at(separator + 1);
    let Some(rest) = strip_prefix(path, prefix) else {
        return false;
    };
    if rest.len() != nss.len() {
        return false;
    }
    // The NSS is exact except for the hex digits of percent escapes. Do not decode them.
    let mut escape = 0;
    rest.bytes().zip(nss.bytes()).all(|(a, b)| {
        if escape > 0 {
            escape -= 1;
            a.eq_ignore_ascii_case(&b)
        } else {
            if b == b'%' {
                escape = 2;
            }
            a == b
        }
    })
}

pub(super) fn enterprise_container(path: &str) -> bool {
    path.eq_ignore_ascii_case("enterprise") || urn_eq(path, ENTERPRISE_USER_SCHEMA)
}

pub(super) fn enterprise_attribute(path: &str) -> Option<&str> {
    qualified_attribute(path, ENTERPRISE_USER_SCHEMA).or_else(|| strip_prefix(path, "enterprise."))
}
