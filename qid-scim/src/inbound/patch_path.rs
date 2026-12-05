//! PATCH path comparison (RFC 7644 §§3.5.2, 3.10; RFC 2141 §5 for bare URNs).

use super::urn;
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

pub(super) fn enterprise_container(path: &str) -> bool {
    path.eq_ignore_ascii_case("enterprise") || urn::lexically_eq(path, ENTERPRISE_USER_SCHEMA)
}

pub(super) fn enterprise_attribute(path: &str) -> Option<&str> {
    qualified_attribute(path, ENTERPRISE_USER_SCHEMA).or_else(|| strip_prefix(path, "enterprise."))
}
