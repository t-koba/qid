/// Compare a candidate to a known, valid URN under RFC 2141 §5.
pub(super) fn lexically_eq(candidate: &str, urn: &str) -> bool {
    let Some((separator, _)) = urn.match_indices(':').nth(1) else {
        return false;
    };
    let (prefix, nss) = urn.split_at(separator + 1);
    let Some((start, rest)) = candidate.split_at_checked(prefix.len()) else {
        return false;
    };
    if !start.eq_ignore_ascii_case(prefix) || rest.len() != nss.len() {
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

#[cfg(test)]
mod tests {
    use super::lexically_eq;

    #[test]
    fn percent_escape_hex_is_case_insensitive_but_not_decoded() {
        let urn = "urn:example:Profile%2FRegion";
        assert!(lexically_eq("UrN:EXAMPLE:Profile%2fRegion", urn));
        assert!(!lexically_eq("urn:example:Profile/Region", urn));
        assert!(!lexically_eq("urn:example:Profile%2fregion", urn));
    }
}
