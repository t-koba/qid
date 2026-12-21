use super::urn_lexically_eq;

#[test]
fn percent_escape_hex_is_case_insensitive_but_not_decoded() {
    let urn = "urn:example:Profile%2FRegion";
    assert!(urn_lexically_eq("UrN:EXAMPLE:Profile%2fRegion", urn));
    assert!(!urn_lexically_eq("urn:example:Profile/Region", urn));
    assert!(!urn_lexically_eq("urn:example:Profile%2fregion", urn));
}
