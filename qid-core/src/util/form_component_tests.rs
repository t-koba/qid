use super::{decode_basic_credential_component, decode_form_component};

#[test]
fn form_component_decodes_plus_and_percent_escapes_once() {
    assert_eq!(
        decode_form_component("encoded%2Bclient%26id").as_deref(),
        Some("encoded+client&id")
    );
    assert_eq!(
        decode_form_component("p%40ss%3A+w%2Brd%25").as_deref(),
        Some("p@ss: w+rd%")
    );
    assert_eq!(decode_form_component("a=b").as_deref(), Some("a=b"));
}

#[test]
fn form_component_rejects_malformed_escapes_separators_and_non_utf8() {
    assert_eq!(decode_form_component("bad%2"), None);
    assert_eq!(decode_form_component("a&b"), None);
    assert_eq!(decode_form_component("%FF"), None);
}

#[test]
fn basic_credential_component_requires_encoded_form_separators() {
    assert_eq!(
        decode_basic_credential_component("a%26b%3Dc+%2526").as_deref(),
        Some("a&b=c %26")
    );
    for component in ["a&b", "a=b", "bad%2", "%FF"] {
        assert_eq!(decode_basic_credential_component(component), None);
    }
}
