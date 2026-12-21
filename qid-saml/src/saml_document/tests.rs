use super::*;

fn valid_saml_xml() -> &'static str {
    include_str!("../../tests/fixtures/saml-document-authn-request-test.xml")
}

#[test]
fn dom_parse_valid_xml() {
    let doc = SamlDocument::parse(valid_saml_xml()).unwrap();
    let profile = doc.inspect_signature_profile("AuthnRequest").unwrap();
    assert_eq!(profile.reference_uri.as_deref(), Some("#req-123"));
    assert!(profile.signature_method.is_some());
    assert!(profile.digest_method.is_some());
}

#[test]
fn dom_rejects_multiple_signatures() {
    let xml = valid_saml_xml().replace(
            "</ds:Signature>",
            "</ds:Signature>\n  <ds:Signature><ds:SignedInfo><ds:SignatureMethod Algorithm=\"rsa-sha256\"/><ds:Reference URI=\"#req-123\"><ds:DigestMethod Algorithm=\"sha256\"/></ds:Reference></ds:SignedInfo></ds:Signature>",
        );
    let doc = SamlDocument::parse(&xml).unwrap();
    crate::tests::assert_bad_request_with_context(
        doc.inspect_signature_profile("AuthnRequest"),
        "multiple Signature elements must be rejected",
    );
}

#[test]
fn dom_rejects_forbidden_sibling() {
    let xml = valid_saml_xml().replace(
            "</ds:Signature>",
            "</ds:Signature><saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"fake\"/>",
        );
    let doc = SamlDocument::parse(&xml).unwrap();
    crate::tests::assert_bad_request_with_context(
        doc.inspect_signature_profile("AuthnRequest"),
        "forbidden sibling Assertion must be rejected",
    );
}

#[test]
fn dom_rejects_reference_uri_mismatch() {
    let xml = valid_saml_xml().replace("#req-123", "#other");
    let doc = SamlDocument::parse(&xml).unwrap();
    crate::tests::assert_bad_request_with_context(
        doc.inspect_signature_profile("AuthnRequest"),
        "Reference URI mismatch must be rejected",
    );
}

#[test]
fn dom_rejects_comment_before_signature() {
    let xml = valid_saml_xml().replace("<ds:Signature", "<!-- payload --><ds:Signature");

    crate::tests::assert_bad_request_with_context(
        crate::xml::inspect_xml_signature_profile(&xml, "AuthnRequest"),
        "SAML comments must be rejected before DOM inspection",
    );
}
