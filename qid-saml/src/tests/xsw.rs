use super::*;

// ---------------------------------------------------------------------------
// XSW (XML Signature Wrapping) attack corpus
// ---------------------------------------------------------------------------

fn xsw_valid_signed_element() -> String {
    include_str!("../../tests/fixtures/xsw-authn-request-test.xml").to_string()
}

#[test]
fn xsw_rejects_multiple_signatures() {
    let xml = xsw_valid_signed_element().replace(
        "</ds:Signature>",
        "</ds:Signature>\n  <ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\n    <ds:SignedInfo>\n      <ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/>\n      <ds:Reference URI=\"#req-123\">\n        <ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>\n      </ds:Reference>\n    </ds:SignedInfo>\n  </ds:Signature>",
    );
    assert_xsw_rejected(&xml, "multiple Signature elements must be rejected");
}

#[test]
fn xsw_rejects_forbidden_sibling_assertion() {
    let xml = xsw_valid_signed_element().replace(
        "</ds:Signature>",
        "</ds:Signature><saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"fake\"/>",
    );
    assert_xsw_rejected(&xml, "forbidden sibling Assertion must be rejected");
}

#[test]
fn xsw_rejects_forbidden_sibling_extensions() {
    let xml =
        xsw_valid_signed_element().replace("</ds:Signature>", "</ds:Signature><samlp:Extensions/>");
    assert_xsw_rejected(&xml, "forbidden sibling Extensions must be rejected");
}

#[test]
fn xsw_rejects_reference_uri_mismatch() {
    let xml = xsw_valid_signed_element().replace("#req-123", "#other");
    assert_xsw_rejected(&xml, "Reference URI mismatch must be rejected");
}

#[test]
fn xsw_comment_is_rejected_before_tag_scanning() {
    let xml = xsw_valid_signed_element().replace(
        "<ds:Signature",
        "<!-- hidden attacker payload --><ds:Signature",
    );
    assert_xsw_rejected(&xml, "comment before Signature must be rejected");
}

#[test]
fn xsw_doctype_is_rejected_before_tag_scanning() {
    let xml = xsw_valid_signed_element().replacen(
        "<samlp:AuthnRequest",
        "<!DOCTYPE samlp:AuthnRequest [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>\n<samlp:AuthnRequest",
        1,
    );
    assert_xsw_rejected(&xml, "DOCTYPE must be rejected");
}

#[test]
fn xsw_cdata_does_not_confuse_tag_scanning() {
    // CDATA sections must be transparent to the tag scanner.
    let xml =
        xsw_valid_signed_element().replace("<ds:Signature", "<![CDATA[<fake>]]><ds:Signature");
    let result = inspect_xml_signature_profile(&xml, "AuthnRequest");
    assert!(
        result.is_ok(),
        "CDATA before Signature must not break scanning: {:?}",
        result
    );
    let profile = result.unwrap();
    assert_eq!(profile.reference_uri.as_deref(), Some("#req-123"));
}

#[test]
fn xsw_namespace_prefix_trick_does_not_bypass_sibling_check() {
    // Using a different namespace prefix that resolves to the same namespace
    // must still be rejected by the forbidden-sibling check.
    let xml = xsw_valid_signed_element().replace(
        "</ds:Signature>",
        "</ds:Signature><pfx:Assertion xmlns:pfx=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"fake\"/>",
    );
    assert_xsw_rejected(
        &xml,
        "namespace-prefixed forbidden sibling must be rejected",
    );
}
