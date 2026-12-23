use super::*;

#[test]
fn acs_validation_rejects_unsigned_saml_response() {
    let err = validate_test_response(&unsigned_response("https://id.example.com/realms/corp"))
        .unwrap_err();
    assert!(err.message().contains("XML signature"));
}

#[test]
fn acs_validation_accepts_signed_saml_response() {
    let unsigned = unsigned_response("https://id.example.com/realms/corp")
            .replace("<saml:Subject>", "<saml:NameID>decoy</saml:NameID><saml:Subject>")
            .replace("</saml:AttributeStatement>", "</saml:AttributeStatement><saml:Attribute Name=\"email\"><saml:AttributeValue>decoy</saml:AttributeValue></saml:Attribute>");
    for id in ["assert-1", "resp-1"] {
        let validated = validate_test_response(&sign_target(&unsigned, id)).unwrap();
        assert_eq!(validated.claims.subject, "subject@example.com");
        assert_eq!(validated.claims.issuer, provider().issuer);
        assert_eq!(validated.response_id, "resp-1");
        assert_eq!(validated.assertion_id, "assert-1");
        assert_eq!(validated.expires_at, 1_700_000_300);
        assert_eq!(
            validated.claims.claims["email"],
            serde_json::json!("subject@example.com")
        );
    }
}

#[test]
fn acs_rejects_signed_issuer_mismatch_despite_matching_unsigned_response() {
    let unsigned = unsigned_response("https://id.example.com/realms/corp").replace(
        "    <saml:Issuer>https://idp.partner.example/metadata",
        "    <saml:Issuer>https://untrusted.example/metadata",
    );
    let err = validate_test_response(&sign_response(&unsigned)).unwrap_err();
    assert!(err.message().contains("issuer"), "{err}");
}
