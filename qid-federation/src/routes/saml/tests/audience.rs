use super::*;

#[test]
fn acs_validation_rejects_wrong_audience() {
    let err = validate_test_response(&signed_response("https://other.example.com/realms/corp"))
        .unwrap_err();
    assert!(err.message().contains("Audience"));
}

#[test]
fn acs_validation_rejects_excluding_audience_restriction_group() {
    // AND semantics: one group for this realm plus one for another realm
    // must fail, even though the realm issuer appears in the assertion.
    let unsigned = response_with_conditions(
        r#"<saml:Conditions NotBefore="1699999990" NotOnOrAfter="1700000300"><saml:AudienceRestriction><saml:Audience>https://id.example.com/realms/corp</saml:Audience></saml:AudienceRestriction><saml:AudienceRestriction><saml:Audience>https://other.example.com/realms/corp</saml:Audience></saml:AudienceRestriction></saml:Conditions>"#,
        r#"Recipient="https://id.example.com/federation/corp/saml/acs" NotOnOrAfter="1700000300""#,
        "",
    );
    let err = validate_test_response(&sign_response(&unsigned)).unwrap_err();
    assert!(err.message().contains("Audience"));
}

#[test]
fn acs_validation_ignores_audience_outside_restriction_groups() {
    // A matching Audience outside Conditions/AudienceRestriction must not
    // satisfy the check when the only real group excludes this realm.
    let unsigned = response_with_conditions(
        r#"<saml:Conditions NotBefore="1699999990" NotOnOrAfter="1700000300"><saml:AudienceRestriction><saml:Audience>https://other.example.com/realms/corp</saml:Audience></saml:AudienceRestriction></saml:Conditions>"#,
        r#"Recipient="https://id.example.com/federation/corp/saml/acs" NotOnOrAfter="1700000300""#,
        r#"<saml:Audience xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">https://id.example.com/realms/corp</saml:Audience>"#,
    );
    let err = validate_test_response(&sign_response(&unsigned)).unwrap_err();
    assert!(err.message().contains("Audience"));
}

#[test]
fn acs_validation_accepts_repeated_matching_audience_groups() {
    // Every group contains this realm, so AND semantics are satisfied.
    let unsigned = response_with_conditions(
        r#"<saml:Conditions NotBefore="1699999990" NotOnOrAfter="1700000300"><saml:AudienceRestriction><saml:Audience>https://id.example.com/realms/corp</saml:Audience></saml:AudienceRestriction><saml:AudienceRestriction><saml:Audience>https://id.example.com/realms/corp</saml:Audience><saml:Audience>https://partner.example.com/app</saml:Audience></saml:AudienceRestriction></saml:Conditions>"#,
        r#"Recipient="https://id.example.com/federation/corp/saml/acs" NotOnOrAfter="1700000300""#,
        "",
    );
    let validated = validate_test_response(&sign_response(&unsigned))
        .expect("all audience groups match this realm");
    assert_eq!(validated.claims.subject, "subject@example.com");
}
