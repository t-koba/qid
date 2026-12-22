use super::*;

#[test]
fn inspects_response_profile_and_rejects_wrapping_shapes() {
    let response = include_str!("../../tests/fixtures/response-profile-test.xml");
    let profile = inspect_saml_response_profile(response).unwrap();
    assert_eq!(profile.response_id.as_deref(), Some("resp1"));
    assert_eq!(profile.assertion_ids, vec!["assert1"]);
    assert_eq!(profile.in_response_to.as_deref(), Some("req1"));

    let duplicate_id = response.replace("ID=\"assert1\"", "ID=\"resp1\"");
    assert_bad_request(inspect_saml_response_profile(&duplicate_id));

    let multiple_assertions = response.replace(
            "</samlp:Response>",
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="assert2"/></samlp:Response>"#,
        );
    assert_bad_request(inspect_saml_response_profile(&multiple_assertions));
}

#[test]
fn validates_saml_bearer_assertion_profile() {
    let now = 1_700_000_000;
    let unsigned = include_str!("../../tests/fixtures/bearer-assertion-profile-test.xml")
        .replace("{now}", &now.to_string());
    let assertion = crate::test_support::sign_test_document(&unsigned, "assert-bearer-1");
    let validated = validate_saml_bearer_assertion(
        &assertion,
        &["https://id.example.com/oauth2/token"],
        "https://id.example.com/oauth2/token",
        now,
        60,
        &[TEST_SP_CERT_PEM.to_string()],
    )
    .expect("SAML bearer assertion should validate");
    assert_eq!(validated.name_id.value, "subject@example.com");
    assert_eq!(validated.issuer, "https://issuer.example.com");
    assert_eq!(validated.expires_at, 1_700_000_300);
    assert_eq!(validated.auth_time, Some(now));

    let issuer_unsigned = unsigned.replace(
        "<saml:Audience>https://id.example.com/oauth2/token</saml:Audience>",
        "<saml:Audience>https://id.example.com</saml:Audience>",
    );
    let issuer_assertion =
        crate::test_support::sign_test_document(&issuer_unsigned, "assert-bearer-1");
    let issuer_validated = validate_saml_bearer_assertion(
        &issuer_assertion,
        &["https://id.example.com"],
        "https://id.example.com/oauth2/token",
        now,
        60,
        &[TEST_SP_CERT_PEM.to_string()],
    )
    .expect("authorization-server issuer is a valid grant audience");
    assert_eq!(
        issuer_validated.audience,
        "https://id.example.com/oauth2/token"
    );

    assert_bearer_rejected(&assertion, "https://other.example.com/token", now);

    let conflicting_unsigned = unsigned.replace(
        "</saml:AudienceRestriction>",
        "</saml:AudienceRestriction>\n    <saml:AudienceRestriction><saml:Audience>https://other.example.com/audience</saml:Audience></saml:AudienceRestriction>",
    );
    let conflicting_assertion =
        crate::test_support::sign_test_document(&conflicting_unsigned, "assert-bearer-1");
    assert_bearer_rejected(
        &conflicting_assertion,
        "https://id.example.com/oauth2/token",
        now,
    );
}

#[test]
fn rejects_malformed_saml_bearer_authn_instant() {
    let now = 1_700_000_000;
    let unsigned = include_str!("../../tests/fixtures/bearer-assertion-profile-test.xml")
        .replace(r#"AuthnInstant="{now}""#, r#"AuthnInstant="not-a-date""#)
        .replace("{now}", &now.to_string());
    let assertion = crate::test_support::sign_test_document(&unsigned, "assert-bearer-1");
    let error = validate_saml_bearer_assertion(
        &assertion,
        &["https://id.example.com/oauth2/token"],
        "https://id.example.com/oauth2/token",
        now,
        60,
        &[TEST_SP_CERT_PEM.to_string()],
    )
    .expect_err("SAML bearer assertion with malformed AuthnInstant should be rejected");
    assert!(
        matches!(&error, QidError::BadRequest { message } if message.contains("AuthnInstant")),
        "expected BadRequest mentioning AuthnInstant, got {error:?}"
    );
}

#[test]
fn rejects_empty_saml_bearer_issuer_and_subject() {
    let assertion = unsigned_bearer_assertion();
    let unsigned_variants = [
        assertion.replace(
            "<saml:Issuer>https://issuer.example.com</saml:Issuer>",
            "<saml:Issuer> </saml:Issuer>",
        ),
        assertion.replace(
            "<saml:NameID>subject@example.com</saml:NameID>",
            "<saml:NameID> </saml:NameID>",
        ),
    ];

    for unsigned in unsigned_variants {
        let signed = sign_bearer_assertion(&unsigned);
        assert_bearer_rejected(
            &signed,
            "https://id.example.com/oauth2/token",
            1_700_000_000,
        );
    }
}

#[test]
fn rejects_unsupported_saml_bearer_condition() {
    for condition in ["<saml:Condition/>", "<saml:OneTimeUse/>"] {
        let unsigned = unsigned_bearer_assertion().replace(
            "</saml:Conditions>",
            &format!("{condition}</saml:Conditions>"),
        );
        let assertion = sign_bearer_assertion(&unsigned);
        assert_bearer_rejected(
            &assertion,
            "https://id.example.com/oauth2/token",
            1_700_000_000,
        );
    }
}

#[test]
fn rejects_duplicate_saml_bearer_conditions_with_expired_second_element() {
    let unsigned = unsigned_bearer_assertion().replace(
        "</saml:Assertion>",
        "<saml:Conditions NotOnOrAfter=\"1600000000\"><saml:AudienceRestriction><saml:Audience>https://id.example.com/oauth2/token</saml:Audience></saml:AudienceRestriction></saml:Conditions></saml:Assertion>",
    );
    let assertion = sign_bearer_assertion(&unsigned);
    assert_bearer_rejected(
        &assertion,
        "https://id.example.com/oauth2/token",
        1_700_000_000,
    );
}

#[test]
fn rejects_saml_bearer_subject_confirmation_data_not_before() {
    let unsigned = unsigned_bearer_assertion().replace(
        "Recipient=\"https://id.example.com/oauth2/token\"",
        "Recipient=\"https://id.example.com/oauth2/token\" NotBefore=\"1699999990\"",
    );
    let assertion = sign_bearer_assertion(&unsigned);
    assert_bearer_rejected(
        &assertion,
        "https://id.example.com/oauth2/token",
        1_700_000_000,
    );
}
