use super::*;

#[test]
fn acs_validation_rejects_unsupported_conditions() {
    for (condition, name) in [
        (
            r#"<saml:Condition xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:custom="urn:example:custom-condition" xsi:type="custom:ApprovalRequired"/>"#,
            "Condition",
        ),
        (
            r#"<saml:ProxyRestriction Count="0"><saml:Audience>https://id.example.com/realms/corp</saml:Audience></saml:ProxyRestriction>"#,
            "ProxyRestriction",
        ),
    ] {
        let err =
            validate_test_response(&signed_response_with_extra_condition(condition)).unwrap_err();
        assert!(
            err.message()
                .contains(&format!("unsupported condition element: {name}")),
            "{err}"
        );
    }
}

#[test]
fn acs_validation_rejects_conditions_outside_clock_skew() {
    for (not_before, not_on_or_after, expected_error) in [
        (
            "1700000061",
            "1700000300",
            "SAML Conditions is not yet valid",
        ),
        ("1699999990", "1699999940", "SAML Conditions has expired"),
    ] {
        let unsigned = unsigned_response("https://id.example.com/realms/corp").replace(
            r#"<saml:Conditions NotBefore="1699999990" NotOnOrAfter="1700000300">"#,
            &format!(
                r#"<saml:Conditions NotBefore="{not_before}" NotOnOrAfter="{not_on_or_after}">"#
            ),
        );
        let err = validate_test_response(&sign_response(&unsigned)).unwrap_err();
        assert!(
            matches!(&err, QidError::BadRequest { message } if message == expected_error),
            "{err}"
        );
    }
}

#[test]
fn acs_validation_requires_exactly_one_direct_conditions() {
    let unsigned = unsigned_response("https://id.example.com/realms/corp");
    for xml in [
        unsigned.replace("</saml:Conditions>", "</saml:Conditions><saml:Conditions/>"),
        unsigned
            .replace("<saml:Conditions ", "<saml:Advice><saml:Conditions ")
            .replace("</saml:Conditions>", "</saml:Conditions></saml:Advice>"),
    ] {
        let err = validate_test_response(&sign_response(&xml)).unwrap_err();
        assert!(
            matches!(&err, QidError::BadRequest { message }
                    if message == "SAML Assertion must contain exactly one direct Conditions element"),
            "{err}"
        );
    }
}
