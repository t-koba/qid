use super::*;

#[test]
fn acs_validation_rejects_subject_confirmation_not_before() {
    let unsigned = response_with_subject_confirmation_data(
        "https://id.example.com/realms/corp",
        r#"Recipient="https://id.example.com/federation/corp/saml/acs" NotBefore="1700000100" NotOnOrAfter="1700000300""#,
    );
    let err = validate_test_response(&sign_response(&unsigned)).unwrap_err();
    assert!(err.message().contains("SubjectConfirmationData NotBefore"));
}

#[test]
fn acs_validation_rejects_missing_subject_confirmation_expiry() {
    let unsigned = response_with_subject_confirmation_data(
        "https://id.example.com/realms/corp",
        r#"Recipient="https://id.example.com/federation/corp/saml/acs""#,
    );
    let signed = sign_response(&unsigned);
    let err = validate_test_response(&signed).unwrap_err();
    assert!(err.message().contains("NotOnOrAfter"));
}
