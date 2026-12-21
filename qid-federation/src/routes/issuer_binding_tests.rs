use super::verify_authorization_response_issuer;

#[test]
fn issuer_check_accepts_exact_match_and_unambiguous_absence() {
    assert!(
        verify_authorization_response_issuer(
            Some("https://login.example"),
            "https://login.example",
            false,
            false,
        )
        .is_ok()
    );
    assert!(
        verify_authorization_response_issuer(None, "https://login.example", false, false).is_ok()
    );
    assert!(
        verify_authorization_response_issuer(
            Some("https://login.example"),
            "https://login.example",
            false,
            true,
        )
        .is_ok()
    );
}

#[test]
fn issuer_check_requires_iss_when_provider_advertises_support() {
    let error = verify_authorization_response_issuer(None, "https://login.example", false, true)
        .unwrap_err();
    assert!(
        error
            .message()
            .contains("authorization response issuer required by provider configuration"),
        "{error}"
    );
    assert!(
        verify_authorization_response_issuer(None, "https://login.example", true, true)
            .unwrap_err()
            .message()
            .contains("authorization response issuer required by provider configuration")
    );
}

#[test]
fn issuer_check_rejects_mismatch_and_ambiguous_absence() {
    let expected = "https://login.example";
    let cases = [
        (
            Some("https://login.example/"),
            false,
            false,
            "authorization response issuer mismatch",
        ),
        (
            Some("https://other.example"),
            true,
            true,
            "authorization response issuer mismatch",
        ),
        (
            None,
            true,
            false,
            "authorization response issuer required for this callback target",
        ),
    ];
    for (received, ambiguous, supported, message) in cases {
        let error = verify_authorization_response_issuer(received, expected, ambiguous, supported)
            .unwrap_err();
        assert!(error.message().contains(message), "{error}");
    }
}
