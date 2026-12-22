use super::*;

#[test]
fn parses_and_validates_logout_request() {
    let form = SamlPostBindingForm {
        saml_request: STANDARD.encode(logout_request_xml()),
        relay_state: Some("/app/logout".to_string()),
    };
    let req = parse_post_binding_logout_request(&form, &SamlRelayStatePolicy::default()).unwrap();
    assert_eq!(req.id, "logout-123");
    assert_eq!(req.issuer, "https://sp.example.com/metadata");
    assert_eq!(
        req.destination.as_deref(),
        Some("https://idp.example.com/saml/corp/slo")
    );
    assert_eq!(req.name_id.as_deref(), Some("alice@example.com"));
    assert_eq!(req.session_indexes, vec!["sid-1"]);
    assert_eq!(req.relay_state.as_deref(), Some("/app/logout"));

    let sp = import_sp_metadata(&sp_metadata()).unwrap();
    let profile =
        validate_logout_request_for_sp(&req, &sp, Some("https://idp.example.com/saml/corp/slo"))
            .unwrap();
    assert_eq!(profile.reference_uri.as_deref(), Some("#logout-123"));
    assert_eq!(
        profile.signing_certificate.as_deref(),
        Some(test_sp_cert_body().as_str())
    );
}

#[test]
fn builds_logout_response_and_post_binding_form() {
    let issued = build_saml_logout_response(
        "https://idp.example.com/realms/corp",
        "https://sp.example.com/slo",
        "logout-123",
        1_000,
    )
    .unwrap();
    assert!(issued.response_id.starts_with("logout_resp_"));
    assert_eq!(issued.in_response_to, "logout-123");
    assert_eq!(issued.destination, "https://sp.example.com/slo");
    assert!(issued.xml.contains("<samlp:LogoutResponse"));
    assert!(
        issued
            .xml
            .contains("Destination=\"https://sp.example.com/slo\"")
    );
    assert!(issued.xml.contains("InResponseTo=\"logout-123\""));
    assert!(
        issued
            .xml
            .contains("urn:oasis:names:tc:SAML:2.0:status:Success")
    );

    let post =
        build_saml_logout_post_response(&issued, "https://sp.example.com/slo", Some("/done"));
    assert_eq!(post.acs_url, "https://sp.example.com/slo");
    assert_eq!(post.relay_state.as_deref(), Some("/done"));
    assert!(post.html.contains("name=\"SAMLResponse\""));
    assert!(post.html.contains("name=\"RelayState\""));
    let decoded = STANDARD.decode(post.saml_response.as_bytes()).unwrap();
    let decoded = String::from_utf8(decoded).unwrap();
    assert_eq!(decoded, issued.xml);

    assert_bad_request(build_saml_logout_response(
        "https://idp.example.com/realms/corp",
        "",
        "logout-123",
        1_000,
    ));
}

#[test]
fn logout_request_validation_is_fail_closed() {
    let sp = import_sp_metadata(&sp_metadata()).unwrap();
    let wrong_destination = logout_request_xml().replace(
        "https://idp.example.com/saml/corp/slo",
        "https://idp.example.com/saml/other/slo",
    );
    assert_logout_request_rejected(&wrong_destination, &sp);

    let wrong_reference = logout_request_xml().replace("URI=\"#logout-123\"", "URI=\"#other\"");
    assert_logout_request_rejected(&wrong_reference, &sp);

    let untrusted_cert =
        logout_request_xml().replace(&test_sp_cert_body()[..18], "MIIBuntrustedcertif");
    assert_logout_request_rejected(&untrusted_cert, &sp);

    let duplicate = logout_request_xml().replace(
        "</samlp:LogoutRequest>",
        "<samlp:LogoutRequest ID=\"logout-456\"></samlp:LogoutRequest></samlp:LogoutRequest>",
    );
    assert_bad_request(inspect_saml_logout_request(&duplicate, None));
}
