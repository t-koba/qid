use super::*;

#[test]
fn parses_post_binding_authn_request_and_validates_sp() {
    let form = SamlPostBindingForm {
        saml_request: STANDARD.encode(authn_request_xml()),
        relay_state: Some("/app/home".to_string()),
    };
    let req = parse_post_binding_authn_request(&form, &SamlRelayStatePolicy::default()).unwrap();
    assert_eq!(req.id, "req-123");
    assert_eq!(req.issuer, "https://sp.example.com/metadata");
    assert_eq!(
        req.assertion_consumer_service_url.as_deref(),
        Some("https://sp.example.com/acs")
    );
    assert_eq!(
        req.destination.as_deref(),
        Some("https://idp.example.com/saml/corp/sso")
    );
    assert_eq!(
        req.protocol_binding.as_deref(),
        Some("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST")
    );
    assert_eq!(
        req.name_id_policy_format.as_deref(),
        Some(EMAIL_NAME_ID_FORMAT)
    );
    assert!(req.force_authn);
    assert!(!req.is_passive);
    assert_eq!(req.relay_state.as_deref(), Some("/app/home"));

    let sp = import_sp_metadata(&sp_metadata()).unwrap();
    validate_authn_request_for_sp(&req, &sp, Some("https://idp.example.com/saml/corp/sso"))
        .unwrap();
    let signature = validate_authn_request_signature_profile(&req, &sp).unwrap();
    assert_eq!(signature.reference_uri.as_deref(), Some("#req-123"));
    assert_eq!(
        signature.signing_certificate.as_deref(),
        Some(test_sp_cert_body().as_str())
    );
}

#[test]
fn authn_request_validation_rejects_unsafe_or_mismatched_inputs() {
    let sp = import_sp_metadata(&sp_metadata()).unwrap();
    let invalid_relay = SamlPostBindingForm {
        saml_request: STANDARD.encode(authn_request_xml()),
        relay_state: Some("https://evil.example".to_string()),
    };
    assert_bad_request(parse_post_binding_authn_request(
        &invalid_relay,
        &SamlRelayStatePolicy::default(),
    ));

    let bad_binding = authn_request_xml().replace(
        "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
        "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
    );
    assert_authn_request_rejected(&bad_binding, &sp);

    let bad_acs = authn_request_xml().replace(
        "https://sp.example.com/acs",
        "https://sp.example.com/other-acs",
    );
    assert_authn_request_rejected(&bad_acs, &sp);

    let duplicate = authn_request_xml().replace(
        "</samlp:AuthnRequest>",
        "<samlp:AuthnRequest ID=\"req-456\"></samlp:AuthnRequest></samlp:AuthnRequest>",
    );
    assert_bad_request(inspect_saml_authn_request(&duplicate, None));
}

#[test]
fn authn_request_signature_profile_is_fail_closed() {
    let sp = import_sp_metadata(&sp_metadata()).unwrap();
    let signed = authn_request_xml();
    let stripped = signed.replacen("<ds:Signature", "<ds:XSignature", 1);
    let mut stripped = stripped.replacen("</ds:Signature>", "</ds:XSignature>", 1);
    if let Some(pos) = stripped.find("</ds:XSignature>") {
        stripped.replace_range(pos..pos + "</ds:XSignature>".len(), "");
    }
    assert_authn_signature_rejected(&stripped, &sp);

    let wrong_reference = authn_request_xml().replace("URI=\"#req-123\"", "URI=\"#other\"");
    assert_authn_signature_rejected(&wrong_reference, &sp);

    let untrusted_cert =
        authn_request_xml().replace(&test_sp_cert_body()[..18], "MIIBuntrustedcertif");
    assert_authn_signature_rejected(&untrusted_cert, &sp);

    let insecure_digest =
        authn_request_xml().replace("http://www.w3.org/2001/04/xmlenc#sha256", "md5");
    assert_bad_request(inspect_saml_authn_request(&insecure_digest, None));

    let insecure_signature =
        authn_request_xml().replace("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", "md5");
    assert_bad_request(inspect_saml_authn_request(&insecure_signature, None));
}
