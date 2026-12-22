use super::*;

#[test]
fn plans_response_and_assertion_signatures() {
    let sp = import_sp_metadata(&sp_metadata()).unwrap();
    let request = test_assertion_request(&sp, test_subject(None, &[]));
    let issued = build_saml_response(&request, Some(&test_pairwise_secret())).unwrap();

    let plan = plan_saml_signatures(
        &issued,
        &sp,
        &SamlSigningPolicy {
            sign_response: true,
            sign_assertion: false,
        },
    )
    .unwrap();
    assert_eq!(
        plan.targets,
        vec![
            SamlSignatureTarget::Assertion,
            SamlSignatureTarget::Response
        ]
    );
    assert_eq!(
        plan.response_reference,
        Some(format!("#{}", issued.response_id))
    );
    assert_eq!(
        plan.assertion_reference,
        Some(format!("#{}", issued.assertion_id))
    );
}

#[test]
fn signature_plan_rejects_unsigned_saml_response_policy() {
    let mut sp = import_sp_metadata(&sp_metadata()).unwrap();
    sp.signing_certificates.clear();
    sp.encryption_certificates.clear();
    sp.want_assertions_signed = false;
    let mut request = test_assertion_request(&sp, test_subject(None, &[]));
    request.request_id = None;
    let issued = build_saml_response(&request, Some(&test_pairwise_secret())).unwrap();
    assert_bad_request(plan_saml_signatures(
        &issued,
        &sp,
        &SamlSigningPolicy {
            sign_response: false,
            sign_assertion: false,
        },
    ));
}

#[test]
fn plans_and_applies_encrypted_assertion() {
    let sp = import_sp_metadata(&sp_metadata()).unwrap();
    let request = test_assertion_request(&sp, test_subject(None, &[]));
    let issued = build_saml_response(&request, Some(&test_pairwise_secret())).unwrap();

    let plan = plan_saml_encryption(
        &issued,
        &sp,
        &SamlEncryptionPolicy {
            encrypt_assertion: true,
        },
    )
    .unwrap()
    .expect("encryption plan");
    assert_eq!(plan.assertion_id, issued.assertion_id);
    assert_eq!(plan.recipient_entity_id, sp.entity_id);
    assert_eq!(plan.encryption_certificate, test_sp_cert_body());

    let encrypted = apply_encrypted_assertion(
            &issued,
            "<saml:EncryptedAssertion><xenc:EncryptedData>cipher</xenc:EncryptedData></saml:EncryptedAssertion>",
        )
        .unwrap();
    assert!(encrypted.xml.contains("<saml:EncryptedAssertion>"));
    assert!(!encrypted.xml.contains("<saml:Assertion ID="));
    let profile = inspect_saml_response_profile(&encrypted.xml).unwrap();
    assert!(profile.assertion_ids.is_empty());
}

#[test]
fn encryption_plan_rejects_missing_sp_certificate() {
    let mut sp = import_sp_metadata(&sp_metadata()).unwrap();
    sp.encryption_certificates.clear();
    let mut request = test_assertion_request(&sp, test_subject(None, &[]));
    request.request_id = None;
    let issued = build_saml_response(&request, Some(&test_pairwise_secret())).unwrap();

    assert_bad_request(plan_saml_encryption(
        &issued,
        &sp,
        &SamlEncryptionPolicy {
            encrypt_assertion: true,
        },
    ));
    assert_eq!(
        plan_saml_encryption(
            &issued,
            &sp,
            &SamlEncryptionPolicy {
                encrypt_assertion: false,
            }
        )
        .unwrap(),
        None
    );
}

#[test]
fn encrypt_decrypt_assertion_xml_roundtrip() {
    let assertion_xml = include_str!("../../tests/fixtures/assertion-encryption-test.xml");

    let cert_body = test_sp_cert_body();
    let encrypted = encrypt_assertion_xml(assertion_xml, &cert_body).unwrap();
    assert!(encrypted.contains("EncryptedAssertion"));
    assert!(!encrypted.contains("Assertion ID="));

    let decrypted = decrypt_assertion_xml(&encrypted, TEST_SP_KEY_PEM.as_bytes()).unwrap();
    assert_eq!(decrypted, assertion_xml);
}

const UNRELATED_PRIVATE_KEY_PEM: &str =
    include_str!("../../../qid-crypto/tests/fixtures/jwe_rsa_wrong_private.pem");

fn assert_no_padding_diagnostic(error: &QidError) {
    let message = error.message().to_ascii_lowercase();
    assert!(!message.contains("rsa"));
    assert!(!message.contains("oaep"));
    assert!(!message.contains("padding"));
}

#[test]
fn decrypt_assertion_xml_classifies_malformed_private_key_as_config() {
    let assertion_xml = r#"<saml:Assertion ID="a1"/>"#;
    let encrypted = encrypt_assertion_xml(assertion_xml, &test_sp_cert_body()).unwrap();
    let invalid_utf8 = [0xff_u8];
    let invalid_pem = b"not a private key";

    for private_key in [&invalid_utf8[..], &invalid_pem[..]] {
        let error = decrypt_assertion_xml(&encrypted, private_key).unwrap_err();
        assert!(matches!(error, QidError::Config { .. }), "{error}");
    }
}

#[test]
fn decrypt_assertion_xml_rejects_bad_key_without_padding_diagnostic() {
    let assertion_xml = r#"<saml:Assertion ID="a1"/>"#;
    let cert_body = test_sp_cert_body();
    let encrypted = encrypt_assertion_xml(assertion_xml, &cert_body).unwrap();

    let error =
        decrypt_assertion_xml(&encrypted, UNRELATED_PRIVATE_KEY_PEM.as_bytes()).unwrap_err();
    assert!(matches!(error, QidError::Unauthorized { .. }));
    assert_no_padding_diagnostic(&error);
}

#[test]
fn decrypt_assertion_xml_malformed_cek_is_indistinguishable_from_wrong_key() {
    let assertion_xml = r#"<saml:Assertion ID="a1"/>"#;
    let cert_body = test_sp_cert_body();
    let encrypted = encrypt_assertion_xml(assertion_xml, &cert_body).unwrap();

    let marker = "<xenc:CipherValue>";
    let value_start = encrypted.find(marker).unwrap() + marker.len();
    let value_end = value_start
        + encrypted[value_start..]
            .find("</xenc:CipherValue>")
            .unwrap();
    let malformed = format!(
        "{}AAAA{}",
        &encrypted[..value_start],
        &encrypted[value_end..]
    );

    let error = decrypt_assertion_xml(&malformed, TEST_SP_KEY_PEM.as_bytes()).unwrap_err();
    let wrong_key_error =
        decrypt_assertion_xml(&encrypted, UNRELATED_PRIVATE_KEY_PEM.as_bytes()).unwrap_err();
    assert_eq!(error.message(), wrong_key_error.message());
    assert_no_padding_diagnostic(&error);
}

#[test]
fn decrypt_assertion_xml_rejects_garbage_xml() {
    assert_bad_request(decrypt_assertion_xml(
        "<not-encrypted/>",
        TEST_SP_KEY_PEM.as_bytes(),
    ));
}

#[test]
fn encrypt_decrypt_saml_response_roundtrip() {
    let sp = import_sp_metadata(&sp_metadata()).unwrap();
    let mut request = test_assertion_request(&sp, test_subject(None, &[]));
    request.request_id = Some("req-1".to_string());
    let issued = build_saml_response(&request, Some(&test_pairwise_secret())).unwrap();

    let encrypted = encrypt_saml_response(&issued, &test_sp_cert_body()).unwrap();
    assert!(encrypted.xml.contains("EncryptedAssertion"));
    assert!(!encrypted.xml.contains("<saml:Assertion ID="));

    let decrypted = decrypt_saml_response(&encrypted.xml, TEST_SP_KEY_PEM.as_bytes()).unwrap();
    let profile = inspect_saml_response_profile(&decrypted).unwrap();
    assert_eq!(profile.assertion_ids, vec![issued.assertion_id]);
    assert!(decrypted.contains("<saml:Assertion ID="));
    assert!(!decrypted.contains("EncryptedAssertion"));
}
