use super::*;

#[test]
fn element_matching_uses_expanded_names_not_prefixes() {
    for (namespace, names) in [
        (SAML_PROTOCOL_NS, &["Response", "StatusCode"][..]),
        (
            SAML_ASSERTION_NS,
            &[
                "Assertion",
                "Issuer",
                "Conditions",
                "OneTimeUse",
                "AudienceRestriction",
                "Audience",
                "SubjectConfirmation",
                "SubjectConfirmationData",
                "NameID",
                "Attribute",
                "AttributeValue",
            ][..],
        ),
        (
            XMLDSIG_NS,
            &["Signature", "Reference", "SignatureMethod"][..],
        ),
    ] {
        for name in names {
            for xml in [
                format!(r#"<alternate:{name} xmlns:alternate="{namespace}"/>"#),
                format!(r#"<{name} xmlns="{namespace}"/>"#),
            ] {
                let doc = Document::parse(&xml).unwrap();
                assert!(is_element(doc.root_element(), namespace, name));
            }
            for xml in [
                format!(r#"<alternate:{name} xmlns:alternate="urn:example:not-saml"/>"#),
                format!("<{name}/>"),
            ] {
                let doc = Document::parse(&xml).unwrap();
                assert!(!is_element(doc.root_element(), namespace, name));
            }
        }
    }
}

#[test]
fn issuer_extraction_requires_saml_namespaces() {
    let xml = unsigned_response("https://id.example.com/realms/corp");
    for (namespace, expected_error) in [
        (SAML_PROTOCOL_NS, "root element"),
        (SAML_ASSERTION_NS, "Issuer is required"),
    ] {
        let foreign = xml.replace(namespace, "urn:example:not-saml");
        let err = extract_saml_response_issuer(&foreign).unwrap_err();
        assert!(err.message().contains(expected_error), "{err}");
    }
    let unqualified = xml.replace("samlp:", "").replace("saml:", "");
    assert!(extract_saml_response_issuer(&unqualified).is_err());
}

#[test]
fn acs_validation_accepts_alternate_namespace_prefixes() {
    let unsigned = unsigned_response("https://id.example.com/realms/corp")
        .replace("samlp:", "protocol:")
        .replace("xmlns:samlp=", "xmlns:protocol=")
        .replace("saml:", "identity:")
        .replace("xmlns:saml=", "xmlns:identity=");
    let signed = sign_response(&unsigned);
    assert_eq!(
        extract_saml_response_issuer(&signed).unwrap(),
        provider().issuer
    );
    let validated = validate_test_response(&signed)
        .expect("namespace URIs, not prefixes, identify SAML and XMLDSig elements");
    assert_eq!(validated.claims.subject, "subject@example.com");
    assert_eq!(
        validated.claims.claims["email"],
        serde_json::json!("subject@example.com")
    );
}

#[test]
fn acs_validation_ignores_foreign_namespace_claims() {
    let unsigned = unsigned_response("https://id.example.com/realms/corp")
            .replace(
                "<saml:NameID>",
                r#"<foreign:NameID xmlns:foreign="urn:example:not-saml">foreign-subject</foreign:NameID><saml:NameID>"#,
            )
            .replace(
                r#"<saml:Attribute Name="email">"#,
                r#"<foreign:Attribute xmlns:foreign="urn:example:not-saml" Name="injected"><foreign:AttributeValue>foreign-claim</foreign:AttributeValue></foreign:Attribute><saml:Attribute Name="email"><foreign:AttributeValue xmlns:foreign="urn:example:not-saml">foreign-email</foreign:AttributeValue>"#,
            );
    let validated = validate_test_response(&sign_response(&unsigned))
        .expect("foreign claims must not shadow SAML assertion claims");
    assert_eq!(validated.claims.subject, "subject@example.com");
    assert_eq!(
        validated.claims.claims["email"],
        serde_json::json!("subject@example.com")
    );
    assert!(!validated.claims.claims.contains_key("injected"));
}

#[test]
fn acs_validation_requires_xmldsig_namespaces() {
    let signed = signed_response("https://id.example.com/realms/corp");
    for (name, expected_error) in [
        ("Signature", "exactly one XML signature"),
        ("Reference", "Reference URI is required"),
        ("SignatureMethod", "SignatureMethod Algorithm is required"),
    ] {
        let foreign = signed.replacen(
            &format!("<ds:{name} "),
            &format!(r#"<ds:{name} xmlns:ds="urn:example:not-saml" "#),
            1,
        );
        // Signature already declares ds, so replace that declaration
        // rather than introducing a duplicate namespace attribute.
        let foreign = foreign.replace(
            r#"xmlns:ds="urn:example:not-saml" xmlns:ds="http://www.w3.org/2000/09/xmldsig#""#,
            r#"xmlns:ds="urn:example:not-saml""#,
        );
        let err = validate_test_response(&foreign).unwrap_err();
        assert!(err.message().contains(expected_error), "{name}: {err}");
    }
}

#[test]
fn acs_validation_rejects_wrong_namespace_audience_elements() {
    for (name, suffix, expected_error) in [
        ("Conditions", " ", "exactly one direct Conditions"),
        ("AudienceRestriction", ">", "unsupported condition element"),
        ("Audience", ">", "AudienceRestriction"),
    ] {
        // Rebinding Conditions also rebinds its AudienceRestriction and
        // Audience descendants. The other cases exercise each boundary.
        let unsigned = unsigned_response("https://id.example.com/realms/corp").replacen(
            &format!("<saml:{name}{suffix}"),
            &format!(r#"<saml:{name} xmlns:saml="urn:example:not-saml"{suffix}"#),
            1,
        );
        let signed = sign_response(&unsigned);
        let public_key = qid_saml::cert_pem_to_public_key_pem_from_pem(TEST_CERT).unwrap();
        qid_saml::verify_saml_xml_signature_for(
            qid_saml::SamlSignatureInputs {
                document: &signed,
                public_key_pem: public_key.as_bytes(),
                profile: qid_saml::SamlXmlSignatureAlgorithm::RsaSha256,
            },
            qid_saml::SignedSamlElement::Assertion,
        )
        .expect("wrong-namespace fixture must have a valid signature");
        let err = validate_test_response(&signed)
            .expect_err("foreign namespace must not satisfy the audience requirement");
        assert!(err.message().contains(expected_error), "{name}: {err}");
    }
}
