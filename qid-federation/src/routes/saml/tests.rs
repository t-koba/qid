use super::*;

#[test]
fn saml_timestamp_parser_keeps_epoch_seconds_and_validates_rfc3339() {
    assert!(matches!(
        parse_saml_timestamp("1700000000"),
        Ok(1_700_000_000)
    ));
    assert!(matches!(
        parse_saml_timestamp("2024-02-29T23:59:59.123Z"),
        Ok(1_709_251_199)
    ));
    assert!(matches!(
        parse_saml_timestamp("2016-12-31T23:59:59Z"),
        Ok(1_483_228_799)
    ));
    assert!(matches!(
        parse_saml_timestamp("2017-01-01T00:00:00Z"),
        Ok(1_483_228_800)
    ));
    assert!(matches!(
        parse_saml_timestamp("2016-12-31T23:59:59.999999999Z"),
        Ok(1_483_228_799)
    ));

    for invalid in [
        "2026-02-30T00:00:00Z",
        "2026-01-01-extraT00:00:00Z",
        "2026-01-01T00:00:00:garbageZ",
        "2026-01-01T00:00:00.not-a-fractionZ",
        "2147483647-12-31T00:00:00Z",
        "1969-12-31T23:59:59Z",
        "2026-03-02T00:00:00+00:00",
        "2024-02-29T23:59:60Z",
        "2016-12-31T23:59:60Z",
        "2016-12-31T23:59:60.1Z",
        "2016-12-31T23:59:60.999999999Z",
    ] {
        assert!(
            parse_saml_timestamp(invalid).is_err(),
            "invalid timestamp must be rejected: {invalid}"
        );
    }
}

const TEST_CERT: &str = include_str!("../../../../qid-saml/tests/data/test-sp.crt");
const TEST_KEY: &str = include_str!("../../../../qid-saml/tests/data/test-sp.key");

fn provider() -> InboundIdentityProvider {
    InboundIdentityProvider {
        id: "partner-saml".to_string(),
        kind: crate::InboundProviderKind::Saml,
        issuer: "https://idp.partner.example/metadata".to_string(),
        enabled: true,
        domains: vec!["partner.example".to_string()],
        social_provider: None,
        client_id: None,
        client_secret: None,
        token_url: None,
        userinfo_url: None,
        jit_provisioning: true,
        account_linking: true,
        claim_mappings: Vec::new(),
        jwks_uri: None,
        jwks: None,
        saml_signing_certificates: vec![TEST_CERT.to_string()],
        trusted_audiences: Vec::new(),
        kerberos_spnego: None,
    }
}

fn unsigned_response(audience: &str) -> String {
    response_with_subject_confirmation_data(
        audience,
        r#"Recipient="https://id.example.com/federation/corp/saml/acs" NotOnOrAfter="1700000300""#,
    )
}

fn response_with_subject_confirmation_data(
    audience: &str,
    confirmation_data_attrs: &str,
) -> String {
    response_with_conditions(
        &format!(
            r#"<saml:Conditions NotBefore="1699999990" NotOnOrAfter="1700000300"><saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions>"#
        ),
        confirmation_data_attrs,
        "",
    )
}

fn response_with_conditions(
    conditions_xml: &str,
    confirmation_data_attrs: &str,
    extra_xml: &str,
) -> String {
    format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="resp-1" Version="2.0" IssueInstant="1700000000" Destination="https://id.example.com/federation/corp/saml/acs">
  <saml:Issuer>https://idp.partner.example/metadata</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  <saml:Assertion ID="assert-1" Version="2.0" IssueInstant="1700000000">
    <saml:Issuer>https://idp.partner.example/metadata</saml:Issuer>
    <saml:Subject>
      <saml:NameID>subject@example.com</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData {confirmation_data_attrs}/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    {conditions_xml}
    <saml:AttributeStatement>
      <saml:Attribute Name="email"><saml:AttributeValue>subject@example.com</saml:AttributeValue></saml:Attribute>
    </saml:AttributeStatement>{extra_xml}
  </saml:Assertion>
</samlp:Response>"#
    )
}

fn sign_response(unsigned: &str) -> String {
    sign_target(unsigned, "assert-1")
}

fn sign_target(unsigned: &str, id: &str) -> String {
    qid_saml::sign_saml_document_with_key(
        unsigned,
        if id == "assert-1" {
            qid_saml::SamlSigningElement::Assertion
        } else {
            qid_saml::SamlSigningElement::Response
        },
        id,
        qid_saml::SamlXmlSignatureAlgorithm::RsaSha256,
        TEST_KEY.as_bytes(),
    )
    .unwrap()
}

fn signed_response(audience: &str) -> String {
    sign_response(&unsigned_response(audience))
}

fn signed_response_with_extra_condition(condition: &str) -> String {
    let unsigned = unsigned_response("https://id.example.com/realms/corp").replace(
        "</saml:Conditions>",
        &format!("{condition}</saml:Conditions>"),
    );
    sign_response(&unsigned)
}

fn validate_test_response(xml: &str) -> Result<ValidatedSamlAcsResponse, QidError> {
    validate_saml_acs_response(
        xml,
        &provider(),
        "https://id.example.com/realms/corp",
        "https://id.example.com/federation/corp/saml/acs",
        1_700_000_000,
        60,
    )
}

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

/// Test cache with a manually advanced clock for deterministic TTL probes.
struct ManualClockCache {
    now: std::sync::Mutex<u64>,
    store: std::sync::Mutex<std::collections::HashMap<String, (Vec<u8>, u64)>>,
}

impl ManualClockCache {
    fn new(now: u64) -> Self {
        Self {
            now: std::sync::Mutex::new(now),
            store: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Move the manual clock forward; entries expire lazily on access.
    fn advance(&self, now: u64) {
        *self.now.lock().unwrap() = now;
    }
}

impl qid_core::cache::SharedCache for ManualClockCache {
    fn get(&self, key: &str) -> Option<Vec<u8>> {
        let now = *self.now.lock().unwrap();
        let store = self.store.lock().unwrap();
        store
            .get(key)
            .filter(|(_, expires_at)| *expires_at > now)
            .map(|(value, _)| value.clone())
    }

    fn set(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> qid_core::QidResult<()> {
        let now = *self.now.lock().unwrap();
        self.store
            .lock()
            .unwrap()
            .insert(key.to_string(), (value, now.saturating_add(ttl_seconds)));
        Ok(())
    }

    fn set_if_absent(
        &self,
        key: &str,
        value: Vec<u8>,
        ttl_seconds: u64,
    ) -> qid_core::QidResult<bool> {
        if self.get(key).is_some() {
            return Ok(false);
        }
        self.set(key, value, ttl_seconds)?;
        Ok(true)
    }

    fn delete(&self, key: &str) {
        self.store.lock().unwrap().remove(key);
    }

    fn take(&self, key: &str) -> Option<Vec<u8>> {
        let now = *self.now.lock().unwrap();
        let mut store = self.store.lock().unwrap();
        let live = store
            .get(key)
            .is_some_and(|(_, expires_at)| *expires_at > now);
        if live {
            store.remove(key).map(|(value, _)| value)
        } else {
            None
        }
    }
}

#[test]
fn acs_replay_survives_through_skew_acceptance_window() {
    // Nominal expiry 1100 with 60s skew: acceptance at 1099 records, and an
    // identical presentation at 1102 still validates (within skew) so it
    // must still be rejected as replay even though raw expiry has passed.
    let audience = "https://id.example.com/realms/corp";
    let acs_url = "https://id.example.com/federation/corp/saml/acs";
    let provider = provider();
    let unsigned = response_with_conditions(
        &format!(
            r#"<saml:Conditions NotBefore="1000" NotOnOrAfter="1100"><saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions>"#
        ),
        r#"Recipient="https://id.example.com/federation/corp/saml/acs" NotOnOrAfter="1100""#,
        "",
    );
    let signed = sign_response(&unsigned);
    let first = validate_saml_acs_response(&signed, &provider, audience, acs_url, 1_099, 60)
        .expect("presentation before nominal expiry must validate");
    assert_eq!(first.expires_at, 1_100);
    let inner = std::sync::Arc::new(ManualClockCache::new(1_099));
    let cache = qid_core::cache::DpopState::with_cache(inner.clone());
    record_saml_acs_replay(&cache, "corp", &provider.id, &first, 1_099, 60)
        .expect("first presentation must record");
    inner.advance(1_102);
    let second = validate_saml_acs_response(&signed, &provider, audience, acs_url, 1_102, 60)
        .expect("identical response within skew must still validate");
    let err = record_saml_acs_replay(&cache, "corp", &provider.id, &second, 1_102, 60).unwrap_err();
    assert!(err.message().contains("already been used"));
}

#[test]
fn acs_replay_detects_same_assertion_under_new_response_id() {
    let signed = signed_response_with_extra_condition("<saml:OneTimeUse/>");
    let first =
        validate_test_response(&signed).expect("first presentation with OneTimeUse must validate");
    let cache = qid_core::cache::DpopState::new();
    record_saml_acs_replay(&cache, "corp", &provider().id, &first, 1_700_000_000, 60)
        .expect("first presentation must record");
    // Same signed assertion, only the unsigned Response ID relabelled.
    let relabelled = signed.replace("ID=\"resp-1\"", "ID=\"resp-2\"");
    let second = validate_test_response(&relabelled)
        .expect("relabelled response still validates the same assertion");
    assert_eq!(second.assertion_id, first.assertion_id);
    assert_ne!(second.response_id, first.response_id);
    let err = record_saml_acs_replay(&cache, "corp", &provider().id, &second, 1_700_000_000, 60)
        .unwrap_err();
    assert!(err.message().contains("already been used"));
}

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
