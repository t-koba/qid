use super::*;

pub(crate) fn pairwise_attribute(xml: &str) -> Option<String> {
    let doc = roxmltree::Document::parse(xml).unwrap();
    doc.descendants()
        .find(|node| {
            node.has_tag_name(("urn:oasis:names:tc:SAML:2.0:assertion", "Attribute"))
                && node.attribute("Name") == Some("urn:oasis:names:tc:SAML:attribute:pairwise-id")
        })
        .and_then(|node| {
            node.children()
                .find(|child| {
                    child.has_tag_name(("urn:oasis:names:tc:SAML:2.0:assertion", "AttributeValue"))
                })
                .and_then(|value| value.text().map(str::to_string))
        })
}

fn pairwise_id_for(
    request: &SamlAssertionRequest,
    secret: &PairwiseSubjectSecret,
) -> Option<String> {
    let issued = build_saml_response(request, Some(secret)).unwrap();
    pairwise_attribute(&issued.xml)
}

#[test]
fn pairwise_id_is_stable_and_bound_to_issuer_user_sp_and_secret() {
    let sp = import_sp_metadata(&sp_metadata()).unwrap();
    let mut request = test_assertion_request(&sp, test_subject(None, &[]));
    let secret = test_pairwise_secret();
    let pairwise_id = pairwise_id_for(&request, &secret).unwrap();
    assert_eq!(pairwise_id, pairwise_id_for(&request, &secret).unwrap());
    assert_eq!(pairwise_id.len(), 22);
    assert!(
        pairwise_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    );

    request.sp_entity_id = "https://other.example.com/metadata".to_string();
    assert_ne!(pairwise_id, pairwise_id_for(&request, &secret).unwrap());
    request.sp_entity_id = sp.entity_id.clone();
    request.issuer = "https://idp.example.com/realms/other".to_string();
    assert_ne!(pairwise_id, pairwise_id_for(&request, &secret).unwrap());
    request.issuer = "https://idp.example.com/realms/corp".to_string();
    request.subject.user_id = "user-2".to_string();
    assert_ne!(pairwise_id, pairwise_id_for(&request, &secret).unwrap());
    request.subject.user_id = "user-1".to_string();
    let other_secret = PairwiseSubjectSecret::new("fedcba9876543210fedcba9876543210");
    assert_ne!(
        pairwise_id,
        pairwise_id_for(&request, &other_secret).unwrap()
    );
}

#[test]
fn saml_pairwise_id_differs_from_oidc_ppid_for_same_inputs() {
    let sp = import_sp_metadata(&sp_metadata()).unwrap();
    let request = test_assertion_request(&sp, test_subject(None, &[]));
    let secret = test_pairwise_secret();
    let saml_id = pairwise_id_for(&request, &secret).unwrap();
    let oidc_ppid = qid_core::util::compute_pairwise_sub(
        &request.subject.user_id,
        &request.sp_entity_id,
        &request.issuer,
        secret.as_bytes(),
    );
    assert_ne!(saml_id, oidc_ppid);
}

#[test]
fn pairwise_id_release_fails_closed_without_usable_secret() {
    let sp = import_sp_metadata(&sp_metadata()).unwrap();
    let request = test_assertion_request(&sp, test_subject(None, &[]));
    let err = build_saml_response(&request, None).unwrap_err();
    assert!(matches!(err, QidError::Config { .. }), "{err:?}");
    let message = err.to_string();
    assert!(message.contains("pairwise_subject_secret"), "{message}");
    assert!(message.contains(&request.issuer), "{message}");
    assert!(message.contains("req-123"), "{message}");

    let short_secret = PairwiseSubjectSecret::new("too-short");
    let err = build_saml_response(&request, Some(&short_secret)).unwrap_err();
    assert!(matches!(err, QidError::Config { .. }), "{err:?}");
    assert!(!err.to_string().contains("too-short"), "{err:?}");
}

#[test]
fn pairwise_id_excluded_from_release_needs_no_secret() {
    let sp = import_sp_metadata(&sp_metadata()).unwrap();
    let mut request = test_assertion_request(&sp, test_subject(None, &[]));
    request.attribute_release_policy = vec!["subject-id".to_string(), "email".to_string()];
    let issued = build_saml_response(&request, None).unwrap();
    assert!(pairwise_attribute(&issued.xml).is_none());
    assert!(
        issued
            .xml
            .contains("urn:oasis:names:tc:SAML:attribute:subject-id")
    );
    assert!(issued.xml.contains("alice@example.com"));
}
