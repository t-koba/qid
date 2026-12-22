use super::*;
use crate::routes::is_active_session_for_realm;
use axum::http::{HeaderMap, header};
use base64::{Engine, engine::general_purpose::STANDARD};
use qid_core::config::{PairwiseSubjectSecret, SamlServiceProviderConfig};
use qid_core::models::{Session, User};
use qid_http::extract_cookie;

pub(crate) use crate::test_support::sign_saml_test_document;
pub(crate) fn external_ec_cert() -> String {
    roxmltree::Document::parse(include_str!(
        "../../tests/fixtures/vgi-saml-signed-response-ecdsa.xml"
    ))
    .unwrap()
    .descendants()
    .find(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "X509Certificate")))
    .unwrap()
    .text()
    .unwrap()
    .split_whitespace()
    .collect()
}
use crate::test_support::{
    TEST_SP_CERT_PEM, TEST_SP_KEY_PEM, sign_test_document, test_sp_cert_body,
};

pub(crate) fn assert_bad_request<T>(result: Result<T, QidError>) {
    assert!(matches!(result, Err(QidError::BadRequest { .. })));
}
pub(crate) fn assert_bad_request_with_context<T: std::fmt::Debug>(
    result: Result<T, QidError>,
    context: &str,
) {
    assert!(
        matches!(result, Err(QidError::BadRequest { .. })),
        "{context}: {result:?}"
    );
}

fn assert_xsw_rejected(xml: &str, context: &str) {
    assert_bad_request_with_context(inspect_xml_signature_profile(xml, "AuthnRequest"), context);
}

fn test_session(acr: Option<&str>, amr: &[&str]) -> Session {
    Session {
        id: "sid-1".to_string(),
        realm_id: "corp".to_string(),
        user_id: "user-1".to_string(),
        auth_time: 1_000,
        acr: acr.map(str::to_string),
        amr: amr.iter().map(|method| (*method).to_string()).collect(),
        idle_expires_at: qid_core::util::now_seconds() + 300,
        absolute_expires_at: qid_core::util::now_seconds() + 3_600,
        revoked: false,
        created_at: 1_000,
        cnf: None,
    }
}

fn test_subject(display_name: Option<&str>, groups: &[&str]) -> SamlSubject {
    SamlSubject {
        user_id: "user-1".to_string(),
        email: Some("alice@example.com".to_string()),
        display_name: display_name.map(str::to_string),
        groups: groups.iter().map(|group| (*group).to_string()).collect(),
    }
}

fn test_pairwise_secret() -> PairwiseSubjectSecret {
    PairwiseSubjectSecret::new("0123456789abcdef0123456789abcdef")
}

fn test_assertion_request(
    sp: &SamlServiceProviderMetadata,
    subject: SamlSubject,
) -> SamlAssertionRequest {
    SamlAssertionRequest {
        issuer: "https://idp.example.com/realms/corp".to_string(),
        sp_entity_id: sp.entity_id.clone(),
        acs_url: sp.acs_url.clone(),
        request_id: Some("req-123".to_string()),
        subject,
        name_id_format: EMAIL_NAME_ID_FORMAT.to_string(),
        issued_at: 1_000,
        not_on_or_after: 1_300,
        session_index: None,
        attribute_release_policy: Vec::new(),
    }
}

fn assert_bearer_rejected(assertion: &str, audience: &str, now: u64) {
    assert_bad_request(validate_saml_bearer_assertion(
        assertion,
        &[audience],
        audience,
        now,
        60,
        &[TEST_SP_CERT_PEM.to_string()],
    ));
}

fn assert_authn_request_rejected(xml: &str, sp: &SamlServiceProviderMetadata) {
    let request = inspect_saml_authn_request(xml, None).unwrap();
    assert_bad_request(validate_authn_request_for_sp(
        &request,
        sp,
        Some("https://idp.example.com/saml/corp/sso"),
    ));
}

fn assert_authn_signature_rejected(xml: &str, sp: &SamlServiceProviderMetadata) {
    let request = inspect_saml_authn_request(xml, None).unwrap();
    assert_bad_request(validate_authn_request_signature_profile(&request, sp));
}

fn assert_logout_request_rejected(xml: &str, sp: &SamlServiceProviderMetadata) {
    let request = inspect_saml_logout_request(xml, None).unwrap();
    assert_bad_request(validate_logout_request_for_sp(
        &request,
        sp,
        Some("https://idp.example.com/saml/corp/slo"),
    ));
}

fn sp_metadata() -> String {
    let cert_body = test_sp_cert_body();
    let raw = include_str!("../../tests/fixtures/sp-metadata-test.xml");
    raw.replace("CERT_BODY_PLACEHOLDER", &cert_body)
}

fn authn_request_xml() -> String {
    sign_test_document(
        include_str!("../../tests/fixtures/authn-request-test.xml"),
        "req-123",
    )
}

fn logout_request_xml() -> String {
    sign_test_document(
        include_str!("../../tests/fixtures/logout-request-test.xml"),
        "logout-123",
    )
}

fn unsigned_bearer_assertion() -> &'static str {
    include_str!("../../tests/fixtures/unsigned-bearer-assertion-test.xml")
}

fn sign_bearer_assertion(unsigned: &str) -> String {
    crate::test_support::sign_test_document(unsigned, "assert-bearer-regression")
}

mod authn_request;
mod logout;
mod metadata;
mod name_id;
mod pairwise;
mod response_validation;
mod session_response;
mod signing;
mod xsw;
