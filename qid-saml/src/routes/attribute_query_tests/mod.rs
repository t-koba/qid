//! Offline route regressions; only existing public test keys/certificates are used.
use super::*;
use crate::xml::xml_escape_preserving_whitespace;
use axum::{body::Body, http::Request};
use base64::Engine as _;
use qid_core::config::SamlServiceProviderConfig;
use tower::ServiceExt;

const A: &str = "https://a.example.com/saml";

const LOCAL_EMAIL: &str = "local@example.com";

const FOREIGN_EMAIL: &str = "foreign@example.com";

const PRIVATE_NAME: &str = "Private Display Name";

const PRIVATE_ATTRIBUTE: &str = "private-attribute-value";

fn service_provider(
    entity_id: &str,
    certificate: String,
    release: &[&str],
) -> SamlServiceProviderConfig {
    SamlServiceProviderConfig {
        entity_id: entity_id.into(),
        signing_certificates: vec![certificate],
        attribute_release_policy: release.iter().map(|name| (*name).into()).collect(),
        ..Default::default()
    }
}

fn query(issuer: &str, subject: &str, format: &str) -> String {
    format!(
        r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:s="urn:oasis:names:tc:SAML:2.0:assertion"><soap:Body><p:AttributeQuery ID="_query" Version="2.0" IssueInstant="2026-10-17T00:00:00Z"><s:Issuer>{}</s:Issuer><!--SIGNATURE--><s:Subject><s:NameID Format="{}">{}</s:NameID></s:Subject></p:AttributeQuery></soap:Body></soap:Envelope>"#,
        xml_escape_preserving_whitespace(issuer),
        xml_escape_preserving_whitespace(format),
        xml_escape_preserving_whitespace(subject)
    )
}

fn sign(xml: &str) -> String {
    crate::test_support::sign_test_document(xml, "_query")
}

async fn post_query(app: &Router, realm: &str, xml: &str) -> (StatusCode, String) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/saml/{realm}/attribute-query"))
                .header(header::CONTENT_TYPE, "text/xml")
                .body(Body::from(xml.to_owned()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 32_768)
        .await
        .unwrap();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

fn assert_no_attributes(body: &str) {
    for private in [
        LOCAL_EMAIL,
        FOREIGN_EMAIL,
        PRIVATE_NAME,
        "AttributeStatement",
        "AttributeValue",
        "local-id",
        "foreign-id",
        "_query",
        PRIVATE_ATTRIBUTE,
    ] {
        assert!(!body.contains(private), "failure leaked {private}");
    }
}

fn assert_attribute_result_with_issuer(
    issuer: &str,
    body: &str,
    subject: &str,
    format: Option<&str>,
    expected_attributes: &[(&str, &str)],
) {
    const SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
    const PROTOCOL: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
    const SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
    fn child<'a, 'input>(
        parent: roxmltree::Node<'a, 'input>,
        ns: &str,
        name: &str,
    ) -> roxmltree::Node<'a, 'input> {
        let children: Vec<_> = parent
            .children()
            .filter(|n| n.has_tag_name((ns, name)))
            .collect();
        assert_eq!(children.len(), 1, "expected one direct {name}");
        children[0]
    }
    let doc = roxmltree::Document::parse(body).unwrap();
    let envelope = doc.root_element();
    assert!(envelope.has_tag_name((SOAP, "Envelope")));
    let soap_body = child(envelope, SOAP, "Body");
    let response = child(soap_body, PROTOCOL, "Response");
    assert_eq!(response.attribute("InResponseTo"), Some("_query"));
    assert_eq!(child(response, SAML, "Issuer").text(), Some(issuer));
    let status = child(response, PROTOCOL, "Status");
    assert_eq!(
        child(status, PROTOCOL, "StatusCode").attribute("Value"),
        Some("urn:oasis:names:tc:SAML:2.0:status:Success")
    );
    let assertion = child(response, SAML, "Assertion");
    assert_eq!(child(assertion, SAML, "Issuer").text(), Some(issuer));
    let response_id = response.attribute("ID").unwrap();
    let assertion_id = assertion.attribute("ID").unwrap();
    assert_ne!(response_id, assertion_id);
    for node in [response, assertion] {
        let id = node.attribute("ID").unwrap();
        assert!(id.starts_with('_') && id.len() > 1);
        assert_eq!(node.attribute("Version"), Some("2.0"));
        let instant = node.attribute("IssueInstant").unwrap();
        assert!(instant.contains('T') && instant.ends_with('Z'));
        for name in ["ID", "Version", "IssueInstant"] {
            assert!(
                node.attributes()
                    .any(|a| a.name() == name && a.namespace().is_none())
            );
        }
        assert_eq!(
            doc.descendants()
                .filter(|n| n.attribute("ID") == Some(id))
                .count(),
            1
        );
    }
    let name_id = child(child(assertion, SAML, "Subject"), SAML, "NameID");
    assert_eq!(name_id.text(), Some(subject));
    assert_eq!(name_id.attribute("Format"), format);
    let statement = child(assertion, SAML, "AttributeStatement");
    // No bare AttributeStatement under Response, nor any extra result statements.
    assert_eq!(
        doc.descendants()
            .filter(|n| n.has_tag_name((SAML, "AttributeStatement")))
            .count(),
        1
    );
    let attributes: Vec<_> = statement.children().filter(|n| n.is_element()).collect();
    assert_eq!(attributes.len(), expected_attributes.len());
    assert_eq!(
        doc.descendants()
            .filter(|n| n.has_tag_name((SAML, "Attribute")))
            .count(),
        attributes.len()
    );
    for (attribute, (name, value)) in attributes.iter().zip(expected_attributes) {
        assert!(attribute.has_tag_name((SAML, "Attribute")));
        assert_eq!(attribute.attribute("Name"), Some(*name));
        assert_eq!(
            child(*attribute, SAML, "AttributeValue").text(),
            Some(*value)
        );
    }
    let display_name_released = expected_attributes.iter().any(|a| a.0 == "displayName");
    assert_eq!(body.contains(PRIVATE_NAME), display_name_released);
    assert_eq!(body.contains("displayName"), display_name_released);
    // These assertions remain unsigned; structure coverage is not XMLDSig validation.
    assert!(
        !doc.descendants()
            .any(|n| n.has_tag_name((crate::verification::DSIG_NS, "Signature")))
    );
}

mod basic;
mod persistent;
