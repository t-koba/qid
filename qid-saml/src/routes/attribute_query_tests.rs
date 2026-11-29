//! Offline route regressions; only existing public test keys/certificates are used.
use super::*;
use crate::test_support::{TEST_SP_CERT_PEM as CERT, test_sp_cert_body};
use crate::xml::xml_escape_preserving_whitespace;
use axum::{body::Body, http::Request};
use base64::Engine as _;
use qid_core::{
    config::SamlServiceProviderConfig,
    models::User,
    tenant::{RealmId, TenantId},
    test_helpers::test_config,
};
use tower::ServiceExt;

const A: &str = "https://a.example.com/saml";
const B: &str = "https://b.example.com/saml";
const LOCAL_EMAIL: &str = "local@example.com";
const FOREIGN_EMAIL: &str = "foreign@example.com";
const IDP: &str = "https://idp.example.com/test?x=1&y=\"issuer\"";
const ESCAPED_ID: &str = "local<&\"'id";
const ESCAPED_EMAIL: &str = "local+<&\"'@example.com";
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

/// Inspect expanded names and direct children, not XML prefixes or substrings.
fn assert_attribute_result(
    body: &str,
    subject: &str,
    format: Option<&str>,
    expected_attributes: &[(&str, &str)],
) {
    assert_attribute_result_with_issuer(IDP, body, subject, format, expected_attributes);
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

async fn route_regressions<R: Repository>(repo: R) {
    for realm in ["test", "other"] {
        repo.create_realm(
            &TenantId::from("tenant-1"),
            &RealmId::from(realm),
            &format!("https://idp.example.com/{realm}"),
            None,
        )
        .await
        .unwrap();
    }
    for (id, realm, email) in [
        ("local-id", "test", LOCAL_EMAIL),
        ("foreign-id", "other", FOREIGN_EMAIL),
        (ESCAPED_ID, "test", ESCAPED_EMAIL),
    ] {
        repo.create_user(&User {
            id: id.into(),
            realm_id: realm.into(),
            email: Some(email.into()),
            email_verified: true,
            display_name: Some(PRIVATE_NAME.into()),
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    }
    // Exercise the narrow repository method directly as well as through HTTP.
    assert!(
        repo.get_user_by_id_in_realm(&RealmId::from("test"), "local-id")
            .await
            .unwrap()
            .is_some()
    );
    for id in ["foreign-id", "missing-id"] {
        assert!(
            repo.get_user_by_id_in_realm(&RealmId::from("test"), id)
                .await
                .unwrap()
                .is_none()
        );
    }
    let mut config = test_config();
    config.realms[0].issuer = IDP.into();
    config.realms[0].protocols.saml.enabled = true;
    config.realms[0].protocols.saml.service_providers = vec![
        service_provider(A, CERT.into(), &["email"]),
        service_provider("https://all.example.com/saml", CERT.into(), &[]),
        service_provider(B, crate::tests::external_ec_cert(), &[]),
    ];
    let mut other = config.realms[0].clone();
    other.id = "other".into();
    for sp in &mut other.protocols.saml.service_providers {
        sp.signing_certificates = vec![crate::tests::external_ec_cert()];
    }
    config.realms.push(other);
    let mut disabled = config.realms[0].clone();
    disabled.id = "disabled".into();
    disabled.protocols.saml.enabled = false;
    config.realms.push(disabled);
    let state = Arc::new(
        SharedState::new(
            config,
            Arc::new(repo),
            Arc::new(super::tests::TestSigner),
            serde_json::json!({}),
        )
        .unwrap(),
    );
    let app = saml_routes::<R>().with_state(state);
    // An empty Format remains a realm-local user ID lookup.
    let unsigned = query(A, "local-id", "");
    let signed = sign(&unsigned);
    let (status, body) = post_query(&app, "test", &signed).await;
    assert_eq!(status, StatusCode::OK);
    assert_attribute_result(&body, "local-id", Some(""), &[("email", LOCAL_EMAIL)]);
    // Opaque pairwise persistent NameIDs have no reverse mapping here: both a
    // raw user ID and an opaque value fail closed with no lookup or leak.
    for subject in ["local-id", "h8fZ0wLq9xN2sR4tV6bY7c"] {
        let (status, body) = post_query(
            &app,
            "test",
            &sign(&query(A, subject, crate::PERSISTENT_NAME_ID_FORMAT)),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.contains("RequestDenied"));
        assert_no_attributes(&body);
        assert!(!body.contains(subject), "failure leaked {subject}");
    }
    let without_format = unsigned.replace(" Format=\"\"", "");
    let (status, body) = post_query(&app, "test", &sign(&without_format)).await;
    assert_eq!(status, StatusCode::OK);
    assert_attribute_result(&body, "local-id", None, &[("email", LOCAL_EMAIL)]);
    // Exact verified text (including whitespace) and an arbitrary Format must
    // survive XML escaping, without replacing the subject with a stored user ID.
    let escaped_subject = format!(" \t{ESCAPED_ID} \n\r");
    let escaped_format = "urn:example:format:<&\"'\t\n\r";
    let (status, body) = post_query(
        &app,
        "test",
        &sign(&query(A, &escaped_subject, escaped_format)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_attribute_result(
        &body,
        &escaped_subject,
        Some(escaped_format),
        &[("email", ESCAPED_EMAIL)],
    );
    let (status, body) = post_query(
        &app,
        "test",
        &sign(&query("https://all.example.com/saml", "local-id", "")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_attribute_result(
        &body,
        "local-id",
        Some(""),
        &[("email", LOCAL_EMAIL), ("displayName", PRIVATE_NAME)],
    );

    let (status, body) = post_query(
        &app,
        "test",
        &sign(&query(A, LOCAL_EMAIL, EMAIL_NAME_ID_FORMAT)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_attribute_result(
        &body,
        LOCAL_EMAIL,
        Some(EMAIL_NAME_ID_FORMAT),
        &[("email", LOCAL_EMAIL)],
    );

    // KeyInfo is ignored even if it names a different certificate/key. Only
    // the configured RSA key may verify this request.
    let decoy_cert = crate::tests::external_ec_cert();
    let with_decoy_key = signed.replace(&test_sp_cert_body(), &decoy_cert);
    assert_eq!(
        post_query(&app, "test", &with_decoy_key).await.0,
        StatusCode::OK
    );
    let with_matching_key = signed.clone();
    // The same embedded certificate must not create trust in another realm.
    for (realm, xml) in [
        ("test", unsigned.replace("<!--SIGNATURE-->", "")),
        ("test", sign(&query(B, "local-id", ""))),
        ("other", with_matching_key),
        ("test", signed.replace("local-id", "foreign-id")),
        (
            "test",
            format!(
                "<AttributeQuery><AttributeValue>{PRIVATE_ATTRIBUTE}</AttributeValue></AttributeQuery>"
            ),
        ),
    ] {
        let (status, body) = post_query(&app, realm, &xml).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.contains("RequestDenied"));
        assert_no_attributes(&body);
    }
    for (subject, format) in [
        ("foreign-id", ""),
        ("missing-id", ""),
        (FOREIGN_EMAIL, EMAIL_NAME_ID_FORMAT),
        ("missing@example.com", EMAIL_NAME_ID_FORMAT),
    ] {
        let (status, body) = post_query(&app, "test", &sign(&query(A, subject, format))).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("UnknownPrincipal"));
        assert_no_attributes(&body);
        assert!(!body.contains(subject));
    }
    for realm in ["disabled", "missing"] {
        let (status, body) = post_query(&app, realm, &signed).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_no_attributes(&body);
    }

    // Signatures remain cryptographically valid for the unsigned SOAP wrapper
    // mutations; preflight must reject these instead of using a descendant.
    let duplicate = "<p:AttributeQuery ID=\"_decoy\"><s:Issuer>decoy</s:Issuer></p:AttributeQuery>";
    for xml in [
        signed
            .replace("<soap:Body>", "<soap:Body><wrapper>")
            .replace("</soap:Body>", "</wrapper></soap:Body>"),
        signed.replace("</soap:Body>", &format!("{duplicate}</soap:Body>")),
        signed.replace("</soap:Envelope>", "<soap:Body/></soap:Envelope>"),
        signed.replace(
            "<soap:Body>",
            &format!("<soap:Header>{duplicate}</soap:Header><soap:Body>"),
        ),
        signed.replace(
            "http://schemas.xmlsoap.org/soap/envelope/",
            "http://www.w3.org/2003/05/soap-envelope",
        ),
        signed.replace("<soap:Body>", "<soap:Body Id=\"_query\">"),
        signed.replace("URI=\"#_query\"", "URI=\"#_decoy\""),
        sign(&unsigned.replace(
            "</s:Subject>",
            "</s:Subject><s:Subject><s:NameID>foreign-id</s:NameID></s:Subject>",
        )),
        sign(&unsigned.replace("</s:Issuer>", "</s:Issuer><s:Issuer>decoy</s:Issuer>")),
        sign(&unsigned.replace("</s:NameID>", "</s:NameID><s:NameID>foreign-id</s:NameID>")),
        sign(&unsigned.replace(
            "</p:AttributeQuery>",
            "<s:Attribute Name=\"email\"/></p:AttributeQuery>",
        )),
    ] {
        let (status, body) = post_query(&app, "test", &xml).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_no_attributes(&body);
    }
}

#[tokio::test]
async fn attribute_query_file_route_regressions() {
    let directory = tempfile::tempdir().unwrap();
    let repo =
        qid_storage::FileRepository::new(directory.path().join("store.json").to_str().unwrap())
            .await
            .unwrap();
    repo.migrate().await.unwrap();
    route_regressions(repo).await;
}

#[tokio::test]
async fn attribute_query_sql_route_regressions() {
    let directory = tempfile::tempdir().unwrap();
    let repo = qid_storage::SqlRepository::connect(&format!(
        "sqlite:{}",
        directory.path().join("store.db").display()
    ))
    .await
    .unwrap();
    repo.migrate().await.unwrap();
    route_regressions(repo).await;
}

const PERSISTENT_ISSUER: &str = "https://persistent-idp.example.com";
const PERSISTENT_SP: &str = "https://persistent-sp.example.com/saml";
const OTHER_PERSISTENT_SP: &str = "https://other-persistent-sp.example.com/saml";
const PERSISTENT_SECRET: &str = "0123456789abcdef0123456789abcdef";
const OTHER_SECRET: &str = "fedcba9876543210fedcba9876543210";

fn persistent_sp(entity_id: &str) -> SamlServiceProviderConfig {
    SamlServiceProviderConfig {
        entity_id: entity_id.into(),
        acs_url: format!("{entity_id}/acs"),
        name_id_formats: vec![crate::PERSISTENT_NAME_ID_FORMAT.into()],
        ..service_provider(entity_id, test_sp_cert_body(), &["email"])
    }
}

fn persistent_app<R: Repository>(repo: Arc<R>, secret: Option<&str>) -> (Router, String) {
    let mut config = test_config();
    config.realms[0].issuer = PERSISTENT_ISSUER.into();
    config.realms[0].protocols.saml.enabled = true;
    config.realms[0].pairwise_subject_secret =
        secret.map(qid_core::config::PairwiseSubjectSecret::new);
    // The SSO route requires a readable signing key to bind SessionIndex even
    // when assertions are not signed; the test key is a public fixture.
    let key_path = std::env::temp_dir().join(format!(
        "qid-attribute-query-persistent-{}.pem",
        ulid::Ulid::new()
    ));
    std::fs::write(&key_path, crate::test_support::TEST_SP_KEY_PEM).unwrap();
    config.realms[0].protocols.saml.idp_signing_key_pem_path =
        Some(key_path.to_str().unwrap().into());
    config.realms[0].protocols.saml.service_providers = vec![
        persistent_sp(PERSISTENT_SP),
        persistent_sp(OTHER_PERSISTENT_SP),
    ];
    let state = Arc::new(
        SharedState::new(
            config,
            repo,
            Arc::new(super::tests::TestSigner),
            serde_json::json!({}),
        )
        .unwrap(),
    );
    let cookie_name = state
        .realm("test")
        .unwrap()
        .browser_session
        .cookie_name
        .clone();
    (saml_routes::<R>().with_state(state), cookie_name)
}

async fn issue_persistent_name_id(
    app: &Router,
    cookie_name: &str,
    issuer: &str,
    session_id: &str,
) -> String {
    let signed = crate::test_support::sign_test_document(
        &format!(
            r#"<p:AuthnRequest xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:s="urn:oasis:names:tc:SAML:2.0:assertion" ID="_authn" Version="2.0" IssueInstant="2026-10-28T00:00:00Z" Destination="https://id.example.com/saml/test/sso"><s:Issuer>{issuer}</s:Issuer><s:NameIDPolicy Format="{}"/><!--SIGNATURE--></p:AuthnRequest>"#,
            crate::PERSISTENT_NAME_ID_FORMAT
        ),
        "_authn",
    );
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/saml/test/sso")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, format!("{cookie_name}={session_id}"))
                .body(Body::from(format!(
                    "SAMLRequest={}",
                    urlencoding::encode(&base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        signed
                    ))
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let html = axum::body::to_bytes(response.into_body(), 32_768)
        .await
        .unwrap();
    let html = String::from_utf8(html.to_vec()).unwrap();
    assert_eq!(status, StatusCode::OK, "{html}");
    let encoded = html
        .split_once("name=\"SAMLResponse\" value=\"")
        .unwrap()
        .1
        .split('\"')
        .next()
        .unwrap();
    let xml = String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .unwrap(),
    )
    .unwrap();
    let doc = roxmltree::Document::parse(&xml).unwrap();
    doc.descendants()
        .find(|node| {
            node.has_tag_name((crate::verification::ASSERTION_NS, "NameID"))
                && node.attribute("Format") == Some(crate::PERSISTENT_NAME_ID_FORMAT)
        })
        .and_then(|node| node.text())
        .unwrap()
        .to_owned()
}

async fn assert_persistent_denied(app: &Router, issuer: &str, subject: &str) {
    let (status, body) = post_query(
        app,
        "test",
        &sign(&query(issuer, subject, crate::PERSISTENT_NAME_ID_FORMAT)),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("RequestDenied"));
    assert_no_attributes(&body);
    assert!(!body.contains(subject), "failure leaked {subject}");
}

async fn persistent_route_regressions<R: Repository>(repo: R) {
    let repo = Arc::new(repo);
    repo.create_realm(
        &TenantId::from("tenant-1"),
        &RealmId::from("test"),
        PERSISTENT_ISSUER,
        None,
    )
    .await
    .unwrap();
    repo.create_user(&User {
        id: "local-id".into(),
        realm_id: "test".into(),
        email: Some(LOCAL_EMAIL.into()),
        email_verified: true,
        display_name: Some(PRIVATE_NAME.into()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    let now = qid_core::util::now_seconds();
    repo.create_session(&Session {
        id: "persistent-session".into(),
        realm_id: "test".into(),
        user_id: "local-id".into(),
        auth_time: now,
        acr: None,
        amr: vec!["pwd".into()],
        idle_expires_at: now + 600,
        absolute_expires_at: now + 600,
        revoked: false,
        created_at: now,
        cnf: None,
    })
    .await
    .unwrap();
    let second_expiry = now + 900;
    repo.create_session(&Session {
        id: "persistent-session-2".into(),
        realm_id: "test".into(),
        user_id: "local-id".into(),
        auth_time: now,
        acr: None,
        amr: vec!["pwd".into()],
        idle_expires_at: second_expiry,
        absolute_expires_at: second_expiry,
        revoked: false,
        created_at: now,
        cnf: None,
    })
    .await
    .unwrap();
    let (app, cookie_name) = persistent_app(repo.clone(), Some(PERSISTENT_SECRET));
    // Both sessions must SSO successfully to the same SP with the persistent
    // format; the helper asserts HTTP 200 for each issuance.
    let issued =
        issue_persistent_name_id(&app, &cookie_name, PERSISTENT_SP, "persistent-session").await;
    assert_ne!(issued, "local-id");
    let (status, body) = post_query(
        &app,
        "test",
        &sign(&query(
            PERSISTENT_SP,
            &issued,
            crate::PERSISTENT_NAME_ID_FORMAT,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_attribute_result_with_issuer(
        PERSISTENT_ISSUER,
        &body,
        &issued,
        Some(crate::PERSISTENT_NAME_ID_FORMAT),
        &[("email", LOCAL_EMAIL)],
    );

    // Email and unformatted lookup keep their original, non-persistent path.
    let (status, body) = post_query(
        &app,
        "test",
        &sign(&query(PERSISTENT_SP, LOCAL_EMAIL, EMAIL_NAME_ID_FORMAT)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_attribute_result_with_issuer(
        PERSISTENT_ISSUER,
        &body,
        LOCAL_EMAIL,
        Some(EMAIL_NAME_ID_FORMAT),
        &[("email", LOCAL_EMAIL)],
    );
    let (status, body) =
        post_query(&app, "test", &sign(&query(PERSISTENT_SP, "local-id", ""))).await;
    assert_eq!(status, StatusCode::OK);
    assert_attribute_result_with_issuer(
        PERSISTENT_ISSUER,
        &body,
        "local-id",
        Some(""),
        &[("email", LOCAL_EMAIL)],
    );

    // The opaque value is not a raw user ID and is bound to its SP and secret.
    assert_persistent_denied(&app, PERSISTENT_SP, "local-id").await;
    assert_persistent_denied(&app, OTHER_PERSISTENT_SP, &issued).await;
    let other_sp_value = crate::persistent_name_id_value(
        PERSISTENT_ISSUER,
        "local-id",
        OTHER_PERSISTENT_SP,
        Some(&qid_core::config::PairwiseSubjectSecret::new(
            PERSISTENT_SECRET,
        )),
    )
    .unwrap();
    assert_persistent_denied(&app, PERSISTENT_SP, &other_sp_value).await;
    let other_secret_value = crate::persistent_name_id_value(
        PERSISTENT_ISSUER,
        "local-id",
        PERSISTENT_SP,
        Some(&qid_core::config::PairwiseSubjectSecret::new(OTHER_SECRET)),
    )
    .unwrap();
    assert_persistent_denied(&app, PERSISTENT_SP, &other_secret_value).await;
    assert_persistent_denied(&app, PERSISTENT_SP, "opaque-value-with-no-binding").await;

    // A realm that has lost its usable secret cannot resolve a prior binding.
    let (no_secret, _) = persistent_app(repo.clone(), None);
    assert_persistent_denied(&no_secret, PERSISTENT_SP, &issued).await;
    // A rotated secret invalidates the secret-bound reverse binding.
    let (rotated, _) = persistent_app(repo.clone(), Some(OTHER_SECRET));
    assert_persistent_denied(&rotated, PERSISTENT_SP, &issued).await;

    // A second live session of the same user re-issues the same deterministic
    // NameID: SSO succeeds again and the binding moves to that session and its
    // expiry instead of conflicting with the incumbent.
    let reissued =
        issue_persistent_name_id(&app, &cookie_name, PERSISTENT_SP, "persistent-session-2").await;
    assert_eq!(reissued, issued);
    let lookup_key = crate::persistent_lookup_key("test", PERSISTENT_SP, &issued);
    let binding = repo
        .get_saml_persistent_name_id(
            &RealmId::from("test"),
            PERSISTENT_SP,
            &lookup_key,
            qid_core::util::now_seconds(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(binding.session_id, "persistent-session-2");
    assert_eq!(binding.expires_at, second_expiry);
    assert_eq!(binding.user_id, "local-id");
    let (status, body) = post_query(
        &app,
        "test",
        &sign(&query(
            PERSISTENT_SP,
            &reissued,
            crate::PERSISTENT_NAME_ID_FORMAT,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_attribute_result_with_issuer(
        PERSISTENT_ISSUER,
        &body,
        &reissued,
        Some(crate::PERSISTENT_NAME_ID_FORMAT),
        &[("email", LOCAL_EMAIL)],
    );
    // The query follows the refreshed binding's session: revoking the first
    // session leaves the still-live second session's binding usable.
    assert!(
        repo.revoke_session("persistent-session", Some("test"))
            .await
            .unwrap()
    );
    let (status, body) = post_query(
        &app,
        "test",
        &sign(&query(
            PERSISTENT_SP,
            &reissued,
            crate::PERSISTENT_NAME_ID_FORMAT,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_attribute_result_with_issuer(
        PERSISTENT_ISSUER,
        &body,
        &reissued,
        Some(crate::PERSISTENT_NAME_ID_FORMAT),
        &[("email", LOCAL_EMAIL)],
    );
    // Both expiry and revocation of the bound session end usability.
    assert!(
        repo.update_session_idle_expiry("persistent-session-2", now - 1, Some("test"))
            .await
            .unwrap()
    );
    assert_persistent_denied(&app, PERSISTENT_SP, &reissued).await;
    assert!(
        repo.update_session_idle_expiry("persistent-session-2", second_expiry, Some("test"))
            .await
            .unwrap()
    );
    assert!(
        repo.revoke_session("persistent-session-2", Some("test"))
            .await
            .unwrap()
    );
    assert_persistent_denied(&app, PERSISTENT_SP, &reissued).await;
}

#[tokio::test]
async fn attribute_query_file_persistent_round_trip() {
    let directory = tempfile::tempdir().unwrap();
    let repo =
        qid_storage::FileRepository::new(directory.path().join("store.json").to_str().unwrap())
            .await
            .unwrap();
    repo.migrate().await.unwrap();
    persistent_route_regressions(repo).await;
}

#[tokio::test]
async fn attribute_query_sql_persistent_round_trip() {
    let directory = tempfile::tempdir().unwrap();
    let repo = qid_storage::SqlRepository::connect(&format!(
        "sqlite:{}",
        directory.path().join("store.db").display()
    ))
    .await
    .unwrap();
    repo.migrate().await.unwrap();
    persistent_route_regressions(repo).await;
}
