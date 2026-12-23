//! Offline route regressions; only existing public test keys/certificates are used.
use super::*;
use crate::test_support::{TEST_SP_CERT_PEM as CERT, test_sp_cert_body};
use qid_core::{
    models::User,
    tenant::{RealmId, TenantId},
    test_helpers::test_config,
};

const B: &str = "https://b.example.com/saml";

const IDP: &str = "https://idp.example.com/test?x=1&y=\"issuer\"";

const ESCAPED_ID: &str = "local<&\"'id";

const ESCAPED_EMAIL: &str = "local+<&\"'@example.com";

/// Inspect expanded names and direct children, not XML prefixes or substrings.
fn assert_attribute_result(
    body: &str,
    subject: &str,
    format: Option<&str>,
    expected_attributes: &[(&str, &str)],
) {
    assert_attribute_result_with_issuer(IDP, body, subject, format, expected_attributes);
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
