//! Offline route regressions; only existing public test keys/certificates are used.
use super::*;
use crate::test_support::test_sp_cert_body;
use axum::{body::Body, http::Request};
use qid_core::{
    config::SamlServiceProviderConfig,
    models::User,
    tenant::{RealmId, TenantId},
    test_helpers::test_config,
};
use tower::ServiceExt;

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
