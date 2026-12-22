use super::*;

#[tokio::test]
async fn oidc_callback_rejects_issuer_mismatch_before_identity_effects() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture = tx_test::fixture("corp-oidc", "oidc", &base_url).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

    let (status, body) = callback_with_iss(
        &fixture.state,
        Some(&proof),
        Some(&cookie),
        Some("https://other.example"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("authorization response issuer mismatch"),
        "{body}"
    );
    tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;

    // A fresh proof with the exact configured issuer still completes.
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;
    let (status, body) = callback_with_iss(
        &fixture.state,
        Some(&proof),
        Some(&cookie),
        Some("https://provider.example.com"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["provider"], "corp-oidc");

    server.abort();
}

#[tokio::test]
async fn oidc_callback_requires_iss_for_provider_advertising_rfc9207() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture = tx_test::fixture_with_issuer_support("corp-oidc", "oidc", &base_url, true).await;

    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;
    let (status, body) = callback_with_iss(&fixture.state, Some(&proof), Some(&cookie), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("authorization response issuer required by provider configuration"),
        "{body}"
    );
    tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;

    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;
    let (status, body) = callback_with_iss(
        &fixture.state,
        Some(&proof),
        Some(&cookie),
        Some("https://provider.example.com"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["provider"], "corp-oidc");
    let realm = RealmId("test".to_string());
    assert_eq!(fixture.repo.list_users(&realm).await.unwrap().len(), 1);
    assert!(
        fixture
            .repo
            .get_ciam_identity_link_by_external_subject(&realm, "corp-oidc", "user-123")
            .await
            .unwrap()
            .is_some()
    );

    server.abort();
}

#[tokio::test]
async fn oidc_callback_requires_matching_issuer_for_a_shared_target() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture = tx_test::fixture_with_issuers(
        &["corp-oidc", "other-oidc"],
        &["https://corp.example", "https://other.example"],
        "oidc",
        &base_url,
    )
    .await;

    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;
    let (status, body) = callback(&fixture.state, Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("authorization response issuer required"),
        "{body}"
    );
    tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;
    tx_test::assert_no_identity_effects(&fixture, "other-oidc").await;

    // Another provider's issuer is not accepted for the selected provider.
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;
    let (status, body) = callback_with_iss(
        &fixture.state,
        Some(&proof),
        Some(&cookie),
        Some("https://other.example"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("authorization response issuer mismatch"),
        "{body}"
    );
    tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;

    // The selected provider's issuer binds correctly and completes.
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;
    let (status, body) = callback_with_iss(
        &fixture.state,
        Some(&proof),
        Some(&cookie),
        Some("https://corp.example"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["provider"], "corp-oidc");

    server.abort();
}

#[tokio::test]
async fn oidc_callback_shared_target_without_issuer_is_rejected_before_exchange() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture = tx_test::fixture_with_issuers(
        &["corp-oidc", "other-oidc"],
        &["https://corp.example", "https://other.example"],
        "oidc",
        &base_url,
    )
    .await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/callback",
        Some(&proof),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("authorization response issuer required"),
        "{body}"
    );
    tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;
    tx_test::assert_no_identity_effects(&fixture, "other-oidc").await;

    server.abort();
}

#[tokio::test]
async fn oidc_callback_provider_path_without_issuer_completes_for_selected_provider() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture = tx_test::fixture_with_issuers(
        &["corp-oidc", "other-oidc"],
        &["https://corp.example", "https://other.example"],
        "oidc",
        &base_url,
    )
    .await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/corp-oidc/callback",
        Some(&proof),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "linked");
    assert_eq!(body["provider"], "corp-oidc");

    let realm = qid_core::tenant::RealmId("test".to_string());
    assert_eq!(fixture.repo.list_users(&realm).await.unwrap().len(), 1);
    assert!(
        fixture
            .repo
            .get_ciam_identity_link_by_external_subject(&realm, "corp-oidc", "user-123")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        fixture
            .repo
            .get_ciam_identity_link_by_external_subject(&realm, "other-oidc", "user-123")
            .await
            .unwrap()
            .is_none()
    );

    server.abort();
}

#[tokio::test]
async fn oidc_callback_provider_path_for_another_provider_rejects_before_exchange() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture = tx_test::fixture_with_issuers(
        &["corp-oidc", "other-oidc"],
        &["https://corp.example", "https://other.example"],
        "oidc",
        &base_url,
    )
    .await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/other-oidc/callback",
        Some(&proof),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "provider_mismatch");
    tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;
    tx_test::assert_no_identity_effects(&fixture, "other-oidc").await;

    // A matching path still requires an exact issuer when one is supplied.
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;
    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/corp-oidc/callback",
        Some(&proof),
        Some(&cookie),
        Some("https://other.example"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("authorization response issuer mismatch"),
        "{body}"
    );
    tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;

    server.abort();
}

#[tokio::test]
async fn oidc_callback_mixed_oidc_kinds_requires_issuer_on_shared_target() {
    let (base_url, server) = tx_test::provider_stub().await;
    let mut fixture = tx_test::fixture_with_issuers(
        &["corp-entra", "corp-oidc"],
        &["https://entra.example", "https://corp.example"],
        "oidc",
        &base_url,
    )
    .await;
    set_provider_kinds(&mut fixture, &["entra_id", "oidc"]);

    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-entra").await;
    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/callback",
        Some(&proof),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("authorization response issuer required"),
        "{body}"
    );
    tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;
    tx_test::assert_no_identity_effects(&fixture, "corp-entra").await;

    // A matching issuer still binds the entra_id provider on the shared path.
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-entra").await;
    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/callback",
        Some(&proof),
        Some(&cookie),
        Some("https://entra.example"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["provider"], "corp-entra");

    server.abort();
}

#[tokio::test]
async fn oidc_callback_provider_path_without_issuer_completes_for_entra_id_provider() {
    let (base_url, server) = tx_test::provider_stub().await;
    let mut fixture = tx_test::fixture_with_issuers(
        &["corp-entra", "corp-oidc"],
        &["https://entra.example", "https://corp.example"],
        "oidc",
        &base_url,
    )
    .await;
    set_provider_kinds(&mut fixture, &["entra_id", "oidc"]);

    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-entra").await;
    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/corp-entra/callback",
        Some(&proof),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "linked");
    assert_eq!(body["provider"], "corp-entra");
    assert_eq!(body["provider_kind"], "entra_id");

    let realm = RealmId("test".to_string());
    assert_eq!(fixture.repo.list_users(&realm).await.unwrap().len(), 1);
    assert!(
        fixture
            .repo
            .get_ciam_identity_link_by_external_subject(&realm, "corp-entra", "user-123")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        fixture
            .repo
            .get_ciam_identity_link_by_external_subject(&realm, "corp-oidc", "user-123")
            .await
            .unwrap()
            .is_none()
    );

    server.abort();
}

#[tokio::test]
async fn oidc_callback_provider_path_redirect_uri_survives_url_parsing() {
    // An accepted id that needs percent-encoding must still produce a
    // callback URL that parses back to the exact provider path.
    const PROVIDER_ID: &str = "corp+oidc";
    assert!(qid_core::config::is_stable_provider_id(PROVIDER_ID));

    let (base_url, redirect_uri, server) = tx_test::recording_provider_stub().await;
    let fixture = tx_test::fixture(PROVIDER_ID, "oidc", &base_url).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", PROVIDER_ID).await;

    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/corp%2Boidc/callback",
        Some(&proof),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["provider"], PROVIDER_ID);

    let redirect_uri = redirect_uri
        .lock()
        .expect("redirect mutex")
        .clone()
        .expect("callback posts redirect_uri to the token endpoint");
    let url = url::Url::parse(&redirect_uri).expect("absolute redirect_uri");
    assert_eq!(
        url.path(),
        "/federation/test/oidc/corp%2Boidc/callback",
        "callback path: {redirect_uri}"
    );

    server.abort();
}

#[tokio::test]
async fn oidc_callback_rejects_social_provider_selection_before_exchange() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture = tx_test::fixture("corp-social", "social", &base_url).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;

    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/callback",
        Some(&proof),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "provider_kind_mismatch");
    tx_test::assert_no_identity_effects(&fixture, "corp-social").await;

    server.abort();
}
