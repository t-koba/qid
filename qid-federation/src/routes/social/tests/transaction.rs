use super::*;

#[tokio::test]
async fn social_callback_completes_with_a_valid_transaction_and_spends_it() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture = tx_test::fixture("corp-social", "social", &base_url).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;

    let (status, body) = callback(&fixture.state, "google", Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "linked");
    assert_eq!(body["provider"], "corp-social");

    let realm = RealmId("test".to_string());
    assert_eq!(fixture.repo.list_users(&realm).await.unwrap().len(), 1);
    assert!(
        fixture
            .repo
            .get_ciam_identity_link_by_external_subject(&realm, "corp-social", "user-123")
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        fixture
            .repo
            .list_audit_events(Some(&realm), 100)
            .await
            .unwrap()
            .len(),
        2
    );

    let (status, body) = callback(&fixture.state, "google", Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_transaction");
    assert_eq!(fixture.repo.list_users(&realm).await.unwrap().len(), 1);

    server.abort();
}

#[tokio::test]
async fn social_callback_rejects_proof_failures_before_identity_effects() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture =
        tx_test::fixture_with_providers(&["corp-social", "other-social"], "social", &base_url)
            .await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;
    let (other_proof, other_cookie) =
        tx_test::issue_transaction(&fixture.state, "test", "other-social").await;

    let cases: Vec<(Option<&str>, Option<&str>, &str)> = vec![
        (None, Some(&cookie), "invalid_transaction"),
        (Some(""), Some(&cookie), "invalid_transaction"),
        (Some(&proof), None, "invalid_transaction"),
        (
            Some(&proof),
            Some("__Host-qid-federation-tx=foreign-secret"),
            "invalid_transaction",
        ),
        (
            Some(&other_proof),
            Some(&other_cookie),
            "invalid_transaction",
        ),
    ];
    for (proof, cookie, expected_error) in cases {
        let (status, body) = callback(&fixture.state, "google", proof, cookie).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], expected_error);
    }
    tx_test::assert_no_identity_effects(&fixture, "corp-social").await;
    tx_test::assert_no_identity_effects(&fixture, "other-social").await;

    server.abort();
}

#[tokio::test]
async fn social_callback_uses_transaction_provider_when_providers_share_an_alias() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture = tx_test::fixture_with_social_alias_and_issuers(
        &["corp-social", "other-social"],
        "google",
        &[
            "https://corp-social.example",
            "https://other-social.example",
        ],
        &base_url,
    )
    .await;
    let realm = RealmId("test".to_string());

    // The transaction names the unconfigured provider: fail before exchange.
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "other-social").await;
    let (status, body) = callback_with_iss(
        &fixture.state,
        "google",
        Some(&proof),
        Some(&cookie),
        Some("https://other-social.example"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "client_id_not_configured");
    tx_test::assert_no_identity_effects(&fixture, "corp-social").await;
    tx_test::assert_no_identity_effects(&fixture, "other-social").await;

    // The transaction names the configured provider: complete against it.
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;
    let (status, body) = callback_with_iss(
        &fixture.state,
        "google",
        Some(&proof),
        Some(&cookie),
        Some("https://corp-social.example"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["provider"], "corp-social");
    assert_single_corp_login(&fixture, &realm).await;

    server.abort();
}
