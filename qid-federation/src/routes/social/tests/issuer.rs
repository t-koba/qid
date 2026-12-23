use super::*;

#[tokio::test]
async fn social_callback_requires_iss_for_provider_advertising_rfc9207() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture =
        tx_test::fixture_with_issuer_support("corp-social", "social", &base_url, true).await;

    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;
    let (status, body) =
        callback_with_iss(&fixture.state, "google", Some(&proof), Some(&cookie), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("authorization response issuer required by provider configuration"),
        "{body}"
    );
    tx_test::assert_no_identity_effects(&fixture, "corp-social").await;

    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;
    let (status, body) = callback_with_iss(
        &fixture.state,
        "google",
        Some(&proof),
        Some(&cookie),
        Some("https://provider.example.com"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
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

    server.abort();
}

#[tokio::test]
async fn social_callback_requires_matching_issuer_for_a_shared_alias() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture =
        tx_test::fixture_with_social_alias(&["corp-social", "other-social"], "google", &base_url)
            .await;

    for (issuer, message) in [
        (None, "authorization response issuer required"),
        (
            Some("https://other.example"),
            "authorization response issuer mismatch",
        ),
    ] {
        let (proof, cookie) =
            tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;
        let (status, body) = callback_with_iss(
            &fixture.state,
            "google",
            Some(&proof),
            Some(&cookie),
            issuer,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().unwrap().contains(message), "{body}");
    }
    tx_test::assert_no_identity_effects(&fixture, "corp-social").await;
    tx_test::assert_no_identity_effects(&fixture, "other-social").await;

    server.abort();
}

#[tokio::test]
async fn social_callback_shared_alias_without_issuer_rejects_alias_path() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture =
        tx_test::fixture_with_social_alias(&["corp-social", "other-social"], "google", &base_url)
            .await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;

    let (status, body) = callback(&fixture.state, "google", Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("authorization response issuer required"),
        "{body}"
    );
    tx_test::assert_no_identity_effects(&fixture, "corp-social").await;
    tx_test::assert_no_identity_effects(&fixture, "other-social").await;

    server.abort();
}

#[tokio::test]
async fn social_callback_shared_alias_without_issuer_completes_via_canonical_id_path() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture = tx_test::fixture_with_social_alias(
        &["corp-social", "other-social"],
        "other-social",
        &base_url,
    )
    .await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "other-social").await;

    let (status, body) =
        callback(&fixture.state, "other-social", Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("authorization response issuer required"),
        "{body}"
    );

    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "other-social").await;
    let (status, body) =
        callback_for_provider(&fixture.state, "other-social", Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["provider"], "other-social");
    let realm = RealmId("test".to_string());
    assert_eq!(fixture.repo.list_users(&realm).await.unwrap().len(), 1);
    assert!(
        fixture
            .repo
            .get_ciam_identity_link_by_external_subject(&realm, "other-social", "user-123")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        fixture
            .repo
            .get_ciam_identity_link_by_external_subject(&realm, "corp-social", "user-123")
            .await
            .unwrap()
            .is_none()
    );

    server.abort();
}

#[tokio::test]
async fn social_callback_shared_alias_equal_to_a_canonical_id_requires_issuer() {
    let (base_url, server) = tx_test::provider_stub().await;
    // Both providers use the selected provider's canonical id as their
    // alias, so the alias callback target is shared.
    let fixture = tx_test::fixture_with_social_alias_and_issuers(
        &["corp-social", "other-social"],
        "corp-social",
        &[
            "https://corp-social.example",
            "https://other-social.example",
        ],
        &base_url,
    )
    .await;
    let realm = RealmId("test".to_string());

    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;
    let (status, body) = callback(&fixture.state, "corp-social", Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("authorization response issuer required for this callback target"),
        "{body}"
    );
    tx_test::assert_no_identity_effects(&fixture, "corp-social").await;
    tx_test::assert_no_identity_effects(&fixture, "other-social").await;

    // A canonical path must not accept a proof selected by that shared
    // alias alone.
    let (alias_proof, alias_cookie) =
        tx_test::issue_transaction(&fixture.state, "test", "other-social").await;
    let (status, body) = callback_for_provider(
        &fixture.state,
        "corp-social",
        Some(&alias_proof),
        Some(&alias_cookie),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "social_provider_mismatch");
    tx_test::assert_no_identity_effects(&fixture, "other-social").await;

    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;
    let (status, body) = callback_with_iss(
        &fixture.state,
        "corp-social",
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
