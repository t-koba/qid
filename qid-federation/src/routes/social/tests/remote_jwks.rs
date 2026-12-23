use super::*;

#[tokio::test]
async fn social_callback_verifies_remote_jwks_without_inline_jwks() {
    let (base_url, server) =
        tx_test::remote_jwks_provider_stub(tx_test::LOOPBACK_ID_TOKEN_KID).await;
    let fixture = tx_test::fixture_with_remote_jwks("corp-social", "social", &base_url).await;
    assert!(
        fixture.state.config.realms[0]
            .protocols
            .federation
            .inbound_providers[0]
            .jwks
            .is_none(),
        "remote path must run without inline JWKS"
    );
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
            .get_ciam_identity_link_by_external_subject(
                &realm,
                "corp-social",
                tx_test::LOOPBACK_ID_TOKEN_SUB
            )
            .await
            .unwrap()
            .is_some(),
        "valid remote JWKS links the expected subject"
    );

    let key = crate::jwks::jwks_cache_key("test", "corp-social");
    let cached = fixture
        .state
        .shared_cache
        .get(&key)
        .expect("remote JWKS is cached");
    let envelope: serde_json::Value =
        serde_json::from_slice(&cached).expect("cached envelope is JSON");
    assert_eq!(
        envelope["uri_digest"].as_str(),
        Some(crate::jwks::jwks_uri_digest(&format!("{base_url}/jwks")).as_str())
    );
    assert!(envelope["jwks"]["keys"].as_array().is_some());
    assert_eq!(envelope["cache_ttl_seconds"], 300);

    server.abort();
}

#[tokio::test]
async fn social_callback_rejects_remote_unknown_kid_before_identity_effects() {
    let (base_url, server) = tx_test::remote_jwks_provider_stub("unknown-kid").await;
    let fixture = tx_test::fixture_with_remote_jwks("corp-social", "social", &base_url).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;

    let (status, body) = callback(&fixture.state, "google", Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(body["error"], "id_token_verification_failed");
    tx_test::assert_no_identity_effects(&fixture, "corp-social").await;

    server.abort();
}

#[tokio::test]
async fn social_callback_rejects_malformed_remote_jwks_before_identity_effects() {
    let (base_url, server) =
        tx_test::malformed_jwks_provider_stub(tx_test::LOOPBACK_ID_TOKEN_KID).await;
    let fixture = tx_test::fixture_with_remote_jwks("corp-social", "social", &base_url).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;

    let (status, body) = callback(&fixture.state, "google", Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(body["error"], "id_token_verification_failed");
    tx_test::assert_no_identity_effects(&fixture, "corp-social").await;

    server.abort();
}

#[tokio::test]
async fn social_callback_rejects_failing_remote_jwks_before_identity_effects() {
    let (base_url, server) =
        tx_test::failing_jwks_provider_stub(tx_test::LOOPBACK_ID_TOKEN_KID).await;
    let fixture = tx_test::fixture_with_remote_jwks("corp-social", "social", &base_url).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;

    let (status, body) = callback(&fixture.state, "google", Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(body["error"], "id_token_verification_failed");
    tx_test::assert_no_identity_effects(&fixture, "corp-social").await;

    server.abort();
}
