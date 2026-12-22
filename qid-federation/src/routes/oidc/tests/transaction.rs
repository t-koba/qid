use super::*;

#[tokio::test]
async fn oidc_callback_completes_with_a_valid_transaction_and_spends_it() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture = tx_test::fixture("corp-oidc", "oidc", &base_url).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

    let (status, body) = callback(&fixture.state, Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "linked");
    assert_eq!(body["provider"], "corp-oidc");

    let realm = RealmId("test".to_string());
    let users = fixture.repo.list_users(&realm).await.unwrap();
    assert_eq!(users.len(), 1);
    assert!(
        fixture
            .repo
            .get_ciam_identity_link_by_external_subject(&realm, "corp-oidc", "user-123")
            .await
            .unwrap()
            .is_some()
    );
    let audit = fixture
        .repo
        .list_audit_events(Some(&realm), 100)
        .await
        .unwrap();
    assert_eq!(audit.len(), 2);

    let (status, body) = callback(&fixture.state, Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_transaction");
    assert_eq!(fixture.repo.list_users(&realm).await.unwrap().len(), 1);
    assert_eq!(
        fixture
            .repo
            .list_audit_events(Some(&realm), 100)
            .await
            .unwrap()
            .len(),
        2
    );

    server.abort();
}

#[tokio::test]
async fn oidc_callback_rejects_proof_failures_before_identity_effects() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture =
        tx_test::fixture_with_providers(&["corp-oidc", "other-oidc"], "oidc", &base_url).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;
    let (other_proof, other_cookie) =
        tx_test::issue_transaction(&fixture.state, "test", "other-oidc").await;

    struct ProofCase<'a> {
        proof: Option<&'a str>,
        cookie: Option<&'a str>,
        issuer: Option<&'a str>,
        expected_error: &'a str,
    }
    let cases = [
        ProofCase {
            proof: None,
            cookie: Some(&cookie),
            issuer: None,
            expected_error: "invalid_transaction",
        },
        ProofCase {
            proof: Some(""),
            cookie: Some(&cookie),
            issuer: None,
            expected_error: "invalid_transaction",
        },
        ProofCase {
            proof: Some(&proof),
            cookie: None,
            issuer: None,
            expected_error: "invalid_transaction",
        },
        ProofCase {
            proof: Some(&proof),
            cookie: Some("__Host-qid-federation-tx=foreign-secret"),
            issuer: None,
            expected_error: "invalid_transaction",
        },
        // A valid proof for another configured provider selects that provider,
        // whose missing client configuration stops the exchange before writes.
        ProofCase {
            proof: Some(&other_proof),
            cookie: Some(&other_cookie),
            issuer: Some("https://provider.example.com"),
            expected_error: "client_id_not_configured",
        },
    ];
    for case in cases {
        let (status, body) =
            callback_with_iss(&fixture.state, case.proof, case.cookie, case.issuer).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], case.expected_error);
    }
    tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;
    tx_test::assert_no_identity_effects(&fixture, "other-oidc").await;

    server.abort();
}
