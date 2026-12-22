use super::*;

#[tokio::test]
async fn non_string_id_token_fails_instead_of_falling_back_to_userinfo() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture = tx_test::fixture("corp-oidc", "oidc", &base_url).await;
    let provider = providers_from_config(
        &fixture.state.config.realms[0]
            .protocols
            .federation
            .inbound_providers,
    )
    .into_iter()
    .next()
    .expect("configured test provider");
    let result = resolve_claims_from_token_response(
        &fixture.state,
        "test",
        &provider,
        &serde_json::json!({"id_token": null, "access_token": "stub-access-token"}),
        &fixture.state.config.realms[0]
            .protocols
            .federation
            .jwks_fetch,
        fixture.state.config.realms[0]
            .protocols
            .federation
            .provider_response_max_bytes,
    )
    .await;
    assert!(
        matches!(result, Err(ResolveClaimsError::Verification(_))),
        "a malformed ID token must not fall back to the available userinfo endpoint"
    );
    server.abort();
}

#[tokio::test]
async fn oidc_callback_verifies_loopback_id_token_and_links_subject() {
    let (base_url, jwks, server) =
        tx_test::id_token_provider_stub(tx_test::LOOPBACK_ID_TOKEN_KID).await;
    let fixture = tx_test::fixture_with_jwks("corp-oidc", "oidc", &base_url, jwks).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/callback",
        Some(&proof),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "linked");
    assert_eq!(body["provider"], "corp-oidc");
    let local_user_id = body["local_user_id"]
        .as_str()
        .expect("linked response carries a local user id");
    assert!(!local_user_id.is_empty());

    let realm = RealmId("test".to_string());
    let users = fixture.repo.list_users(&realm).await.unwrap();
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].id, local_user_id);
    let link = fixture
        .repo
        .get_ciam_identity_link_by_external_subject(
            &realm,
            "corp-oidc",
            tx_test::LOOPBACK_ID_TOKEN_SUB,
        )
        .await
        .unwrap()
        .expect("valid ID token links the expected subject");
    assert_eq!(link.user_id, local_user_id);
    let audit = fixture
        .repo
        .list_audit_events(Some(&realm), 100)
        .await
        .unwrap();
    assert_eq!(audit.len(), 2);

    server.abort();
}

#[tokio::test]
async fn oidc_callback_rejects_bad_kid_id_token_before_identity_effects() {
    let (base_url, jwks, server) = tx_test::id_token_provider_stub("unknown-kid").await;
    let fixture = tx_test::fixture_with_jwks("corp-oidc", "oidc", &base_url, jwks).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/callback",
        Some(&proof),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(body["error"], "id_token_verification_failed");
    tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;

    server.abort();
}

#[test]
fn oidc_subject_extraction_rejects_missing_non_string_and_empty_subjects() {
    for (name, source) in [
        (
            "missing",
            serde_json::json!({"iss": "https://provider.example.com"}),
        ),
        ("non-string", serde_json::json!({"sub": 123})),
        ("empty", serde_json::json!({"sub": ""})),
    ] {
        let err = extract_oidc_subject(&source, "ID token").unwrap_err();
        assert!(
            err.message().contains("subject (sub)"),
            "{name} subject must fail closed"
        );
    }
}

#[test]
fn oidc_subject_extraction_accepts_valid_subject() {
    let claims = serde_json::json!({"sub": "user-123"});
    assert_eq!(
        extract_oidc_subject(&claims, "ID token").unwrap(),
        "user-123"
    );
}
