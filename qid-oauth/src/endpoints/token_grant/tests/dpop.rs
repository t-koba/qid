use super::*;

#[tokio::test]
async fn dpop_bound_public_refresh_requires_same_key_proof() {
    // RFC 9449 section 5 + RFC 9700 BCP 240: public DPoP-bound refresh
    // must prove the same key; confidential refresh stays bound via
    // client authentication.
    let (state, repo) = setup_state().await;
    let now = util::now_seconds();

    let public_client =
        refresh_test_client("dpop-public-id", "dpop-public", ClientType::Public, "none");
    repo.create_client(&public_client).await.unwrap();

    let confidential_client = refresh_test_client(
        "dpop-conf-id",
        "dpop-conf",
        ClientType::Confidential,
        "client_secret_basic",
    );
    repo.create_client(&confidential_client).await.unwrap();

    let mut user = refresh_test_user("dpop-refresh-user");
    user.display_name = Some("dpop-user".to_string());
    repo.create_user(&user).await.unwrap();

    // Public DPoP-bound family.
    let bound_jkt = "test-jkt-public-key-a";
    let mut family = refresh_test_family(
        "dpop-public-family",
        &user.id.clone(),
        &public_client,
        "dpop-good-jti",
        &["api"],
        now,
        now + 86_400,
    );
    family.sender_constraint = Some(serde_json::json!({ "jkt": bound_jkt }));
    repo.create_token_family(&family, None).await.unwrap();

    // No DPoP proof must fail closed.
    let token = signed_refresh(&state, &family, "dpop-good-jti");
    let err = grant_refresh(&state, token, &public_client, None, None)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("DPoP binding required"),
        "no-proof refresh must fail closed, got {err:?}"
    );

    // Wrong-key proof must fail closed.
    let wrong = serde_json::json!({ "jkt": "different-key" });
    let token = signed_refresh(&state, &family, "dpop-good-jti");
    let err = grant_refresh(&state, token, &public_client, None, Some(&wrong))
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("DPoP binding required"),
        "wrong-key refresh must fail closed, got {err:?}"
    );

    // Same-key proof must succeed and rotate.
    let same = serde_json::json!({ "jkt": bound_jkt });
    let token = signed_refresh(&state, &family, "dpop-good-jti");
    let ok = grant_refresh(&state, token, &public_client, None, Some(&same)).await;
    assert!(ok.is_ok(), "same-key refresh must succeed: {ok:?}");

    // A stale refresh token with a proof from another key must not revoke
    // the family's current token before its sender binding is checked.
    let stale = signed_refresh(&state, &family, "dpop-stale-jti");
    let err = grant_refresh(&state, stale, &public_client, None, Some(&wrong))
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("DPoP binding required"),
        "wrong-key replay must fail at sender binding, got {err:?}"
    );
    assert!(
        !get_family(&repo, &family.id).await.revoked,
        "wrong-key replay must not revoke a DPoP-bound family"
    );

    // A replay carrying the bound key remains detectable and revokes the
    // active family to contain a possible refresh-token theft.
    let stale = signed_refresh(&state, &family, "dpop-stale-jti");
    assert!(
        grant_refresh(&state, stale, &public_client, None, Some(&same))
            .await
            .is_err()
    );
    assert!(get_family(&repo, &family.id).await.revoked);

    // Confidential DPoP-bound family without fresh proof still succeeds
    // (bound via client authentication, per RFC 9449 section 5).
    let conf_binding = serde_json::json!({ "jkt": "test-jkt-confidential-key" });
    let mut conf_family = refresh_test_family(
        "dpop-conf-family",
        &user.id.clone(),
        &confidential_client,
        "dpop-conf-jti",
        &["api"],
        now,
        now + 86_400,
    );
    conf_family.sender_constraint = Some(conf_binding.clone());
    repo.create_token_family(&conf_family, None).await.unwrap();
    let token = signed_refresh(&state, &conf_family, "dpop-conf-jti");
    let ok = grant_refresh(&state, token, &confidential_client, None, None).await;
    assert!(ok.is_ok(), "confidential refresh must succeed: {ok:?}");
    assert_eq!(
        get_family(&repo, &conf_family.id).await.sender_constraint,
        Some(conf_binding),
        "successful confidential refresh must retain the family's DPoP binding"
    );
}
