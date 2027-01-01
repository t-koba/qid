use super::*;

#[tokio::test]
async fn refresh_reuse_triggers_family_revocation() {
    let (state, repo) = setup_state().await;
    let now = util::now_seconds();

    let client = refresh_test_client(
        "reuse-client-id",
        "reuse-client",
        ClientType::Confidential,
        "client_secret_basic",
    );
    repo.create_client(&client).await.unwrap();

    let mut user = refresh_test_user("refresh-reuse-user");
    user.display_name = Some("test-user".to_string());
    repo.create_user(&user).await.unwrap();

    let family = refresh_test_family(
        "reuse-test-family",
        &user.id.clone(),
        &client,
        "original-jti",
        &["api"],
        now,
        now + 86_400,
    );
    repo.create_token_family(&family, None).await.unwrap();

    let bad_refresh = signed_refresh(&state, &family, "reused-jti");

    let result = grant_refresh(&state, bad_refresh, &client, None, None).await;
    assert!(result.is_err(), "reuse should be rejected");

    let updated = get_family(&repo, &family.id).await;
    assert!(
        updated.revoked,
        "token family must be revoked after reuse detection"
    );
}

#[tokio::test]
async fn refresh_preserves_original_scope_ceiling_file() {
    // File-repository counterpart to the SQL HTTP fixture: omitted scope
    // means the original grant, explicit scope must be a subset, failures
    // do not consume the refresh token, and the family ceiling survives
    // narrowing. Legacy families without scope state fail closed.
    let (state, repo) = setup_state().await;
    let client = refresh_test_client(
        "scope-file-id",
        "scope-file-client",
        ClientType::Public,
        "none",
    );
    repo.create_client(&client).await.unwrap();
    let user = refresh_test_user("scope-file-user");
    repo.create_user(&user).await.unwrap();

    let now = util::now_seconds();
    let family = refresh_test_family(
        "scope-file-family",
        &user.id.clone(),
        &client,
        "scope-file-jti-1",
        &["read", "profile"],
        now,
        now + 86_400,
    );
    repo.create_token_family(&family, None).await.unwrap();

    let token_1 = signed_refresh(&state, &family, "scope-file-jti-1");
    let first = grant_refresh(&state, token_1, &client, None, None)
        .await
        .unwrap();
    assert_eq!(first.scope.as_deref(), Some("read profile"));
    let token_2 = first.refresh_token.clone().unwrap();

    let narrowed = grant_refresh(&state, token_2, &client, Some("read".to_string()), None)
        .await
        .unwrap();
    assert_eq!(narrowed.scope.as_deref(), Some("read"));
    let token_3 = narrowed.refresh_token.clone().unwrap();

    let restored = grant_refresh(&state, token_3, &client, None, None)
        .await
        .unwrap();
    assert_eq!(restored.scope.as_deref(), Some("read profile"));
    let token_4 = restored.refresh_token.clone().unwrap();

    let before = family_hash(&repo, &family.id).await;
    let err = grant_refresh(
        &state,
        token_4.clone(),
        &client,
        Some("write".to_string()),
        None,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, QidError::BadRequest { .. }),
        "exceeding scope must be invalid_scope, got {err:?}"
    );
    let after = family_hash(&repo, &family.id).await;
    assert_eq!(before, after, "failed scope check must not consume refresh");
    let retry = grant_refresh(&state, token_4, &client, None, None)
        .await
        .unwrap();
    assert_eq!(retry.scope.as_deref(), Some("read profile"));

    let minimal = refresh_test_family(
        "scope-minimal-family",
        &user.id.clone(),
        &client,
        "scope-minimal-jti",
        &[],
        now,
        now + 86_400,
    );
    repo.create_token_family(&minimal, None).await.unwrap();
    let minimal_token = signed_refresh(&state, &minimal, "scope-minimal-jti");
    let err = grant_refresh(&state, minimal_token, &client, None, None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, QidError::Unauthorized { .. }),
        "minimal family without scope ceiling must fail closed, got {err:?}"
    );
}

#[tokio::test]
async fn refresh_preserves_original_authentication_context_file() {
    // File-repository counterpart: original auth_time/acr/amr survive
    // refresh with advancing issuance; unknown context stays omitted.
    let (state, repo) = setup_state().await;
    let client = refresh_test_client(
        "auth-file-id",
        "auth-file-client",
        ClientType::Public,
        "none",
    );
    repo.create_client(&client).await.unwrap();
    let user = refresh_test_user("auth-file-user");
    repo.create_user(&user).await.unwrap();

    let now = util::now_seconds();
    let original_auth_time = now - 3600;
    let mut family = refresh_test_family(
        "auth-file-family",
        &user.id.clone(),
        &client,
        "auth-file-jti-1",
        &["openid"],
        now - 3600,
        now + 86_400,
    );
    family.auth_time = Some(original_auth_time);
    family.acr = Some("urn:qid:acr:password".to_string());
    family.amr = vec!["pwd".to_string()];
    repo.create_token_family(&family, None).await.unwrap();

    let token_1 = signed_refresh(&state, &family, "auth-file-jti-1");
    let refreshed = grant_refresh(&state, token_1, &client, None, None)
        .await
        .unwrap();
    let access = refreshed.access_token.clone();
    let claims = state.signer.decode_signature_only(&access).unwrap().claims;
    assert_eq!(
        claims.extra["auth_time"],
        serde_json::json!(original_auth_time)
    );
    assert_eq!(
        claims.extra["acr"],
        serde_json::json!("urn:qid:acr:password")
    );
    assert_eq!(claims.extra["amr"], serde_json::json!(["pwd"]));
    assert!(u64::try_from(claims.iat.unwrap()).unwrap() >= now);
    let stored = repo
        .get_access_token(&claims.jti.clone().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.auth_time, Some(original_auth_time));
    assert_eq!(stored.acr.as_deref(), Some("urn:qid:acr:password"));
    assert_eq!(stored.amr, vec!["pwd".to_string()]);

    let minimal = refresh_test_family(
        "auth-minimal-family",
        &user.id.clone(),
        &client,
        "auth-minimal-jti",
        &["openid"],
        now,
        now + 86_400,
    );
    repo.create_token_family(&minimal, None).await.unwrap();
    let minimal_token = signed_refresh(&state, &minimal, "auth-minimal-jti");
    let minimal_refreshed = grant_refresh(&state, minimal_token, &client, None, None)
        .await
        .unwrap();
    let minimal_claims = state
        .signer
        .decode_signature_only(&minimal_refreshed.access_token)
        .unwrap()
        .claims;
    assert!(!minimal_claims.extra.contains_key("auth_time"));
    assert!(!minimal_claims.extra.contains_key("acr"));
    assert!(!minimal_claims.extra.contains_key("amr"));
}

#[tokio::test]
async fn mtls_bound_refresh_checks_certificate_before_reuse_revocation() {
    let (state, repo) = setup_state().await;
    let client = refresh_test_client(
        "mtls-refresh-client-id",
        "mtls-refresh-client",
        ClientType::Confidential,
        "client_secret_basic",
    );
    repo.create_client(&client).await.unwrap();
    let user = refresh_test_user("mtls-refresh-user");
    repo.create_user(&user).await.unwrap();

    let now = util::now_seconds();
    let mut family = refresh_test_family(
        "mtls-refresh-family",
        &user.id,
        &client,
        "mtls-current-jti",
        &["api"],
        now,
        now + 86_400,
    );
    family.sender_constraint = Some(serde_json::json!({ "x5t#S256": "expected-certificate" }));
    repo.create_token_family(&family, None).await.unwrap();

    let stale = signed_refresh(&state, &family, "mtls-stale-jti");
    let wrong_certificate = serde_json::json!({ "x5t#S256": "other-certificate" });
    let err = grant_refresh(&state, stale, &client, None, Some(&wrong_certificate))
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("mTLS certificate binding required"),
        "wrong certificate must fail before reuse detection, got {err:?}"
    );
    assert!(
        !get_family(&repo, &family.id).await.revoked,
        "wrong-certificate replay must not revoke an mTLS-bound family"
    );
}
