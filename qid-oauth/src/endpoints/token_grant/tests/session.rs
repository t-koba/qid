use super::*;

#[tokio::test]
async fn refresh_follows_linked_session_lifetime() {
    // A live linked session rotates normally; expired or idle ones fail
    // closed without rotating.
    let now = util::now_seconds();
    let (state, repo, client, family, token) =
        setup_refresh_case("live", now, Some(now + 86_400), Some(now + 3600)).await;
    grant_refresh(&state, token, &client, None, None)
        .await
        .unwrap();
    let rotated = family_hash(&repo, &family.id).await;
    assert_ne!(rotated, family.current_refresh_hash);

    let (state, repo, client, family, token) =
        setup_refresh_case("spent", now, Some(now + 86_400), Some(now - 10)).await;
    let before = family.current_refresh_hash.clone();
    let err = grant_refresh(&state, token, &client, None, None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, QidError::Unauthorized { .. }),
        "expired session must end refresh, got {err:?}"
    );
    assert_eq!(
        family_hash(&repo, &family.id).await,
        before,
        "dead session must not rotate"
    );

    let (state, repo, client, family, token) =
        setup_refresh_case("idle", now, Some(now + 86_400), Some(now + 3600)).await;
    repo.update_session_idle_expiry("idle-session", now - 10, None)
        .await
        .unwrap();
    let before = family.current_refresh_hash.clone();
    let err = grant_refresh(&state, token, &client, None, None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, QidError::Unauthorized { .. }),
        "idle session must end refresh"
    );
    assert_eq!(
        family_hash(&repo, &family.id).await,
        before,
        "idle session must not rotate"
    );
}

#[tokio::test]
async fn refresh_dies_with_revoked_session_but_spares_other_family() {
    // Logout ends the refresh lineage: revoking S1 (the same
    // revoke_session call the logout path makes) rejects its refresh
    // without rotating, while a distinct S2 family still rotates.
    let (state, repo) = setup_state().await;
    let now = util::now_seconds();
    let client = refresh_test_client("s2-id", "s2-client", ClientType::Public, "none");
    repo.create_client(&client).await.unwrap();
    let user = refresh_test_user("s2-user");
    repo.create_user(&user).await.unwrap();
    seed_linked_session(&repo, "s1", &user.id, now + 3600).await;
    seed_linked_session(&repo, "s2", &user.id, now + 3600).await;
    let mut first = refresh_test_family(
        "s1-family",
        &user.id,
        &client,
        "s1-jti",
        &["api"],
        now,
        Some(now + 86_400),
    );
    first.session_id = Some("s1-session".to_string());
    repo.create_token_family(&first).await.unwrap();
    let mut second = refresh_test_family(
        "s2-family",
        &user.id,
        &client,
        "s2-jti",
        &["api"],
        now,
        Some(now + 86_400),
    );
    second.session_id = Some("s2-session".to_string());
    repo.create_token_family(&second).await.unwrap();
    let token_1 = signed_refresh(&state, &first, "s1-jti").await;
    let token_2 = signed_refresh(&state, &second, "s2-jti").await;

    repo.revoke_session("s1-session", None).await.unwrap();
    let err = grant_refresh(&state, token_1, &client, None, None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, QidError::Unauthorized { .. }),
        "revoked session must end refresh, got {err:?}"
    );
    assert_eq!(
        family_hash(&repo, &first.id).await,
        first.current_refresh_hash,
        "dead session must not rotate"
    );
    grant_refresh(&state, token_2, &client, None, None)
        .await
        .unwrap();
}
