use super::*;

/// Deleting a registration ends only its own access tokens. Records stay for audit history, and a recreated
/// public id cannot inherit the old registration's revocation.
pub async fn assert_client_delete_ends_access_tokens<R>(repo: &R)
where
    R: RealmRepository + UserRepository + ClientRepository + TokenRepository,
{
    let realm = RealmId::from("realm-client-delete-access");
    let other_realm = RealmId::from("realm-client-delete-access-other");
    for (owner, id, issuer) in [
        (
            "tenant-client-delete-access",
            &realm,
            "https://client-delete-access.example.com",
        ),
        (
            "tenant-client-delete-access-other",
            &other_realm,
            "https://client-delete-access-other.example.com",
        ),
    ] {
        repo.create_realm(&TenantId::from(owner), id, issuer, None)
            .await
            .expect("create client access delete realm failed");
    }
    for (id, realm_id) in [
        ("client-delete-access-user", realm.as_str()),
        ("client-delete-access-user-other", other_realm.as_str()),
    ] {
        repo.create_user(&User {
            id: id.into(),
            realm_id: realm_id.into(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .expect("create access delete user failed");
    }

    let old = sample_cross_realm_client("client-delete-access-old", realm.as_str(), "reused-app");
    let neighbour = sample_cross_realm_client(
        "client-delete-access-neighbour",
        realm.as_str(),
        "other-app",
    );
    let across = sample_cross_realm_client(
        "client-delete-access-across",
        other_realm.as_str(),
        "reused-app",
    );
    for client in [&old, &neighbour, &across] {
        repo.create_client(client)
            .await
            .expect("create client for access delete contract failed");
    }

    let old_token = access_token(
        "client-delete-access-old-token",
        &old,
        "client-delete-access-user",
    );
    let neighbour_token = access_token(
        "client-delete-access-neighbour-token",
        &neighbour,
        "client-delete-access-user",
    );
    let across_token = access_token(
        "client-delete-access-across-token",
        &across,
        "client-delete-access-user-other",
    );
    for token in [&old_token, &neighbour_token, &across_token] {
        repo.create_access_token(token)
            .await
            .expect("create access token failed");
    }
    assert!(
        !revoked(repo, &old_token.jti).await,
        "the old client's access token is live before deletion"
    );

    // Neither a foreign realm nor a missing record ID ends any token.
    repo.delete_client(&other_realm, &old.id)
        .await
        .expect("foreign-realm client delete must be a no-op");
    repo.delete_client(&realm, "missing-client-delete-access")
        .await
        .expect("missing client delete must be a no-op");
    for token in [&old_token, &neighbour_token, &across_token] {
        assert!(
            !revoked(repo, &token.jti).await,
            "a no-op delete must not revoke access tokens"
        );
    }

    repo.delete_client(&realm, &old.id)
        .await
        .expect("delete client registration failed");
    let ended = repo
        .get_access_token(&old_token.jti)
        .await
        .expect("get deleted client's access token failed")
        .expect("deletion must keep the access token record for audit history");
    assert!(
        ended.revoked,
        "deleted client's access token must be revoked"
    );
    assert_eq!(ended.client_id, "reused-app");
    assert_eq!(ended.scopes, vec!["read"]);

    let replacement =
        sample_cross_realm_client("client-delete-access-new", realm.as_str(), "reused-app");
    repo.create_client(&replacement)
        .await
        .expect("recreate client with the same public id failed");
    let fresh = access_token(
        "client-delete-access-fresh-token",
        &replacement,
        "client-delete-access-user",
    );
    repo.create_access_token(&fresh)
        .await
        .expect("create fresh access token failed");
    assert!(
        !revoked(repo, &fresh.jti).await,
        "a fresh access token of the recreated client must stay live"
    );
    for token in [&neighbour_token, &across_token] {
        assert!(
            !revoked(repo, &token.jti).await,
            "an unrelated access token must stay live after client deletion"
        );
    }
}

/// Deleting a registration refuses later fenced access-token creation against
/// it and ends only the tokens bound to its registration id, so recreating
/// the public id cannot inherit the old registration's tokens while new
/// registrations stay live.
pub async fn assert_client_delete_fences_access_tokens<R>(repo: &R)
where
    R: RealmRepository + UserRepository + ClientRepository + TokenRepository,
{
    let realm = RealmId::from("realm-client-delete-access-fence");
    let other_realm = RealmId::from("realm-client-delete-access-fence-other");
    for (owner, id, issuer) in [
        (
            "tenant-client-delete-access-fence",
            &realm,
            "https://client-delete-access-fence.example.com",
        ),
        (
            "tenant-client-delete-access-fence-other",
            &other_realm,
            "https://client-delete-access-fence-other.example.com",
        ),
    ] {
        repo.create_realm(&TenantId::from(owner), id, issuer, None)
            .await
            .expect("create fenced access delete realm failed");
    }
    for (id, realm_id) in [
        ("client-delete-access-fence-user", realm.as_str()),
        (
            "client-delete-access-fence-user-other",
            other_realm.as_str(),
        ),
    ] {
        repo.create_user(&User {
            id: id.into(),
            realm_id: realm_id.into(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .expect("create fenced access delete user failed");
    }

    let old = sample_cross_realm_client(
        "client-delete-access-fence-old",
        realm.as_str(),
        "reused-fence-app",
    );
    let neighbour = sample_cross_realm_client(
        "client-delete-access-fence-neighbour",
        realm.as_str(),
        "other-fence-app",
    );
    let across = sample_cross_realm_client(
        "client-delete-access-fence-across",
        other_realm.as_str(),
        "reused-fence-app",
    );
    for client in [&old, &neighbour, &across] {
        repo.create_client(client)
            .await
            .expect("create client for fenced access delete contract failed");
    }

    let old_token = access_token(
        "client-delete-access-fence-old-token",
        &old,
        "client-delete-access-fence-user",
    );
    let neighbour_token = access_token(
        "client-delete-access-fence-neighbour-token",
        &neighbour,
        "client-delete-access-fence-user",
    );
    let across_token = access_token(
        "client-delete-access-fence-across-token",
        &across,
        "client-delete-access-fence-user-other",
    );
    for token in [&old_token, &neighbour_token, &across_token] {
        repo.create_access_token(token)
            .await
            .expect("create fenced access token failed");
    }
    assert!(
        !revoked(repo, &old_token.jti).await,
        "the old client's access token is live before deletion"
    );

    // Neither a foreign realm nor a missing record ID ends any token.
    repo.delete_client(&other_realm, &old.id)
        .await
        .expect("foreign-realm client delete must be a no-op");
    repo.delete_client(&realm, "missing-client-delete-access-fence")
        .await
        .expect("missing client delete must be a no-op");
    for token in [&old_token, &neighbour_token, &across_token] {
        assert!(
            !revoked(repo, &token.jti).await,
            "a no-op delete must not revoke access tokens"
        );
    }

    repo.delete_client(&realm, &old.id)
        .await
        .expect("delete client registration failed");
    // A creation racing the deletion against the removed registration is
    // refused instead of landing under a recycled public client id.
    let stale = access_token(
        "client-delete-access-fence-stale-token",
        &old,
        "client-delete-access-fence-user",
    );
    assert!(matches!(
        repo.create_access_token(&stale).await,
        Err(QidError::Conflict { .. })
    ));
    let ended = repo
        .get_access_token(&old_token.jti)
        .await
        .expect("get deleted client's access token failed")
        .expect("deletion must keep the access token record for audit history");
    assert!(
        ended.revoked,
        "deleted client's access token must be revoked"
    );
    assert_eq!(ended.client_registration_id, Some(old.id));
    assert_eq!(ended.client_id, "reused-fence-app");

    let replacement = sample_cross_realm_client(
        "client-delete-access-fence-new",
        realm.as_str(),
        "reused-fence-app",
    );
    repo.create_client(&replacement)
        .await
        .expect("recreate client with the same public id failed");
    // The removed registration stays refused after the public id is recycled.
    assert!(matches!(
        repo.create_access_token(&stale).await,
        Err(QidError::Conflict { .. })
    ));
    assert_eq!(
        repo.get_client_by_client_id(&realm, "reused-fence-app")
            .await
            .expect("look up replacement client failed")
            .expect("replacement client must exist")
            .id,
        replacement.id,
        "the public client id must now name the replacement registration"
    );

    // A fresh fenced grant of the same user under the recreated client works
    // and survives: only the deleted registration's tokens were ended.
    let fresh = access_token(
        "client-delete-access-fence-fresh-token",
        &replacement,
        "client-delete-access-fence-user",
    );
    repo.create_access_token(&fresh)
        .await
        .expect("create fresh access token failed");
    assert!(
        !revoked(repo, &fresh.jti).await,
        "a fresh access token of the recreated client must stay live"
    );
    // A document identity survives deletion of a same-public-id registration.
    let mut unfenced = access_token(
        "client-delete-access-fence-unfenced-token",
        &replacement,
        "client-delete-access-fence-user",
    );
    unfenced.client_registration_id = None;
    repo.create_access_token(&unfenced)
        .await
        .expect("create unfenced access token failed");
    repo.delete_client(&realm, &replacement.id).await.unwrap();
    assert!(
        !revoked(repo, &unfenced.jti).await,
        "an unfenced access token of the recreated client must stay live"
    );
    for token in [&neighbour_token, &across_token] {
        assert!(
            !revoked(repo, &token.jti).await,
            "an unrelated access token must stay live after client deletion"
        );
    }
}
