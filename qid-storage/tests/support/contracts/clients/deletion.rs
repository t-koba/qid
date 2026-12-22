use super::*;

pub async fn assert_client_delete_realm_scope<R>(repo: &R)
where
    R: RealmRepository + ClientRepository,
{
    let realm = RealmId::from("realm-client-delete");
    repo.create_realm(
        &TenantId::from("tenant-client-delete"),
        &realm,
        "https://client-delete.example.com",
        Some("Client Delete Realm"),
    )
    .await
    .expect("create client delete realm failed");
    let other_realm = RealmId::from("realm-client-delete-other");
    repo.create_realm(
        &TenantId::from("tenant-client-delete-other"),
        &other_realm,
        "https://client-delete-other.example.com",
        Some("Other Client Delete Realm"),
    )
    .await
    .expect("create other client delete realm failed");

    let client = sample_cross_realm_client("client-delete-a", realm.as_str(), "delete-app");
    repo.create_client(&client)
        .await
        .expect("create client for delete contract failed");

    repo.delete_client(&other_realm, &client.id)
        .await
        .expect("foreign-realm client delete must be a no-op");
    assert_eq!(
        serde_json::to_value(
            repo.get_client_by_client_id(&realm, "delete-app")
                .await
                .expect("get client after foreign delete failed"),
        )
        .expect("serialize client after foreign delete failed"),
        serde_json::to_value(Some(client.clone())).expect("serialize expected client failed"),
        "a foreign-realm delete must leave the incumbent unchanged"
    );

    repo.delete_client(&realm, "missing-client-delete-id")
        .await
        .expect("missing client delete must be a no-op");
    assert_eq!(
        serde_json::to_value(
            repo.get_client_by_client_id(&realm, "delete-app")
                .await
                .expect("get client after missing delete failed"),
        )
        .expect("serialize client after missing delete failed"),
        serde_json::to_value(Some(client.clone())).expect("serialize expected client failed"),
        "a missing-ID delete must leave the incumbent unchanged"
    );

    repo.delete_client(&realm, &client.id)
        .await
        .expect("same-realm client delete failed");
    assert!(
        repo.get_client_by_client_id(&realm, "delete-app")
            .await
            .expect("get client after authorized delete failed")
            .is_none(),
        "a same-realm delete must remove the client"
    );
}

/// Deleting a registration ends only the refresh families bound to its public
/// client id in its realm, so recreating that id cannot revive old grants.
pub async fn assert_client_delete_ends_refresh_families<R>(repo: &R)
where
    R: RealmRepository + UserRepository + ClientRepository + TokenRepository,
{
    let realm = RealmId::from("realm-client-delete-refresh");
    let other_realm = RealmId::from("realm-client-delete-refresh-other");
    for (owner, id, issuer) in [
        (
            "tenant-client-delete-refresh",
            &realm,
            "https://client-delete-refresh.example.com",
        ),
        (
            "tenant-client-delete-refresh-other",
            &other_realm,
            "https://client-delete-refresh-other.example.com",
        ),
    ] {
        repo.create_realm(&TenantId::from(owner), id, issuer, None)
            .await
            .expect("create client refresh delete realm failed");
    }
    let user = User {
        id: "client-delete-refresh-user".into(),
        realm_id: realm.0.clone(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user)
        .await
        .expect("create refresh delete user failed");

    let old = sample_cross_realm_client("client-delete-refresh-old", realm.as_str(), "reused-app");
    let neighbour = sample_cross_realm_client(
        "client-delete-refresh-neighbour",
        realm.as_str(),
        "other-app",
    );
    let across = sample_cross_realm_client(
        "client-delete-refresh-across",
        other_realm.as_str(),
        "reused-app",
    );
    for client in [&old, &neighbour, &across] {
        repo.create_client(client)
            .await
            .expect("create client for refresh delete contract failed");
    }

    fn family(id: &str, client: &Client, hash: &str) -> TokenFamily {
        TokenFamily {
            client_registration_id: Some(client.id.clone()),
            userinfo_verified_claims: Some(serde_json::from_str("{}").unwrap()),
            id: id.into(),
            user_id: "client-delete-refresh-user".into(),
            client_id: client.client_id.clone(),
            realm_id: client.realm_id.clone(),
            current_refresh_hash: hash.into(),
            scopes: vec!["read".into()],
            auth_time: Some(100),
            acr: None,
            amr: Vec::new(),
            audience: Vec::new(),
            resource: Vec::new(),
            authorization_details: None,
            sender_constraint: None,
            issued_at: 100,
            refresh_expires_at: Some(200),
            session_id: None,
            pairwise_subject: None,
            revoked: false,
        }
    }

    let old_family = family("client-delete-refresh-old-family", &old, "old");
    let neighbour_family = family(
        "client-delete-refresh-neighbour-family",
        &neighbour,
        "neighbour",
    );
    let across_family = family("client-delete-refresh-across-family", &across, "across");
    for family in [&old_family, &neighbour_family, &across_family] {
        repo.create_token_family(family)
            .await
            .expect("create refresh family failed");
    }
    // The old family is live before the registration is deleted.
    repo.update_token_family_refresh_hash(
        &old_family.id,
        realm.as_str(),
        "old",
        "old-rotated",
        200,
    )
    .await
    .expect("rotate live family before delete failed");

    // Neither a foreign realm nor a missing record ID ends any family.
    repo.delete_client(&other_realm, &old.id)
        .await
        .expect("foreign-realm client delete must be a no-op");
    repo.delete_client(&realm, "missing-client-delete-refresh")
        .await
        .expect("missing client delete must be a no-op");
    assert!(
        !repo
            .get_token_family(&old_family.id)
            .await
            .expect("get family after no-op deletes failed")
            .expect("old family must survive no-op deletes")
            .revoked,
        "a no-op delete must not revoke families"
    );

    repo.delete_client(&realm, &old.id)
        .await
        .expect("delete client registration failed");
    let stale = family("client-delete-refresh-fresh", &old, "fresh");
    assert!(matches!(
        repo.create_token_family(&stale).await,
        Err(QidError::Conflict { .. })
    ));
    let replacement =
        sample_cross_realm_client("client-delete-refresh-new", realm.as_str(), "reused-app");
    repo.create_client(&replacement)
        .await
        .expect("recreate client with the same public id failed");
    assert!(matches!(
        repo.create_token_family(&stale).await,
        Err(QidError::Conflict { .. })
    ));
    assert_eq!(
        repo.get_client_by_client_id(&realm, "reused-app")
            .await
            .expect("look up replacement client failed")
            .expect("replacement client must exist")
            .id,
        replacement.id,
        "the public client id must now name the replacement registration"
    );

    let err = repo
        .update_token_family_refresh_hash(
            &old_family.id,
            realm.as_str(),
            "old-rotated",
            "after-delete",
            200,
        )
        .await
        .expect_err("a deleted client's refresh credential must stay invalid");
    assert!(
        matches!(err, QidError::Conflict { .. }),
        "old family rotation must be a revocation conflict, got: {}",
        err.message()
    );
    let ended = repo
        .get_token_family(&old_family.id)
        .await
        .expect("get deleted client's family failed")
        .expect("deletion must keep the family record for revocation history");
    assert!(ended.userinfo_verified_claims.is_none());
    assert!(ended.revoked, "deleted client's family must be revoked");
    assert_eq!(
        ended.current_refresh_hash, "old-rotated",
        "refused rotation must not change the old family"
    );

    // A fresh grant of the same user under the recreated client works.
    let fresh = family("client-delete-refresh-fresh", &replacement, "fresh");
    repo.create_token_family(&fresh)
        .await
        .expect("create fresh family failed");
    repo.update_token_family_refresh_hash(&fresh.id, realm.as_str(), "fresh", "fresh-rotated", 200)
        .await
        .expect("fresh family of the recreated client must rotate");
    assert!(
        !repo
            .get_token_family(&fresh.id)
            .await
            .expect("get fresh family failed")
            .expect("fresh family must exist")
            .revoked,
        "the fresh grant must stay live"
    );

    // An unrelated client in the same realm and the same public id in another
    // realm keep their grants.
    for (family, realm_id, expected_hash) in [
        (&neighbour_family, &realm, "neighbour-rotated"),
        (&across_family, &other_realm, "across-rotated"),
    ] {
        let old_hash = family.current_refresh_hash.as_str();
        repo.update_token_family_refresh_hash(
            &family.id,
            realm_id.as_str(),
            old_hash,
            expected_hash,
            200,
        )
        .await
        .expect("unrelated family must keep rotating after client deletion");
        assert_eq!(
            repo.get_token_family(&family.id)
                .await
                .expect("get unrelated family failed")
                .expect("unrelated family must exist")
                .current_refresh_hash,
            expected_hash
        );
    }
}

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

/// Deleting a registration ends only the pending grants and PAR requests
/// bound to its public client id in its realm. Records stay for audit, and a
/// recreated public id cannot inherit the old registration's used state.
pub async fn assert_client_delete_ends_pending_grants<R>(repo: &R)
where
    R: RealmRepository + UserRepository + ClientRepository + TokenRepository,
{
    let realm = RealmId::from("realm-client-delete-pending");
    let other_realm = RealmId::from("realm-client-delete-pending-other");
    for (owner, id, issuer) in [
        (
            "tenant-client-delete-pending",
            &realm,
            "https://client-delete-pending.example.com",
        ),
        (
            "tenant-client-delete-pending-other",
            &other_realm,
            "https://client-delete-pending-other.example.com",
        ),
    ] {
        repo.create_realm(&TenantId::from(owner), id, issuer, None)
            .await
            .expect("create pending grant delete realm failed");
    }
    for (id, realm_id) in [
        ("client-delete-pending-user", realm.as_str()),
        ("client-delete-pending-user-other", other_realm.as_str()),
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
        .expect("create pending grant delete user failed");
    }

    let old = sample_cross_realm_client(
        "client-delete-pending-old",
        realm.as_str(),
        "reused-pending-app",
    );
    let neighbour = sample_cross_realm_client(
        "client-delete-pending-neighbour",
        realm.as_str(),
        "other-pending-app",
    );
    let across = sample_cross_realm_client(
        "client-delete-pending-across",
        other_realm.as_str(),
        "reused-pending-app",
    );
    for client in [&old, &neighbour, &across] {
        repo.create_client(client)
            .await
            .expect("create client for pending grant delete contract failed");
    }

    fn code(hash: &str, client: &Client, user_id: &str) -> AuthorizationCode {
        AuthorizationCode {
            client_registration_id: Some(client.id.clone()),
            id_token_verified_claims: Some(serde_json::from_str("{}").unwrap()),
            userinfo_verified_claims: Some(serde_json::from_str("{}").unwrap()),
            code_hash: hash.into(),
            client_id: client.client_id.clone(),
            user_id: user_id.into(),
            realm_id: client.realm_id.clone(),
            redirect_uri: "https://app.example.com/callback".into(),
            state: None,
            nonce: None,
            auth_time: None,
            acr: None,
            amr: Vec::new(),
            code_challenge: None,
            code_challenge_method: None,
            scopes: vec!["openid".into()],
            resource: Vec::new(),
            authorization_details: None,
            expires_at: 9_999_999_999,
            used: false,
            created_at: 100,
            session_id: None,
            dpop_jkt: None,
        }
    }
    fn device(hash: &str, client: &Client, user_id: &str) -> DeviceAuthorizationGrant {
        DeviceAuthorizationGrant {
            client_registration_id: Some(client.id.clone()),
            device_code_hash: hash.into(),
            user_code: hash.into(),
            client_id: client.client_id.clone(),
            realm_id: client.realm_id.clone(),
            scopes: vec!["openid".into()],
            resource: Vec::new(),
            audience: Vec::new(),
            user_id: Some(user_id.into()),
            expires_at: 9_999_999_999,
            approved_at: Some(100),
            consumed: false,
            last_poll_at: None,
            poll_interval_seconds: 5,
            created_at: 100,
        }
    }
    fn ciba(hash: &str, client: &Client, user_id: &str) -> BackchannelAuthenticationGrant {
        BackchannelAuthenticationGrant {
            client_registration_id: Some(client.id.clone()),
            auth_req_id_hash: hash.into(),
            client_id: client.client_id.clone(),
            realm_id: client.realm_id.clone(),
            login_hint: user_id.into(),
            binding_message: None,
            scopes: vec!["openid".into()],
            resource: Vec::new(),
            audience: Vec::new(),
            user_id: Some(user_id.into()),
            expires_at: 9_999_999_999,
            approved_at: Some(100),
            consumed: false,
            last_poll_at: None,
            poll_interval_seconds: 5,
            created_at: 100,
        }
    }
    fn par(uri: &str, client: &Client) -> ParRequest {
        ParRequest {
            client_registration_id: Some(client.id.clone()),
            request_uri: uri.into(),
            client_id: client.client_id.clone(),
            realm_id: client.realm_id.clone(),
            params_json: serde_json::json!({"scope": "openid"}),
            expires_at: 9_999_999_999,
            used: false,
            created_at: 100,
        }
    }

    // Each bundle holds (authorization code, device grant, CIBA grant, PAR).
    let old_grants = (
        code(
            "code-client-delete-pending-old",
            &old,
            "client-delete-pending-user",
        ),
        device(
            "device-client-delete-pending-old",
            &old,
            "client-delete-pending-user",
        ),
        ciba(
            "ciba-client-delete-pending-old",
            &old,
            "client-delete-pending-user",
        ),
        par("urn:qid:par:client-delete-pending-old", &old),
    );
    let neighbour_grants = (
        code(
            "code-client-delete-pending-neighbour",
            &neighbour,
            "client-delete-pending-user",
        ),
        device(
            "device-client-delete-pending-neighbour",
            &neighbour,
            "client-delete-pending-user",
        ),
        ciba(
            "ciba-client-delete-pending-neighbour",
            &neighbour,
            "client-delete-pending-user",
        ),
        par("urn:qid:par:client-delete-pending-neighbour", &neighbour),
    );
    let across_grants = (
        code(
            "code-client-delete-pending-across",
            &across,
            "client-delete-pending-user-other",
        ),
        device(
            "device-client-delete-pending-across",
            &across,
            "client-delete-pending-user-other",
        ),
        ciba(
            "ciba-client-delete-pending-across",
            &across,
            "client-delete-pending-user-other",
        ),
        par("urn:qid:par:client-delete-pending-across", &across),
    );
    for bundle in [&old_grants, &neighbour_grants, &across_grants] {
        repo.create_authorization_code(&bundle.0)
            .await
            .expect("store authorization code failed");
        repo.store_device_authorization_grant(&bundle.1)
            .await
            .expect("store device grant failed");
        repo.store_backchannel_authentication_grant(&bundle.2)
            .await
            .expect("store CIBA grant failed");
        repo.store_par_request(&bundle.3)
            .await
            .expect("store PAR request failed");
    }

    async fn used<R: TokenRepository>(
        repo: &R,
        bundle: &(
            AuthorizationCode,
            DeviceAuthorizationGrant,
            BackchannelAuthenticationGrant,
            ParRequest,
        ),
    ) -> [bool; 4] {
        [
            repo.get_authorization_code(&bundle.0.code_hash)
                .await
                .expect("get authorization code failed")
                .expect("authorization code must remain stored")
                .used,
            repo.get_device_authorization_grant(&bundle.1.device_code_hash)
                .await
                .expect("get device grant failed")
                .expect("device grant must remain stored")
                .consumed,
            repo.get_backchannel_authentication_grant(&bundle.2.auth_req_id_hash)
                .await
                .expect("get CIBA grant failed")
                .expect("CIBA grant must remain stored")
                .consumed,
            repo.get_par_request(&bundle.3.request_uri)
                .await
                .expect("get PAR request failed")
                .expect("PAR request must remain stored")
                .used,
        ]
    }

    for (name, bundle) in [
        ("old", &old_grants),
        ("neighbour", &neighbour_grants),
        ("across", &across_grants),
    ] {
        assert_eq!(
            used(repo, bundle).await,
            [false; 4],
            "{name} pending grants must be live before deletion"
        );
    }

    // A registration under a different realm, or no registration at all,
    // cannot end another client's pending grants.
    repo.delete_client(&other_realm, &old.id)
        .await
        .expect("foreign-realm client delete must be a no-op");
    repo.delete_client(&realm, "missing-client-delete-pending")
        .await
        .expect("missing client delete must be a no-op");
    for (name, bundle) in [
        ("old", &old_grants),
        ("neighbour", &neighbour_grants),
        ("across", &across_grants),
    ] {
        assert_eq!(
            used(repo, bundle).await,
            [false; 4],
            "a no-op delete must not end {name} pending grants"
        );
    }

    repo.delete_client(&realm, &old.id)
        .await
        .expect("delete client registration failed");
    let stale_par = par("urn:qid:par:client-delete-pending-fresh", &old);
    let stale_device = device(
        "device-client-delete-pending-fresh",
        &old,
        "client-delete-pending-user",
    );
    assert!(matches!(
        repo.store_par_request(&stale_par).await,
        Err(QidError::Conflict { .. })
    ));
    assert!(matches!(
        repo.store_device_authorization_grant(&stale_device).await,
        Err(QidError::Conflict { .. })
    ));
    assert_eq!(
        used(repo, &old_grants).await,
        [true; 4],
        "deletion must end the old client's pending grants and PAR"
    );
    // The records themselves, including their bindings and scopes, survive.
    let retained = repo
        .get_authorization_code(&old_grants.0.code_hash)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retained.realm_id, realm.as_str());
    assert_eq!(retained.client_id, "reused-pending-app");
    assert!(
        retained.id_token_verified_claims.is_none() && retained.userinfo_verified_claims.is_none()
    );
    assert_eq!(retained.scopes, vec!["openid"]);
    let retained = repo
        .get_device_authorization_grant(&old_grants.1.device_code_hash)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retained.realm_id, realm.as_str());
    assert_eq!(retained.client_id, "reused-pending-app");
    let retained = repo
        .get_backchannel_authentication_grant(&old_grants.2.auth_req_id_hash)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retained.realm_id, realm.as_str());
    assert_eq!(retained.client_id, "reused-pending-app");
    let retained = repo
        .get_par_request(&old_grants.3.request_uri)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retained.realm_id, realm.as_str());
    assert_eq!(retained.client_id, "reused-pending-app");

    let replacement = sample_cross_realm_client(
        "client-delete-pending-new",
        realm.as_str(),
        "reused-pending-app",
    );
    repo.create_client(&replacement)
        .await
        .expect("recreate client with the same public id failed");
    assert!(matches!(
        repo.store_par_request(&stale_par).await,
        Err(QidError::Conflict { .. })
    ));
    assert!(matches!(
        repo.store_device_authorization_grant(&stale_device).await,
        Err(QidError::Conflict { .. })
    ));
    let fresh = (
        code(
            "code-client-delete-pending-fresh",
            &replacement,
            "client-delete-pending-user",
        ),
        device(
            "device-client-delete-pending-fresh",
            &replacement,
            "client-delete-pending-user",
        ),
        ciba(
            "ciba-client-delete-pending-fresh",
            &replacement,
            "client-delete-pending-user",
        ),
        par("urn:qid:par:client-delete-pending-fresh", &replacement),
    );
    for bundle in [&fresh] {
        repo.create_authorization_code(&bundle.0)
            .await
            .expect("store fresh authorization code failed");
        repo.store_device_authorization_grant(&bundle.1)
            .await
            .expect("store fresh device grant failed");
        repo.store_backchannel_authentication_grant(&bundle.2)
            .await
            .expect("store fresh CIBA grant failed");
        repo.store_par_request(&bundle.3)
            .await
            .expect("store fresh PAR request failed");
    }
    for (name, bundle) in [
        ("fresh", &fresh),
        ("neighbour", &neighbour_grants),
        ("across", &across_grants),
    ] {
        assert_eq!(
            used(repo, bundle).await,
            [false; 4],
            "{name} pending grants must stay live after deletion"
        );
    }
}
