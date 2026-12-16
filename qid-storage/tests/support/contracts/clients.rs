//! Client contracts: client identity and client-delete cascade over sessions, tokens and pending grants.

use qid_core::error::QidError;
use qid_core::models::{
    AccessToken, AuthorizationCode, BackchannelAuthenticationGrant, Client,
    DeviceAuthorizationGrant, ParRequest, Session, TokenFamily, TokenFormat, User,
};
use qid_core::tenant::{RealmId, TenantId};
use qid_core::test_helpers::sample_cross_realm_client;
use qid_storage::prelude::*;

pub async fn assert_client_id_uniqueness<R>(repo: &R)
where
    R: RealmRepository + ClientRepository,
{
    let realm = RealmId("realm-client-unique".to_string());
    repo.create_realm(
        &TenantId("tenant-client-unique".to_string()),
        &realm,
        "https://client-unique.example.com",
        Some("Client Unique Realm"),
    )
    .await
    .expect("create client unique realm failed");
    let other_realm = RealmId("realm-client-unique-other".to_string());
    repo.create_realm(
        &TenantId("tenant-client-unique-other".to_string()),
        &other_realm,
        "https://client-unique-other.example.com",
        Some("Other Client Unique Realm"),
    )
    .await
    .expect("create other client unique realm failed");

    let client = sample_cross_realm_client("client-unique-a", &realm.0, "shared-app");
    repo.create_client(&client)
        .await
        .expect("create client failed");

    // A second client in the same realm cannot carry the same client id.
    let duplicate = sample_cross_realm_client("client-unique-b", &realm.0, "shared-app");
    let err = repo
        .create_client(&duplicate)
        .await
        .expect_err("a second client with one client id must be refused");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a duplicate client id must be a conflict, got: {}",
        err.message()
    );
    let listed = repo
        .list_clients(&realm)
        .await
        .expect("list clients failed");
    assert_eq!(
        listed.len(),
        1,
        "the refused client changed the realm's clients"
    );

    // The same client id in another realm is another client.
    let elsewhere = sample_cross_realm_client("client-unique-c", &other_realm.0, "shared-app");
    repo.create_client(&elsewhere)
        .await
        .expect("the same client id in another realm must be allowed");
    let found = repo
        .find_clients_by_client_id(&[realm.clone(), other_realm.clone()], "shared-app")
        .await
        .expect("find clients by client id failed");
    assert_eq!(found.len(), 2, "one client per realm must be found");

    // A reused storage record ID cannot move the incumbent to another realm
    // or replace its client identity.
    let reused_id = sample_cross_realm_client("client-unique-a", &other_realm.0, "other-app");
    let err = repo
        .create_client(&reused_id)
        .await
        .expect_err("reusing a client record ID for another identity must conflict");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a reused client record ID must be a conflict, got: {}",
        err.message()
    );
    let stored = repo
        .get_client_by_client_id(&realm, "shared-app")
        .await
        .expect("get incumbent after refused record-ID reuse failed")
        .expect("the incumbent client must remain stored");
    assert_eq!(
        serde_json::to_value(stored).expect("serialize stored incumbent"),
        serde_json::to_value(&client).expect("serialize original incumbent"),
        "a refused record-ID reuse must preserve every incumbent field"
    );
    assert!(
        repo.get_client_by_client_id(&other_realm, "other-app")
            .await
            .expect("get replacement after refused record-ID reuse failed")
            .is_none(),
        "a refused record-ID reuse must not create the replacement"
    );
}

pub async fn assert_client_id_ambiguity<R>(repo: &R)
where
    R: RealmRepository + ClientRepository,
{
    let realm = RealmId("realm-client-ambiguity".to_string());
    repo.create_realm(
        &TenantId("tenant-client-ambiguity".to_string()),
        &realm,
        "https://client-ambiguity.example.com",
        Some("Client Ambiguity Realm"),
    )
    .await
    .expect("create client ambiguity realm failed");
    let other_realm = RealmId("realm-client-ambiguity-other".to_string());
    repo.create_realm(
        &TenantId("tenant-client-ambiguity-other".to_string()),
        &other_realm,
        "https://client-ambiguity-other.example.com",
        Some("Other Client Ambiguity Realm"),
    )
    .await
    .expect("create other client ambiguity realm failed");

    let client = sample_cross_realm_client("client-ambiguity-a", &realm.0, "shared-app");
    repo.create_client(&client)
        .await
        .expect("create client failed");

    // The id the realm holds is no ambiguity.
    qid_storage::ensure_client_id_unambiguous(
        repo,
        &[realm.clone(), other_realm.clone()],
        "shared-app",
        &realm,
    )
    .await
    .expect("the realm's own client id must be no ambiguity");

    // The same id in another served realm is a refusal that names the
    // realm that holds it.
    let elsewhere = sample_cross_realm_client("client-ambiguity-b", &other_realm.0, "shared-app");
    repo.create_client(&elsewhere)
        .await
        .expect("create the other client failed");
    let error = qid_storage::ensure_client_id_unambiguous(
        repo,
        &[realm.clone(), other_realm.clone()],
        "shared-app",
        &other_realm,
    )
    .await
    .expect_err("an id two served realms hold must be refused");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "the refusal must be a conflict, got: {}",
        error.message()
    );
    assert!(
        error.message().contains("shared-app"),
        "the refusal must name the client id, got: {}",
        error.message()
    );
    assert!(
        error.message().contains(&realm.0),
        "the refusal must name the realm that holds the id, got: {}",
        error.message()
    );

    // A realm the deployment does not serve holds no client of a request,
    // so an id it carries is no ambiguity.
    qid_storage::ensure_client_id_unambiguous(
        repo,
        std::slice::from_ref(&other_realm),
        "shared-app",
        &realm,
    )
    .await
    .expect("an unserved realm must not make the id ambiguous");
}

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

/// A missing client record cannot be updated on either backend; no record is created.
pub async fn assert_client_missing_update_fails<R>(repo: &R)
where
    R: RealmRepository + ClientRepository,
{
    let realm = RealmId("realm-client-missing-update".to_string());
    repo.create_realm(
        &TenantId("tenant-client-missing-update".to_string()),
        &realm,
        "https://client-missing-update.example.com",
        Some("Client Missing Update Realm"),
    )
    .await
    .expect("create client missing-update realm failed");
    let client = sample_cross_realm_client("client-missing-update", &realm.0, "missing-update-app");

    let error = repo
        .update_client(&client)
        .await
        .expect_err("updating a missing client must fail on both backends");
    assert!(
        matches!(error, QidError::NotFound { .. }),
        "a missing record must not be inserted or silently accepted: {}",
        error.message()
    );
    let stored = repo
        .get_client_by_client_id(&realm, &client.client_id)
        .await
        .expect("get missing-update client failed");
    assert!(stored.is_none(), "a failed update must not create a client");
}

/// A missing-ID update cannot replace the incumbent holding the client id.
pub async fn assert_client_missing_update_preserves_unique_identity<R>(repo: &R)
where
    R: RealmRepository + ClientRepository,
{
    let realm = RealmId("realm-client-update-duplicate".to_string());
    repo.create_realm(
        &TenantId("tenant-client-update-duplicate".to_string()),
        &realm,
        "https://client-update-duplicate.example.com",
        Some("Client Update Duplicate Realm"),
    )
    .await
    .expect("create duplicate-update realm failed");
    let incumbent = sample_cross_realm_client(
        "client-update-duplicate-incumbent",
        &realm.0,
        "duplicate-update-app",
    );
    repo.create_client(&incumbent)
        .await
        .expect("create duplicate-update incumbent failed");
    let duplicate = sample_cross_realm_client(
        "client-update-duplicate-missing",
        &realm.0,
        &incumbent.client_id,
    );
    let error = repo
        .update_client(&duplicate)
        .await
        .expect_err("a missing record must not be inserted by an update");
    assert!(
        matches!(error, QidError::NotFound { .. }),
        "a missing record must be refused: {}",
        error.message()
    );
    let clients = repo
        .find_clients_by_client_id(std::slice::from_ref(&realm), &incumbent.client_id)
        .await
        .expect("read duplicate-update identity failed");
    assert_eq!(
        clients.len(),
        1,
        "a missing-ID update must leave exactly one client"
    );
    assert_eq!(
        clients[0].id, incumbent.id,
        "a missing-ID update must leave the incumbent client intact"
    );
}

/// The stable update identity of a client: an existing record ID accepts only
/// the same `(realm_id, client_id)` binding, and a mismatched binding is a
/// conflict that changes no field.
pub async fn assert_client_update_identity<R>(repo: &R)
where
    R: RealmRepository + ClientRepository,
{
    let realm = RealmId("realm-client-update".to_string());
    repo.create_realm(
        &TenantId("tenant-client-update".to_string()),
        &realm,
        "https://client-update.example.com",
        Some("Client Update Realm"),
    )
    .await
    .expect("create client update realm failed");
    let other_realm = RealmId("realm-client-update-other".to_string());
    repo.create_realm(
        &TenantId("tenant-client-update-other".to_string()),
        &other_realm,
        "https://client-update-other.example.com",
        Some("Other Client Update Realm"),
    )
    .await
    .expect("create other client update realm failed");

    let client = sample_cross_realm_client("client-update-a", &realm.0, "update-app");
    repo.create_client(&client)
        .await
        .expect("create client failed");

    // A same-identity metadata update succeeds.
    let mut updated = client.clone();
    updated.client_name = Some("Updated App".to_string());
    repo.update_client(&updated)
        .await
        .expect("a same-identity metadata update must succeed");
    assert_eq!(
        serde_json::to_value(
            repo.get_client_by_client_id(&realm, "update-app")
                .await
                .expect("get updated client failed")
        )
        .expect("serialize updated client failed"),
        serde_json::to_value(Some(updated.clone())).expect("serialize expected failed"),
        "the metadata update must persist"
    );

    // An identical retry succeeds.
    repo.update_client(&updated)
        .await
        .expect("an identical update must succeed");
    assert_eq!(
        serde_json::to_value(
            repo.get_client_by_client_id(&realm, "update-app")
                .await
                .expect("get retried client failed")
        )
        .expect("serialize retried client failed"),
        serde_json::to_value(Some(updated.clone())).expect("serialize expected failed"),
        "the identical update must leave the client unchanged"
    );

    // The other realm is seeded but holds no client, so only the identity
    // check can refuse the move below.
    assert!(
        repo.get_client_by_client_id(&other_realm, "update-app")
            .await
            .expect("get other-realm client failed")
            .is_none(),
        "the other realm must hold no client before the move"
    );

    // Moving the record ID to another realm is refused without changing it.
    let mut moved = updated.clone();
    moved.realm_id = other_realm.0.clone();
    moved.client_name = Some("Moved App".to_string());
    let err = repo
        .update_client(&moved)
        .await
        .expect_err("moving a client to another realm must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "moving a client to another realm must be a conflict, got: {}",
        err.message()
    );
    assert_eq!(
        serde_json::to_value(
            repo.get_client_by_client_id(&realm, "update-app")
                .await
                .expect("get incumbent client failed")
        )
        .expect("serialize incumbent client failed"),
        serde_json::to_value(Some(updated.clone())).expect("serialize expected failed"),
        "the refused move changed the incumbent"
    );
    assert!(
        repo.get_client_by_client_id(&other_realm, "update-app")
            .await
            .expect("get other-realm client failed")
            .is_none(),
        "the refused move created a client in the other realm"
    );

    // Renaming the client ID to an otherwise unused ID is refused likewise.
    // The unused ID guarantees no unique violation can mask the check.
    let mut renamed = updated.clone();
    renamed.client_id = "update-app-unused".to_string();
    renamed.client_name = Some("Renamed App".to_string());
    let err = repo
        .update_client(&renamed)
        .await
        .expect_err("renaming a client ID must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "renaming a client ID must be a conflict, got: {}",
        err.message()
    );
    assert_eq!(
        serde_json::to_value(
            repo.get_client_by_client_id(&realm, "update-app")
                .await
                .expect("get incumbent client failed")
        )
        .expect("serialize incumbent client failed"),
        serde_json::to_value(Some(updated.clone())).expect("serialize expected failed"),
        "the refused rename changed the incumbent"
    );
    assert!(
        repo.get_client_by_client_id(&realm, "update-app-unused")
            .await
            .expect("get renamed client failed")
            .is_none(),
        "the refused rename created a client under the new ID"
    );
}

/// Concurrent creates have one winner; duplicates never replace its payload.
pub async fn assert_concurrent_session_creation<R>(repo: &R)
where
    R: RealmRepository + UserRepository + SessionRepository + Clone,
{
    repo.create_realm(
        &"tenant-session-create".into(),
        &"realm-session-create".into(),
        "https://id.example.com/realms/session-create",
        None,
    )
    .await
    .unwrap();
    repo.create_user(&User {
        id: "user-session-create".into(),
        realm_id: "realm-session-create".into(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    // Fixed work and a start barrier, not sleeps or timing-sensitive assertions.
    for round in 0..20 {
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(12));
        let mut tasks = tokio::task::JoinSet::new();
        for contender in 0..12 {
            let repo = repo.clone();
            let barrier = barrier.clone();
            tasks.spawn(async move {
                let session = Session {
                    id: format!("session-create-{round}"),
                    realm_id: "realm-session-create".into(),
                    user_id: "user-session-create".into(),
                    auth_time: 1000,
                    acr: Some("urn:qid:acr:password".into()),
                    amr: vec!["pwd".into()],
                    idle_expires_at: 2000,
                    absolute_expires_at: 10000,
                    revoked: false,
                    created_at: 1000 + contender,
                    cnf: Some(serde_json::json!({"jkt": format!("key-{contender}")})),
                };
                barrier.wait().await;
                let result = repo.create_session(&session).await;
                (session, result)
            });
        }
        let mut winner = None;
        let mut duplicates = 0;
        while let Some(result) = tasks.join_next().await {
            let (session, result) = result.expect("session creation task panicked");
            match result {
                Ok(()) => {
                    assert!(winner.is_none(), "more than one session create succeeded");
                    winner = Some(session);
                }
                Err(qid_core::error::QidError::BadRequest { .. }) => duplicates += 1,
                Err(error) => panic!("unexpected session create error: {error:?}"),
            }
        }
        let winner = winner.expect("one session create must succeed");
        assert_eq!(duplicates, 11);
        let expected = serde_json::to_value(&winner).unwrap();
        // The established sequential duplicate result must also remain unchanged.
        assert!(matches!(
            repo.create_session(&winner).await,
            Err(qid_core::error::QidError::BadRequest { .. })
        ));
        let stored = repo.get_session(&winner.id).await.unwrap().unwrap();
        assert_eq!(serde_json::to_value(stored).unwrap(), expected);
        let sessions = repo.list_sessions(&winner.realm_id, None).await.unwrap();
        assert_eq!(sessions.len(), round + 1);
        let matching: Vec<_> = sessions.iter().filter(|s| s.id == winner.id).collect();
        assert_eq!(matching.len(), 1);
        assert_eq!(serde_json::to_value(matching[0]).unwrap(), expected);
    }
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

    fn access_token(jti: &str, client: &Client, user_id: &str) -> AccessToken {
        AccessToken {
            jti: jti.into(),
            family_id: None,
            user_id: user_id.into(),
            client_id: client.client_id.clone(),
            client_registration_id: Some(client.id.clone()),
            realm_id: client.realm_id.clone(),
            scopes: vec!["read".into()],
            audience: Vec::new(),
            resource: Vec::new(),
            authorization_details: None,
            cnf: None,
            auth_time: None,
            acr: None,
            amr: Vec::new(),
            nonce: None,
            sender_constraint: None,
            pairwise_subject: None,
            token_format: TokenFormat::Jwt,
            expires_at: 9_999_999_999,
            revoked: false,
            issued_at: 100,
        }
    }
    async fn revoked<R: TokenRepository>(repo: &R, jti: &str) -> bool {
        repo.get_access_token(jti)
            .await
            .expect("get access token failed")
            .expect("access token must remain stored for audit history")
            .revoked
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

    fn access_token(jti: &str, client: &Client, user_id: &str) -> AccessToken {
        AccessToken {
            jti: jti.into(),
            family_id: None,
            user_id: user_id.into(),
            client_id: client.client_id.clone(),
            client_registration_id: Some(client.id.clone()),
            realm_id: client.realm_id.clone(),
            scopes: vec!["read".into()],
            audience: Vec::new(),
            resource: Vec::new(),
            authorization_details: None,
            cnf: None,
            auth_time: None,
            acr: None,
            amr: Vec::new(),
            nonce: None,
            sender_constraint: None,
            pairwise_subject: None,
            token_format: TokenFormat::Jwt,
            expires_at: 9_999_999_999,
            revoked: false,
            issued_at: 100,
        }
    }
    async fn revoked<R: TokenRepository>(repo: &R, jti: &str) -> bool {
        repo.get_access_token(jti)
            .await
            .expect("get access token failed")
            .expect("access token must remain stored for audit history")
            .revoked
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
