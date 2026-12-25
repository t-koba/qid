use super::*;

use qid_core::models::ClientType;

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

    let mut client = sample_cross_realm_client("client-update-a", &realm.0, "update-app");
    client.client_type = ClientType::Confidential;
    client.token_endpoint_auth_method = "tls_client_auth".to_string();
    client.mtls_certificate_thumbprints =
        vec!["AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8".to_string()];
    repo.create_client(&client)
        .await
        .expect("create client failed");
    assert_eq!(
        serde_json::to_value(
            repo.get_client_by_client_id(&realm, "update-app")
                .await
                .expect("get created client failed")
        )
        .expect("serialize created client failed"),
        serde_json::to_value(Some(client.clone())).expect("serialize expected client failed"),
        "client creation must preserve every field"
    );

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

pub async fn assert_client_lookup_across_realms<R>(repo: &R)
where
    R: RealmRepository + ClientRepository,
{
    let realm_a = RealmId("realm-client-lookup-a".to_string());
    let realm_b = RealmId("realm-client-lookup-b".to_string());
    for (tenant, realm) in [
        ("tenant-client-lookup-a", &realm_a),
        ("tenant-client-lookup-b", &realm_b),
    ] {
        repo.create_realm(
            &TenantId(tenant.to_string()),
            realm,
            &format!("https://{}.example.com", realm.0),
            None,
        )
        .await
        .expect("create lookup realm failed");
    }
    for (id, realm, client_id) in [
        ("client-lookup-a", &realm_a, "shared-app"),
        ("client-lookup-b", &realm_b, "shared-app"),
        ("client-lookup-c", &realm_a, "other-app"),
    ] {
        repo.create_client(&sample_cross_realm_client(id, &realm.0, client_id))
            .await
            .expect("create lookup client failed");
    }

    let both = repo
        .find_clients_by_client_id(&[realm_a.clone(), realm_b.clone()], "shared-app")
        .await
        .expect("find across both realms failed");
    assert_eq!(both.len(), 2, "both named realms must answer");

    let one = repo
        .find_clients_by_client_id(std::slice::from_ref(&realm_a), "shared-app")
        .await
        .expect("find across one realm failed");
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].realm_id, realm_a.0);

    let unnamed = repo
        .find_clients_by_client_id(std::slice::from_ref(&realm_b), "other-app")
        .await
        .expect("find in unnamed realm failed");
    assert!(unnamed.is_empty(), "a realm not named must not answer");

    let none = repo
        .find_clients_by_client_id(&[], "shared-app")
        .await
        .expect("find without realms failed");
    assert!(none.is_empty(), "no realm means no answer");
}

pub async fn assert_client_require_par_round_trip<R>(repo: &R)
where
    R: RealmRepository + ClientRepository,
{
    let realm = RealmId("realm-client-par".to_string());
    repo.create_realm(
        &TenantId("tenant-client-par".to_string()),
        &realm,
        "https://client-par.example.com",
        Some("Client PAR Realm"),
    )
    .await
    .expect("create PAR realm failed");

    let mut flagged = sample_cross_realm_client("client-par-flagged", &realm.0, "par-required-app");
    flagged.require_pushed_authorization_requests = true;
    repo.create_client(&flagged)
        .await
        .expect("create flagged client failed");
    let loaded = repo
        .get_client_by_client_id(&realm, "par-required-app")
        .await
        .expect("get flagged client failed")
        .expect("flagged client must be found");
    assert!(
        loaded.require_pushed_authorization_requests,
        "the RFC 9126 PAR flag must survive persistence"
    );

    let mut cleared = loaded.clone();
    cleared.require_pushed_authorization_requests = false;
    repo.update_client(&cleared)
        .await
        .expect("clear PAR flag failed");
    let reloaded = repo
        .get_client_by_client_id(&realm, "par-required-app")
        .await
        .expect("get cleared client failed")
        .expect("updated client must be found");
    assert!(
        !reloaded.require_pushed_authorization_requests,
        "clearing the PAR flag must survive persistence"
    );

    let plain = sample_cross_realm_client("client-par-plain", &realm.0, "par-plain-app");
    assert!(!plain.require_pushed_authorization_requests);
    repo.create_client(&plain)
        .await
        .expect("create plain client failed");
    let found = repo
        .get_client_by_client_id(&realm, "par-plain-app")
        .await
        .expect("get plain client failed")
        .expect("plain client must be found");
    assert!(
        !found.require_pushed_authorization_requests,
        "an unmarked client must stay unmarked"
    );
}
