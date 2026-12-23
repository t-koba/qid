use super::*;

/// WebAuthn record IDs and raw credential IDs are globally unique, so neither
/// can be reused to attach another authenticator, even for the same user.
pub async fn assert_webauthn_credential_ownership_and_counter_acceptance<R>(repo: &R)
where
    R: RealmRepository + UserRepository + CredentialRepository,
{
    let realm = RealmId("realm-webauthn-credential-ownership".to_string());
    repo.create_realm(
        &TenantId("tenant-webauthn-credential-ownership".to_string()),
        &realm,
        "https://webauthn-credential-ownership.example.com",
        Some("WebAuthn Credential Ownership Realm"),
    )
    .await
    .expect("create WebAuthn credential realm failed");
    let user = User {
        id: "user-webauthn-credential-alice".to_string(),
        realm_id: realm.0.clone(),
        email: None,
        email_verified: false,
        display_name: Some("Alice".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user)
        .await
        .expect("create WebAuthn credential user failed");
    let other_user = User {
        id: "user-webauthn-credential-bob".to_string(),
        display_name: Some("Bob".to_string()),
        ..user.clone()
    };
    repo.create_user(&other_user)
        .await
        .expect("create other WebAuthn credential user failed");

    let credential = WebAuthnCredential {
        id: "webauthn-credential-ownership".to_string(),
        user_id: user.id.clone(),
        credential_id: vec![1],
        public_key: vec![2],
        counter: 1,
        aaguid: vec![0; 16],
        device_name: Some("Alice key".to_string()),
        created_at: 1,
    };
    repo.store_webauthn_credential(&credential)
        .await
        .expect("store WebAuthn credential failed");

    let duplicate = WebAuthnCredential {
        user_id: other_user.id.clone(),
        credential_id: vec![3],
        public_key: vec![4],
        device_name: Some("Bob key".to_string()),
        ..credential.clone()
    };
    let err = repo
        .store_webauthn_credential(&duplicate)
        .await
        .expect_err("a second user cannot claim one credential record ID");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a second user for one credential record ID must be a conflict, got: {}",
        err.message()
    );
    for owner in [&user.id, &other_user.id] {
        let raw_duplicate = WebAuthnCredential {
            id: "duplicate-raw-id".to_string(),
            user_id: owner.clone(),
            credential_id: credential.credential_id.clone(),
            ..duplicate.clone()
        };
        let error = repo
            .store_webauthn_credential(&raw_duplicate)
            .await
            .expect_err("a raw credential ID cannot be registered under another record ID");
        assert!(matches!(error, QidError::Conflict { .. }), "{error}");
    }
    let stored = repo
        .get_webauthn_credentials(&user.id)
        .await
        .expect("list incumbent WebAuthn credentials failed");
    assert_eq!(stored.len(), 1, "the refusal changed the incumbent list");
    assert_eq!(
        serde_json::to_value(&stored[0]).unwrap(),
        serde_json::to_value(&credential).unwrap(),
        "record-ID or raw-ID refusal changed an incumbent field"
    );
    let listed = repo
        .list_webauthn_credentials(&user.id)
        .await
        .expect("list incumbent WebAuthn credentials failed");
    assert_eq!(
        serde_json::to_value(&listed).unwrap(),
        serde_json::to_value(&stored).unwrap(),
        "list and get must return identical owner-scoped credentials"
    );
    assert!(
        repo.list_webauthn_credentials(&other_user.id)
            .await
            .expect("list duplicate user's WebAuthn credentials failed")
            .is_empty()
    );
    assert!(
        repo.get_webauthn_credentials(&other_user.id)
            .await
            .expect("list duplicate user's WebAuthn credentials failed")
            .is_empty()
    );

    assert!(
        !repo
            .accept_webauthn_credential_counter(
                &other_user.id,
                &credential.id,
                &credential.credential_id,
                7,
            )
            .await
            .expect("wrong-owner counter claim should not be accepted")
    );
    let stored = repo.get_webauthn_credentials(&user.id).await.unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(
        stored[0].counter, 1,
        "wrong owner changed incumbent counter"
    );

    assert!(
        repo.accept_webauthn_credential_counter(
            &user.id,
            &credential.id,
            &credential.credential_id,
            8,
        )
        .await
        .expect("owner counter claim failed")
    );
    assert!(
        repo.accept_webauthn_credential_counter(
            &user.id,
            &credential.id,
            &credential.credential_id,
            10,
        )
        .await
        .expect("newer owner counter claim failed")
    );
    assert!(
        !repo
            .accept_webauthn_credential_counter(
                &user.id,
                &credential.id,
                &credential.credential_id,
                9,
            )
            .await
            .expect("stale owner counter claim should be rejected")
    );
    assert!(
        !repo
            .accept_webauthn_credential_counter(&user.id, &credential.id, &[99], 11)
            .await
            .expect("mismatched raw credential ID should not be accepted")
    );
    let stored = repo.get_webauthn_credentials(&user.id).await.unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(
        stored[0].counter, 10,
        "stale or mismatched claim changed counter"
    );

    assert!(
        !repo
            .accept_webauthn_credential_counter(
                &user.id,
                "unknown-credential",
                &credential.credential_id,
                11,
            )
            .await
            .expect("unknown credential claim should not be accepted")
    );

    // Two completions with the same stale snapshot and same new counter must
    // have exactly one winner in either storage backend.
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
    let first_barrier = std::sync::Arc::clone(&barrier);
    let second_barrier = std::sync::Arc::clone(&barrier);
    let first = async {
        first_barrier.wait().await;
        repo.accept_webauthn_credential_counter(
            &user.id,
            &credential.id,
            &credential.credential_id,
            11,
        )
        .await
    };
    let second = async {
        second_barrier.wait().await;
        repo.accept_webauthn_credential_counter(
            &user.id,
            &credential.id,
            &credential.credential_id,
            11,
        )
        .await
    };
    let (first, second) = tokio::join!(first, second);
    assert_eq!(
        [first.unwrap(), second.unwrap()]
            .into_iter()
            .filter(|accepted| *accepted)
            .count(),
        1,
        "concurrent equal counters must have exactly one winner"
    );
    assert_eq!(
        repo.get_webauthn_credentials(&user.id).await.unwrap()[0].counter,
        11
    );

    let counterless = WebAuthnCredential {
        id: "alice-counterless-credential".to_string(),
        credential_id: vec![6],
        counter: 0,
        ..credential.clone()
    };
    repo.store_webauthn_credential(&counterless)
        .await
        .expect("store counterless credential failed");
    for _ in 0..2 {
        assert!(
            repo.accept_webauthn_credential_counter(
                &user.id,
                &counterless.id,
                &counterless.credential_id,
                0,
            )
            .await
            .expect("counterless 0→0 authentication should be accepted")
        );
    }
    repo.delete_webauthn_credential(&user.id, &counterless.id)
        .await
        .expect("remove temporary counterless credential failed");

    let deleted = WebAuthnCredential {
        id: "alice-deleted-credential".to_string(),
        credential_id: vec![7],
        counter: 3,
        ..credential.clone()
    };
    repo.store_webauthn_credential(&deleted)
        .await
        .expect("store deletion-race credential failed");
    let stale_snapshot = repo
        .get_webauthn_credentials(&user.id)
        .await
        .expect("read deletion-race snapshot failed")
        .into_iter()
        .find(|stored| stored.id == deleted.id)
        .expect("deletion-race credential present");
    repo.delete_webauthn_credential(&user.id, &deleted.id)
        .await
        .expect("delete credential before counter claim failed");
    assert!(
        !repo
            .accept_webauthn_credential_counter(
                &user.id,
                &stale_snapshot.id,
                &stale_snapshot.credential_id,
                4,
            )
            .await
            .expect("deleted credential claim should be rejected")
    );

    let sibling = WebAuthnCredential {
        id: "alice-other-credential".to_string(),
        credential_id: vec![5],
        ..credential.clone()
    };
    let other_credential = WebAuthnCredential {
        id: "bob-credential".to_string(),
        ..duplicate
    };
    repo.store_webauthn_credential(&sibling).await.unwrap();
    repo.store_webauthn_credential(&other_credential)
        .await
        .unwrap();
    let alice_before = repo.get_webauthn_credentials(&user.id).await.unwrap();
    let bob_before = repo.get_webauthn_credentials(&other_user.id).await.unwrap();
    repo.delete_webauthn_credential(&other_user.id, &credential.id)
        .await
        .expect("wrong-owner deletion should be a no-op");
    repo.delete_webauthn_credential(&user.id, "unknown-credential")
        .await
        .expect("unknown credential deletion should be a no-op");
    assert_eq!(
        serde_json::to_value(repo.get_webauthn_credentials(&user.id).await.unwrap()).unwrap(),
        serde_json::to_value(&alice_before).unwrap(),
        "no-op deletion changed the incumbent list"
    );
    assert_eq!(
        serde_json::to_value(repo.get_webauthn_credentials(&other_user.id).await.unwrap()).unwrap(),
        serde_json::to_value(&bob_before).unwrap(),
        "no-op deletion changed the other user's list"
    );
    repo.delete_webauthn_credential(&user.id, &credential.id)
        .await
        .expect("owner deletion failed");
    let remaining = repo.get_webauthn_credentials(&user.id).await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(
        serde_json::to_value(&remaining[0]).unwrap(),
        serde_json::to_value(&sibling).unwrap()
    );
    assert_eq!(
        serde_json::to_value(repo.get_webauthn_credentials(&other_user.id).await.unwrap()).unwrap(),
        serde_json::to_value(&bob_before).unwrap(),
        "owner deletion changed the other user's list"
    );
    repo.delete_webauthn_credential(&user.id, &credential.id)
        .await
        .expect("repeated deletion should be a no-op");
    assert_eq!(
        serde_json::to_value(repo.get_webauthn_credentials(&user.id).await.unwrap()).unwrap(),
        serde_json::to_value(&remaining).unwrap()
    );
}
