use super::*;

/// A service-account ID and a realm/client pair each name one account.
/// Duplicate creates, including concurrent ones, cannot replace the incumbent;
/// the same client ID in a different realm names an independent account.
pub async fn assert_service_account_identity_ownership<R>(repo: &R)
where
    R: ServiceAccountRepository,
{
    let account = ServiceAccount {
        id: "service-account-ownership".to_string(),
        client_id: "client-alice".to_string(),
        realm_id: "realm-service-account-alice".to_string(),
        description: Some("Alice account".to_string()),
        created_at: 1,
    };
    repo.create_service_account(&account)
        .await
        .expect("create service account failed");

    let duplicate = ServiceAccount {
        client_id: "client-bob".to_string(),
        realm_id: "realm-service-account-bob".to_string(),
        description: Some("Bob account".to_string()),
        ..account.clone()
    };
    let err = repo
        .create_service_account(&duplicate)
        .await
        .expect_err("a second service account for one record ID must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a second service account for one record ID must be a conflict, got: {}",
        err.message()
    );
    let duplicate_identity = ServiceAccount {
        id: "service-account-other-id".into(),
        description: Some("must not replace Alice".into()),
        created_at: 99,
        ..account.clone()
    };
    assert!(matches!(
        repo.create_service_account(&duplicate_identity).await,
        Err(qid_core::error::QidError::Conflict { .. })
    ));
    let other_realm = ServiceAccount {
        id: "service-account-other-realm".into(),
        realm_id: "realm-service-account-other".into(),
        ..account.clone()
    };
    repo.create_service_account(&other_realm).await.unwrap();
    assert_eq!(
        serde_json::to_value(
            repo.get_service_account_by_client_id(&other_realm.realm_id, &other_realm.client_id)
                .await
                .unwrap()
        )
        .unwrap(),
        serde_json::to_value(Some(&other_realm)).unwrap()
    );

    let contenders = ["service-race-a", "service-race-b"].map(|id| ServiceAccount {
        id: id.into(),
        client_id: "client-race".into(),
        ..account.clone()
    });
    let results = tokio::join!(
        repo.create_service_account(&contenders[0]),
        repo.create_service_account(&contenders[1]),
    );
    let winner = match results {
        (Ok(()), Err(qid_core::error::QidError::Conflict { .. })) => &contenders[0],
        (Err(qid_core::error::QidError::Conflict { .. }), Ok(())) => &contenders[1],
        other => panic!("exactly one concurrent identity create must succeed: {other:?}"),
    };
    assert_eq!(
        serde_json::to_value(
            repo.get_service_account_by_client_id(&winner.realm_id, &winner.client_id)
                .await
                .unwrap()
        )
        .unwrap(),
        serde_json::to_value(Some(winner)).unwrap()
    );
    let accounts = repo.list_service_accounts(&account.realm_id).await.unwrap();
    assert_eq!(accounts.len(), 2, "no refused ID may be inserted");
    assert!(accounts.iter().any(|stored| stored.id == account.id));
    assert!(accounts.iter().any(|stored| stored.id == winner.id));

    let stored = repo
        .get_service_account_by_client_id(&account.realm_id, &account.client_id)
        .await
        .expect("get service account failed")
        .expect("the incumbent service account must still exist");
    assert_eq!(
        stored.id, account.id,
        "the refusal changed the incumbent ID"
    );
    assert_eq!(
        stored.realm_id, account.realm_id,
        "the refusal changed the incumbent owner"
    );
    assert_eq!(
        stored.client_id, account.client_id,
        "the refusal changed the incumbent client"
    );
    assert_eq!(
        stored.description, account.description,
        "the refusal changed the incumbent description"
    );
    assert_eq!(
        stored.created_at, account.created_at,
        "the refusal changed the incumbent creation time"
    );
    assert!(
        repo.get_service_account_by_client_id(&duplicate.realm_id, &duplicate.client_id)
            .await
            .expect("get duplicate service account failed")
            .is_none()
    );
}

/// Scoped service-account deletes refuse missing/foreign rows atomically,
/// while context-free deletes retain their idempotent ID-only behavior.
pub async fn assert_service_account_realm_delete<R>(repo: &R)
where
    R: ServiceAccountRepository,
{
    let account = ServiceAccount {
        id: "service-account-delete".to_string(),
        client_id: "client-service-account-delete".to_string(),
        realm_id: "realm-service-account-delete".to_string(),
        description: Some("Account to delete".to_string()),
        created_at: 1,
    };
    repo.create_service_account(&account)
        .await
        .expect("create service account failed");

    let foreign = repo
        .delete_service_account(Some("another-realm"), &account.id)
        .await
        .expect_err("a foreign realm must not delete the service account");
    assert!(matches!(
        foreign,
        qid_core::error::QidError::NotFound { .. }
    ));
    let missing = repo
        .delete_service_account(Some(&account.realm_id), "missing-service-account")
        .await
        .expect_err("a scoped missing account must be not found");
    assert!(matches!(
        missing,
        qid_core::error::QidError::NotFound { .. }
    ));
    let stored = repo
        .get_service_account_by_client_id(&account.realm_id, &account.client_id)
        .await
        .expect("read the incumbent service account")
        .expect("a foreign delete must leave the account unchanged");
    assert_eq!(stored.realm_id, account.realm_id);
    assert_eq!(stored.client_id, account.client_id);

    repo.delete_service_account(Some(&account.realm_id), &account.id)
        .await
        .expect("the owning realm should delete its account");
    assert!(
        repo.get_service_account_by_client_id(&account.realm_id, &account.client_id)
            .await
            .expect("read deleted service account")
            .is_none()
    );

    repo.create_service_account(&account)
        .await
        .expect("recreate service account for ID-reuse test");
    repo.delete_service_account(None, &account.id)
        .await
        .expect("unscoped delete should retain ID-only behavior");
    let replacement = ServiceAccount {
        realm_id: "replacement-realm".to_string(),
        client_id: "replacement-client".to_string(),
        ..account.clone()
    };
    repo.create_service_account(&replacement)
        .await
        .expect("create replacement using the released ID");
    let stale = repo
        .delete_service_account(Some(&account.realm_id), &account.id)
        .await
        .expect_err("a stale realm must not delete a replacement account");
    assert!(matches!(stale, qid_core::error::QidError::NotFound { .. }));
    let stored = repo
        .get_service_account_by_client_id(&replacement.realm_id, &replacement.client_id)
        .await
        .expect("read replacement service account")
        .expect("stale scoped deletion must preserve the replacement");
    assert_eq!(stored.id, replacement.id);
    assert_eq!(stored.realm_id, replacement.realm_id);
    repo.delete_service_account(None, &replacement.id)
        .await
        .expect("unscoped deletion should remove a replacement");
    repo.delete_service_account(None, &replacement.id)
        .await
        .expect("repeated unscoped missing deletion should be a no-op");
}
