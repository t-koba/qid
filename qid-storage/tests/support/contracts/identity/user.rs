use super::*;

/// The owner-bound contract of a user: a record ID names one user and an
/// email names one user inside a realm, so a second user that carries
/// either is refused and the incumbent is left unchanged.
pub async fn assert_user_identity_ownership<R>(repo: &R)
where
    R: RealmRepository + UserRepository,
{
    let realm = RealmId("realm-user-identity".to_string());
    repo.create_realm(
        &TenantId("tenant-user-identity".to_string()),
        &realm,
        "https://user-identity.example.com",
        Some("User Identity Realm"),
    )
    .await
    .expect("create user identity realm failed");
    let other_realm = RealmId("realm-user-identity-other".to_string());
    repo.create_realm(
        &TenantId("tenant-user-identity-other".to_string()),
        &other_realm,
        "https://user-identity-other.example.com",
        Some("Other User Identity Realm"),
    )
    .await
    .expect("create other user identity realm failed");

    let user = User {
        id: "user-identity-alice".to_string(),
        realm_id: realm.0.clone(),
        email: Some("alice@example.com".to_string()),
        email_verified: true,
        display_name: Some("Alice".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user).await.expect("create user failed");

    // A second user that carries the email in the realm is refused.
    let duplicate_email = User {
        id: "user-identity-alice-duplicate".to_string(),
        ..user.clone()
    };
    let err = repo
        .create_user(&duplicate_email)
        .await
        .expect_err("a second user for one email in a realm must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a second user for one email in a realm must be a conflict, got: {}",
        err.message()
    );
    let stored = repo
        .get_user_by_id(&user.id)
        .await
        .expect("get user by id failed")
        .expect("the incumbent user must still exist");
    assert_eq!(
        stored.email, user.email,
        "the refusal changed the incumbent"
    );
    assert_eq!(stored.display_name, user.display_name);
    assert_eq!(stored.realm_id, user.realm_id);

    // A second user that carries the record ID is refused.
    let duplicate_id = User {
        id: user.id.clone(),
        email: Some("bob@example.com".to_string()),
        ..user.clone()
    };
    let err = repo
        .create_user(&duplicate_id)
        .await
        .expect_err("a second user for one record ID must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a second user for one record ID must be a conflict, got: {}",
        err.message()
    );
    let stored = repo
        .get_user_by_id(&user.id)
        .await
        .expect("get user by id failed")
        .expect("the incumbent user must still exist");
    assert_eq!(
        stored.email, user.email,
        "the refusal changed the incumbent"
    );

    // The same email in another realm names another user, so it is allowed.
    let other = User {
        id: "user-identity-other-alice".to_string(),
        realm_id: other_realm.0.clone(),
        ..user.clone()
    };
    repo.create_user(&other)
        .await
        .expect("the same email in another realm must be allowed");

    // A user ID is global, so an ID another realm holds is refused too.
    let foreign_id = User {
        id: user.id.clone(),
        realm_id: other_realm.0.clone(),
        email: Some("bob@example.com".to_string()),
        ..user.clone()
    };
    let err = repo
        .create_user(&foreign_id)
        .await
        .expect_err("a user ID another realm holds must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a user ID another realm holds must be a conflict, got: {}",
        err.message()
    );

    // NULL email values do not collide, but the primary key still does.
    for id in ["user-no-email-a", "user-no-email-b"] {
        let anonymous = User {
            id: id.to_string(),
            email: None,
            ..user.clone()
        };
        repo.create_user(&anonymous)
            .await
            .expect("NULL emails may repeat");
        let err = repo
            .create_user(&anonymous)
            .await
            .expect_err("IDs may not repeat");
        assert!(
            matches!(err, qid_core::error::QidError::Conflict { message }
            if message == format!("user record ID {id} already exists"))
        );
    }

    // The update path holds the same rule: a user of the realm may not
    // take an email another user of that realm already holds, and both
    // incumbents are left unchanged.
    let bob = User {
        id: "user-identity-bob".to_string(),
        realm_id: realm.0.clone(),
        email: Some("bob@example.com".to_string()),
        ..user.clone()
    };
    repo.create_user(&bob).await.expect("create user failed");
    let mut renamed = bob.clone();
    renamed.email = Some("alice@example.com".to_string());
    let err = repo
        .update_user(&renamed, None)
        .await
        .expect_err("an update that takes another user's email must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "an update that takes another user's email must be a conflict, got: {}",
        err.message()
    );
    let stored = repo
        .get_user_by_id(&bob.id)
        .await
        .expect("get user by id failed")
        .expect("the incumbent user must still exist");
    assert_eq!(stored.email, bob.email, "the refusal changed the incumbent");
    let stored = repo
        .get_user_by_id(&user.id)
        .await
        .expect("get user by id failed")
        .expect("the incumbent user must still exist");
    assert_eq!(
        stored.email, user.email,
        "the refusal changed the incumbent"
    );

    // A user may keep its own email.
    let mut unchanged = user.clone();
    unchanged.display_name = Some("Alice (renamed)".to_string());
    repo.update_user(&unchanged, None)
        .await
        .expect("a user keeping its own email must be allowed");
    let stored = repo
        .get_user_by_id(&user.id)
        .await
        .expect("get user by id failed")
        .expect("the user must still exist");
    assert_eq!(stored.email, user.email);
    assert_eq!(stored.display_name, unchanged.display_name);

    // The owner (realm) of a user does not change on update: an input that
    // names another realm is ignored, and the stored realm is unchanged.
    let mut moved = user.clone();
    moved.realm_id = other_realm.0.clone();
    moved.display_name = Some("moved".to_string());
    repo.update_user(&moved, None)
        .await
        .expect("an update may not change the owner, but must still apply");
    let stored = repo
        .get_user_by_id(&user.id)
        .await
        .expect("get user by id failed")
        .expect("the user must still exist");
    assert_eq!(stored.realm_id, user.realm_id, "update changed the owner");
}
