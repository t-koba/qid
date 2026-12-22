use super::create_conflict::{cas_group, cas_user};
use super::*;

async fn exercise_cas(repo: &AnyRepository, prefix: &str) {
    let tenant_name = format!("{prefix}-tenant");
    let tenant = TenantId::from(tenant_name.as_str());
    let corp = format!("{prefix}-corp");
    let other = format!("{prefix}-other");
    for realm in [&corp, &other] {
        repo.create_realm(
            &tenant,
            &RealmId::from(realm.as_str()),
            &format!("https://id.example.com/{realm}"),
            None,
        )
        .await
        .unwrap();
    }
    let mut user = ScimUser {
        id: format!("{prefix}-user"),
        realm_id: corp.clone(),
        external_id: None,
        user_name: "alice".into(),
        name_json: serde_json::json!({}),
        emails_json: serde_json::json!([]),
        enterprise_json: serde_json::json!({}),
        custom_attributes: Default::default(),
        directory_provider_id: None,
        deprovisioned_at: None,
        active: true,
    };
    user.custom_attributes =
        serde_json::from_value(serde_json::json!({"urn:example:profile": {"badge": 7}})).unwrap();
    repo.create_scim_user(&user).await.unwrap();
    assert!(
        repo.delete_scim_user(&user.id, Some(&other))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        serde_json::to_value(repo.get_scim_user(&user.id).await.unwrap()).unwrap(),
        serde_json::to_value(Some(&user)).unwrap()
    );
    assert_eq!(
        serde_json::to_value(repo.delete_scim_user(&user.id, Some(&corp)).await.unwrap()).unwrap(),
        serde_json::to_value(Some(&user)).unwrap()
    );
    assert!(
        repo.delete_scim_user(&user.id, Some(&corp))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        repo.delete_scim_user(&user.id, None)
            .await
            .unwrap()
            .is_none()
    );
    repo.create_scim_user(&user).await.unwrap();
    assert!(
        repo.delete_scim_user(&user.id, None)
            .await
            .unwrap()
            .is_some()
    );
    repo.create_scim_user(&user).await.unwrap();
    let mut wrong_owner = user.clone();
    wrong_owner.realm_id = other.clone();
    wrong_owner.user_name = "intruder".into();
    assert!(repo.update_scim_user(&wrong_owner).await.is_err());
    assert_eq!(
        serde_json::to_value(repo.get_scim_user(&user.id).await.unwrap()).unwrap(),
        serde_json::to_value(Some(&user)).unwrap()
    );
    // Repeated failures exceed pool capacity: no transaction may leak a lock
    // or partially persist a failed mutation. Conversion errors occur after begin.
    for _ in 0..12 {
        assert!(
            repo.mutate_scim_user(
                &user.id,
                Box::new(|_| Err(QidError::BadRequest {
                    message: "caller rejected mutation".into(),
                }))
            )
            .await
            .is_err()
        );
        assert!(
            repo.mutate_scim_user("missing", Box::new(|_| panic!("missing callback")))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            repo.mutate_scim_user(
                &user.id,
                Box::new(|current| {
                    let mut changed = current.clone();
                    changed.realm_id = other.clone();
                    Ok(ScimMutation::Replace(changed))
                })
            )
            .await
            .is_err()
        );
        if matches!(repo, AnyRepository::Sql(_)) {
            assert!(
                repo.mutate_scim_user(
                    &user.id,
                    Box::new(|current| {
                        let mut changed = current.clone();
                        changed.deprovisioned_at = Some(u64::MAX);
                        Ok(ScimMutation::Replace(changed))
                    })
                )
                .await
                .is_err()
            );
        }
        assert_eq!(
            serde_json::to_value(repo.get_scim_user(&user.id).await.unwrap()).unwrap(),
            serde_json::to_value(Some(&user)).unwrap()
        );
    }
    let mut occupied = user.clone();
    occupied.id = format!("{prefix}-occupied-user");
    occupied.user_name = "taken".into();
    repo.create_scim_user(&occupied).await.unwrap();
    let mut collision = user.clone();
    collision.user_name = occupied.user_name.clone();
    assert!(matches!(
        repo.update_scim_user(&collision).await,
        Err(QidError::UniqueViolation { .. })
    ));
    for expected in [&user, &occupied] {
        assert_eq!(
            serde_json::to_value(repo.get_scim_user(&expected.id).await.unwrap()).unwrap(),
            serde_json::to_value(Some(expected)).unwrap()
        );
    }
    for _ in 0..12 {
        // A uniqueness rejection, not just a callback error, must release
        // the writer lock before the next attempt.
        assert!(matches!(
            repo.mutate_scim_user(
                &user.id,
                Box::new(|current| {
                    let mut changed = current.clone();
                    changed.user_name = "taken".into();
                    Ok(ScimMutation::Replace(changed))
                })
            )
            .await,
            Err(QidError::UniqueViolation { .. })
        ));
        for expected in [&user, &occupied] {
            assert_eq!(
                serde_json::to_value(repo.get_scim_user(&expected.id).await.unwrap()).unwrap(),
                serde_json::to_value(Some(expected)).unwrap()
            );
        }
    }
    repo.delete_scim_user(&occupied.id, None).await.unwrap();
    let mut first = repo.get_scim_user(&user.id).await.unwrap().unwrap();
    let mut second = repo.get_scim_user(&user.id).await.unwrap().unwrap();
    first.user_name = "first".into();
    second.user_name = "second".into();
    let (a, b) = tokio::join!(
        cas_user(repo, &user, Some(&first)),
        cas_user(repo, &user, Some(&second)),
    );
    let a = a.unwrap();
    let b = b.unwrap();
    assert_ne!(a, b);
    let winner = if a { first } else { second };
    assert_eq!(
        repo.get_scim_user(&user.id)
            .await
            .unwrap()
            .unwrap()
            .user_name,
        winner.user_name
    );
    assert!(!cas_user(repo, &user, None).await.unwrap());
    // Same ID in a different realm must not satisfy the checked snapshot.
    let mut wrong_realm = winner.clone();
    wrong_realm.realm_id = other.clone();
    assert!(!cas_user(repo, &wrong_realm, None).await.unwrap());
    // Server-owned changes must not be overwritten by an old SCIM snapshot.
    let mut lifecycle = winner.clone();
    lifecycle.external_id = Some("external".into());
    lifecycle.user_name = "lifecycle".into();
    lifecycle.name_json = serde_json::json!({"givenName": "Alice"});
    lifecycle.emails_json = serde_json::json!([{"value": "alice@example.com"}]);
    lifecycle.enterprise_json = serde_json::json!({"department": "Engineering"});
    lifecycle
        .custom_attributes
        .get_mut("urn:example:profile")
        .unwrap()
        .insert("badge".into(), 8.into());
    lifecycle.directory_provider_id = Some("directory".into());
    lifecycle.deprovisioned_at = Some(1234);
    repo.update_scim_user(&lifecycle).await.unwrap();
    assert_eq!(
        serde_json::to_value(repo.get_scim_user(&user.id).await.unwrap()).unwrap(),
        serde_json::to_value(Some(&lifecycle)).unwrap()
    );
    assert!(!cas_user(repo, &winner, Some(&winner)).await.unwrap());
    // Deleting after an update succeeds only with the new snapshot; a stale
    // update after deletion must never resurrect the row (notably on files).
    let mut deactivated = lifecycle.clone();
    deactivated.active = false;
    let (updated, deleted) = tokio::join!(
        cas_user(repo, &lifecycle, Some(&deactivated)),
        cas_user(repo, &lifecycle, None),
    );
    let updated = updated.unwrap();
    assert_ne!(updated, deleted.unwrap());
    if updated {
        assert!(!cas_user(repo, &lifecycle, None).await.unwrap());
        assert!(cas_user(repo, &deactivated, None).await.unwrap());
    }
    assert!(!cas_user(repo, &lifecycle, Some(&winner)).await.unwrap());
    assert!(repo.get_scim_user(&user.id).await.unwrap().is_none());
    repo.update_scim_user(&lifecycle).await.unwrap();
    assert!(repo.get_scim_user(&user.id).await.unwrap().is_none());

    let group = ScimGroup {
        external_id: None,
        id: format!("{prefix}-group"),
        realm_id: corp.clone(),
        display_name: "Team".into(),
        members_json: serde_json::json!([]),
    };
    repo.create_scim_group(&group).await.unwrap();
    assert!(
        repo.delete_scim_group(&group.id, Some(&other))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        serde_json::to_value(repo.get_scim_group(&group.id).await.unwrap()).unwrap(),
        serde_json::to_value(Some(&group)).unwrap()
    );
    assert_eq!(
        serde_json::to_value(
            repo.delete_scim_group(&group.id, Some(&corp))
                .await
                .unwrap()
        )
        .unwrap(),
        serde_json::to_value(Some(&group)).unwrap()
    );
    assert!(
        repo.delete_scim_group(&group.id, Some(&corp))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        repo.delete_scim_group(&group.id, None)
            .await
            .unwrap()
            .is_none()
    );
    repo.create_scim_group(&group).await.unwrap();
    assert!(
        repo.delete_scim_group(&group.id, None)
            .await
            .unwrap()
            .is_some()
    );
    repo.create_scim_group(&group).await.unwrap();
    let mut wrong_owner = group.clone();
    wrong_owner.realm_id = other.clone();
    wrong_owner.display_name = "intruder".into();
    wrong_owner.members_json = serde_json::json!([{"value": "intruder"}]);
    assert!(matches!(
        repo.update_scim_group(&wrong_owner).await,
        Err(QidError::BadRequest { .. })
    ));
    assert_eq!(
        serde_json::to_value(repo.get_scim_group(&group.id).await.unwrap()).unwrap(),
        serde_json::to_value(Some(&group)).unwrap()
    );
    let mut group = group;
    group.display_name = "Updated Team".into();
    group.members_json = serde_json::json!([{"value": "member", "type": "User"}]);
    repo.update_scim_group(&group).await.unwrap();
    assert_eq!(
        serde_json::to_value(repo.get_scim_group(&group.id).await.unwrap()).unwrap(),
        serde_json::to_value(Some(&group)).unwrap()
    );
    let mut occupied = group.clone();
    occupied.id = format!("{prefix}-occupied-group");
    occupied.display_name = "taken".into();
    repo.create_scim_group(&occupied).await.unwrap();
    let mut collision = group.clone();
    collision.display_name = occupied.display_name.clone();
    assert!(matches!(
        repo.update_scim_group(&collision).await,
        Err(QidError::UniqueViolation { .. })
    ));
    for expected in [&group, &occupied] {
        assert_eq!(
            serde_json::to_value(repo.get_scim_group(&expected.id).await.unwrap()).unwrap(),
            serde_json::to_value(Some(expected)).unwrap()
        );
    }
    for _ in 0..12 {
        assert!(matches!(
            repo.mutate_scim_group(
                &group.id,
                Box::new(|current| {
                    let mut changed = current.clone();
                    changed.display_name = "taken".into();
                    Ok(ScimMutation::Replace(changed))
                })
            )
            .await,
            Err(QidError::UniqueViolation { .. })
        ));
        for expected in [&group, &occupied] {
            assert_eq!(
                serde_json::to_value(repo.get_scim_group(&expected.id).await.unwrap()).unwrap(),
                serde_json::to_value(Some(expected)).unwrap()
            );
        }
    }
    repo.delete_scim_group(&occupied.id, None).await.unwrap();
    let mut first = repo.get_scim_group(&group.id).await.unwrap().unwrap();
    let mut second = repo.get_scim_group(&group.id).await.unwrap().unwrap();
    first.display_name = "first".into();
    second.members_json = serde_json::json!([{"value": "member"}]);
    let (a, b) = tokio::join!(
        cas_group(repo, &group, Some(&first)),
        cas_group(repo, &group, Some(&second)),
    );
    let a = a.unwrap();
    let b = b.unwrap();
    assert_ne!(a, b);
    let winner = if a { first } else { second };
    assert_eq!(
        serde_json::to_value(repo.get_scim_group(&group.id).await.unwrap().unwrap()).unwrap(),
        serde_json::to_value(&winner).unwrap()
    );
    assert!(!cas_group(repo, &group, None).await.unwrap());
    let mut wrong_realm = winner.clone();
    wrong_realm.realm_id = other.clone();
    assert!(!cas_group(repo, &wrong_realm, None).await.unwrap());
    let mut changed = winner.clone();
    changed.display_name = "changed again".into();
    let (updated, deleted) = tokio::join!(
        cas_group(repo, &winner, Some(&changed)),
        cas_group(repo, &winner, None),
    );
    let updated = updated.unwrap();
    assert_ne!(updated, deleted.unwrap());
    if updated {
        assert!(!cas_group(repo, &winner, None).await.unwrap());
        assert!(cas_group(repo, &changed, None).await.unwrap());
    }
    assert!(!cas_group(repo, &winner, Some(&winner)).await.unwrap());
    assert!(repo.get_scim_group(&group.id).await.unwrap().is_none());
    repo.update_scim_group(&winner).await.unwrap();
    assert!(repo.get_scim_group(&group.id).await.unwrap().is_none());

    repo.delete_realm(&RealmId::from(corp.as_str()), &tenant)
        .await
        .unwrap();
    repo.delete_realm(&RealmId::from(other.as_str()), &tenant)
        .await
        .unwrap();
}

#[tokio::test]
async fn file_scim_compare_and_mutate() {
    let dir = std::env::temp_dir().join(format!("qid-scim-cas-{}", ulid::Ulid::new()));
    let repo = AnyRepository::connect(dir.join("store.json").to_str().unwrap())
        .await
        .unwrap();
    let prefix = format!("file-{}", ulid::Ulid::new());
    exercise_cas(&repo, &prefix).await;
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn sqlite_scim_compare_and_mutate() {
    let dir = std::env::temp_dir().join(format!("qid-scim-cas-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let repo = AnyRepository::connect(&format!("sqlite:{}", dir.join("store.db").display()))
        .await
        .unwrap();
    let prefix = format!("sqlite-{}", ulid::Ulid::new());
    exercise_cas(&repo, &prefix).await;
    if let AnyRepository::Sql(repo) = repo {
        repo.close().await;
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn postgres_scim_compare_and_mutate() {
    let url = match std::env::var("QID_TEST_POSTGRES_URL") {
        Ok(url) => url,
        Err(std::env::VarError::NotPresent) => {
            eprintln!(
                "skipping PostgreSQL SCIM compare-and-mutate: QID_TEST_POSTGRES_URL is unset"
            );
            return;
        }
        Err(_) => panic!("QID_TEST_POSTGRES_URL must be valid Unicode"),
    };
    assert!(
        url.starts_with("postgres://") || url.starts_with("postgresql://"),
        "QID_TEST_POSTGRES_URL must be a PostgreSQL URL"
    );

    let sql = SqlRepository::connect(&url).await.unwrap();
    sql.migrate().await.unwrap();
    let repo = AnyRepository::Sql(sql.clone());
    let prefix = format!("postgres-{}", ulid::Ulid::new());
    exercise_cas(&repo, &prefix).await;
    sql.close().await;
}
