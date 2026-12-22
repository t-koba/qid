use super::*;

pub(crate) async fn cas_user(
    repo: &AnyRepository,
    expected: &ScimUser,
    replacement: Option<&ScimUser>,
) -> QidResult<bool> {
    Ok(repo
        .mutate_scim_user(
            &expected.id,
            Box::new(move |current| {
                Ok(if current != expected {
                    ScimMutation::Reject
                } else {
                    replacement
                        .cloned()
                        .map_or(ScimMutation::Delete, ScimMutation::Replace)
                })
            }),
        )
        .await?
        .inspect(|result| {
            assert!(result.changed);
            assert_eq!(&result.resource, replacement.unwrap_or(expected));
        })
        .is_some())
}

pub(crate) async fn cas_group(
    repo: &AnyRepository,
    expected: &ScimGroup,
    replacement: Option<&ScimGroup>,
) -> QidResult<bool> {
    Ok(repo
        .mutate_scim_group(
            &expected.id,
            Box::new(move |current| {
                Ok(if current != expected {
                    ScimMutation::Reject
                } else {
                    replacement
                        .cloned()
                        .map_or(ScimMutation::Delete, ScimMutation::Replace)
                })
            }),
        )
        .await?
        .inspect(|result| {
            assert!(result.changed);
            assert_eq!(&result.resource, replacement.unwrap_or(expected));
        })
        .is_some())
}

pub(crate) fn scim_user(id: &str, realm: &str, user_name: &str) -> ScimUser {
    ScimUser {
        id: id.into(),
        realm_id: realm.into(),
        external_id: None,
        user_name: user_name.into(),
        name_json: serde_json::json!({}),
        emails_json: serde_json::json!([]),
        enterprise_json: serde_json::json!({}),
        custom_attributes: Default::default(),
        directory_provider_id: None,
        deprovisioned_at: None,
        active: true,
    }
}

fn assert_create_conflict(result: QidResult<()>) {
    match result {
        Err(QidError::Conflict { .. }) => {}
        Err(other) => panic!("expected Conflict, got {other:?}"),
        Ok(()) => panic!("expected Conflict, got Ok"),
    }
}

async fn exercise_create_user_conflict(repo: &AnyRepository) {
    for realm in ["corp", "other"] {
        repo.create_realm(
            &TenantId::from("tenant"),
            &RealmId::from(realm),
            &format!("https://id.example.com/{realm}"),
            None,
        )
        .await
        .unwrap();
    }
    let alice = scim_user("alice-id", "corp", "alice");
    repo.create_scim_user(&alice).await.unwrap();

    // A duplicate record ID with a different user name is refused and the
    // incumbent is unchanged.
    let mut id_collision = scim_user("alice-id", "corp", "mallory");
    id_collision.active = false;
    assert_create_conflict(repo.create_scim_user(&id_collision).await);
    assert_eq!(
        serde_json::to_value(repo.get_scim_user("alice-id").await.unwrap()).unwrap(),
        serde_json::to_value(Some(&alice)).unwrap()
    );

    // A duplicate user name in the same realm is refused and the incumbent
    // is unchanged, including under a fresh record ID.
    let mut name_collision = scim_user("mallory-id", "corp", "alice");
    name_collision.active = false;
    assert_create_conflict(repo.create_scim_user(&name_collision).await);
    assert_eq!(
        serde_json::to_value(repo.get_scim_user("alice-id").await.unwrap()).unwrap(),
        serde_json::to_value(Some(&alice)).unwrap()
    );
    assert!(repo.get_scim_user("mallory-id").await.unwrap().is_none());
    assert_eq!(
        repo.list_scim_users(&RealmId::from("corp"))
            .await
            .unwrap()
            .len(),
        1
    );

    // A globally colliding ID from another realm is refused and creates
    // nothing in that realm.
    let foreign_id = scim_user("alice-id", "other", "alice");
    assert_create_conflict(repo.create_scim_user(&foreign_id).await);
    assert_eq!(
        repo.get_scim_user("alice-id")
            .await
            .unwrap()
            .unwrap()
            .realm_id,
        "corp"
    );
    assert!(
        repo.list_scim_users(&RealmId::from("other"))
            .await
            .unwrap()
            .is_empty()
    );

    // The same user name in another realm is allowed.
    let other_alice = scim_user("other-alice-id", "other", "alice");
    repo.create_scim_user(&other_alice).await.unwrap();
    assert_eq!(
        serde_json::to_value(repo.get_scim_user("other-alice-id").await.unwrap()).unwrap(),
        serde_json::to_value(Some(&other_alice)).unwrap()
    );
    assert_eq!(
        serde_json::to_value(repo.get_scim_user("alice-id").await.unwrap()).unwrap(),
        serde_json::to_value(Some(&alice)).unwrap()
    );
}

#[tokio::test]
async fn file_scim_create_user_conflict() {
    let dir = std::env::temp_dir().join(format!("qid-scim-create-{}", ulid::Ulid::new()));
    let repo = AnyRepository::connect(dir.join("store.json").to_str().unwrap())
        .await
        .unwrap();
    exercise_create_user_conflict(&repo).await;
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn sqlite_scim_create_user_conflict() {
    let dir = std::env::temp_dir().join(format!("qid-scim-create-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let repo = AnyRepository::connect(&format!("sqlite:{}", dir.join("store.db").display()))
        .await
        .unwrap();
    exercise_create_user_conflict(&repo).await;
    if let AnyRepository::Sql(repo) = repo {
        repo.close().await;
    }
    std::fs::remove_dir_all(dir).unwrap();
}

async fn exercise_auxiliary_create_conflict(repo: &AnyRepository) {
    let device = ScimDeviceRecord {
        id: "shared-id".into(),
        realm_id: "corp".into(),
        active: true,
        external_id: None,
        mud_url: None,
        display_name: Some("Original device".into()),
        manufacturer: None,
        model: None,
        os: None,
        os_version: None,
        last_seen: Some(1_000),
    };
    let sub = ScimEventSubscriptionRecord {
        id: device.id.clone(),
        realm_id: device.realm_id.clone(),
        callback_url: "https://events.example.com/original".into(),
        event_types: vec!["user.created".into()],
        enabled: true,
        created_at: 1_000,
    };
    repo.create_scim_device(&device).await.unwrap();
    repo.create_scim_event_subscription(&sub).await.unwrap();
    for realm in ["corp", "other"] {
        let duplicate_device = ScimDeviceRecord {
            realm_id: realm.into(),
            display_name: Some("Replacement device".into()),
            last_seen: None,
            ..device.clone()
        };
        assert_create_conflict(repo.create_scim_device(&duplicate_device).await);
        assert_eq!(
            repo.get_scim_device(&device.id).await.unwrap().as_ref(),
            Some(&device)
        );

        let duplicate_sub = ScimEventSubscriptionRecord {
            realm_id: realm.into(),
            callback_url: "https://events.example.com/replacement".into(),
            event_types: vec!["user.deleted".into()],
            enabled: false,
            created_at: 2_000,
            ..sub.clone()
        };
        assert_create_conflict(repo.create_scim_event_subscription(&duplicate_sub).await);
        assert_eq!(
            repo.get_scim_event_subscription(&sub.id)
                .await
                .unwrap()
                .as_ref(),
            Some(&sub)
        );
    }
}

#[tokio::test]
async fn file_scim_auxiliary_create_conflict() {
    let dir = std::env::temp_dir().join(format!("qid-scim-aux-create-{}", ulid::Ulid::new()));
    let repo = AnyRepository::connect(dir.join("store.json").to_str().unwrap())
        .await
        .unwrap();
    exercise_auxiliary_create_conflict(&repo).await;
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn sqlite_scim_auxiliary_create_conflict() {
    let dir = std::env::temp_dir().join(format!("qid-scim-aux-create-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let repo = AnyRepository::connect(&format!("sqlite:{}", dir.join("store.db").display()))
        .await
        .unwrap();
    exercise_auxiliary_create_conflict(&repo).await;
    if let AnyRepository::Sql(repo) = repo {
        repo.close().await;
    }
    std::fs::remove_dir_all(dir).unwrap();
}

pub(crate) fn scim_group(id: &str, realm: &str, display_name: &str) -> ScimGroup {
    ScimGroup {
        external_id: None,
        id: id.into(),
        realm_id: realm.into(),
        display_name: display_name.into(),
        members_json: serde_json::json!([]),
    }
}

async fn exercise_create_group_conflict(repo: &AnyRepository) {
    for realm in ["corp", "other"] {
        repo.create_realm(
            &TenantId::from("tenant"),
            &RealmId::from(realm),
            &format!("https://id.example.com/{realm}"),
            None,
        )
        .await
        .unwrap();
    }
    let mut engineers = scim_group("eng-id", "corp", "engineers");
    engineers.members_json = serde_json::json!(["alice"]);
    repo.create_scim_group(&engineers).await.unwrap();

    // A duplicate record ID with a different display name is refused and
    // the incumbent is unchanged.
    let mut id_collision = scim_group("eng-id", "corp", "executives");
    id_collision.members_json = serde_json::json!(["mallory"]);
    assert_create_conflict(repo.create_scim_group(&id_collision).await);
    assert_eq!(
        serde_json::to_value(repo.get_scim_group("eng-id").await.unwrap()).unwrap(),
        serde_json::to_value(Some(&engineers)).unwrap()
    );

    // A duplicate display name in the same realm is refused and the
    // incumbent is unchanged, including under a fresh record ID.
    let mut name_collision = scim_group("exec-id", "corp", "engineers");
    name_collision.members_json = serde_json::json!(["mallory"]);
    assert_create_conflict(repo.create_scim_group(&name_collision).await);
    assert_eq!(
        serde_json::to_value(repo.get_scim_group("eng-id").await.unwrap()).unwrap(),
        serde_json::to_value(Some(&engineers)).unwrap()
    );
    assert!(repo.get_scim_group("exec-id").await.unwrap().is_none());
    assert_eq!(
        repo.list_scim_groups(&RealmId::from("corp"))
            .await
            .unwrap()
            .len(),
        1
    );

    // A globally colliding ID from another realm is refused and creates
    // nothing in that realm.
    let foreign_id = scim_group("eng-id", "other", "engineers");
    assert_create_conflict(repo.create_scim_group(&foreign_id).await);
    assert_eq!(
        repo.get_scim_group("eng-id")
            .await
            .unwrap()
            .unwrap()
            .realm_id,
        "corp"
    );
    assert!(
        repo.list_scim_groups(&RealmId::from("other"))
            .await
            .unwrap()
            .is_empty()
    );

    // The same display name in another realm is allowed.
    let other_engineers = scim_group("other-eng-id", "other", "engineers");
    repo.create_scim_group(&other_engineers).await.unwrap();
    assert_eq!(
        serde_json::to_value(repo.get_scim_group("other-eng-id").await.unwrap()).unwrap(),
        serde_json::to_value(Some(&other_engineers)).unwrap()
    );
    assert_eq!(
        serde_json::to_value(repo.get_scim_group("eng-id").await.unwrap()).unwrap(),
        serde_json::to_value(Some(&engineers)).unwrap()
    );
}

#[tokio::test]
async fn file_scim_create_group_conflict() {
    let dir = std::env::temp_dir().join(format!("qid-scim-group-create-{}", ulid::Ulid::new()));
    let repo = AnyRepository::connect(dir.join("store.json").to_str().unwrap())
        .await
        .unwrap();
    exercise_create_group_conflict(&repo).await;
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn sqlite_scim_create_group_conflict() {
    let dir = std::env::temp_dir().join(format!("qid-scim-group-create-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let repo = AnyRepository::connect(&format!("sqlite:{}", dir.join("store.db").display()))
        .await
        .unwrap();
    exercise_create_group_conflict(&repo).await;
    if let AnyRepository::Sql(repo) = repo {
        repo.close().await;
    }
    std::fs::remove_dir_all(dir).unwrap();
}
