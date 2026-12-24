use super::*;

#[tokio::test]
async fn test_scim_user_enterprise_extension_crud() {
    let repo = sql_repo().await;
    repo.create_realm(
        &"tenant-1".into(),
        &"realm-scim".into(),
        "https://id.example.com/realms/scim",
        None,
    )
    .await
    .unwrap();
    let user = ScimUser {
        id: "scim-user-1".to_string(),
        realm_id: "realm-scim".to_string(),
        external_id: Some("hr-42".to_string()),
        user_name: "scim@example.com".to_string(),
        name_json: serde_json::json!({"givenName":"Scim"}),
        emails_json: serde_json::json!([{"value":"scim@example.com"}]),
        enterprise_json: serde_json::json!({
            "department": "Engineering",
            "employeeNumber": "E42"
        }),
        custom_attributes: Default::default(),
        directory_provider_id: Some("ad-main".to_string()),
        deprovisioned_at: None,
        active: true,
    };
    repo.create_scim_user(&user)
        .await
        .expect("create scim user failed");
    let fetched = repo
        .get_scim_user("scim-user-1")
        .await
        .unwrap()
        .expect("scim user not found");
    assert_eq!(fetched.external_id, Some("hr-42".to_string()));
    assert_eq!(fetched.enterprise_json["department"], "Engineering");
    assert_eq!(fetched.directory_provider_id, Some("ad-main".to_string()));

    assert_eq!(fetched.deprovisioned_at, None);
    let mut updated = fetched;
    updated.enterprise_json = serde_json::json!({"department":"Platform"});
    updated.directory_provider_id = Some("ad-replica".to_string());
    updated.deprovisioned_at = Some(1_050);
    repo.update_scim_user(&updated)
        .await
        .expect("update scim user failed");
    let fetched = repo.get_scim_user("scim-user-1").await.unwrap().unwrap();
    assert_eq!(fetched.enterprise_json["department"], "Platform");
    assert_eq!(
        fetched.directory_provider_id,
        Some("ad-replica".to_string())
    );
    assert_eq!(fetched.deprovisioned_at, Some(1_050));
}

#[tokio::test]
async fn sql_scim_pages_and_counts_are_stable() {
    let repo = sql_repo().await;
    let realm_id = RealmId::from("realm-scim-page");
    repo.create_realm(
        &TenantId::from("tenant-1"),
        &realm_id,
        "https://id.example.com/realms/scim-page",
        None,
    )
    .await
    .unwrap();

    for id in ["scim-user-c", "scim-user-a", "scim-user-b"] {
        repo.create_scim_user(&ScimUser {
            id: id.to_string(),
            realm_id: realm_id.0.clone(),
            external_id: None,
            user_name: format!("{id}@example.com"),
            name_json: serde_json::json!({}),
            emails_json: serde_json::json!([]),
            enterprise_json: serde_json::json!({}),
            custom_attributes: Default::default(),
            directory_provider_id: None,
            deprovisioned_at: None,
            active: true,
        })
        .await
        .unwrap();
    }
    for id in ["scim-group-c", "scim-group-a", "scim-group-b"] {
        repo.create_scim_group(&ScimGroup {
            external_id: None,
            id: id.to_string(),
            realm_id: realm_id.0.clone(),
            display_name: id.to_string(),
            members_json: serde_json::json!([]),
        })
        .await
        .unwrap();
    }

    let users = repo.list_scim_users_page(&realm_id, 1, 1).await.unwrap();
    let groups = repo.list_scim_groups_page(&realm_id, 1, 1).await.unwrap();

    assert_eq!(repo.count_scim_users(&realm_id).await.unwrap(), 3);
    assert_eq!(repo.count_scim_groups(&realm_id).await.unwrap(), 3);
    assert_eq!(users[0].id, "scim-user-b");
    assert_eq!(groups[0].id, "scim-group-b");
}

#[tokio::test]
async fn sql_scim_deprovisioned_at_persists_and_defaults_to_none() {
    let repo = sql_repo().await;
    repo.create_realm(
        &"tenant-1".into(),
        &"realm-scim-deprov".into(),
        "https://id.example.com/realms/scim-deprov",
        None,
    )
    .await
    .unwrap();
    repo.create_scim_user(&ScimUser {
        id: "scim-user-deprov".to_string(),
        realm_id: "realm-scim-deprov".to_string(),
        external_id: Some("hr-deprov".to_string()),
        user_name: "deprov@example.com".to_string(),
        name_json: serde_json::json!({}),
        emails_json: serde_json::json!([]),
        enterprise_json: serde_json::json!({"department": "Engineering"}),
        custom_attributes: Default::default(),
        directory_provider_id: None,
        deprovisioned_at: Some(1_050),
        active: false,
    })
    .await
    .unwrap();
    let fetched = repo
        .get_scim_user("scim-user-deprov")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fetched.deprovisioned_at, Some(1_050));

    let mut cleared = fetched;
    cleared.deprovisioned_at = None;
    repo.update_scim_user(&cleared).await.unwrap();
    let fetched = repo
        .get_scim_user("scim-user-deprov")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fetched.deprovisioned_at, None);
}

#[tokio::test]
async fn sql_scim_user_with_malformed_stored_json_is_an_error_not_empty() {
    let url = db_url();
    let repo = SqlRepository::connect(&url)
        .await
        .expect("connect fixture database");
    repo.migrate().await.expect("migrate fixture database");
    repo.create_realm(
        &"tenant-1".into(),
        &"realm-malformed".into(),
        "https://id.example.com/realms/malformed",
        None,
    )
    .await
    .unwrap();
    repo.create_scim_user(&ScimUser {
        id: "scim-user-malformed".to_string(),
        realm_id: "realm-malformed".to_string(),
        external_id: None,
        user_name: "malformed@example.com".to_string(),
        name_json: serde_json::json!({"givenName": "Malformed"}),
        emails_json: serde_json::json!([]),
        enterprise_json: serde_json::json!({"department": "Engineering"}),
        custom_attributes: Default::default(),
        directory_provider_id: None,
        deprovisioned_at: None,
        active: true,
    })
    .await
    .expect("create scim user failed");

    let pool = sqlx::SqlitePool::connect(&url)
        .await
        .expect("connect fixture pool");
    sqlx::query("UPDATE scim_users SET enterprise_json = 'not json' WHERE id = $1")
        .bind("scim-user-malformed")
        .execute(&pool)
        .await
        .expect("corrupt stored enterprise_json");
    pool.close().await;

    let error = repo
        .get_scim_user("scim-user-malformed")
        .await
        .expect_err("malformed stored JSON must fail closed");
    assert!(
        matches!(error, qid_core::QidError::Storage { .. }),
        "expected a storage error, got {error:?}"
    );
    repo.close().await;
}
