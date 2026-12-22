use super::super::*;

#[tokio::test]
async fn postgres_scim_unchanged_preserves_updated_at() {
    use qid_storage::ScimMutation;

    let url = match std::env::var("QID_TEST_POSTGRES_URL") {
        Ok(url) => url,
        Err(std::env::VarError::NotPresent) => {
            eprintln!("skipping PostgreSQL SCIM no-op evidence: QID_TEST_POSTGRES_URL is unset");
            return;
        }
        Err(_) => panic!("QID_TEST_POSTGRES_URL must be valid Unicode"),
    };
    assert!(url.starts_with("postgres://") || url.starts_with("postgresql://"));
    let repo = SqlRepository::connect(&url).await.unwrap();
    repo.migrate().await.unwrap();
    let pool = PgPool::connect(&url).await.unwrap();
    let id = format!("scim-unchanged-{}", ulid::Ulid::new());
    let realm = id.clone().into();
    let tenant = id.clone().into();
    repo.create_realm(&tenant, &realm, &format!("https://{id}.example.com"), None)
        .await
        .unwrap();
    let user = ScimUser {
        id: id.clone(),
        realm_id: id.clone(),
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
    let group = ScimGroup {
        id: id.clone(),
        realm_id: id.clone(),
        external_id: None,
        display_name: "Team".into(),
        members_json: serde_json::json!([]),
    };
    repo.create_scim_user(&user).await.unwrap();
    repo.create_scim_group(&group).await.unwrap();
    // Use a sentinel so an accidental UPDATE is observable in the same second.
    for sql in [
        "UPDATE scim_users SET updated_at = 1 WHERE id = $1",
        "UPDATE scim_groups SET updated_at = 1 WHERE id = $1",
    ] {
        assert_eq!(
            sqlx::query(sql)
                .bind(&id)
                .execute(&pool)
                .await
                .unwrap()
                .rows_affected(),
            1
        );
    }
    let result = repo
        .mutate_scim_user(
            &id,
            Box::new(|current| {
                assert_eq!(current, &user);
                Ok(ScimMutation::Unchanged)
            }),
        )
        .await
        .unwrap()
        .unwrap();
    assert!(!result.changed);
    assert_eq!(result.resource, user);
    let result = repo
        .mutate_scim_group(
            &id,
            Box::new(|current| {
                assert_eq!(current, &group);
                Ok(ScimMutation::Unchanged)
            }),
        )
        .await
        .unwrap()
        .unwrap();
    assert!(!result.changed);
    assert_eq!(result.resource, group);
    for sql in [
        "SELECT updated_at::BIGINT FROM scim_users WHERE id = $1",
        "SELECT updated_at::BIGINT FROM scim_groups WHERE id = $1",
    ] {
        let stamp: i64 = sqlx::query_scalar(sql)
            .bind(&id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(stamp, 1);
    }
    repo.delete_realm(&realm, &tenant).await.unwrap();
    repo.close().await;
    pool.close().await;
}
