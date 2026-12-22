use super::super::*;

#[tokio::test]
async fn postgres_scim_batch_rolls_back_on_later_insert_failure() {
    use qid_core::tenant::{RealmId, TenantId};
    use qid_storage::ScimCreate;

    let url = match std::env::var("QID_TEST_POSTGRES_URL") {
        Ok(url) => url,
        Err(std::env::VarError::NotPresent) => {
            eprintln!("skipping PostgreSQL SCIM batch rollback: QID_TEST_POSTGRES_URL is unset");
            return;
        }
        Err(_) => panic!("QID_TEST_POSTGRES_URL must be valid Unicode"),
    };
    assert!(url.starts_with("postgres://") || url.starts_with("postgresql://"));
    let repo = SqlRepository::connect(&url)
        .await
        .unwrap_or_else(|_| panic!("could not connect to PostgreSQL test database"));
    repo.migrate().await.unwrap();

    let suffix = ulid::Ulid::new();
    let tenant = TenantId::from(format!("tenant-{suffix}"));
    let realm = RealmId::from(format!("scim-batch-{suffix}"));
    repo.create_realm(
        &tenant,
        &realm,
        &format!("https://{suffix}.example.com"),
        None,
    )
    .await
    .unwrap();
    let prior = ScimUser {
        id: format!("user-{suffix}"),
        realm_id: realm.as_str().into(),
        external_id: None,
        user_name: "original".into(),
        name_json: serde_json::json!({}),
        emails_json: serde_json::json!([]),
        enterprise_json: serde_json::json!({}),
        custom_attributes: Default::default(),
        directory_provider_id: None,
        deprovisioned_at: None,
        active: true,
    };
    repo.create_scim_user(&prior).await.unwrap();
    let group = ScimGroup {
        id: format!("group-{suffix}"),
        realm_id: realm.as_str().into(),
        external_id: None,
        display_name: "Staged team".into(),
        members_json: serde_json::json!([]),
    };
    let duplicate = ScimUser {
        user_name: "replacement".into(),
        ..prior.clone()
    };
    let batch = repo
        .create_scim_batch(&[ScimCreate::Group(&group), ScimCreate::User(&duplicate)])
        .await;
    let staged = repo.get_scim_group(&group.id).await;
    let stored = repo.get_scim_user(&prior.id).await;
    let cleanup = repo.delete_realm(&realm, &tenant).await;
    repo.close().await;

    let failure = batch.expect_err("the second insert must conflict on the existing user ID");
    assert_eq!(failure.index, Some(1));
    assert!(matches!(failure.error, QidError::Conflict { .. }));
    assert!(staged.unwrap().is_none(), "the staged group must roll back");
    assert_eq!(stored.unwrap(), Some(prior));
    cleanup.unwrap();
}
