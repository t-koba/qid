#[tokio::test]
async fn file_cross_tenant_app_catalog_reference_blocks_connector_delete() {
    use qid_core::models::MarketplaceConnectorType;
    use qid_storage::{FileRepository, RealmRepository, SaasRepository};

    let dir = std::env::temp_dir().join(format!("qid-connector-ref-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("store.json");
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    for (tenant, realm) in [("tenant-a", "realm-a"), ("tenant-b", "realm-b")] {
        RealmRepository::create_realm(
            &repo,
            &tenant.into(),
            &realm.into(),
            &format!("https://{realm}.example.com"),
            None,
        )
        .await
        .unwrap();
    }
    repo.store_marketplace_connector(&qid_core::models::MarketplaceConnector {
        id: "connector-a".into(),
        tenant_id: "tenant-a".into(),
        provider: "example".into(),
        connector_type: MarketplaceConnectorType::Scim,
        config_json: serde_json::json!({}),
        enabled: false,
    })
    .await
    .unwrap();
    drop(repo);

    // A cross-tenant reference cannot be created through the repository, so an
    // inconsistent store is written directly to prove deletion still checks it.
    let mut store: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    store["store"]["app_catalog_entries"]["entry-b"] = serde_json::json!({
        "id": "entry-b",
        "tenant_id": "tenant-b",
        "realm_id": "realm-b",
        "display_name": "Cross-tenant entry",
        "category": "other",
        "oidc_client_id": null,
        "saml_entity_id": null,
        "scim_enabled": false,
        "marketplace_connector_id": "connector-a"
    });
    std::fs::write(&path, serde_json::to_vec(&store).unwrap()).unwrap();

    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    repo.delete_app_catalog_entry("tenant-a", "entry-b")
        .await
        .expect("foreign tenant must not delete app catalog entry");
    repo.delete_app_catalog_entry("tenant-a", "missing")
        .await
        .expect("missing app catalog entry delete is a no-op");
    assert_eq!(
        repo.list_app_catalog_entries("tenant-b")
            .await
            .unwrap()
            .len(),
        1,
        "foreign and missing IDs must leave the catalog row intact"
    );
    let before = std::fs::read(&path).unwrap();
    let error = repo
        .delete_marketplace_connector("tenant-a", "connector-a")
        .await
        .expect_err("cross-tenant connector reference must block deletion");
    assert!(
        matches!(error, qid_core::error::QidError::Storage { .. }),
        "referenced connector deletion must retain Storage classification, got {error:?}"
    );
    assert_eq!(
        repo.list_marketplace_connectors("tenant-a")
            .await
            .unwrap()
            .len(),
        1,
        "owner connector must remain intact"
    );
    let entries = repo.list_app_catalog_entries("tenant-b").await.unwrap();
    assert_eq!(entries.len(), 1, "catalog row must remain intact");
    assert_eq!(
        entries[0].marketplace_connector_id.as_deref(),
        Some("connector-a")
    );
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "refused deletion must not change persisted rows"
    );
    drop(repo);
    std::fs::remove_dir_all(&dir).unwrap();
}
