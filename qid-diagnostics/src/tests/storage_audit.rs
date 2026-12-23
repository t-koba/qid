use super::*;

#[tokio::test]
async fn storage_saas_audit_reports_broken_oidc_client_reference() {
    let dir = temp_config_dir("storage-saas-broken-oidc");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let store_path = dir.join("qid-store.json");
    let repo = qid_storage::FileRepository::new(store_path.to_str().expect("utf-8 store path"))
        .await
        .expect("file repository");
    qid_storage::RealmRepository::create_realm(
        &repo,
        &"tenant-corp".into(),
        &"corp".into(),
        "https://id.example.com/realms/corp",
        None,
    )
    .await
    .expect("realm");
    drop(repo);
    // The audited state is inconsistent by design, so it is written as raw JSON:
    // the repository refuses a catalog entry whose OIDC client does not exist.
    let mut document: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&store_path).expect("store file"))
            .expect("store json");
    document["store"]["app_catalog_entries"] = serde_json::json!({
        "app-broken": {
            "id": "app-broken",
            "tenant_id": "tenant-corp",
            "realm_id": "corp",
            "display_name": "Broken App",
            "category": "sales",
            "oidc_client_id": "missing-client",
            "saml_entity_id": null,
            "scim_enabled": false,
            "marketplace_connector_id": null
        }
    });
    std::fs::write(
        &store_path,
        serde_json::to_vec(&document).expect("store document"),
    )
    .expect("store write");
    let repo = qid_storage::FileRepository::new(store_path.to_str().expect("utf-8 store path"))
        .await
        .expect("file repository");
    let config = qid_core::test_helpers::corp_config();

    let checks = check_storage_saas_with_repo(&config, &repo)
        .await
        .expect("storage audit");

    assert!(checks.iter().any(|check| {
        check.name == "storage.saas.tenant-corp.app_catalog.app-broken"
            && check.status == CheckStatus::Error
            && check.message.contains("OIDC client missing-client")
    }));
    std::fs::remove_dir_all(&dir).ok();
}
#[tokio::test]
async fn storage_saas_reports_missing_url_env_without_opening_the_default_store() {
    const NAME: &str = "QID_TEST_DIAGNOSTICS_STORAGE_URL_MISSING";
    unsafe { std::env::remove_var(NAME) };
    let mut config = qid_core::test_helpers::corp_config();
    config.storage.primary.url_env = Some(NAME.to_string());

    let checks = check_storage_saas(&config).await;

    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].name, "storage.saas");
    assert_eq!(checks[0].status, CheckStatus::Error);
    assert!(checks[0].message.contains(NAME));
    assert!(!checks[0].message.contains("no SaaS tenant data found"));
}
