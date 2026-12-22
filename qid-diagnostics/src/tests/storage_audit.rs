use super::*;

#[tokio::test]
async fn storage_saas_audit_reports_broken_oidc_client_reference() {
    let dir = temp_config_dir("storage-saas-broken-oidc");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let legacy_store_path = dir.join("qid-store-legacy.json");
    let store_path = dir.join("qid-store.json");
    let store = serde_json::json!({
        "realm_issuers": {
            "corp": "https://id.example.com/realms/corp"
        },
        "realm_tenants": {
            "corp": "tenant-corp"
        },
        "users": {},
        "credentials_password": {},
        "clients": {},
        "sessions": {},
        "authorization_codes": {},
        "token_families": {},
        "access_tokens": {},
        "webauthn_credentials": {},
        "service_accounts": {},
        "policy_bundles": {},
        "totp_credentials": {},
        "vc_credential_statuses": {},
        "devices": {},
        "par_requests": {},
        "device_authorization_grants": {},
        "backchannel_authentication_grants": {},
        "scim_users": {},
        "scim_groups": {},
        "fedcm_identities": {},
        "workload_identities": {},
        "custom_domains": {},
        "app_catalog_entries": {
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
        },
        "marketplace_connectors": {},
        "usage_billing_events": {},
        "compliance_evidence_packs": {},
        "iga_entitlements": {},
        "iga_access_packages": {},
        "iga_access_requests": {},
        "iga_approvals": {},
        "iga_access_grants": {},
        "iga_jit_privilege_grants": {},
        "iga_access_review_campaigns": {},
        "iga_access_review_decisions": {},
        "iga_certifications": {},
        "iga_findings": {},
        "audit_events": [],
        "audit_retention_configs": {}
    });
    std::fs::write(&legacy_store_path, store.to_string()).expect("legacy store file");
    qid_storage::migrate_legacy_file_store(&legacy_store_path, &store_path)
        .expect("legacy store migration");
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
