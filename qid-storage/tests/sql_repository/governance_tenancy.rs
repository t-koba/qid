use super::*;

#[tokio::test]
async fn test_policy_bundle_crud() {
    let repo = sql_repo().await;
    repo.create_realm(
        &"tenant-1".into(),
        &"realm-pb".into(),
        "https://id.example.com/realms/pb",
        None,
    )
    .await
    .unwrap();
    let bundle = PolicyBundle {
        id: "bundle-1".to_string(),
        realm_id: "realm-pb".to_string(),
        name: "default".to_string(),
        source_hash: "hash".to_string(),
        compiled_json: serde_json::json!({"version": "1", "rules": []}),
        version: 1,
        active: true,
    };
    repo.create_policy_bundle(&bundle)
        .await
        .expect("create policy bundle failed");
    let fetched = repo
        .get_active_policy_bundle(&"realm-pb".into())
        .await
        .unwrap()
        .expect("bundle not found");
    assert_eq!(fetched.name, "default");
    assert!(fetched.active);
}

fn sample_custom_domain() -> CustomDomain {
    CustomDomain {
        id: "domain-1".to_string(),
        tenant_id: "tenant-saas".to_string(),
        realm_id: "realm-saas".to_string(),
        hostname: "login.customer.example.com".to_string(),
        certificate_ref: "kms://certificates/customer-login".to_string(),
        verified: true,
        verification_status: "active".to_string(),
        dns_challenge_name: Some("_qid.login.customer.example.com".to_string()),
        dns_challenge_value: Some("qid-domain-proof".to_string()),
        certificate_expires_at: Some(1_900_000_000),
        certificate_renew_after: Some(1_880_000_000),
        last_verified_at: Some(1_800_000_000),
    }
}

fn sample_app_catalog_entry() -> AppCatalogEntry {
    AppCatalogEntry {
        id: "app-1".to_string(),
        tenant_id: "tenant-saas".to_string(),
        realm_id: "realm-saas".to_string(),
        display_name: "Customer CRM".to_string(),
        category: "sales".to_string(),
        oidc_client_id: Some("crm-client".to_string()),
        saml_entity_id: None,
        scim_enabled: true,
        marketplace_connector_id: Some("connector-1".to_string()),
    }
}

fn sample_marketplace_connector() -> MarketplaceConnector {
    MarketplaceConnector {
        id: "connector-1".to_string(),
        tenant_id: "tenant-saas".to_string(),
        provider: "example-crm".to_string(),
        connector_type: MarketplaceConnectorType::Scim,
        config_json: serde_json::json!({
            "base_url": "https://crm.example.com/scim/v2",
            "token_ref": "kms://secrets/crm-scim-token"
        }),
        enabled: true,
    }
}

fn sample_saml_marketplace_connector(id: &str, entity_id: &str) -> MarketplaceConnector {
    MarketplaceConnector {
        id: id.to_string(),
        tenant_id: "tenant-saas".to_string(),
        provider: "example-saml".to_string(),
        connector_type: MarketplaceConnectorType::Saml,
        config_json: serde_json::json!({
            "entity_id": entity_id,
            "metadata_url": "https://sp.example.com/metadata.xml"
        }),
        enabled: true,
    }
}

fn sample_usage_billing_event(id: &str, occurred_at: u64) -> UsageBillingEvent {
    UsageBillingEvent {
        id: id.to_string(),
        tenant_id: "tenant-saas".to_string(),
        meter: "active_users".to_string(),
        quantity: 42,
        occurred_at,
        idempotency_key: format!("tenant-saas:{id}"),
        dimensions: BTreeMap::from([("realm".to_string(), "realm-saas".to_string())]),
    }
}

fn sample_compliance_evidence_pack() -> ComplianceEvidencePack {
    ComplianceEvidencePack {
        id: "evidence-1".to_string(),
        tenant_id: "tenant-saas".to_string(),
        period_start: 1_700_000_000,
        period_end: 1_702_592_000,
        controls: vec!["SOC2-CC6.1".to_string(), "ISO27001-A.5.15".to_string()],
        object_uri: "s3://qid-evidence/tenant-saas/2026-01.jsonl".to_string(),
        sha256_hex: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
        generated_at: 1_702_592_100,
    }
}

fn sample_delegated_tenant_admin() -> DelegatedTenantAdmin {
    DelegatedTenantAdmin {
        id: "delegated-admin-1".to_string(),
        tenant_id: "tenant-saas".to_string(),
        subject: "admin@example.com".to_string(),
        roles: vec!["app.admin".to_string(), "auditor".to_string()],
        allowed_realm_ids: vec!["realm-saas".to_string()],
        granted_by: "owner@example.com".to_string(),
        granted_at: 1_800_000_000,
        expires_at: Some(1_860_000_000),
        revoked: false,
    }
}

async fn assert_saas_repository_round_trip(
    repo: &(impl SaasRepository + RealmRepository + ClientRepository),
) {
    repo.create_realm(
        &TenantId::from("tenant-saas"),
        &RealmId::from("realm-saas"),
        "https://login.customer.example.com",
        Some("SaaS tenant realm"),
    )
    .await
    .expect("create SaaS realm failed");
    repo.create_realm(
        &TenantId::from("tenant-other"),
        &RealmId::from("realm-other"),
        "https://other.customer.example.com",
        Some("Other tenant realm"),
    )
    .await
    .expect("create other tenant realm failed");
    repo.create_client(&sample_saas_client())
        .await
        .expect("create SaaS client failed");

    let domain = sample_custom_domain();
    repo.store_custom_domain(&domain)
        .await
        .expect("store custom domain failed");
    let mut updated_domain = domain.clone();
    updated_domain.certificate_ref = "kms://certificates/customer-login-renewed".to_string();
    updated_domain.last_verified_at = Some(1_810_000_000);
    repo.store_custom_domain(&updated_domain)
        .await
        .expect("same-owner custom-domain lifecycle update failed");
    assert_eq!(
        repo.list_custom_domains("tenant-saas")
            .await
            .expect("list same-owner updated custom domain failed"),
        vec![updated_domain.clone()]
    );

    let mut colliding_domain = updated_domain.clone();
    colliding_domain.tenant_id = "tenant-other".to_string();
    colliding_domain.realm_id = "realm-other".to_string();
    colliding_domain.hostname = "login.other.customer.example.com".to_string();
    colliding_domain.certificate_ref = "kms://certificates/attacker".to_string();
    let error = repo
        .store_custom_domain(&colliding_domain)
        .await
        .expect_err("cross-tenant duplicate custom-domain ID must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "duplicate ID must have conflict semantics, got {error:?}"
    );
    assert_eq!(
        repo.list_custom_domains("tenant-saas")
            .await
            .expect("list incumbent custom domain after collision failed"),
        vec![updated_domain.clone()]
    );
    assert!(
        repo.list_custom_domains("tenant-other")
            .await
            .expect("list other tenant custom domains failed")
            .is_empty()
    );

    repo.delete_custom_domain("tenant-other", "domain-1")
        .await
        .expect("cross-tenant custom domain delete failed");
    assert_eq!(
        repo.list_custom_domains("tenant-saas")
            .await
            .expect("list custom domains after cross-tenant delete failed"),
        vec![updated_domain.clone()]
    );

    let mut invalid_domain = domain.clone();
    invalid_domain.id = "domain-invalid".to_string();
    invalid_domain.hostname = "not a valid host".to_string();
    assert!(repo.store_custom_domain(&invalid_domain).await.is_err());
    let mut missing_realm_domain = domain.clone();
    missing_realm_domain.id = "domain-missing-realm".to_string();
    missing_realm_domain.realm_id = "realm-missing".to_string();
    missing_realm_domain.hostname = "missing-realm.customer.example.com".to_string();
    assert!(
        repo.store_custom_domain(&missing_realm_domain)
            .await
            .is_err()
    );
    let mut cross_tenant_realm_domain = domain.clone();
    cross_tenant_realm_domain.id = "domain-cross-tenant-realm".to_string();
    cross_tenant_realm_domain.realm_id = "realm-other".to_string();
    cross_tenant_realm_domain.hostname = "cross-realm.customer.example.com".to_string();
    assert!(
        repo.store_custom_domain(&cross_tenant_realm_domain)
            .await
            .is_err()
    );
    let mut duplicate_hostname = domain.clone();
    duplicate_hostname.id = "domain-duplicate-hostname".to_string();
    duplicate_hostname.tenant_id = "tenant-other".to_string();
    duplicate_hostname.realm_id = "realm-other".to_string();
    assert!(repo.store_custom_domain(&duplicate_hostname).await.is_err());

    let brand = sample_ciam_brand();
    repo.store_ciam_brand(&brand)
        .await
        .expect("store CIAM brand failed");
    let mut updated_brand = brand.clone();
    updated_brand.display_name = "Customer Blue Updated".to_string();
    repo.store_ciam_brand(&updated_brand)
        .await
        .expect("same-owner CIAM brand update failed");
    assert_eq!(
        repo.list_ciam_brands("tenant-saas")
            .await
            .expect("list same-owner updated CIAM brand failed"),
        vec![updated_brand.clone()]
    );

    let mut colliding_brand = updated_brand.clone();
    colliding_brand.tenant_id = "tenant-other".to_string();
    colliding_brand.realm_id = "realm-other".to_string();
    colliding_brand.display_name = "Other tenant overwrite".to_string();
    let error = repo
        .store_ciam_brand(&colliding_brand)
        .await
        .expect_err("cross-tenant duplicate CIAM brand ID must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "duplicate ID must have conflict semantics, got {error:?}"
    );
    assert_eq!(
        repo.list_ciam_brands("tenant-saas")
            .await
            .expect("list incumbent CIAM brand after collision failed"),
        vec![updated_brand.clone()]
    );
    assert!(
        repo.list_ciam_brands("tenant-other")
            .await
            .expect("list other tenant CIAM brands failed")
            .is_empty()
    );

    repo.delete_ciam_brand("tenant-other", "brand-1")
        .await
        .expect("cross-tenant CIAM brand delete failed");
    assert_eq!(
        repo.list_ciam_brands("tenant-saas")
            .await
            .expect("list CIAM brands after cross-tenant delete failed"),
        vec![updated_brand.clone()]
    );
    let mut invalid_brand = brand.clone();
    invalid_brand.id = "brand-invalid".to_string();
    invalid_brand.primary_color = "blue".to_string();
    assert!(repo.store_ciam_brand(&invalid_brand).await.is_err());
    let mut cross_tenant_brand = brand.clone();
    cross_tenant_brand.id = "brand-cross-tenant".to_string();
    cross_tenant_brand.tenant_id = "tenant-other".to_string();
    assert!(repo.store_ciam_brand(&cross_tenant_brand).await.is_err());

    let connector = sample_marketplace_connector();
    repo.store_marketplace_connector(&connector)
        .await
        .expect("store marketplace connector failed");
    let connectors = repo
        .list_marketplace_connectors("tenant-saas")
        .await
        .expect("list marketplace connectors failed");
    assert_eq!(connectors, vec![connector.clone()]);
    repo.delete_marketplace_connector("tenant-other", "connector-1")
        .await
        .expect("cross-tenant marketplace connector delete failed");
    assert_eq!(
        repo.list_marketplace_connectors("tenant-saas")
            .await
            .expect("list marketplace connectors after cross-tenant delete failed"),
        vec![connector.clone()]
    );

    let mut scim_without_connector = sample_app_catalog_entry();
    scim_without_connector.id = "app-scim-without-connector".to_string();
    scim_without_connector.marketplace_connector_id = None;
    assert!(
        repo.store_app_catalog_entry(&scim_without_connector)
            .await
            .is_err()
    );

    let mut missing_realm_entry = sample_app_catalog_entry();
    missing_realm_entry.id = "app-missing-realm".to_string();
    missing_realm_entry.realm_id = "realm-missing".to_string();
    assert!(
        repo.store_app_catalog_entry(&missing_realm_entry)
            .await
            .is_err()
    );

    let mut cross_tenant_realm_entry = sample_app_catalog_entry();
    cross_tenant_realm_entry.id = "app-cross-tenant-realm".to_string();
    cross_tenant_realm_entry.realm_id = "realm-other".to_string();
    assert!(
        repo.store_app_catalog_entry(&cross_tenant_realm_entry)
            .await
            .is_err()
    );

    let mut missing_oidc_client_entry = sample_app_catalog_entry();
    missing_oidc_client_entry.id = "app-missing-oidc-client".to_string();
    missing_oidc_client_entry.oidc_client_id = Some("client-missing".to_string());
    assert!(
        repo.store_app_catalog_entry(&missing_oidc_client_entry)
            .await
            .is_err()
    );

    let mut missing_connector_entry = sample_app_catalog_entry();
    missing_connector_entry.id = "app-missing-connector".to_string();
    missing_connector_entry.marketplace_connector_id = Some("connector-missing".to_string());
    assert!(
        repo.store_app_catalog_entry(&missing_connector_entry)
            .await
            .is_err()
    );

    let mut other_connector = sample_marketplace_connector();
    other_connector.id = "connector-other".to_string();
    other_connector.tenant_id = "tenant-other".to_string();
    repo.store_marketplace_connector(&other_connector)
        .await
        .expect("store other tenant marketplace connector failed");
    let mut cross_tenant_entry = sample_app_catalog_entry();
    cross_tenant_entry.id = "app-cross-tenant-connector".to_string();
    cross_tenant_entry.marketplace_connector_id = Some("connector-other".to_string());
    let error = repo
        .store_app_catalog_entry(&cross_tenant_entry)
        .await
        .expect_err("cross-tenant connector reference must be rejected");
    assert!(
        matches!(error, qid_core::error::QidError::Storage { .. }),
        "foreign connector reference must retain Storage classification, got {error:?}"
    );
    assert!(
        repo.list_app_catalog_entries("tenant-saas")
            .await
            .expect("list entries after foreign connector rejection failed")
            .is_empty()
    );

    let mut saml_with_scim_connector = sample_app_catalog_entry();
    saml_with_scim_connector.id = "app-saml-scim-connector".to_string();
    saml_with_scim_connector.oidc_client_id = None;
    saml_with_scim_connector.saml_entity_id = Some("https://sp.example.com/metadata".to_string());
    saml_with_scim_connector.scim_enabled = false;
    saml_with_scim_connector.marketplace_connector_id = Some("connector-1".to_string());
    assert!(
        repo.store_app_catalog_entry(&saml_with_scim_connector)
            .await
            .is_err()
    );

    let mismatched_saml_connector = sample_saml_marketplace_connector(
        "connector-saml-mismatch",
        "https://other-sp.example.com/metadata",
    );
    repo.store_marketplace_connector(&mismatched_saml_connector)
        .await
        .expect("store mismatched SAML marketplace connector failed");
    let mut saml_mismatch_entry = saml_with_scim_connector.clone();
    saml_mismatch_entry.id = "app-saml-mismatch".to_string();
    saml_mismatch_entry.marketplace_connector_id = Some("connector-saml-mismatch".to_string());
    assert!(
        repo.store_app_catalog_entry(&saml_mismatch_entry)
            .await
            .is_err()
    );
    repo.delete_marketplace_connector("tenant-saas", "connector-saml-mismatch")
        .await
        .expect("delete mismatched SAML connector failed");

    let saml_connector =
        sample_saml_marketplace_connector("connector-saml", "https://sp.example.com/metadata");
    repo.store_marketplace_connector(&saml_connector)
        .await
        .expect("store SAML marketplace connector failed");
    let mut saml_entry = saml_with_scim_connector;
    saml_entry.id = "app-saml".to_string();
    saml_entry.marketplace_connector_id = Some("connector-saml".to_string());
    repo.store_app_catalog_entry(&saml_entry)
        .await
        .expect("store SAML app catalog entry failed");
    let error = repo
        .delete_marketplace_connector("tenant-saas", "connector-saml")
        .await
        .expect_err("referenced connector deletion must be refused");
    assert!(
        matches!(error, qid_core::error::QidError::Storage { .. }),
        "referenced connector deletion must retain Storage classification, got {error:?}"
    );
    let connectors = repo
        .list_marketplace_connectors("tenant-saas")
        .await
        .expect("list referenced connector after refused deletion failed");
    assert!(connectors.contains(&saml_connector));
    repo.delete_app_catalog_entry("tenant-saas", "app-saml")
        .await
        .expect("delete SAML app catalog entry failed");
    repo.delete_marketplace_connector("tenant-saas", "connector-saml")
        .await
        .expect("delete SAML connector failed");

    let entry = sample_app_catalog_entry();
    repo.store_app_catalog_entry(&entry)
        .await
        .expect("store app catalog entry failed");

    let mut colliding_connector = connector.clone();
    colliding_connector.tenant_id = "tenant-other".to_string();
    colliding_connector.provider = "attacker-crm".to_string();
    colliding_connector.config_json = serde_json::json!({
        "base_url": "https://attacker.example.com/scim/v2",
        "token_ref": "kms://secrets/attacker-crm-token"
    });
    let error = repo
        .store_marketplace_connector(&colliding_connector)
        .await
        .expect_err("cross-tenant marketplace connector ID reuse must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "duplicate marketplace connector ID must return Conflict, got {error:?}"
    );
    assert_eq!(
        repo.list_marketplace_connectors("tenant-saas")
            .await
            .expect("list incumbent marketplace connector after collision failed"),
        vec![connector.clone()]
    );
    assert_eq!(
        repo.list_marketplace_connectors("tenant-other")
            .await
            .expect("list other tenant marketplace connectors failed"),
        vec![other_connector.clone()]
    );
    assert_eq!(
        repo.list_app_catalog_entries("tenant-saas")
            .await
            .expect("list app catalog reference after connector collision failed"),
        vec![entry.clone()]
    );

    let mut colliding_entry = entry.clone();
    colliding_entry.tenant_id = "tenant-other".to_string();
    colliding_entry.realm_id = "realm-other".to_string();
    colliding_entry.display_name = "Other tenant overwrite".to_string();
    colliding_entry.oidc_client_id = None;
    colliding_entry.saml_entity_id = Some("https://other-sp.example.com/metadata".to_string());
    colliding_entry.scim_enabled = false;
    colliding_entry.marketplace_connector_id = None;
    let error = repo
        .store_app_catalog_entry(&colliding_entry)
        .await
        .expect_err("global duplicate app catalog ID must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "duplicate ID must have consistent conflict semantics, got {error:?}"
    );
    assert_eq!(
        repo.list_app_catalog_entries("tenant-saas")
            .await
            .expect("list incumbent app catalog entry failed"),
        vec![entry.clone()]
    );
    assert!(
        repo.list_app_catalog_entries("tenant-other")
            .await
            .expect("list other tenant app catalog entries failed")
            .is_empty()
    );

    let entries = repo
        .list_app_catalog_entries("tenant-saas")
        .await
        .expect("list app catalog entries failed");
    assert_eq!(entries, vec![entry.clone()]);
    repo.delete_app_catalog_entry("tenant-other", "app-1")
        .await
        .expect("cross-tenant app catalog delete failed");
    assert_eq!(
        repo.list_app_catalog_entries("tenant-saas")
            .await
            .expect("list app catalog entries after cross-tenant delete failed"),
        vec![entry.clone()]
    );
    assert!(
        repo.delete_marketplace_connector("tenant-saas", "connector-1")
            .await
            .is_err()
    );
    repo.delete_app_catalog_entry("tenant-saas", "app-1")
        .await
        .expect("delete app catalog entry failed");
    assert!(
        repo.list_app_catalog_entries("tenant-saas")
            .await
            .expect("list app catalog entries after delete failed")
            .is_empty()
    );
    repo.delete_marketplace_connector("tenant-saas", "connector-1")
        .await
        .expect("delete unreferenced marketplace connector failed");
    assert!(
        repo.list_marketplace_connectors("tenant-saas")
            .await
            .expect("list marketplace connectors after delete failed")
            .is_empty()
    );

    let older_usage = sample_usage_billing_event("usage-older", 100);
    let newer_usage = sample_usage_billing_event("usage-newer", 200);
    repo.store_usage_billing_event(&older_usage)
        .await
        .expect("store older usage billing event failed");
    repo.store_usage_billing_event(&newer_usage)
        .await
        .expect("store newer usage billing event failed");

    // Tenant-scoped idempotency-key uniqueness remains enforced across IDs.
    let mut duplicate_usage = sample_usage_billing_event("usage-duplicate", 300);
    duplicate_usage.idempotency_key = newer_usage.idempotency_key.clone();
    let error = repo
        .store_usage_billing_event(&duplicate_usage)
        .await
        .expect_err("duplicate tenant idempotency key must remain rejected");
    assert!(
        matches!(error, qid_core::error::QidError::Storage { .. }),
        "duplicate tenant idempotency key must keep its storage rejection, got {error:?}"
    );
    let events = repo
        .list_usage_billing_events("tenant-saas", 1)
        .await
        .expect("list usage billing events failed");
    assert_eq!(events, vec![newer_usage.clone()]);

    // Event IDs are create-only even when the tenant and idempotency key match.
    let mut same_tenant_duplicate = newer_usage.clone();
    same_tenant_duplicate.quantity = 999;
    let error = repo
        .store_usage_billing_event(&same_tenant_duplicate)
        .await
        .expect_err("duplicate billing event ID must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "duplicate billing event ID must return Conflict, got {error:?}"
    );

    // A different tenant cannot replace the global ID or alter recorded usage.
    let mut cross_tenant_collision = newer_usage.clone();
    cross_tenant_collision.tenant_id = "tenant-other".to_string();
    cross_tenant_collision.idempotency_key = "tenant-other:usage-newer".to_string();
    cross_tenant_collision.quantity = 999;
    cross_tenant_collision
        .dimensions
        .insert("realm".to_string(), "realm-other".to_string());
    let error = repo
        .store_usage_billing_event(&cross_tenant_collision)
        .await
        .expect_err("cross-tenant billing event ID reuse must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "cross-tenant billing event ID reuse must return Conflict, got {error:?}"
    );
    assert_eq!(
        repo.list_usage_billing_events("tenant-saas", 10)
            .await
            .expect("list incumbent usage history failed"),
        vec![newer_usage, older_usage]
    );
    assert!(
        repo.list_usage_billing_events("tenant-other", 10)
            .await
            .expect("list other tenant usage history failed")
            .is_empty()
    );

    let pack = sample_compliance_evidence_pack();
    repo.store_compliance_evidence_pack(&pack)
        .await
        .expect("store compliance evidence pack failed");
    let packs = repo
        .list_compliance_evidence_packs("tenant-saas")
        .await
        .expect("list compliance evidence packs failed");
    assert_eq!(packs, vec![pack]);

    let delegated_admin = sample_delegated_tenant_admin();
    repo.store_delegated_tenant_admin(&delegated_admin)
        .await
        .expect("store delegated tenant admin failed");
    let admins = repo
        .list_delegated_tenant_admins("tenant-saas")
        .await
        .expect("list delegated tenant admins failed");
    assert_eq!(admins, vec![delegated_admin.clone()]);
    let mut updated_admin = delegated_admin.clone();
    updated_admin.subject = "admin-updated@example.com".to_string();
    updated_admin.roles = vec!["realm.admin".to_string()];
    repo.store_delegated_tenant_admin(&updated_admin)
        .await
        .expect("same-owner delegated admin update failed");
    assert_eq!(
        repo.list_delegated_tenant_admins("tenant-saas")
            .await
            .expect("list same-owner updated delegated admin failed"),
        vec![updated_admin.clone()]
    );
    let mut colliding_admin = updated_admin.clone();
    colliding_admin.tenant_id = "tenant-other".to_string();
    colliding_admin.subject = "attacker@example.com".to_string();
    colliding_admin.allowed_realm_ids = vec!["realm-other".to_string()];
    let error = repo
        .store_delegated_tenant_admin(&colliding_admin)
        .await
        .expect_err("cross-tenant duplicate delegated admin ID must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "duplicate ID must have conflict semantics, got {error:?}"
    );
    assert_eq!(
        repo.list_delegated_tenant_admins("tenant-saas")
            .await
            .expect("list incumbent delegated admin after collision failed"),
        vec![updated_admin.clone()]
    );
    assert!(
        repo.list_delegated_tenant_admins("tenant-other")
            .await
            .expect("list other tenant delegated admins failed")
            .is_empty()
    );
    let mut invalid_role = delegated_admin.clone();
    invalid_role.id = "delegated-admin-invalid-role".to_string();
    invalid_role.roles = vec!["security.admin".to_string()];
    assert!(
        repo.store_delegated_tenant_admin(&invalid_role)
            .await
            .is_err()
    );
    let mut cross_tenant_realm = delegated_admin.clone();
    cross_tenant_realm.id = "delegated-admin-cross-tenant".to_string();
    cross_tenant_realm.allowed_realm_ids = vec!["realm-other".to_string()];
    assert!(
        repo.store_delegated_tenant_admin(&cross_tenant_realm)
            .await
            .is_err()
    );
    repo.revoke_delegated_tenant_admin("tenant-other", "delegated-admin-1")
        .await
        .expect_err("cross-tenant delegated admin revoke should fail");
    repo.revoke_delegated_tenant_admin("tenant-saas", "delegated-admin-1")
        .await
        .expect("revoke delegated tenant admin failed");
    repo.revoke_delegated_tenant_admin("tenant-saas", "delegated-admin-1")
        .await
        .expect("repeated delegated tenant admin revoke should be idempotent");
    let admins = repo
        .list_delegated_tenant_admins("tenant-saas")
        .await
        .expect("list revoked delegated tenant admins failed");
    let mut revoked_admin = updated_admin.clone();
    revoked_admin.revoked = true;
    assert_eq!(admins, vec![revoked_admin.clone()]);
    let error = repo
        .store_delegated_tenant_admin(&updated_admin)
        .await
        .expect_err("a revoked delegated admin ID must not be reusable");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "revoked ID must have conflict semantics, got {error:?}"
    );
    assert_eq!(
        repo.list_delegated_tenant_admins("tenant-saas")
            .await
            .expect("list incumbent delegated admin after revoked-ID conflict failed"),
        vec![revoked_admin.clone()]
    );
    let mut regranted_admin = updated_admin;
    regranted_admin.id = "delegated-admin-regrant".to_string();
    repo.store_delegated_tenant_admin(&regranted_admin)
        .await
        .expect("fresh delegated admin ID should regrant");
    assert_eq!(
        repo.list_delegated_tenant_admins("tenant-saas")
            .await
            .expect("list delegated admins after fresh-ID regrant failed"),
        vec![revoked_admin, regranted_admin]
    );

    repo.delete_custom_domain("tenant-saas", "domain-1")
        .await
        .expect("delete custom domain failed");
    assert!(
        repo.list_custom_domains("tenant-saas")
            .await
            .expect("list custom domains after delete failed")
            .is_empty()
    );
}

fn sample_iga_access_request(id: &str, created_at: u64) -> IgaAccessRequestRecord {
    IgaAccessRequestRecord {
        id: id.to_string(),
        tenant_id: "tenant-iga".to_string(),
        subject: "user-1".to_string(),
        entitlement: "crm:admin".to_string(),
        reason: Some("Need emergency access".to_string()),
        status: "pending".to_string(),
        approval_steps_json: serde_json::json!([
            {"approver":"manager-1","decision":"approved"},
            {"approver":"security-1","decision":"pending"}
        ]),
        violations_json: serde_json::json!([]),
        package_entitlement_ids_json: serde_json::json!([]),
        expires_at_epoch_seconds: Some(created_at + 86_400),
        created_at_epoch_seconds: created_at,
    }
}

fn sample_iga_entitlement(id: &str, risk_level: &str) -> IgaEntitlementRecord {
    IgaEntitlementRecord {
        id: id.to_string(),
        tenant_id: "tenant-iga".to_string(),
        display_name: format!("{id} entitlement"),
        owner: "owner-1".to_string(),
        risk_level: risk_level.to_string(),
        conflicting_entitlements: vec!["crm:audit".to_string()],
        max_duration_seconds: Some(3600),
        active: true,
    }
}

fn sample_iga_access_package(id: &str) -> IgaAccessPackageRecord {
    IgaAccessPackageRecord {
        id: id.to_string(),
        tenant_id: "tenant-iga".to_string(),
        display_name: format!("{id} package"),
        owner: "owner-1".to_string(),
        entitlement_ids: vec!["crm:admin".to_string(), "crm:reporting".to_string()],
        approval_policy_json: serde_json::json!({
            "steps": [
                {"approver": "manager"},
                {"approver": "app_owner"}
            ]
        }),
        max_duration_seconds: Some(7200),
        active: true,
    }
}

fn sample_iga_approval(id: &str, decision: &str, approved_at: u64) -> IgaApprovalRecord {
    IgaApprovalRecord {
        id: id.to_string(),
        tenant_id: "tenant-iga".to_string(),
        request_id: "req-1".to_string(),
        approver: format!("{id}-approver"),
        decision: decision.to_string(),
        approved_at_epoch_seconds: approved_at,
        expires_at_epoch_seconds: Some(approved_at + 86_400),
        reason: Some("Approved by policy".to_string()),
    }
}

fn sample_iga_access_grant() -> IgaAccessGrantRecord {
    IgaAccessGrantRecord {
        id: "grant-1".to_string(),
        tenant_id: "tenant-iga".to_string(),
        request_id: "req-1".to_string(),
        subject: "user-1".to_string(),
        entitlement: "crm:admin".to_string(),
        granted_at_epoch_seconds: 1_700_000_200,
        expires_at_epoch_seconds: Some(1_700_086_400),
        approval_ids: vec!["approval-1".to_string(), "approval-2".to_string()],
        revoked: false,
    }
}

fn sample_iga_jit_privilege_grant(id: &str, issued_at: u64) -> IgaJitPrivilegeGrantRecord {
    IgaJitPrivilegeGrantRecord {
        id: id.to_string(),
        tenant_id: "tenant-iga".to_string(),
        subject: "user-1".to_string(),
        entitlement: "crm:admin".to_string(),
        requested_by: "user-1".to_string(),
        approved_by: Some("manager-1".to_string()),
        reason: "Emergency database maintenance".to_string(),
        issued_at_epoch_seconds: issued_at,
        expires_at_epoch_seconds: issued_at + 900,
        revoked: false,
        constraints_json: serde_json::json!({"ticket": "INC-1"}),
    }
}

fn sample_iga_access_review_campaign(id: &str, created_at: u64) -> IgaAccessReviewCampaignRecord {
    IgaAccessReviewCampaignRecord {
        id: id.to_string(),
        tenant_id: "tenant-iga".to_string(),
        reviewer: "auditor-1".to_string(),
        subjects_json: serde_json::json!([
            {
                "subject": "user-1",
                "entitlements": ["crm:admin"],
                "recommendation": "revoke",
                "reasons": ["sod_conflict:crm:admin+crm:audit"]
            }
        ]),
        status: "open".to_string(),
        created_at_epoch_seconds: created_at,
        due_at_epoch_seconds: Some(created_at + 86_400),
    }
}

fn sample_iga_access_review_decision(id: &str, decided_at: u64) -> IgaAccessReviewDecisionRecord {
    IgaAccessReviewDecisionRecord {
        id: id.to_string(),
        tenant_id: "tenant-iga".to_string(),
        campaign_id: "review-1".to_string(),
        subject: "user-1".to_string(),
        reviewer: "auditor-1".to_string(),
        decision: "certify".to_string(),
        reason: Some("Access is still required".to_string()),
        decided_at_epoch_seconds: decided_at,
    }
}

fn sample_iga_certification(
    id: &str,
    certification_type: &str,
    decided_at: u64,
) -> IgaCertificationRecord {
    IgaCertificationRecord {
        id: id.to_string(),
        tenant_id: "tenant-iga".to_string(),
        certification_type: certification_type.to_string(),
        campaign_id: Some("review-1".to_string()),
        subject: "user-1".to_string(),
        entitlement: "crm:admin".to_string(),
        certifier: "manager-1".to_string(),
        decision: "certify".to_string(),
        reason: Some("Access is still required".to_string()),
        evidence_json: serde_json::json!({"source": certification_type}),
        decided_at_epoch_seconds: decided_at,
    }
}

fn sample_iga_finding(id: &str, finding_type: &str, detected_at: u64) -> IgaFindingRecord {
    IgaFindingRecord {
        id: id.to_string(),
        tenant_id: "tenant-iga".to_string(),
        finding_type: finding_type.to_string(),
        subject: "user-1".to_string(),
        severity: "high".to_string(),
        evidence_json: serde_json::json!({"source": finding_type}),
        detected_at_epoch_seconds: detected_at,
        resolved: false,
    }
}

async fn assert_iga_repository_round_trip(repo: &impl IgaRepository) {
    let entitlement = sample_iga_entitlement("crm:admin", "high");
    repo.store_iga_entitlement(&entitlement)
        .await
        .expect("store IGA entitlement failed");
    let entitlements = repo
        .list_iga_entitlements("tenant-iga")
        .await
        .expect("list IGA entitlements failed");
    assert_eq!(entitlements, vec![entitlement.clone()]);

    let mut invalid_entitlement = entitlement.clone();
    invalid_entitlement.id = "crm:invalid".to_string();
    invalid_entitlement.risk_level = "severe".to_string();
    assert!(
        repo.store_iga_entitlement(&invalid_entitlement)
            .await
            .is_err()
    );

    let package = sample_iga_access_package("pkg-admin");
    repo.store_iga_access_package(&package)
        .await
        .expect("store IGA access package failed");
    let packages = repo
        .list_iga_access_packages("tenant-iga")
        .await
        .expect("list IGA access packages failed");
    assert_eq!(packages, vec![package.clone()]);

    let mut invalid_package = package.clone();
    invalid_package.id = "pkg-invalid".to_string();
    invalid_package.approval_policy_json = serde_json::json!([]);
    assert!(
        repo.store_iga_access_package(&invalid_package)
            .await
            .is_err()
    );

    let older_request = sample_iga_access_request("req-older", 1_699_999_000);
    repo.store_iga_access_request(&older_request)
        .await
        .expect("store older IGA access request failed");

    let request = sample_iga_access_request("req-1", 1_700_000_000);
    repo.store_iga_access_request(&request)
        .await
        .expect("store IGA access request failed");
    assert_eq!(
        repo.get_iga_access_request("tenant-iga", "req-1")
            .await
            .expect("get IGA access request failed"),
        Some(request.clone())
    );
    let requests = repo
        .list_iga_access_requests("tenant-iga")
        .await
        .expect("list IGA access requests failed");
    assert_eq!(requests, vec![request.clone(), older_request]);

    let mut invalid_request = request.clone();
    invalid_request.id = "req-invalid".to_string();
    invalid_request.violations_json = serde_json::json!({});
    assert!(
        repo.store_iga_access_request(&invalid_request)
            .await
            .is_err()
    );

    let approval_1 = sample_iga_approval("approval-1", "approved", 1_700_000_100);
    let approval_2 = sample_iga_approval("approval-2", "approved", 1_700_000_110);
    repo.store_iga_approval(&approval_2)
        .await
        .expect("store second IGA approval failed");
    repo.store_iga_approval(&approval_1)
        .await
        .expect("store first IGA approval failed");
    let approvals = repo
        .list_iga_approvals("tenant-iga", "req-1")
        .await
        .expect("list IGA approvals failed");
    assert_eq!(approvals, vec![approval_1.clone(), approval_2]);

    let mut invalid_approval = approval_1;
    invalid_approval.id = "approval-invalid".to_string();
    invalid_approval.expires_at_epoch_seconds = Some(invalid_approval.approved_at_epoch_seconds);
    assert!(repo.store_iga_approval(&invalid_approval).await.is_err());

    let grant = sample_iga_access_grant();
    repo.store_iga_access_grant(&grant)
        .await
        .expect("store IGA access grant failed");
    let grants = repo
        .list_iga_access_grants("tenant-iga", Some("user-1"))
        .await
        .expect("list IGA access grants by subject failed");
    assert_eq!(grants, vec![grant.clone()]);
    assert!(
        repo.list_iga_access_grants("tenant-iga", Some("user-2"))
            .await
            .expect("list IGA access grants for unrelated subject failed")
            .is_empty()
    );

    repo.revoke_iga_access_grant("tenant-iga", "grant-1")
        .await
        .expect("revoke IGA access grant failed");
    let grants = repo
        .list_iga_access_grants("tenant-iga", None)
        .await
        .expect("list IGA access grants after revoke failed");
    assert_eq!(grants.len(), 1);
    assert!(grants[0].revoked);

    let older_jit = sample_iga_jit_privilege_grant("jit-older", 1_700_000_250);
    repo.store_iga_jit_privilege_grant(&older_jit)
        .await
        .expect("store older IGA JIT privilege grant failed");
    let jit = sample_iga_jit_privilege_grant("jit-1", 1_700_000_300);
    repo.store_iga_jit_privilege_grant(&jit)
        .await
        .expect("store IGA JIT privilege grant failed");
    let jit_grants = repo
        .list_iga_jit_privilege_grants("tenant-iga", Some("user-1"))
        .await
        .expect("list IGA JIT privilege grants by subject failed");
    assert_eq!(jit_grants, vec![jit.clone(), older_jit]);
    assert!(
        repo.list_iga_jit_privilege_grants("tenant-iga", Some("user-2"))
            .await
            .expect("list IGA JIT privilege grants for unrelated subject failed")
            .is_empty()
    );

    let mut invalid_jit = jit.clone();
    invalid_jit.id = "jit-invalid".to_string();
    invalid_jit.constraints_json = serde_json::json!([]);
    assert!(
        repo.store_iga_jit_privilege_grant(&invalid_jit)
            .await
            .is_err()
    );

    repo.revoke_iga_jit_privilege_grant("tenant-iga", "jit-1")
        .await
        .expect("revoke IGA JIT privilege grant failed");
    let jit_grants = repo
        .list_iga_jit_privilege_grants("tenant-iga", None)
        .await
        .expect("list IGA JIT privilege grants after revoke failed");
    assert_eq!(jit_grants.len(), 2);
    assert!(jit_grants[0].revoked);

    let older_campaign = sample_iga_access_review_campaign("review-older", 1_699_999_000);
    repo.store_iga_access_review_campaign(&older_campaign)
        .await
        .expect("store older IGA access review campaign failed");
    let campaign = sample_iga_access_review_campaign("review-1", 1_700_000_300);
    repo.store_iga_access_review_campaign(&campaign)
        .await
        .expect("store IGA access review campaign failed");
    assert_eq!(
        repo.get_iga_access_review_campaign("tenant-iga", "review-1")
            .await
            .expect("get IGA access review campaign failed"),
        Some(campaign.clone())
    );
    let campaigns = repo
        .list_iga_access_review_campaigns("tenant-iga")
        .await
        .expect("list IGA access review campaigns failed");
    assert_eq!(campaigns, vec![campaign.clone(), older_campaign]);

    let mut invalid_campaign = campaign;
    invalid_campaign.id = "review-invalid".to_string();
    invalid_campaign.subjects_json = serde_json::json!({});
    assert!(
        repo.store_iga_access_review_campaign(&invalid_campaign)
            .await
            .is_err()
    );

    assert!(
        repo.close_iga_access_review_campaign("tenant-iga", "review-1")
            .await
            .expect("close IGA access review campaign failed"),
        "closing an open campaign must report success"
    );
    let closed = repo
        .get_iga_access_review_campaign("tenant-iga", "review-1")
        .await
        .expect("get closed IGA access review campaign failed")
        .expect("closed IGA access review campaign missing");
    assert_eq!(closed.status, "closed");
    assert!(
        repo.close_iga_access_review_campaign("tenant-iga", "review-1")
            .await
            .expect("re-closing a closed campaign failed"),
        "closing an already-closed campaign must stay successful and idempotent"
    );
    assert!(
        !repo
            .close_iga_access_review_campaign("tenant-iga", "review-missing")
            .await
            .expect("close missing IGA access review campaign failed"),
        "missing campaign close must report absent"
    );
    assert!(
        repo.get_iga_access_review_campaign("tenant-iga", "review-missing")
            .await
            .expect("get missing IGA access review campaign failed")
            .is_none()
    );
    let mut other_tenant_campaign =
        sample_iga_access_review_campaign("review-other-tenant", 1_700_000_310);
    other_tenant_campaign.tenant_id = "tenant-other".to_string();
    repo.store_iga_access_review_campaign(&other_tenant_campaign)
        .await
        .expect("store other tenant IGA access review campaign failed");
    assert!(
        !repo
            .close_iga_access_review_campaign("tenant-iga", "review-other-tenant")
            .await
            .expect("close other tenant IGA access review campaign failed"),
        "other-tenant campaign close must report absent like a missing ID"
    );
    assert_eq!(
        repo.get_iga_access_review_campaign("tenant-other", "review-other-tenant")
            .await
            .expect("get other tenant IGA access review campaign failed")
            .expect("other tenant campaign must remain")
            .status,
        "open",
        "other-tenant close must not mutate the campaign"
    );

    let decision_2 = sample_iga_access_review_decision("decision-2", 1_700_000_500);
    repo.store_iga_access_review_decision(&decision_2)
        .await
        .expect("store second IGA access review decision failed");
    let decision_1 = sample_iga_access_review_decision("decision-1", 1_700_000_400);
    repo.store_iga_access_review_decision(&decision_1)
        .await
        .expect("store first IGA access review decision failed");
    let decisions = repo
        .list_iga_access_review_decisions("tenant-iga", "review-1")
        .await
        .expect("list IGA access review decisions failed");
    assert_eq!(decisions, vec![decision_1.clone(), decision_2]);

    let mut invalid_decision = decision_1;
    invalid_decision.id = "decision-invalid".to_string();
    invalid_decision.decision = "maybe".to_string();
    assert!(
        repo.store_iga_access_review_decision(&invalid_decision)
            .await
            .is_err()
    );

    let certification_2 =
        sample_iga_certification("certification-2", "application_owner", 1_700_000_700);
    repo.store_iga_certification(&certification_2)
        .await
        .expect("store second IGA certification failed");
    let certification_1 = sample_iga_certification("certification-1", "manager", 1_700_000_600);
    repo.store_iga_certification(&certification_1)
        .await
        .expect("store first IGA certification failed");
    let certifications = repo
        .list_iga_certifications("tenant-iga", None)
        .await
        .expect("list IGA certifications failed");
    assert_eq!(
        certifications,
        vec![certification_2.clone(), certification_1.clone()]
    );
    let manager_certifications = repo
        .list_iga_certifications("tenant-iga", Some("manager"))
        .await
        .expect("list IGA manager certifications failed");
    assert_eq!(manager_certifications, vec![certification_1.clone()]);

    let mut invalid_certification = certification_1;
    invalid_certification.id = "certification-invalid".to_string();
    invalid_certification.certification_type = "peer".to_string();
    assert!(
        repo.store_iga_certification(&invalid_certification)
            .await
            .is_err()
    );

    let finding_2 = sample_iga_finding("finding-2", "orphaned_service_account", 1_700_000_900);
    repo.store_iga_finding(&finding_2)
        .await
        .expect("store second IGA finding failed");
    let finding_1 = sample_iga_finding("finding-1", "dormant_account", 1_700_000_800);
    repo.store_iga_finding(&finding_1)
        .await
        .expect("store first IGA finding failed");
    let findings = repo
        .list_iga_findings("tenant-iga", None)
        .await
        .expect("list IGA findings failed");
    assert_eq!(findings, vec![finding_2.clone(), finding_1.clone()]);
    let dormant_findings = repo
        .list_iga_findings("tenant-iga", Some("dormant_account"))
        .await
        .expect("list IGA dormant findings failed");
    assert_eq!(dormant_findings, vec![finding_1.clone()]);
    repo.resolve_iga_finding("tenant-iga", "finding-1")
        .await
        .expect("resolve IGA finding failed");
    let dormant_findings = repo
        .list_iga_findings("tenant-iga", Some("dormant_account"))
        .await
        .expect("list IGA dormant findings after resolve failed");
    assert!(dormant_findings[0].resolved);

    let mut other_entitlement = entitlement.clone();
    other_entitlement.tenant_id = "tenant-iga-other".to_string();
    repo.store_iga_entitlement(&other_entitlement)
        .await
        .expect("store same-ID IGA entitlement for another tenant");
    assert_eq!(
        repo.list_iga_entitlements("tenant-iga")
            .await
            .expect("list incumbent IGA entitlement after foreign insert"),
        vec![entitlement.clone()]
    );
    repo.delete_iga_entitlement("tenant-iga-other", "crm:admin")
        .await
        .expect("delete foreign-tenant IGA entitlement");
    assert_eq!(
        repo.list_iga_entitlements("tenant-iga")
            .await
            .expect("list incumbent IGA entitlement after foreign delete"),
        vec![entitlement.clone()],
        "foreign-tenant deletion must preserve the incumbent entitlement"
    );
    assert!(
        repo.list_iga_entitlements("tenant-iga-other")
            .await
            .expect("list foreign-tenant IGA entitlements after deletion")
            .is_empty()
    );
    repo.delete_iga_entitlement("tenant-iga", "crm:admin")
        .await
        .expect("delete owning-tenant IGA entitlement");
    assert!(
        repo.list_iga_entitlements("tenant-iga")
            .await
            .expect("list IGA entitlements after owner delete failed")
            .is_empty()
    );

    let mut other_package = package.clone();
    other_package.tenant_id = "tenant-iga-other".to_string();
    repo.store_iga_access_package(&other_package)
        .await
        .expect("store same-ID IGA access package for another tenant");
    assert_eq!(
        repo.list_iga_access_packages("tenant-iga")
            .await
            .expect("list incumbent IGA access package after foreign insert"),
        vec![package.clone()]
    );
    repo.delete_iga_access_package("tenant-iga-other", "pkg-admin")
        .await
        .expect("delete foreign-tenant IGA access package");
    assert_eq!(
        repo.list_iga_access_packages("tenant-iga")
            .await
            .expect("list incumbent IGA access package after foreign delete"),
        vec![package.clone()],
        "foreign-tenant deletion must preserve the incumbent access package"
    );
    assert!(
        repo.list_iga_access_packages("tenant-iga-other")
            .await
            .expect("list foreign-tenant IGA access packages after deletion")
            .is_empty()
    );
    repo.delete_iga_access_package("tenant-iga", "pkg-admin")
        .await
        .expect("delete owning-tenant IGA access package");
    assert!(
        repo.list_iga_access_packages("tenant-iga")
            .await
            .expect("list IGA access packages after owner delete failed")
            .is_empty()
    );
}

#[tokio::test]
async fn test_sql_saas_repository_round_trip() {
    let repo = sql_repo().await;
    assert_saas_repository_round_trip(&repo).await;
}

#[tokio::test]
async fn test_file_saas_repository_round_trip() {
    let repo = file_repo("test_saas").await;
    assert_saas_repository_round_trip(&repo).await;
}

#[tokio::test]
async fn test_sql_iga_repository_round_trip() {
    let repo = sql_repo().await;
    assert_iga_repository_round_trip(&repo).await;
}

#[tokio::test]
async fn test_file_iga_repository_round_trip() {
    let repo = file_repo("test_iga").await;
    assert_iga_repository_round_trip(&repo).await;
}

async fn assert_scim_device_event_subscription_owner_contract<R>(repo: &R)
where
    R: RealmRepository + ScimRepository,
{
    repo.create_realm(
        &"tenant-owner".into(),
        &"realm-owner-a".into(),
        "https://owner-a.example.com",
        Some("Owner A"),
    )
    .await
    .expect("create owner realm A failed");
    repo.create_realm(
        &"tenant-owner".into(),
        &"realm-owner-b".into(),
        "https://owner-b.example.com",
        Some("Owner B"),
    )
    .await
    .expect("create owner realm B failed");

    // Device: same-realm updates still work.
    let device = ScimDeviceRecord {
        id: "scim-device-shared".to_string(),
        realm_id: "realm-owner-a".to_string(),
        active: true,
        external_id: None,
        mud_url: None,
        display_name: Some("Phone A".to_string()),
        manufacturer: Some("Acme".to_string()),
        model: Some("One".to_string()),
        os: Some("QidOS".to_string()),
        os_version: Some("1.0".to_string()),
        last_seen: Some(1_000),
    };
    repo.upsert_scim_device(&device)
        .await
        .expect("initial device upsert failed");
    let mut updated_device = device.clone();
    updated_device.display_name = Some("Phone A2".to_string());
    updated_device.last_seen = Some(2_000);
    repo.upsert_scim_device(&updated_device)
        .await
        .expect("same-realm device update failed");
    assert_eq!(
        repo.get_scim_device("scim-device-shared")
            .await
            .expect("get updated device failed")
            .expect("updated device missing"),
        updated_device
    );
    assert_eq!(
        repo.list_scim_devices(&RealmId::from("realm-owner-a"))
            .await
            .expect("list owner realm devices failed"),
        vec![updated_device.clone()]
    );

    // Device: same global ID from another realm conflicts and changes nothing.
    let mut colliding_device = updated_device.clone();
    colliding_device.realm_id = "realm-owner-b".to_string();
    colliding_device.display_name = Some("Attacker phone".to_string());
    let error = repo
        .upsert_scim_device(&colliding_device)
        .await
        .expect_err("cross-realm device ID reuse must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "cross-realm device reuse must conflict, got {error:?}"
    );
    assert_eq!(
        repo.get_scim_device("scim-device-shared")
            .await
            .expect("get incumbent device after collision failed")
            .expect("incumbent device missing"),
        updated_device
    );
    assert_eq!(
        repo.list_scim_devices(&RealmId::from("realm-owner-a"))
            .await
            .expect("list incumbent devices after collision failed"),
        vec![updated_device.clone()]
    );
    assert!(
        repo.list_scim_devices(&RealmId::from("realm-owner-b"))
            .await
            .expect("list other realm devices failed")
            .is_empty()
    );

    // Event subscription: same-realm updates still work (`created_at` stays stable).
    let subscription = ScimEventSubscriptionRecord {
        id: "scim-sub-shared".to_string(),
        realm_id: "realm-owner-a".to_string(),
        callback_url: "https://a.example.com/hook".to_string(),
        event_types: vec!["user.created".to_string()],
        enabled: true,
        created_at: 1_000,
    };
    repo.upsert_scim_event_subscription(&subscription)
        .await
        .expect("initial subscription upsert failed");
    assert_eq!(
        repo.get_scim_event_subscription(&subscription.id)
            .await
            .expect("get initial subscription failed")
            .expect("initial subscription missing"),
        subscription
    );
    let mut updated_subscription = subscription.clone();
    updated_subscription.callback_url = "https://a.example.com/hook2".to_string();
    updated_subscription.event_types = vec!["user.created".to_string(), "user.updated".to_string()];
    updated_subscription.enabled = false;
    updated_subscription.created_at = 2_000;
    repo.upsert_scim_event_subscription(&updated_subscription)
        .await
        .expect("same-realm subscription update failed");
    // The caller's replacement timestamp must not overwrite the original creation time.
    updated_subscription.created_at = subscription.created_at;
    assert_eq!(
        repo.get_scim_event_subscription("scim-sub-shared")
            .await
            .expect("get updated subscription failed")
            .expect("updated subscription missing"),
        updated_subscription
    );
    assert_eq!(
        repo.list_scim_event_subscriptions(&RealmId::from("realm-owner-a"))
            .await
            .expect("list owner realm subscriptions failed"),
        vec![updated_subscription.clone()]
    );

    // Event subscription: same global ID from another realm conflicts.
    let mut colliding_subscription = updated_subscription.clone();
    colliding_subscription.realm_id = "realm-owner-b".to_string();
    colliding_subscription.callback_url = "https://b.example.com/hook".to_string();
    colliding_subscription.created_at = 3_000;
    let error = repo
        .upsert_scim_event_subscription(&colliding_subscription)
        .await
        .expect_err("cross-realm subscription ID reuse must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "cross-realm subscription reuse must conflict, got {error:?}"
    );
    assert_eq!(
        repo.get_scim_event_subscription("scim-sub-shared")
            .await
            .expect("get incumbent subscription after collision failed")
            .expect("incumbent subscription missing"),
        updated_subscription
    );
    assert_eq!(
        repo.list_scim_event_subscriptions(&RealmId::from("realm-owner-a"))
            .await
            .expect("list incumbent subscriptions after collision failed"),
        vec![updated_subscription.clone()]
    );
    assert!(
        repo.list_scim_event_subscriptions(&RealmId::from("realm-owner-b"))
            .await
            .expect("list other realm subscriptions failed")
            .is_empty()
    );
}

#[tokio::test]
async fn test_sql_scim_device_event_subscription_owner_contract() {
    let repo = sql_repo().await;
    assert_scim_device_event_subscription_owner_contract(&repo).await;
}

#[tokio::test]
async fn test_file_scim_device_event_subscription_owner_contract() {
    let repo = file_repo("test_scim_owner_contract").await;
    assert_scim_device_event_subscription_owner_contract(&repo).await;
}

fn siem_delivery_record(
    id: &str,
    realm_id: Option<&str>,
    endpoint_url: &str,
    event_count: u64,
    attempts: u32,
    updated_at: u64,
) -> SiemDeliveryRecord {
    SiemDeliveryRecord {
        id: id.to_string(),
        realm_id: realm_id.map(str::to_string),
        endpoint_url: endpoint_url.to_string(),
        payload_json: serde_json::json!({"event_count": event_count}),
        attempts,
        next_retry_at: None,
        status: SiemDeliveryStatus::Pending,
        last_error: None,
        created_at: 1_000,
        updated_at,
    }
}

async fn assert_siem_delivery_owner_contract<R>(repo: &R)
where
    R: SiemDeliveryRepository,
{
    // Same `Some(realm)` update succeeds and replaces mutable fields.
    let delivery = siem_delivery_record(
        "siem-shared-scoped",
        Some("realm-siem-a"),
        "https://siem.example.com/a",
        1,
        0,
        1_000,
    );
    repo.upsert_siem_delivery(&delivery)
        .await
        .expect("initial scoped SIEM delivery upsert failed");
    let mut updated = delivery.clone();
    updated.payload_json = serde_json::json!({"event_count": 2});
    updated.attempts = 2;
    updated.next_retry_at = Some(2_000);
    updated.last_error = Some("temporary failure".to_string());
    updated.created_at = 1_400;
    updated.updated_at = 1_500;
    repo.upsert_siem_delivery(&updated)
        .await
        .expect("same-scope SIEM delivery update failed");
    let mut incumbent = updated.clone();
    incumbent.created_at = delivery.created_at;
    assert_eq!(
        repo.get_siem_delivery("siem-shared-scoped")
            .await
            .expect("get updated scoped delivery failed")
            .expect("updated scoped delivery missing"),
        incumbent
    );
    assert_eq!(
        repo.list_siem_deliveries(Some("realm-siem-a"), None, 10)
            .await
            .expect("list scoped deliveries failed"),
        vec![incumbent.clone()]
    );

    // Same global ID under another realm conflicts and changes nothing.
    let mut colliding = incumbent.clone();
    colliding.realm_id = Some("realm-siem-b".to_string());
    colliding.endpoint_url = "https://siem.example.com/attacker".to_string();
    colliding.payload_json = serde_json::json!({"event_count": 99});
    let error = repo
        .upsert_siem_delivery(&colliding)
        .await
        .expect_err("cross-realm SIEM delivery ID reuse must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "cross-realm SIEM reuse must conflict, got {error:?}"
    );
    assert_eq!(
        repo.get_siem_delivery("siem-shared-scoped")
            .await
            .expect("get incumbent delivery after collision failed")
            .expect("incumbent delivery missing"),
        incumbent
    );
    assert_eq!(
        repo.list_siem_deliveries(Some("realm-siem-a"), None, 10)
            .await
            .expect("list incumbent deliveries after collision failed"),
        vec![incumbent.clone()]
    );
    assert!(
        repo.list_siem_deliveries(Some("realm-siem-b"), None, 10)
            .await
            .expect("list other realm deliveries failed")
            .is_empty()
    );

    // Same-scope status lifecycle still works after the ownership guard.
    repo.mark_siem_delivery_status(
        "siem-shared-scoped",
        SiemDeliveryStatus::Delivered,
        3,
        None,
        None,
        2_000,
    )
    .await
    .expect("scoped SIEM status transition failed");
    let delivered = repo
        .get_siem_delivery("siem-shared-scoped")
        .await
        .expect("get delivered SIEM record failed")
        .expect("delivered SIEM record missing");
    assert_eq!(delivered.status, SiemDeliveryStatus::Delivered);
    assert_eq!(delivered.attempts, 3);

    // Same `None` (global scope) update succeeds.
    let global = siem_delivery_record(
        "siem-shared-global",
        None,
        "https://siem.example.com/global",
        1,
        0,
        1_000,
    );
    repo.upsert_siem_delivery(&global)
        .await
        .expect("initial global SIEM delivery upsert failed");
    let mut updated_global = global.clone();
    updated_global.payload_json = serde_json::json!({"event_count": 2});
    updated_global.attempts = 1;
    updated_global.next_retry_at = Some(3_000);
    updated_global.updated_at = 1_500;
    repo.upsert_siem_delivery(&updated_global)
        .await
        .expect("same global-scope SIEM delivery update failed");
    assert_eq!(
        repo.get_siem_delivery("siem-shared-global")
            .await
            .expect("get updated global delivery failed")
            .expect("updated global delivery missing"),
        updated_global
    );

    // `None` incumbent with a `Some(realm)` rewrite conflicts and preserves state.
    let mut global_collision = updated_global.clone();
    global_collision.realm_id = Some("realm-siem-a".to_string());
    global_collision.payload_json = serde_json::json!({"event_count": 99});
    let error = repo
        .upsert_siem_delivery(&global_collision)
        .await
        .expect_err("global-to-realm SIEM delivery ID reuse must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "global-to-realm SIEM reuse must conflict, got {error:?}"
    );
    assert_eq!(
        repo.get_siem_delivery("siem-shared-global")
            .await
            .expect("get incumbent global delivery after collision failed")
            .expect("incumbent global delivery missing"),
        updated_global
    );

    // `Some(realm)` incumbent with a `None` rewrite conflicts as well.
    let mut scoped_to_global = incumbent.clone();
    scoped_to_global.realm_id = None;
    scoped_to_global.payload_json = serde_json::json!({"event_count": 99});
    let error = repo
        .upsert_siem_delivery(&scoped_to_global)
        .await
        .expect_err("realm-to-global SIEM delivery ID reuse must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "realm-to-global SIEM reuse must conflict, got {error:?}"
    );
    assert_eq!(
        repo.get_siem_delivery("siem-shared-scoped")
            .await
            .expect("get incumbent scoped delivery after global collision failed")
            .expect("incumbent scoped delivery missing"),
        delivered
    );
}

#[tokio::test]
async fn test_sql_siem_delivery_owner_contract() {
    let repo = sql_repo().await;
    assert_siem_delivery_owner_contract(&repo).await;
}

#[tokio::test]
async fn test_file_siem_delivery_owner_contract() {
    let repo = file_repo("test_siem_owner_contract").await;
    assert_siem_delivery_owner_contract(&repo).await;
}

async fn assert_compliance_evidence_pack_create_only_contract<R>(repo: &R)
where
    R: SaasRepository,
{
    let incumbent = sample_compliance_evidence_pack();
    repo.store_compliance_evidence_pack(&incumbent)
        .await
        .expect("initial compliance evidence pack insert failed");

    let mut cross_tenant_collision = incumbent.clone();
    cross_tenant_collision.tenant_id = "tenant-other".to_string();
    cross_tenant_collision.controls = vec!["ATTACKER-CONTROL".to_string()];
    cross_tenant_collision.object_uri = "s3://attacker/overwrite.jsonl".to_string();
    cross_tenant_collision.sha256_hex = "f".repeat(64);
    cross_tenant_collision.generated_at += 1;
    let error = repo
        .store_compliance_evidence_pack(&cross_tenant_collision)
        .await
        .expect_err("cross-tenant compliance pack ID reuse must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "duplicate compliance pack ID must return Conflict, got {error:?}"
    );

    assert_eq!(
        repo.list_compliance_evidence_packs("tenant-saas")
            .await
            .expect("list incumbent compliance packs failed"),
        vec![incumbent]
    );
    assert!(
        repo.list_compliance_evidence_packs("tenant-other")
            .await
            .expect("list other tenant compliance packs failed")
            .is_empty()
    );
}

#[tokio::test]
async fn test_sql_compliance_evidence_pack_create_only_contract() {
    let repo = sql_repo().await;
    assert_compliance_evidence_pack_create_only_contract(&repo).await;
}

#[tokio::test]
async fn test_file_compliance_evidence_pack_create_only_contract() {
    let repo = file_repo("test_compliance_evidence_pack_collision").await;
    assert_compliance_evidence_pack_create_only_contract(&repo).await;
}
