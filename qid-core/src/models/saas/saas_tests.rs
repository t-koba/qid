use super::*;

#[test]
fn custom_domain_requires_verified_bare_hostname() {
    let domain = CustomDomain {
        id: "dom_1".to_string(),
        tenant_id: "tenant_1".to_string(),
        realm_id: "corp".to_string(),
        hostname: "login.example.com".to_string(),
        certificate_ref: "cert://tenant/login".to_string(),
        verified: true,
        verification_status: "active".to_string(),
        dns_challenge_name: Some("_qid.login.example.com".to_string()),
        dns_challenge_value: Some("qid-domain-proof".to_string()),
        certificate_expires_at: Some(1_900_000_000),
        certificate_renew_after: Some(1_880_000_000),
        last_verified_at: Some(1_800_000_000),
    };
    domain.validate().unwrap();

    let mut invalid = domain.clone();
    invalid.hostname = "login.example.com/path".to_string();
    assert!(invalid.validate().is_err());

    invalid = domain;
    invalid.verified = false;
    invalid.verification_status = "pending".to_string();
    invalid.certificate_ref = String::new();
    invalid.certificate_expires_at = None;
    invalid.certificate_renew_after = None;
    invalid.last_verified_at = None;
    invalid.validate().unwrap();

    let mut invalid_pending = invalid;
    invalid_pending.dns_challenge_value = None;
    assert!(invalid_pending.validate().is_err());
}

#[test]
fn app_catalog_requires_protocol_reference() {
    let entry = AppCatalogEntry {
        id: "app_1".to_string(),
        tenant_id: "tenant_1".to_string(),
        realm_id: "realm_1".to_string(),
        display_name: "Payroll".to_string(),
        category: "hr".to_string(),
        oidc_client_id: Some("payroll-client".to_string()),
        saml_entity_id: None,
        scim_enabled: true,
        marketplace_connector_id: Some("connector_1".to_string()),
    };
    entry.validate().unwrap();

    let mut invalid = entry.clone();
    invalid.oidc_client_id = None;
    invalid.saml_entity_id = None;
    assert!(invalid.validate().is_err());

    let mut invalid = entry.clone();
    invalid.saml_entity_id = Some("https://sp.example.com/metadata".to_string());
    assert!(invalid.validate().is_err());

    let mut invalid = entry.clone();
    invalid.oidc_client_id = None;
    invalid.saml_entity_id = Some("not a URL".to_string());
    assert!(invalid.validate().is_err());

    let mut invalid = entry.clone();
    invalid.oidc_client_id = Some(" ".to_string());
    assert!(invalid.validate().is_err());

    let mut invalid = entry;
    invalid.marketplace_connector_id = None;
    assert!(invalid.validate().is_err());
}

#[test]
fn marketplace_connector_requires_type_specific_config_when_enabled() {
    let connector = MarketplaceConnector {
        id: "conn_1".to_string(),
        tenant_id: "tenant_1".to_string(),
        provider: "example-saas".to_string(),
        connector_type: MarketplaceConnectorType::Scim,
        config_json: serde_json::json!({
            "base_url": "https://scim.example.com/v2",
            "token_ref": "secret://scim-token"
        }),
        enabled: true,
    };
    connector.validate().unwrap();

    let mut invalid = connector;
    invalid.config_json = serde_json::json!({ "base_url": "ftp://scim.example.com/v2" });
    assert!(invalid.validate().is_err());
}

#[test]
fn usage_billing_event_requires_positive_quantity_and_idempotency() {
    let event = UsageBillingEvent {
        id: "usage_1".to_string(),
        tenant_id: "tenant_1".to_string(),
        meter: "monthly_active_users".to_string(),
        quantity: 42,
        occurred_at: 1_700_000_000,
        idempotency_key: "tenant_1:mau:1700000000".to_string(),
        dimensions: BTreeMap::from([("realm".to_string(), "corp".to_string())]),
    };
    event.validate().unwrap();

    let mut invalid = event;
    invalid.quantity = 0;
    assert!(invalid.validate().is_err());
}

#[test]
fn compliance_evidence_pack_rejects_bad_period_and_digest() {
    let pack = ComplianceEvidencePack {
        id: "evidence_1".to_string(),
        tenant_id: "tenant_1".to_string(),
        period_start: 1_700_000_000,
        period_end: 1_700_086_400,
        controls: vec!["SOC2-CC6.1".to_string()],
        object_uri: "s3://qid-evidence/tenant_1/pack.json".to_string(),
        sha256_hex: "a".repeat(64),
        generated_at: 1_700_086_401,
    };
    pack.validate().unwrap();

    let mut invalid = pack.clone();
    invalid.period_end = invalid.period_start;
    assert!(invalid.validate().is_err());

    invalid = pack;
    invalid.sha256_hex = "A".repeat(64);
    assert!(invalid.validate().is_err());
}
