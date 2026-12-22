use super::*;

#[tokio::test]
async fn saas_admin_routes_create_list_delete_and_audit() {
    let (app, state, db) = setup().await;
    seed_saas_realm_client(&state).await;
    seed_other_tenant_admin(&state).await;

    let domain_response = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            "/admin/api/v1/tenants/tenant-saas/custom-domains",
            r#"{
                "id":"domain-1",
                "tenant_id":"tenant-saas",
                "realm_id":"realm-saas",
                "hostname":"login.customer.example.com",
                "certificate_ref":"",
                "verified":false,
                "verification_status":"pending",
                "dns_challenge_name":"_qid.login.customer.example.com",
                "dns_challenge_value":"qid-domain-proof",
                "certificate_expires_at":null,
                "certificate_renew_after":null,
                "last_verified_at":null
            }"#,
        ))
        .await
        .unwrap();
    assert_eq!(domain_response.status(), StatusCode::CREATED);
    let domain = response_json(domain_response).await;
    assert_eq!(domain["hostname"], "login.customer.example.com");
    assert_eq!(domain["verification_status"], "pending");

    let activate_domain_response = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            "/admin/api/v1/tenants/tenant-saas/custom-domains/domain-1/activate",
            r#"{
                "dns_challenge_value":"qid-domain-proof",
                "certificate_ref":"kms://certificates/customer-login",
                "certificate_expires_at":1900000000,
                "certificate_renew_after":1880000000,
                "verified_at":1800000000
            }"#,
        ))
        .await
        .unwrap();
    assert_eq!(activate_domain_response.status(), StatusCode::OK);
    let activated_domain = response_json(activate_domain_response).await;
    assert_eq!(activated_domain["verification_status"], "active");
    assert_eq!(activated_domain["verified"], true);

    let renew_domain_response = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            "/admin/api/v1/tenants/tenant-saas/custom-domains/domain-1/renew-certificate",
            r#"{
                "certificate_ref":"kms://certificates/customer-login-v2",
                "certificate_expires_at":1960000000,
                "certificate_renew_after":1940000000
            }"#,
        ))
        .await
        .unwrap();
    assert_eq!(renew_domain_response.status(), StatusCode::OK);
    let renewed_domain = response_json(renew_domain_response).await;
    assert_eq!(
        renewed_domain["certificate_ref"],
        "kms://certificates/customer-login-v2"
    );

    let brand_response = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            "/admin/api/v1/tenants/tenant-saas/ciam-brands",
            r##"{
                "id":"brand-1",
                "tenant_id":"tenant-saas",
                "realm_id":"realm-saas",
                "display_name":"Customer Blue",
                "primary_color":"#2f6fed",
                "logo_uri":"https://cdn.example.com/logo.svg",
                "privacy_policy_uri":"https://www.example.com/privacy",
                "support_uri":"https://support.example.com",
                "terms_version":"2026-06",
                "active":true
            }"##,
        ))
        .await
        .unwrap();
    assert_eq!(brand_response.status(), StatusCode::CREATED);

    let brand_list_response = app
        .clone()
        .oneshot(admin_get_request(
            "/admin/api/v1/tenants/tenant-saas/ciam-brands",
        ))
        .await
        .unwrap();
    assert_eq!(brand_list_response.status(), StatusCode::OK);
    let brands = response_json(brand_list_response).await;
    assert_eq!(brands[0]["display_name"], "Customer Blue");

    let connector_response = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            "/admin/api/v1/tenants/tenant-saas/marketplace-connectors",
            r#"{
                "id":"connector-1",
                "tenant_id":"tenant-saas",
                "provider":"example-crm",
                "connector_type":"scim",
                "config_json":{
                    "base_url":"https://crm.example.com/scim/v2",
                    "token_ref":"kms://secrets/crm-scim-token"
                },
                "enabled":true
            }"#,
        ))
        .await
        .unwrap();
    assert_eq!(connector_response.status(), StatusCode::CREATED);

    let app_response = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            "/admin/api/v1/tenants/tenant-saas/app-catalog",
            r#"{
                "id":"app-1",
                "tenant_id":"tenant-saas",
                "realm_id":"realm-saas",
                "display_name":"Customer CRM",
                "category":"sales",
                "oidc_client_id":"crm-client",
                "saml_entity_id":null,
                "scim_enabled":true,
                "marketplace_connector_id":"connector-1"
            }"#,
        ))
        .await
        .unwrap();
    assert_eq!(app_response.status(), StatusCode::CREATED);

    let mut connector_collision_request = json_request(
        Method::POST,
        "/admin/api/v1/tenants/tenant-other/marketplace-connectors",
        r#"{
            "id":"connector-1",
            "tenant_id":"tenant-other",
            "provider":"attacker-crm",
            "connector_type":"scim",
            "config_json":{
                "base_url":"https://attacker.example.com/scim/v2",
                "token_ref":"kms://secrets/attacker-crm-token"
            },
            "enabled":true
        }"#,
    );
    connector_collision_request.headers_mut().insert(
        "x-qid-admin-actor",
        "other-admin@example.com".parse().unwrap(),
    );
    connector_collision_request.headers_mut().insert(
        "x-qid-admin-session-id",
        "other-admin-session".parse().unwrap(),
    );
    let connector_collision_response = app
        .clone()
        .oneshot(connector_collision_request)
        .await
        .unwrap();
    assert_eq!(connector_collision_response.status(), StatusCode::CONFLICT);

    let duplicate_app_response = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            "/admin/api/v1/tenants/tenant-saas/app-catalog",
            r#"{
                "id":"app-1",
                "tenant_id":"tenant-saas",
                "realm_id":"realm-saas",
                "display_name":"Overwrite attempt",
                "category":"sales",
                "oidc_client_id":"crm-client",
                "saml_entity_id":null,
                "scim_enabled":true,
                "marketplace_connector_id":"connector-1"
            }"#,
        ))
        .await
        .unwrap();
    assert_eq!(duplicate_app_response.status(), StatusCode::CONFLICT);

    let usage_response = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            "/admin/api/v1/tenants/tenant-saas/usage-billing-events",
            r#"{
                "id":"usage-1",
                "tenant_id":"tenant-saas",
                "meter":"active_users",
                "quantity":42,
                "occurred_at":1700000000,
                "idempotency_key":"tenant-saas:usage-1",
                "dimensions":{"realm":"realm-saas"}
            }"#,
        ))
        .await
        .unwrap();
    assert_eq!(usage_response.status(), StatusCode::CREATED);

    let mut usage_collision_request = json_request(
        Method::POST,
        "/admin/api/v1/tenants/tenant-other/usage-billing-events",
        r#"{
            "id":"usage-1",
            "tenant_id":"tenant-other",
            "meter":"active_users",
            "quantity":999,
            "occurred_at":1700000100,
            "idempotency_key":"tenant-other:usage-1",
            "dimensions":{"realm":"realm-other"}
        }"#,
    );
    usage_collision_request.headers_mut().insert(
        "x-qid-admin-actor",
        "other-admin@example.com".parse().unwrap(),
    );
    usage_collision_request.headers_mut().insert(
        "x-qid-admin-session-id",
        "other-admin-session".parse().unwrap(),
    );
    let usage_collision_response = app.clone().oneshot(usage_collision_request).await.unwrap();
    assert_eq!(usage_collision_response.status(), StatusCode::CONFLICT);
    let incumbent_usage = state
        .repo
        .list_usage_billing_events("tenant-saas", 10)
        .await
        .unwrap();
    assert_eq!(incumbent_usage.len(), 1);
    assert_eq!(incumbent_usage[0].id, "usage-1");
    assert_eq!(incumbent_usage[0].quantity, 42);
    assert!(
        state
            .repo
            .list_usage_billing_events("tenant-other", 10)
            .await
            .unwrap()
            .is_empty()
    );

    let evidence_response = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            "/admin/api/v1/tenants/tenant-saas/compliance-evidence-packs",
            r#"{
                "id":"evidence-1",
                "tenant_id":"tenant-saas",
                "period_start":1700000000,
                "period_end":1702592000,
                "controls":["SOC2-CC6.1","ISO27001-A.5.15"],
                "object_uri":"s3://qid-evidence/tenant-saas/2026-01.jsonl",
                "sha256_hex":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "generated_at":1702592100
            }"#,
        ))
        .await
        .unwrap();
    assert_eq!(evidence_response.status(), StatusCode::CREATED);

    let mut conflicting_evidence_request = json_request(
        Method::POST,
        "/admin/api/v1/tenants/tenant-other/compliance-evidence-packs",
        r#"{
            "id":"evidence-1",
            "tenant_id":"tenant-other",
            "period_start":1700000000,
            "period_end":1702592000,
            "controls":["ATTACKER-CONTROL"],
            "object_uri":"s3://attacker/overwrite.jsonl",
            "sha256_hex":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "generated_at":1702592200
        }"#,
    );
    conflicting_evidence_request.headers_mut().insert(
        "x-qid-admin-actor",
        "other-admin@example.com".parse().unwrap(),
    );
    conflicting_evidence_request.headers_mut().insert(
        "x-qid-admin-session-id",
        "other-admin-session".parse().unwrap(),
    );
    let conflicting_evidence_response = app
        .clone()
        .oneshot(conflicting_evidence_request)
        .await
        .unwrap();
    assert_eq!(conflicting_evidence_response.status(), StatusCode::CONFLICT);

    let delegated_admin_response = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            "/admin/api/v1/tenants/tenant-saas/delegated-admins",
            r#"{
                "id":"delegated-admin-1",
                "tenant_id":"tenant-saas",
                "subject":"delegated@example.com",
                "roles":["app.admin","auditor"],
                "allowed_realm_ids":["realm-saas"],
                "granted_by":"admin@example.com",
                "granted_at":1800000000,
                "expires_at":1860000000,
                "revoked":false
            }"#,
        ))
        .await
        .unwrap();
    assert_eq!(delegated_admin_response.status(), StatusCode::CREATED);

    let delegated_admin_list_response = app
        .clone()
        .oneshot(admin_get_request(
            "/admin/api/v1/tenants/tenant-saas/delegated-admins",
        ))
        .await
        .unwrap();
    assert_eq!(delegated_admin_list_response.status(), StatusCode::OK);
    let delegated_admins = response_json(delegated_admin_list_response).await;
    assert_eq!(delegated_admins[0]["subject"], "delegated@example.com");
    assert_eq!(
        delegated_admins[0]["roles"],
        serde_json::json!(["app.admin", "auditor"])
    );

    let revoke_delegated_admin_response = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            "/admin/api/v1/tenants/tenant-saas/delegated-admins/delegated-admin-1/revoke",
            "{}",
        ))
        .await
        .unwrap();
    assert_eq!(
        revoke_delegated_admin_response.status(),
        StatusCode::NO_CONTENT
    );
    let revoked_id_write = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            "/admin/api/v1/tenants/tenant-saas/delegated-admins",
            r#"{
                "id":"delegated-admin-1",
                "tenant_id":"tenant-saas",
                "subject":"replacement@example.com",
                "roles":["app.admin"],
                "allowed_realm_ids":["realm-saas"],
                "granted_by":"admin@example.com",
                "granted_at":1800000001,
                "expires_at":1860000000,
                "revoked":false
            }"#,
        ))
        .await
        .unwrap();
    assert_eq!(revoked_id_write.status(), StatusCode::CONFLICT);
    let delegated_admins = state
        .repo
        .list_delegated_tenant_admins("tenant-saas")
        .await
        .unwrap();
    assert_eq!(delegated_admins.len(), 1);
    assert_eq!(delegated_admins[0].subject, "delegated@example.com");
    assert!(delegated_admins[0].revoked);
    let fresh_id_regrant = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            "/admin/api/v1/tenants/tenant-saas/delegated-admins",
            r#"{
                "id":"delegated-admin-2",
                "tenant_id":"tenant-saas",
                "subject":"delegated@example.com",
                "roles":["app.admin","auditor"],
                "allowed_realm_ids":["realm-saas"],
                "granted_by":"admin@example.com",
                "granted_at":1800000002,
                "expires_at":1860000000,
                "revoked":false
            }"#,
        ))
        .await
        .unwrap();
    assert_eq!(fresh_id_regrant.status(), StatusCode::CREATED);
    let regranted_admins = state
        .repo
        .list_delegated_tenant_admins("tenant-saas")
        .await
        .unwrap();
    assert_eq!(regranted_admins.len(), 2);
    assert!(
        regranted_admins
            .iter()
            .any(|admin| admin.id == "delegated-admin-1" && admin.revoked)
    );
    assert!(
        regranted_admins
            .iter()
            .any(|admin| admin.id == "delegated-admin-2" && !admin.revoked)
    );

    let list_response = app
        .clone()
        .oneshot(admin_get_request(
            "/admin/api/v1/tenants/tenant-saas/app-catalog",
        ))
        .await
        .unwrap();
    assert_eq!(list_response.status(), StatusCode::OK);
    let entries = response_json(list_response).await;
    assert_eq!(entries.as_array().unwrap().len(), 1);
    assert_eq!(entries[0]["display_name"], "Customer CRM");

    let delete_response = app
        .clone()
        .oneshot(json_request(
            Method::DELETE,
            "/admin/api/v1/tenants/tenant-saas/custom-domains/domain-1",
            "{}",
        ))
        .await
        .unwrap();
    assert_eq!(delete_response.status(), StatusCode::NO_CONTENT);

    let delete_brand_response = app
        .clone()
        .oneshot(json_request(
            Method::DELETE,
            "/admin/api/v1/tenants/tenant-saas/ciam-brands/brand-1",
            "{}",
        ))
        .await
        .unwrap();
    assert_eq!(delete_brand_response.status(), StatusCode::NO_CONTENT);

    let audit = state.repo.list_audit_events(None, 20).await.unwrap();
    let actions: Vec<_> = audit.iter().map(|event| event.action.as_str()).collect();
    assert!(actions.contains(&"custom_domain.create"));
    assert!(actions.contains(&"custom_domain.activate"));
    assert!(actions.contains(&"custom_domain.certificate_renew"));
    assert!(actions.contains(&"ciam_brand.create"));
    assert!(actions.contains(&"marketplace_connector.create"));
    assert!(actions.contains(&"app_catalog_entry.create"));
    assert!(actions.contains(&"usage_billing_event.create"));
    assert!(actions.contains(&"compliance_evidence_pack.create"));
    let delegated_admin_creates: Vec<_> = audit
        .iter()
        .filter(|event| event.action == "delegated_tenant_admin.create")
        .map(|event| event.target_id.as_str())
        .collect();
    assert_eq!(delegated_admin_creates.len(), 2);
    assert!(delegated_admin_creates.contains(&"delegated-admin-1"));
    assert!(delegated_admin_creates.contains(&"delegated-admin-2"));
    assert_eq!(
        audit
            .iter()
            .filter(|event| event.action == "delegated_tenant_admin.revoke")
            .count(),
        1
    );
    assert!(actions.contains(&"custom_domain.delete"));
    assert!(actions.contains(&"ciam_brand.delete"));
    assert!(
        audit
            .iter()
            .all(|event| event.actor == "admin@example.com" && event.reason == "ticket-123")
    );
    assert!(audit.iter().any(|event| {
        let metadata = serde_json::to_string(&event.metadata_json).unwrap();
        !metadata.contains("admin-session-1")
            && event.metadata_json["admin_session"]
                .get("admin_session_id")
                .is_none()
            && event.metadata_json["admin_session"]["roles"][0] == "tenant.owner"
            && event.metadata_json["operation"]["tenant_id"] == "tenant-saas"
    }));
    db.close().await;
}

#[tokio::test]
async fn cross_tenant_id_collision_returns_conflict_without_mutation() {
    enum Case {
        CustomDomain(CustomDomain),
        DelegatedAdmin(qid_core::models::DelegatedTenantAdmin),
    }

    for (path, body, case) in [
        (
            "/admin/api/v1/tenants/tenant-other/custom-domains",
            r#"{
                "id":"domain-shared",
                "tenant_id":"tenant-other",
                "realm_id":"realm-other",
                "hostname":"login.other.example.com",
                "certificate_ref":"kms://certificates/other-login",
                "verified":true,
                "verification_status":"active",
                "dns_challenge_name":"_qid.login.other.example.com",
                "dns_challenge_value":"other-proof",
                "certificate_expires_at":1900000000,
                "certificate_renew_after":1880000000,
                "last_verified_at":1800000000
            }"#,
            Case::CustomDomain(CustomDomain {
                id: "domain-shared".to_string(),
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
            }),
        ),
        (
            "/admin/api/v1/tenants/tenant-other/delegated-admins",
            r#"{
                "id":"delegated-shared",
                "tenant_id":"tenant-other",
                "subject":"attacker@example.com",
                "roles":["app.admin"],
                "allowed_realm_ids":["realm-other"],
                "granted_by":"other-admin@example.com",
                "granted_at":1800000001,
                "expires_at":1860000000,
                "revoked":false
            }"#,
            Case::DelegatedAdmin(qid_core::models::DelegatedTenantAdmin {
                id: "delegated-shared".to_string(),
                tenant_id: "tenant-saas".to_string(),
                subject: "incumbent@example.com".to_string(),
                roles: vec!["app.admin".to_string()],
                allowed_realm_ids: vec!["realm-saas".to_string()],
                granted_by: "owner@example.com".to_string(),
                granted_at: 1_800_000_000,
                expires_at: Some(1_860_000_000),
                revoked: false,
            }),
        ),
    ] {
        let (app, state, db) = setup().await;
        seed_saas_realm_client(&state).await;
        state
            .repo
            .create_realm(
                &TenantId::from("tenant-other"),
                &RealmId::from("realm-other"),
                "https://other.customer.example.com",
                Some("Other tenant realm"),
            )
            .await
            .unwrap();
        match &case {
            Case::CustomDomain(incumbent) => {
                state.repo.store_custom_domain(incumbent).await.unwrap()
            }
            Case::DelegatedAdmin(incumbent) => state
                .repo
                .store_delegated_tenant_admin(incumbent)
                .await
                .unwrap(),
        }

        seed_other_tenant_admin(&state).await;

        let mut request = json_request(Method::POST, path, body);
        request.headers_mut().insert(
            "x-qid-admin-actor",
            "other-admin@example.com".parse().unwrap(),
        );
        request.headers_mut().insert(
            "x-qid-admin-session-id",
            "other-admin-session".parse().unwrap(),
        );
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT, "{path}");

        match case {
            Case::CustomDomain(incumbent) => {
                let saas = state.repo.list_custom_domains("tenant-saas").await.unwrap();
                assert_eq!(saas, vec![incumbent]);
                let other = state
                    .repo
                    .list_custom_domains("tenant-other")
                    .await
                    .unwrap();
                assert!(other.is_empty());
            }
            Case::DelegatedAdmin(incumbent) => {
                let saas = state
                    .repo
                    .list_delegated_tenant_admins("tenant-saas")
                    .await
                    .unwrap();
                assert_eq!(saas, vec![incumbent]);
                let other = state
                    .repo
                    .list_delegated_tenant_admins("tenant-other")
                    .await
                    .unwrap();
                assert!(other.is_empty());
            }
        }
        db.close().await;
    }
}

#[tokio::test]
async fn saas_admin_routes_validate_saml_app_catalog_reference() {
    let mut config = test_helpers::test_config();
    config.realms[0].id = "realm-saas".to_string();
    config.realms[0].issuer = "https://login.customer.example.com".to_string();
    config.realms[0].protocols.saml = SamlProtocolConfig {
        enabled: true,
        sign_assertions: false,
        encrypt_assertions: None,
        max_clock_skew_seconds: 60,
        sign_metadata: false,
        idp_signing_key_pem_path: None,
        idp_encryption_key_pem_path: None,
        decrypt_rate_limit_max_attempts: None,
        decrypt_rate_limit_window_seconds: None,
        service_providers: vec![SamlServiceProviderConfig {
            entity_id: "https://sp.example.com/metadata".to_string(),
            acs_url: "https://sp.example.com/acs".to_string(),
            slo_url: None,
            name_id_formats: Vec::new(),
            attribute_release_policy: Vec::new(),
            signing_certificates: Vec::new(),
            encryption_certificates: Vec::new(),
            want_assertions_signed: false,
        }],
    };
    let (app, state, db) = setup_with_config(config).await;
    seed_saas_realm_client(&state).await;

    let unregistered_response = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            "/admin/api/v1/tenants/tenant-saas/app-catalog",
            r#"{
                "id":"app-saml-unregistered",
                "tenant_id":"tenant-saas",
                "realm_id":"realm-saas",
                "display_name":"Unregistered SAML",
                "category":"sales",
                "oidc_client_id":null,
                "saml_entity_id":"https://unregistered.example.com/metadata",
                "scim_enabled":false,
                "marketplace_connector_id":null
            }"#,
        ))
        .await
        .unwrap();
    assert_eq!(unregistered_response.status(), StatusCode::BAD_REQUEST);

    let registered_response = app
        .oneshot(json_request(
            Method::POST,
            "/admin/api/v1/tenants/tenant-saas/app-catalog",
            r#"{
                "id":"app-saml-registered",
                "tenant_id":"tenant-saas",
                "realm_id":"realm-saas",
                "display_name":"Registered SAML",
                "category":"sales",
                "oidc_client_id":null,
                "saml_entity_id":"https://sp.example.com/metadata",
                "scim_enabled":false,
                "marketplace_connector_id":null
            }"#,
        ))
        .await
        .unwrap();
    assert_eq!(registered_response.status(), StatusCode::CREATED);
    db.close().await;
}

#[tokio::test]
async fn saas_admin_routes_reject_missing_reason_and_tenant_mismatch() {
    let (app, _, db) = setup().await;

    let now = qid_core::util::now_seconds();
    let missing_reason = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/v1/tenants/tenant-saas/custom-domains")
        .header("Content-Type", "application/json")
        .header("x-qid-admin-actor", "admin@example.com")
        .header("x-qid-admin-roles", "tenant.owner")
        .header("x-qid-admin-acr", "phr")
        .header("x-qid-admin-amr", "webauthn")
        .header("x-qid-admin-elevation-expires-at", (now + 60).to_string())
        .header("x-qid-admin-session-id", "admin-session-1")
        .body(Body::from(
            r#"{
                "id":"domain-1",
                "tenant_id":"tenant-saas",
                "realm_id":"realm-saas",
                "hostname":"login.customer.example.com",
                "certificate_ref":"kms://certificates/customer-login",
                "verified":true
            }"#,
        ))
        .unwrap();
    let missing_reason_response = app.clone().oneshot(missing_reason).await.unwrap();
    assert_eq!(missing_reason_response.status(), StatusCode::BAD_REQUEST);

    let tenant_mismatch_response = app
        .oneshot(json_request(
            Method::POST,
            "/admin/api/v1/tenants/tenant-saas/custom-domains",
            r#"{
                "id":"domain-1",
                "tenant_id":"tenant-b",
                "realm_id":"realm-saas",
                "hostname":"login.customer.example.com",
                "certificate_ref":"kms://certificates/customer-login",
                "verified":true
            }"#,
        ))
        .await
        .unwrap();
    assert_eq!(tenant_mismatch_response.status(), StatusCode::BAD_REQUEST);
    db.close().await;
}

#[tokio::test]
async fn saas_admin_routes_reject_missing_step_up_role_or_invalid_elevation() {
    let (app, _, db) = setup().await;
    let body = r#"{
        "id":"app-1",
        "tenant_id":"tenant-saas",
        "realm_id":"realm-saas",
        "display_name":"Customer CRM",
        "category":"sales",
        "oidc_client_id":"crm-client",
        "saml_entity_id":null,
        "scim_enabled":false,
        "marketplace_connector_id":null
    }"#;
    let now = qid_core::util::now_seconds();
    let request = |roles: &str, stepped_up: bool, expires_at: u64| {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri("/admin/api/v1/tenants/tenant-saas/app-catalog")
            .header("Content-Type", "application/json")
            .header("x-qid-admin-reason", "ticket-123")
            .header("x-qid-admin-actor", "admin@example.com")
            .header("x-qid-admin-roles", roles);
        if stepped_up {
            builder = builder
                .header("x-qid-admin-acr", "phr")
                .header("x-qid-admin-amr", "webauthn")
                .header("x-qid-admin-elevation-expires-at", expires_at.to_string());
        }
        builder.body(Body::from(body)).unwrap()
    };
    for (case, req) in [
        ("missing step-up", request("app.admin", false, now + 60)),
        ("wrong role", request("auditor", true, now + 60)),
        ("expired elevation", request("app.admin", true, now - 1)),
        ("overlong elevation", request("app.admin", true, now + 3600)),
    ] {
        let response = app.clone().oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{case}");
    }
    db.close().await;
}

#[tokio::test]
async fn saas_admin_routes_enforce_approval_when_configured() {
    let mut config = test_helpers::test_config();
    config.admin.security.require_approval = true;
    config.admin.security.max_approval_age_seconds = 120;
    let (app, state, db) = setup_with_config_and_admins(config, &["approver@example.com"]).await;
    seed_saas_realm_client(&state).await;

    // approval-123 is pre-seeded as approved 30s ago and expiring in 90s. approval-stale is
    // older than the configured maximum age, but still unexpired.
    let seeded = state
        .repo
        .get_admin_approval("approval-123")
        .await
        .unwrap()
        .unwrap();
    let now = qid_core::util::now_seconds();
    state
        .repo
        .store_admin_approval(&AdminApproval {
            id: "approval-stale".to_string(),
            tenant_id: seeded.tenant_id.clone(),
            approver_admin_id: seeded.approver_admin_id.clone(),
            target_admin_id: seeded.target_admin_id.clone(),
            reason: None,
            approved_at: now - 180,
            expires_at: now + 90,
            consumed: false,
        })
        .await
        .unwrap();

    let body = r#"{
        "id":"app-approval",
        "tenant_id":"tenant-saas",
        "realm_id":"realm-saas",
        "display_name":"Approved CRM",
        "category":"sales",
        "oidc_client_id":"crm-client",
        "saml_entity_id":null,
        "scim_enabled":false,
        "marketplace_connector_id":null
    }"#;
    let cases = [
        ("missing approval", None, StatusCode::UNAUTHORIZED),
        (
            "fresh approval",
            Some(("approval-123", 30)),
            StatusCode::CREATED,
        ),
        (
            "reused approval",
            Some(("approval-123", 30)),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "stale approval",
            Some(("approval-stale", 180)),
            StatusCode::UNAUTHORIZED,
        ),
    ];
    for (case, approval, expected) in cases {
        let mut request = match approval {
            Some(_) => approval_json_request(
                Method::POST,
                "/admin/api/v1/tenants/tenant-saas/app-catalog",
                body,
            ),
            None => json_request(
                Method::POST,
                "/admin/api/v1/tenants/tenant-saas/app-catalog",
                body,
            ),
        };
        if let Some((id, age)) = approval {
            let headers = request.headers_mut();
            headers.insert("x-qid-admin-approval-id", id.parse().unwrap());
            headers.insert(
                "x-qid-admin-approved-at",
                (now - age).to_string().parse().unwrap(),
            );
        }
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), expected, "{case}");
    }

    assert!(
        state
            .repo
            .get_admin_approval("approval-123")
            .await
            .unwrap()
            .unwrap()
            .consumed,
        "a fresh approval must be consumed"
    );
    assert!(
        !state
            .repo
            .get_admin_approval("approval-stale")
            .await
            .unwrap()
            .unwrap()
            .consumed,
        "a stale approval must not be consumed"
    );

    let audit = state.repo.list_audit_events(None, 10).await.unwrap();
    assert!(
        audit
            .iter()
            .any(|event| { event.metadata_json["operation"]["display_name"] == "Approved CRM" })
    );
    db.close().await;
}
