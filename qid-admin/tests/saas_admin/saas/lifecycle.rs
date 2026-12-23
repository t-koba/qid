use super::super::*;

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
