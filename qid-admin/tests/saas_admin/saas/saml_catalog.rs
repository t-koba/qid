use super::super::*;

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
