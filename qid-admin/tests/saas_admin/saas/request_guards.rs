use super::super::*;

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
