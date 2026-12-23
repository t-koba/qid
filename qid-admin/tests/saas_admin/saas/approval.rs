use super::super::*;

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
