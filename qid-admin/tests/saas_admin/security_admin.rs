use super::*;

#[tokio::test]
async fn key_rotation_plan_route_requires_security_admin_and_audits_plan() {
    let (app, state, db) = setup_with_admins(&["security-admin@example.com"]).await;
    state
        .repo
        .create_realm(
            &"tenant-security".into(),
            &"corp".into(),
            "https://id.example.com/realms/corp",
            Some("Corp"),
        )
        .await
        .unwrap();
    let body = serde_json::json!({
        "inventory": [
            {
                "realm_id": "corp",
                "keyring_name": "corp-shared",
                "kid": "shared-1",
                "purpose": "pep_assertion",
                "signer_type": "local",
                "created_at_epoch": 100,
                "not_before_epoch": 100,
                "retire_after_epoch": 10000,
                "revoked": false
            },
            {
                "realm_id": "corp",
                "keyring_name": "corp-shared",
                "kid": "shared-2",
                "purpose": "oidc_token",
                "signer_type": "local",
                "created_at_epoch": 100,
                "not_before_epoch": 100,
                "retire_after_epoch": 10000,
                "revoked": false
            }
        ],
        "requirements": [
            {
                "realm_id": "corp",
                "purpose": "pep_assertion",
                "max_age_days": 90,
                "overlap_days": 14,
                "require_remote_signer": true,
                "require_dedicated_keyring": true
            }
        ],
        "now_epoch": 1000
    });

    let denied = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/v1/key-rotation/plan")
                .header("Content-Type", "application/json")
                .header("x-qid-admin-reason", "security-ticket-123")
                .header("x-qid-admin-actor", "admin@example.com")
                .header("x-qid-admin-roles", "tenant.owner")
                .header("x-qid-admin-acr", "phr")
                .header("x-qid-admin-amr", "webauthn")
                .header(
                    "x-qid-admin-elevation-expires-at",
                    (qid_core::util::now_seconds() + 60).to_string(),
                )
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);

    let response = app
        .oneshot(security_admin_json_request(
            Method::POST,
            "/admin/api/v1/key-rotation/plan",
            body.to_string(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = response_json(response).await;
    assert_eq!(json["status"], "rejected");
    assert_eq!(json["rejected_count"], 1);
    assert_eq!(
        json["plans"][0]["reasons"][0],
        "dedicated_keyring_required:corp-shared"
    );

    let events = state
        .repo
        .list_audit_events(Some(&"corp".into()), 10)
        .await
        .unwrap();
    let event = events
        .iter()
        .find(|event| event.action == "key_rotation.plan")
        .expect("key rotation audit event not found");
    assert_eq!(event.actor, "security-admin@example.com");
    assert_eq!(event.reason, "security-ticket-123");
    assert_eq!(event.metadata_json["operation"]["rejected_count"], 1);
    db.close().await;
}

#[tokio::test]
async fn policy_simulator_uses_active_bundle_and_records_audit() {
    let (app, state, db) = setup_with_admins(&["security-admin@example.com"]).await;
    state
        .repo
        .create_realm(
            &TenantId::from("tenant-saas"),
            &RealmId::from("test"),
            "https://id.example.com",
            Some("Test Realm"),
        )
        .await
        .unwrap();
    state
        .repo
        .create_policy_bundle(&PolicyBundle {
            id: "policy-sim".to_string(),
            realm_id: "test".to_string(),
            name: "sim-bundle".to_string(),
            source_hash: "sha256:sim".to_string(),
            compiled_json: serde_json::json!({
                "version": "1",
                "default_decision": "deny",
                "rules": [
                    {
                        "name": "allow-finance-read",
                        "type": "allow",
                        "action": "document.read",
                        "resource_host": "finance.example.com",
                        "conditions": [
                            {"field": "group", "op": "contains", "value": "finance"}
                        ]
                    }
                ]
            }),
            version: 1,
            active: true,
        })
        .await
        .unwrap();

    let response = app
        .oneshot(security_admin_json_request(
            Method::POST,
            "/admin/api/v1/test/policy/simulate",
            serde_json::json!({
                "subject": "alice@example.com",
                "groups": ["finance"],
                "action": "document.read",
                "resource_host": "finance.example.com",
                "risk_score": 10
            })
            .to_string(),
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;
    assert_eq!(body["dry_run"], true);
    assert_eq!(body["active_bundle"], "sim-bundle");
    assert_eq!(body["decision"]["decision"], "allow");
    assert_eq!(body["decision"]["policy_id"], "allow-finance-read");
    assert_eq!(body["decision"]["matched_rules"][0], "allow-finance-read");

    let events = state
        .repo
        .list_audit_events(Some(&RealmId::from("test".to_string())), 10)
        .await
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, "policy.simulate");
    assert_eq!(events[0].target_id, "sim-bundle");
    assert_eq!(events[0].metadata_json["operation"]["dry_run"], true);
    db.close().await;
}

#[tokio::test]
async fn admin_ui_shell_and_dashboard_report_operational_status() {
    let (app, state, db) = setup_with_admins(&[
        "security-admin@example.com",
        "breakglass@example.com",
        "approver@example.com",
    ])
    .await;
    state
        .repo
        .create_realm(
            &"tenant-ui".into(),
            &"realm-ui".into(),
            "https://id.example.com/realms/ui",
            Some("UI Realm"),
        )
        .await
        .unwrap();
    state
        .repo
        .create_user(&User {
            id: "user-ui".to_string(),
            realm_id: "realm-ui".to_string(),
            email: Some("ui@example.com".to_string()),
            email_verified: true,
            display_name: Some("UI User".to_string()),
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    state
        .repo
        .create_client(&Client {
            id: "client-ui".to_string(),
            realm_id: "realm-ui".to_string(),
            client_id: "ui-client".to_string(),
            client_type: ClientType::Confidential,
            token_endpoint_auth_method: default_token_endpoint_auth_method(),
            client_secret_hash: Some("hash".to_string()),
            mtls_certificate_thumbprints: Vec::new(),
            jwks: default_client_jwks(),
            redirect_uris: vec!["https://app.example.com/callback".to_string()],
            grant_types: vec!["authorization_code".to_string()],
            client_name: None,
            client_uri: None,
            logo_uri: None,
            contacts: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            default_max_age: None,
            require_auth_time: false,
            sector_identifier_uri: None,
            subject_type: None,
            backchannel_logout_uri: None,
            frontchannel_logout_uri: None,
            backchannel_client_notification_endpoint: None,
            require_pushed_authorization_requests: false,
        })
        .await
        .unwrap();
    state
        .repo
        .create_policy_bundle(&PolicyBundle {
            id: "policy-ui".to_string(),
            realm_id: "realm-ui".to_string(),
            name: "default".to_string(),
            source_hash: "hash".to_string(),
            compiled_json: serde_json::json!({"version": 1, "rules": []}),
            version: 1,
            active: true,
        })
        .await
        .unwrap();
    state
        .repo
        .append_audit_event(&AuditEvent {
            id: "audit-ui".to_string(),
            realm_id: Some("realm-ui".to_string()),
            actor: "admin@example.com".to_string(),
            action: "dashboard.seed".to_string(),
            target_type: "dashboard".to_string(),
            target_id: "admin-ui".to_string(),
            reason: "test".to_string(),
            metadata_json: serde_json::json!({}),
            created_at: qid_core::util::now_seconds(),
            previous_hash: None,
            event_hash: None,
        })
        .await
        .unwrap();

    let shell_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/ui")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(shell_response.status(), StatusCode::OK);
    let content_type = shell_response
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(content_type.starts_with("text/html"));
    let shell = String::from_utf8(
        shell_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(shell.contains("qid admin"));
    assert!(shell.contains("/admin/api/v1/ui/dashboard"));

    let dashboard_response = app
        .clone()
        .oneshot(platform_admin_get_request("/admin/api/v1/ui/dashboard"))
        .await
        .unwrap();
    assert_eq!(dashboard_response.status(), StatusCode::OK);
    let dashboard = response_json(dashboard_response).await;
    assert_eq!(dashboard["realm_count"], 2);
    assert_eq!(dashboard["user_count"], 5);
    assert_eq!(dashboard["client_count"], 1);
    assert_eq!(dashboard["policy_bundle_count"], 1);
    assert_eq!(dashboard["audit_event_count"], 1);
    assert_eq!(dashboard["breakglass_enabled"], true);
    let realms = dashboard["realms"].as_array().unwrap();
    assert_eq!(
        realms.iter().find(|r| r["id"] == "realm-ui").unwrap()["user_count"],
        1
    );
    assert_eq!(
        realms.iter().find(|r| r["id"] == "admin-origin").unwrap()["user_count"],
        4
    );
    assert!(
        dashboard["views"]
            .as_array()
            .unwrap()
            .iter()
            .any(|view| view["label"] == "Audit search")
    );
    assert!(
        dashboard["conformance"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["name"] == "OAuth/OIDC" && item["status"] == "ready")
    );
    db.close().await;
}
