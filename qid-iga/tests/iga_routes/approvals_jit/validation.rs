use super::super::*;

#[tokio::test]
async fn approval_validation_route_reports_missing_and_rejected_approvals() {
    let (_store_dir, app, repo, session_id) = setup_with_repo().await;
    seed_default_erp_catalog(&repo, "test").await;
    let eval_body = post_raw(
        app.clone(),
        "/iga/v1/access-requests",
        r#"{
                        "subject":"user-1",
                        "entitlement":"app:erp:admin",
                        "requested_duration_seconds":3600
                    }"#,
        &session_id,
    )
    .await;
    let request_id = eval_body["id"].as_str().unwrap();
    let now = qid_core::util::now_seconds();
    let payload = serde_json::json!({
        "issue_grant": true,
        "approvals": [
            {
                "id": "approval-rejected",
                "request_id": request_id,
                "approver": "security-admin",
                "decision": "rejected",
                "approved_at_epoch_seconds": now,
                "expires_at_epoch_seconds": now + 300,
                "reason": "rejected by security"
            }
        ]
    });

    let body = post_json(
        app.clone(),
        "/iga/v1/access-requests/approvals/validate",
        payload,
        &session_id,
    )
    .await;
    assert_eq!(body["validation"]["valid"], false);
    assert_eq!(body["validation"]["missing_approvers"][0], "finance-ops");
    assert_eq!(
        body["validation"]["rejected_approvers"][0],
        "security-admin"
    );
    assert!(body["grant"].is_null());
}

#[tokio::test]
async fn validate_approvals_rejects_forged_evaluation_in_body() {
    let (_store_dir, app, repo, session_id) = setup_with_repo().await;
    seed_default_erp_catalog(&repo, "test").await;
    let eval_body = post_raw(
        app.clone(),
        "/iga/v1/access-requests",
        r#"{
                        "subject":"user-1",
                        "entitlement":"app:erp:admin",
                        "requested_duration_seconds":3600
                    }"#,
        &session_id,
    )
    .await;
    let request_id = eval_body["id"].as_str().unwrap();
    let now = qid_core::util::now_seconds();
    let forged_payload = serde_json::json!({
        "evaluation": {
            "request_id": request_id,
            "subject": "attacker",
            "entitlement": "app:erp:audit",
            "status": "approval_required",
            "approval_steps": [{"approver": "attacker-approver", "reason": "forged"}],
            "violations": [],
            "expires_at_epoch_seconds": now + 3600
        },
        "actor": "attacker",
        "issue_grant": true,
        "approvals": [
            {
                "id": "forged-approval",
                "request_id": request_id,
                "approver": "attacker-approver",
                "decision": "approved",
                "approved_at_epoch_seconds": now,
                "expires_at_epoch_seconds": now + 300,
                "reason": "forged"
            }
        ]
    });

    let body = post_json(
        app.clone(),
        "/iga/v1/access-requests/approvals/validate",
        forged_payload,
        &session_id,
    )
    .await;
    assert_eq!(body["validation"]["valid"], false);
    assert!(
        body["validation"]["missing_approvers"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("finance-ops")),
        "stored evaluation must be used, not forged body: missing_approvers={:?}",
        body["validation"]["missing_approvers"]
    );
    assert!(body["grant"].is_null());
}

#[tokio::test]
async fn validate_approvals_rejects_self_approval_sod_violation() {
    let (_store_dir, app, repo, session_id) = setup_with_repo().await;
    seed_default_erp_catalog(&repo, "test").await;
    let eval_body = post_raw(
        app.clone(),
        "/iga/v1/access-requests",
        r#"{
                        "subject":"user-1",
                        "entitlement":"app:erp:admin",
                        "requested_duration_seconds":3600
                    }"#,
        &session_id,
    )
    .await;
    let request_id = eval_body["id"].as_str().unwrap();

    let now = qid_core::util::now_seconds();
    let payload = serde_json::json!({
        "issue_grant": true,
        "approvals": [
            {
                "id": "self-approval",
                "request_id": request_id,
                "approver": "user-1",
                "decision": "approved",
                "approved_at_epoch_seconds": now,
                "expires_at_epoch_seconds": now + 300,
                "reason": "self approval attempt"
            },
            {
                "id": "owner-approval",
                "request_id": request_id,
                "approver": "finance-ops",
                "decision": "approved",
                "approved_at_epoch_seconds": now,
                "expires_at_epoch_seconds": now + 300,
                "reason": "owner approved"
            },
            {
                "id": "security-approval",
                "request_id": request_id,
                "approver": "security-admin",
                "decision": "approved",
                "approved_at_epoch_seconds": now,
                "expires_at_epoch_seconds": now + 300,
                "reason": "security approved"
            }
        ]
    });

    let body = post_json(
        app.clone(),
        "/iga/v1/access-requests/approvals/validate",
        payload,
        &session_id,
    )
    .await;
    assert_eq!(body["validation"]["valid"], false);
    assert!(
        body["validation"]["missing_approvers"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("finance-ops")),
        "client supplied self-approval must be ignored: body={body:?}"
    );
    assert!(body["grant"].is_null());
}

#[tokio::test]
async fn validate_approvals_rejects_request_not_in_approval_required_status() {
    let (_store_dir, app, repo, session_id) = setup_with_repo().await;
    seed_default_erp_catalog(&repo, "test").await;
    let eval_body = post_raw(
        app.clone(),
        "/iga/v1/access-requests",
        r#"{"subject":"user-1","entitlement":"app:erp:read"}"#,
        &session_id,
    )
    .await;
    assert_eq!(eval_body["status"], "auto_approved");
    let request_id = eval_body["id"].as_str().unwrap();

    let now = qid_core::util::now_seconds();
    let payload = serde_json::json!({
        "issue_grant": true,
        "approvals": [
            {
                "id": "unnecessary-approval",
                "request_id": request_id,
                "approver": "finance-ops",
                "decision": "approved",
                "approved_at_epoch_seconds": now,
                "expires_at_epoch_seconds": now + 300
            }
        ]
    });

    let response = app
        .clone()
        .oneshot(request_with_headers(
            Method::POST,
            "/iga/v1/access-requests/approvals/validate",
            payload,
            &session_id,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json(response).await;
    assert!(
        body["error"]
            .as_str()
            .unwrap_or("")
            .contains("auto_approved"),
        "expected error about auto_approved status, got: {:?}",
        body
    );
}

#[tokio::test]
async fn validate_approvals_rejects_missing_admin_headers() {
    let (_store_dir, app, repo, session_id) = setup_with_repo().await;
    seed_default_erp_catalog(&repo, "test").await;
    let eval_body = post_raw(
        app.clone(),
        "/iga/v1/access-requests",
        r#"{
                        "subject":"user-1",
                        "entitlement":"app:erp:admin",
                        "requested_duration_seconds":3600
                    }"#,
        &session_id,
    )
    .await;
    assert_eq!(eval_body["status"], "approval_required");
    let request_id = eval_body["id"].as_str().unwrap().to_string();
    let payload = serde_json::json!({
        "request_id": request_id,
        "issue_grant": false,
        "approvals": []
    });

    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/iga/v1/access-requests/approvals/validate")
                .header("Content-Type", "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = json(response).await;
    assert_eq!(body["error"], "admin session required");

    assert_eq!(
        repo.get_iga_access_request("test", &request_id)
            .await
            .expect("load stored IGA access request failed")
            .expect("stored IGA access request missing")
            .status,
        "approval_required"
    );
    assert!(
        repo.list_iga_approvals("test", &request_id)
            .await
            .expect("list stored IGA approvals failed")
            .is_empty()
    );
    assert!(
        repo.list_iga_access_grants("test", Some("user-1"))
            .await
            .expect("list stored IGA access grants failed")
            .is_empty()
    );
}

#[tokio::test]
async fn validate_approvals_rejects_insufficient_admin_role() {
    let (_store_dir, app, repo, session_id) = setup_with_repo().await;
    seed_default_erp_catalog(&repo, "test").await;
    let eval_body = post_raw(
        app.clone(),
        "/iga/v1/access-requests",
        r#"{
                        "subject":"user-1",
                        "entitlement":"app:erp:admin",
                        "requested_duration_seconds":3600
                    }"#,
        &session_id,
    )
    .await;
    assert_eq!(eval_body["status"], "approval_required");
    let request_id = eval_body["id"].as_str().unwrap().to_string();
    let mut admin = repo
        .get_admin("test", "security-admin")
        .await
        .expect("load stored admin failed")
        .expect("stored admin missing");
    admin.roles = vec!["auditor".to_string()];
    repo.upsert_admin(&admin)
        .await
        .expect("update stored admin role failed");
    let payload = serde_json::json!({
        "request_id": request_id,
        "issue_grant": false,
        "approvals": []
    });

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/iga/v1/access-requests/approvals/validate")
                .header("Content-Type", "application/json")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = json(response).await;
    assert_eq!(
        body["error"],
        "admin role is not allowed for IGA operations"
    );

    assert_eq!(
        repo.get_iga_access_request("test", &request_id)
            .await
            .expect("load stored IGA access request failed")
            .expect("stored IGA access request missing")
            .status,
        "approval_required"
    );
    assert!(
        repo.list_iga_approvals("test", &request_id)
            .await
            .expect("list stored IGA approvals failed")
            .is_empty()
    );
    assert!(
        repo.list_iga_access_grants("test", Some("user-1"))
            .await
            .expect("list stored IGA access grants failed")
            .is_empty()
    );
}
