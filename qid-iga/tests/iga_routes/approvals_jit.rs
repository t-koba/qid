use super::*;

async fn store_approved_jit_source_request(
    repo: &FileRepository,
    request_id: &str,
    expires_at_epoch_seconds: Option<u64>,
    approved_at_epoch_seconds: Option<u64>,
) {
    let now = qid_core::util::now_seconds();
    let created_at_epoch_seconds = expires_at_epoch_seconds
        .filter(|expires_at| *expires_at <= now)
        .map_or(now, |expires_at| expires_at.saturating_sub(2));
    repo.store_iga_access_request(&IgaAccessRequestRecord {
        id: request_id.to_string(),
        tenant_id: "test".to_string(),
        subject: "user-1".to_string(),
        entitlement: "app:custom:admin".to_string(),
        reason: Some("Emergency fix".to_string()),
        status: "approved".to_string(),
        approval_steps_json: serde_json::json!([
            {"approver":"security-admin","reason":"owner_approval_required"}
        ]),
        violations_json: serde_json::json!([]),
        package_entitlement_ids_json: serde_json::json!([]),
        expires_at_epoch_seconds,
        created_at_epoch_seconds,
    })
    .await
    .expect("store JIT source access request failed");
    repo.store_iga_approval(&IgaApprovalRecord {
        id: format!("stored-security-admin-{request_id}"),
        tenant_id: "test".to_string(),
        request_id: request_id.to_string(),
        approver: "security-admin".to_string(),
        decision: "approved".to_string(),
        approved_at_epoch_seconds: approved_at_epoch_seconds.unwrap_or(now),
        expires_at_epoch_seconds: None,
        reason: Some("stored approval".to_string()),
    })
    .await
    .expect("store JIT approval failed");
}

#[tokio::test]
async fn approval_validation_route_issues_time_bound_grant_when_complete() {
    let (_store_dir, app, repo, session_id) = setup_with_repo().await;
    seed_default_erp_catalog(&repo, "test").await;
    let evaluation = post_raw(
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
    let request_id = evaluation["id"].as_str().unwrap();
    store_iga_approval(&repo, "test", request_id, "finance-ops", "approved").await;
    let now = qid_core::util::now_seconds();
    let payload = serde_json::json!({
        "issue_grant": true,
        "approvals": [
            {
                "id": "approval-owner",
                "request_id": request_id,
                "approver": "finance-ops",
                "decision": "approved",
                "approved_at_epoch_seconds": now,
                "expires_at_epoch_seconds": now + 300,
                "reason": "owner approved"
            },
            {
                "id": "approval-security",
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
    assert_eq!(body["validation"]["valid"], true);
    assert_eq!(body["grant"]["subject"], "user-1");
    assert_eq!(body["grant"]["entitlement"], "app:erp:admin");
    assert_eq!(body["grant"]["approvals"].as_array().unwrap().len(), 2);
    assert!(body["grant"]["expires_at_epoch_seconds"].as_u64().is_some());

    let approvals = repo
        .list_iga_approvals("test", request_id)
        .await
        .expect("list stored IGA approvals failed");
    assert_eq!(approvals.len(), 2);
    assert_eq!(approvals[0].decision, "approved");

    let grants = repo
        .list_iga_access_grants("test", Some("user-1"))
        .await
        .expect("list stored IGA access grants failed");
    assert_eq!(grants.len(), 1);
    let grant_id = grants[0].id.clone();
    assert_eq!(grants[0].request_id, request_id);
    assert_eq!(grants[0].approval_ids.len(), 2);
    assert!(!grants[0].revoked);

    let list_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/iga/v1/access-grants?subject=user-1")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_response.status(), StatusCode::OK);
    let list_body = json(list_response).await;
    assert_eq!(list_body["tenant_id"], "test");
    assert_eq!(list_body["subject"], "user-1");
    assert_eq!(list_body["grants"].as_array().unwrap().len(), 1);
    assert_eq!(list_body["grants"][0]["id"], grant_id);
    assert_eq!(list_body["grants"][0]["revoked"], false);

    let unrelated_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/iga/v1/access-grants?subject=user-2")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unrelated_response.status(), StatusCode::OK);
    let unrelated_body = json(unrelated_response).await;
    assert!(unrelated_body["grants"].as_array().unwrap().is_empty());

    let revoke_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/iga/v1/access-grants/{grant_id}/revoke"))
                .header("Content-Type", "application/json")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::from(r#"{"reason":"access no longer needed"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoke_response.status(), StatusCode::OK);
    let revoke_body = json(revoke_response).await;
    assert_eq!(revoke_body["id"], grant_id);
    assert_eq!(revoke_body["revoked"], true);
    assert_eq!(revoke_body["reason"], "access no longer needed");

    let revoked = repo
        .list_iga_access_grants("test", Some("user-1"))
        .await
        .expect("list stored IGA access grants after revoke failed");
    assert_eq!(revoked.len(), 1);
    assert!(revoked[0].revoked);

    let missing_revoke_response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/iga/v1/access-grants/missing-grant/revoke")
                .header("Content-Type", "application/json")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::from(r#"{}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_revoke_response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn jit_privilege_route_issues_lists_and_revokes_short_lived_privilege() {
    let (_store_dir, app, repo, session_id) = setup_with_repo().await;
    let entitlement = serde_json::json!({
        "id": "app:custom:admin",
        "display_name": "Custom administrator",
        "owner": "security-admin",
        "risk_level": "high",
        "conflicting_entitlements": [],
        "max_duration_seconds": 900,
        "active": true
    });
    let entitlement_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/iga/v1/entitlements")
                .header("Content-Type", "application/json")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::from(entitlement.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(entitlement_response.status(), StatusCode::OK);
    store_approved_jit_source_request(&repo, "jit-request-1", None, None).await;

    let issue_body = post_raw(
        app.clone(),
        "/iga/v1/jit-privileges",
        r#"{
                        "request_id":"jit-request-1",
                        "subject":"user-1",
                        "entitlement":"app:custom:admin",
                        "reason":"Emergency fix",
                        "duration_seconds":300,
                        "constraints_json":{"ticket":"INC-1"}
                    }"#,
        &session_id,
    )
    .await;
    let grant_id = issue_body["jit_privilege"]["id"].as_str().unwrap();
    assert_eq!(issue_body["tenant_id"], "test");
    assert_eq!(issue_body["jit_privilege"]["subject"], "user-1");
    assert_eq!(
        issue_body["jit_privilege"]["entitlement"],
        "app:custom:admin"
    );
    assert_eq!(
        issue_body["jit_privilege"]["requested_by"],
        "security-admin"
    );
    assert_eq!(issue_body["jit_privilege"]["approved_by"], "security-admin");
    assert_eq!(
        issue_body["jit_privilege"]["constraints_json"]["ticket"],
        "INC-1"
    );
    assert_eq!(issue_body["jit_privilege"]["revoked"], false);
    assert_eq!(
        issue_body["jit_privilege"]["expires_at_epoch_seconds"]
            .as_u64()
            .unwrap(),
        issue_body["jit_privilege"]["issued_at_epoch_seconds"]
            .as_u64()
            .unwrap()
            + 300
    );

    let stored = repo
        .list_iga_jit_privilege_grants("test", Some("user-1"))
        .await
        .expect("list stored IGA JIT privilege grants failed");
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].id, grant_id);

    let list_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/iga/v1/jit-privileges?subject=user-1")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_response.status(), StatusCode::OK);
    let list_body = json(list_response).await;
    assert_eq!(list_body["jit_privileges"].as_array().unwrap().len(), 1);
    assert_eq!(list_body["jit_privileges"][0]["id"], grant_id);

    let revoke_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/iga/v1/jit-privileges/{grant_id}/revoke"))
                .header("Content-Type", "application/json")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::from(r#"{"reason":"Work complete"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoke_response.status(), StatusCode::OK);
    let revoke_body = json(revoke_response).await;
    assert_eq!(revoke_body["revoked"], true);
    let stored = repo
        .list_iga_jit_privilege_grants("test", Some("user-1"))
        .await
        .expect("list stored IGA JIT privilege grants after revoke failed");
    assert!(stored[0].revoked);

    let expired_at = qid_core::util::now_seconds() - 1;
    store_approved_jit_source_request(
        &repo,
        "jit-request-expired",
        Some(expired_at),
        Some(expired_at - 1),
    )
    .await;
    let expired_response = app
        .clone()
        .oneshot(request_with_headers(
            Method::POST,
            "/iga/v1/jit-privileges",
            serde_json::json!({
                "request_id": "jit-request-expired",
                "subject": "user-1",
                "entitlement": "app:custom:admin",
                "reason": "Emergency fix",
                "duration_seconds": 300
            }),
            &session_id,
        ))
        .await
        .unwrap();
    assert_eq!(expired_response.status(), StatusCode::BAD_REQUEST);
    let stored = repo
        .list_iga_jit_privilege_grants("test", Some("user-1"))
        .await
        .expect("list stored IGA JIT grants after expired request failed");
    assert_eq!(stored.len(), 1);

    let near_expiry = qid_core::util::now_seconds() + 240;
    store_approved_jit_source_request(&repo, "jit-request-near-expiry", Some(near_expiry), None)
        .await;
    let near_expiry_body = post_json(
        app,
        "/iga/v1/jit-privileges",
        serde_json::json!({
            "request_id": "jit-request-near-expiry",
            "subject": "user-1",
            "entitlement": "app:custom:admin",
            "reason": "Emergency fix",
            "duration_seconds": 300
        }),
        &session_id,
    )
    .await;
    assert_eq!(
        near_expiry_body["jit_privilege"]["expires_at_epoch_seconds"],
        near_expiry
    );
    let stored = repo
        .list_iga_jit_privilege_grants("test", Some("user-1"))
        .await
        .expect("list stored IGA JIT grants after near-expiry request failed");
    assert_eq!(stored.len(), 2);
    assert!(
        stored
            .iter()
            .any(|grant| grant.expires_at_epoch_seconds == near_expiry)
    );
}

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

#[tokio::test]
async fn validate_approvals_is_idempotent_and_prevents_double_issuance() {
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
    store_iga_approval(&repo, "test", request_id, "finance-ops", "approved").await;

    let now = qid_core::util::now_seconds();
    let payload = serde_json::json!({
        "issue_grant": true,
        "approvals": [
            {
                "id": "dup-approval-owner",
                "request_id": request_id,
                "approver": "finance-ops",
                "decision": "approved",
                "approved_at_epoch_seconds": now,
                "expires_at_epoch_seconds": now + 300
            },
            {
                "id": "dup-approval-security",
                "request_id": request_id,
                "approver": "security-admin",
                "decision": "approved",
                "approved_at_epoch_seconds": now,
                "expires_at_epoch_seconds": now + 300
            }
        ]
    });

    let first_response = app
        .clone()
        .oneshot(request_with_headers(
            Method::POST,
            "/iga/v1/access-requests/approvals/validate",
            payload.clone(),
            &session_id,
        ))
        .await
        .unwrap();
    assert_eq!(first_response.status(), StatusCode::OK);
    let first_body = json(first_response).await;
    assert_eq!(first_body["validation"]["valid"], true);
    assert!(
        first_body["grant"].is_object(),
        "first call should issue a grant"
    );

    let second_body = post_json(
        app.clone(),
        "/iga/v1/access-requests/approvals/validate",
        payload,
        &session_id,
    )
    .await;
    assert_eq!(second_body["validation"]["valid"], true);
    assert!(
        second_body["grant"].is_null(),
        "second call must not issue a duplicate grant: grant={:?}",
        second_body["grant"]
    );
    assert_eq!(
        second_body["grants"].as_array().unwrap().len(),
        0,
        "second call must return empty grants list"
    );

    let grants = repo
        .list_iga_access_grants("test", Some("user-1"))
        .await
        .expect("list grants failed");
    assert_eq!(grants.len(), 1, "only one grant must exist");
}
