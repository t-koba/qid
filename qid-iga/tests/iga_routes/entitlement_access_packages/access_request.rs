use super::super::*;

#[tokio::test]
async fn access_request_route_evaluates_catalog_duration_and_approval_steps() {
    let (_store_dir, app, repo, session_id) = setup_with_repo().await;
    seed_default_erp_catalog(&repo, "test").await;
    let body = post_raw(
        app.clone(),
        "/iga/v1/access-requests",
        r#"{
                        "subject":"user-1",
                        "entitlement":"app:erp:admin",
                        "current_entitlements":[],
                        "requested_duration_seconds":3600,
                        "reason":"temporary admin"
                    }"#,
        &session_id,
    )
    .await;
    let request_id = body["id"].as_str().unwrap();
    assert_eq!(body["tenant_id"], "test");
    assert_eq!(body["subject"], "user-1");
    assert_eq!(body["entitlement"], "app:erp:admin");
    assert_eq!(body["status"], "approval_required");
    assert_eq!(body["approval_steps"].as_array().unwrap().len(), 2);
    assert!(body["violations"].as_array().unwrap().is_empty());
    assert!(body["expires_at_epoch_seconds"].as_u64().is_some());

    let stored = repo
        .get_iga_access_request("test", request_id)
        .await
        .expect("load stored IGA access request failed")
        .expect("stored IGA access request missing");
    assert_eq!(stored.tenant_id, "test");
    assert_eq!(stored.subject, "user-1");
    assert_eq!(stored.entitlement, "app:erp:admin");
    assert_eq!(stored.status, "approval_required");
    assert_eq!(stored.approval_steps_json.as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn access_request_route_rejects_unknown_entitlement() {
    let (_store_dir, app, _repo, session_id) = setup_with_repo().await;
    let body = post_raw(
        app.clone(),
        "/iga/v1/access-requests",
        r#"{
                        "subject":"user-1",
                        "entitlement":"app:unknown"
                    }"#,
        &session_id,
    )
    .await;
    assert_eq!(body["status"], "rejected");
    assert_eq!(body["violations"][0], "unknown_entitlement");
}

#[tokio::test]
async fn access_request_route_rejects_unrepresentable_duration() {
    let (_store_dir, app, _repo, session_id) = setup_with_repo().await;
    let entitlement = serde_json::json!({
        "id": "app:test:overflow",
        "display_name": "Overflow probe",
        "owner": "test",
        "risk_level": "low",
        "conflicting_entitlements": [],
        "active": true
    });
    let create_response = app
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
    assert_eq!(create_response.status(), StatusCode::OK);
    let body = post_raw(
        app.clone(),
        "/iga/v1/access-requests",
        r#"{
                        "subject":"user-1",
                        "entitlement":"app:test:overflow",
                        "current_entitlements":[],
                        "requested_duration_seconds":18446744073709551615,
                        "reason":"unbounded grant"
                    }"#,
        &session_id,
    )
    .await;
    assert_eq!(body["status"], "rejected");
    assert!(
        body["violations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|violation| violation == "duration_overflow")
    );
    assert!(body["expires_at_epoch_seconds"].is_null());
}
