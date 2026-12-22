use super::super::*;

#[tokio::test]
async fn entitlement_catalog_route_persists_and_drives_access_request_policy() {
    let (_store_dir, app, repo, session_id) = setup_with_repo().await;
    let entitlement = serde_json::json!({
        "id": "app:custom:admin",
        "display_name": "Custom administrator",
        "owner": "security-admin",
        "risk_level": "medium",
        "conflicting_entitlements": [],
        "max_duration_seconds": 600,
        "active": true
    });
    let create_body = post_json(
        app.clone(),
        "/iga/v1/entitlements",
        entitlement,
        &session_id,
    )
    .await;
    assert_eq!(create_body["tenant_id"], "test");
    assert_eq!(create_body["entitlement"]["id"], "app:custom:admin");
    assert_eq!(create_body["entitlement"]["owner"], "security-admin");

    let stored = repo
        .list_iga_entitlements("test")
        .await
        .expect("list stored IGA entitlements failed");
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].id, "app:custom:admin");
    assert_eq!(stored[0].risk_level, "medium");

    let list_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/iga/v1/entitlements")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_response.status(), StatusCode::OK);
    let list_body = json(list_response).await;
    assert_eq!(list_body["entitlements"].as_array().unwrap().len(), 1);
    assert_eq!(list_body["entitlements"][0]["id"], "app:custom:admin");

    let evaluation = post_raw(
        app.clone(),
        "/iga/v1/access-requests",
        r#"{
                        "subject":"user-1",
                        "entitlement":"app:custom:admin",
                        "requested_duration_seconds":3600
                    }"#,
        &session_id,
    )
    .await;
    assert_eq!(evaluation["status"], "approval_required");
    assert_eq!(
        evaluation["approval_steps"][0]["approver"],
        "security-admin"
    );
    assert_eq!(
        evaluation["violations"][0],
        "duration_exceeds_entitlement_max"
    );

    let delete_response = app
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/iga/v1/entitlements/app:custom:admin")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(delete_response.status(), StatusCode::OK);
    assert!(
        repo.list_iga_entitlements("test")
            .await
            .expect("list IGA entitlements after delete failed")
            .is_empty()
    );
}

#[tokio::test]
async fn catalog_upserts_reject_invalid_records_without_state_changes() {
    let (_store_dir, app, repo, session_id) = setup_with_repo().await;
    let invalid_entitlement = request_with_headers(
        Method::POST,
        "/iga/v1/entitlements",
        serde_json::json!({
            "id": "app:invalid:duration",
            "display_name": "Invalid duration",
            "owner": "security-admin",
            "risk_level": "medium",
            "max_duration_seconds": 0,
            "active": true
        }),
        &session_id,
    );
    let response = app.clone().oneshot(invalid_entitlement).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json(response).await["error"], "iga_entitlement_invalid");
    assert!(
        repo.list_iga_entitlements("test")
            .await
            .expect("list entitlements after invalid upsert failed")
            .is_empty()
    );

    let empty_package = request_with_headers(
        Method::POST,
        "/iga/v1/access-packages",
        serde_json::json!({
            "id": "pkg:invalid:empty",
            "display_name": "Empty package",
            "owner": "security-admin",
            "entitlement_ids": [],
            "approval_policy_json": {}
        }),
        &session_id,
    );
    let response = app.oneshot(empty_package).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json(response).await["error"], "iga_access_package_invalid");
    assert!(
        repo.list_iga_access_packages("test")
            .await
            .expect("list packages after invalid upsert failed")
            .is_empty()
    );
}

#[tokio::test]
async fn empty_or_fully_deactivated_catalog_rejects_as_unknown() {
    let (_store_dir, app, _repo, session_id) = setup_with_repo().await;
    let request = |entitlement: &str| {
        serde_json::json!({
            "subject": "user-1",
            "entitlement": entitlement,
            "requested_duration_seconds": 3600,
            "reason": "catalog authority probe"
        })
    };
    // No configured entitlements: nothing is known, nothing is granted.
    let body = post_json(
        app.clone(),
        "/iga/v1/access-requests",
        request("app:erp:admin"),
        &session_id,
    )
    .await;
    assert_eq!(body["status"], "rejected");
    assert!(
        body["violations"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("unknown_entitlement"))
    );

    // A configured entitlement authorizes evaluation.
    post_json(
        app.clone(),
        "/iga/v1/entitlements",
        serde_json::json!({
            "id": "app:custom:ops",
            "display_name": "Operations",
            "owner": "security-admin",
            "risk_level": "low",
            "max_duration_seconds": 3600,
            "active": true
        }),
        &session_id,
    )
    .await;
    let body = post_json(
        app.clone(),
        "/iga/v1/access-requests",
        request("app:custom:ops"),
        &session_id,
    )
    .await;
    assert_eq!(body["status"], "auto_approved");

    // Deactivating the final entitlement restores fail-closed unknown.
    post_json(
        app.clone(),
        "/iga/v1/entitlements",
        serde_json::json!({
            "id": "app:custom:ops",
            "display_name": "Operations",
            "owner": "security-admin",
            "risk_level": "low",
            "max_duration_seconds": 3600,
            "active": false
        }),
        &session_id,
    )
    .await;
    let body = post_json(
        app,
        "/iga/v1/access-requests",
        request("app:custom:ops"),
        &session_id,
    )
    .await;
    assert_eq!(body["status"], "rejected");
    assert!(
        body["violations"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("unknown_entitlement"))
    );
}
