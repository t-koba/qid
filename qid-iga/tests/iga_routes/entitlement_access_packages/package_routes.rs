use super::super::*;

#[tokio::test]
async fn access_package_route_persists_lists_and_deletes_packages() {
    let (_store_dir, app, repo, session_id) = setup_with_repo().await;
    let entitlement = serde_json::json!({
        "id": "app:custom:admin",
        "display_name": "Custom administrator",
        "owner": "security-admin",
        "risk_level": "high",
        "conflicting_entitlements": [],
        "max_duration_seconds": 3600,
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

    let package = serde_json::json!({
        "id": "pkg-custom-admin",
        "display_name": "Custom administration",
        "owner": "security-admin",
        "entitlement_ids": ["app:custom:admin"],
        "approval_policy_json": {
            "steps": [
                {"approver": "manager"},
                {"approver": "app_owner"}
            ]
        },
        "max_duration_seconds": 1800,
        "active": true
    });
    let create_body = post_json(app.clone(), "/iga/v1/access-packages", package, &session_id).await;
    assert_eq!(create_body["tenant_id"], "test");
    assert_eq!(
        create_body["access_package"]["entitlement_ids"][0],
        "app:custom:admin"
    );
    assert_eq!(
        create_body["access_package"]["approval_policy_json"]["steps"][1]["approver"],
        "app_owner"
    );

    let stored = repo
        .list_iga_access_packages("test")
        .await
        .expect("list stored IGA access packages failed");
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].id, "pkg-custom-admin");

    let list_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/iga/v1/access-packages")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_response.status(), StatusCode::OK);
    let list_body = json(list_response).await;
    assert_eq!(list_body["access_packages"].as_array().unwrap().len(), 1);
    assert_eq!(list_body["access_packages"][0]["id"], "pkg-custom-admin");

    let invalid_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/iga/v1/access-packages")
                .header("Content-Type", "application/json")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::from(
                    r#"{
                        "id":"pkg-invalid",
                        "display_name":"Invalid package",
                        "owner":"security-admin",
                        "entitlement_ids":["app:missing"],
                        "approval_policy_json":{}
                    }"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invalid_response.status(), StatusCode::BAD_REQUEST);
    let invalid_body = json(invalid_response).await;
    assert_eq!(invalid_body["error"], "access_package_unknown_entitlement");

    let delete_response = app
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/iga/v1/access-packages/pkg-custom-admin")
                .header(ADMIN_SESSION_ID_HEADER, &session_id)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(delete_response.status(), StatusCode::OK);
    assert!(
        repo.list_iga_access_packages("test")
            .await
            .expect("list IGA access packages after delete failed")
            .is_empty()
    );
}
