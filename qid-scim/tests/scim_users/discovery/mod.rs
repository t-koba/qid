use super::support::*;
use axum::http::header::ALLOW;

mod errors;
mod locations;
mod negotiation;
mod schema;
mod writes;

async fn get(app: &Router, uri: &str) -> axum::response::Response {
    app.clone()
        .oneshot(Request::get(uri).body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn send_json(
    app: &Router,
    method: Method,
    uri: &str,
    body: &str,
) -> axum::response::Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn assert_scim_backend_error_response(
    response: axum::response::Response,
    expected_status: StatusCode,
    expected_detail: &str,
) {
    assert_eq!(response.status(), expected_status);
    let body = response_json(response).await;
    assert_eq!(
        body["schemas"],
        serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
    );
    assert_eq!(body["status"], expected_status.as_str());
    assert_eq!(body["detail"], expected_detail);
    assert!(body.get("error").is_none());
    assert!(!body.to_string().contains("no such table"));
    assert!(!body.to_string().contains("fault-injected backend secret"));
}

async fn assert_core_resource_not_found_contract<R: Repository>(repo: Arc<R>) {
    for realm in ["corp", "other"] {
        repo.create_realm(
            &"tenant".into(),
            &realm.into(),
            &format!("https://{realm}.example.com"),
            None,
        )
        .await
        .unwrap();
    }
    let app = test_app(repo);
    let user_response = realm_request(
        &app,
        Method::POST,
        "Users",
        "other",
        serde_json::json!({"userName":"hidden-user"}),
    )
    .await;
    assert_eq!(user_response.status(), StatusCode::CREATED);
    let user_id = response_json(user_response).await["id"]
        .as_str()
        .unwrap()
        .to_string();
    let group_response = realm_request(
        &app,
        Method::POST,
        "Groups",
        "other",
        serde_json::json!({"displayName":"hidden-group"}),
    )
    .await;
    assert_eq!(group_response.status(), StatusCode::CREATED);
    let group_id = response_json(group_response).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    for (resource, id, put_body, patch_body) in [
        (
            "Users",
            user_id,
            serde_json::json!({"userName":"replacement-user"}),
            serde_json::json!({"schemas":[PATCH_OP_SCHEMA],"Operations":[{"op":"replace","path":"active","value":false}]}),
        ),
        (
            "Groups",
            group_id,
            serde_json::json!({"displayName":"replacement-group"}),
            serde_json::json!({"schemas":[PATCH_OP_SCHEMA],"Operations":[{"op":"replace","path":"displayName","value":"replacement-group"}]}),
        ),
    ] {
        for method in [Method::GET, Method::PUT, Method::PATCH, Method::DELETE] {
            let body = if method == Method::PUT {
                put_body.clone()
            } else if method == Method::PATCH {
                patch_body.clone()
            } else {
                serde_json::Value::Null
            };
            for path_id in [id.as_str(), "missing-id"] {
                let path = format!("{resource}/{path_id}");
                let response =
                    realm_request(&app, method.clone(), &path, "corp", body.clone()).await;
                assert_scim_not_found_response(response, path_id).await;
            }
        }
        let path = format!("{resource}/{id}");
        let visible =
            realm_request(&app, Method::GET, &path, "other", serde_json::Value::Null).await;
        assert_eq!(visible.status(), StatusCode::OK);
    }
}

async fn create_scim_test_resource(
    app: &Router,
    resource: &str,
    realm: &str,
    body: serde_json::Value,
) -> serde_json::Value {
    let response = realm_request(app, Method::POST, resource, realm, body).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    response_json(response).await
}

async fn assert_scim_rename_conflicts<R: Repository>(app: &Router, repo: &R) {
    use serde_json::json;

    for realm in ["corp", "other"] {
        repo.create_realm(
            &"tenant".into(),
            &realm.into(),
            &format!("https://id.example.com/{realm}"),
            None,
        )
        .await
        .unwrap();
    }

    let user_target = create_scim_test_resource(
        app,
        "Users",
        "corp",
        json!({"schemas": [CORE_USER_SCHEMA], "userName": "target-user"}),
    )
    .await;
    let user_owner = create_scim_test_resource(
        app,
        "Users",
        "corp",
        json!({"schemas": [CORE_USER_SCHEMA], "userName": "taken-user"}),
    )
    .await;
    let group_target = create_scim_test_resource(
        app,
        "Groups",
        "corp",
        json!({"schemas": [CORE_GROUP_SCHEMA], "displayName": "target-group"}),
    )
    .await;
    let group_owner = create_scim_test_resource(
        app,
        "Groups",
        "corp",
        json!({"schemas": [CORE_GROUP_SCHEMA], "displayName": "taken-group"}),
    )
    .await;
    let user_id = user_target["id"].as_str().unwrap();
    let group_id = group_target["id"].as_str().unwrap();

    for (method, path, body) in [
        (
            Method::PUT,
            format!("Users/{user_id}"),
            json!({"schemas": [CORE_USER_SCHEMA], "userName": "taken-user"}),
        ),
        (
            Method::PATCH,
            format!("Users/{user_id}"),
            json!({
                "schemas": [PATCH_OP_SCHEMA],
                "Operations": [{"op": "replace", "path": "userName", "value": "taken-user"}]
            }),
        ),
        (
            Method::PUT,
            format!("Groups/{group_id}"),
            json!({"schemas": [CORE_GROUP_SCHEMA], "displayName": "taken-group"}),
        ),
        (
            Method::PATCH,
            format!("Groups/{group_id}"),
            json!({
                "schemas": [PATCH_OP_SCHEMA],
                "Operations": [{"op": "replace", "path": "displayName", "value": "taken-group"}]
            }),
        ),
    ] {
        let response = realm_request(app, method, &path, "corp", body).await;
        assert_scim_uniqueness_conflict(response, "SCIM resource name already exists").await;
    }

    let bulk = realm_request(
        app,
        Method::POST,
        "Bulk",
        "corp",
        json!({
            "schemas": [BULK_REQUEST_SCHEMA],
            "Operations": [
                {"method": "PUT", "path": format!("/Users/{user_id}"), "bulkId": "user-put",
                    "data": {"schemas": [CORE_USER_SCHEMA], "userName": "taken-user"}},
                {"method": "PATCH", "path": format!("/Users/{user_id}"), "bulkId": "user-patch",
                    "data": {"schemas": [PATCH_OP_SCHEMA], "Operations": [{"op": "replace", "path": "userName", "value": "taken-user"}]}},
                {"method": "PUT", "path": format!("/Groups/{group_id}"), "bulkId": "group-put",
                    "data": {"schemas": [CORE_GROUP_SCHEMA], "displayName": "taken-group"}},
                {"method": "PATCH", "path": format!("/Groups/{group_id}"), "bulkId": "group-patch",
                    "data": {"schemas": [PATCH_OP_SCHEMA], "Operations": [{"op": "replace", "path": "displayName", "value": "taken-group"}]}}
            ]
        }),
    )
    .await;
    assert_eq!(bulk.status(), StatusCode::OK);
    let operations = response_json(bulk).await["Operations"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(operations.len(), 4);
    for operation in operations {
        assert_eq!(operation["status"], "409", "{operation}");
        assert_eq!(operation["response"]["status"], "409", "{operation}");
        assert_eq!(
            operation["response"]["scimType"], "uniqueness",
            "{operation}"
        );
        assert_eq!(
            operation["response"]["detail"], "SCIM resource name already exists",
            "{operation}"
        );
    }

    let reused_user = create_scim_test_resource(
        app,
        "Users",
        "other",
        json!({"schemas": [CORE_USER_SCHEMA], "userName": "taken-user"}),
    )
    .await;
    let reused_group = create_scim_test_resource(
        app,
        "Groups",
        "other",
        json!({"schemas": [CORE_GROUP_SCHEMA], "displayName": "taken-group"}),
    )
    .await;
    assert_eq!(reused_user["userName"], "taken-user");
    assert_eq!(reused_group["displayName"], "taken-group");

    assert_eq!(
        repo.get_scim_user(user_id)
            .await
            .unwrap()
            .unwrap()
            .user_name,
        "target-user"
    );
    assert_eq!(
        repo.get_scim_user(user_owner["id"].as_str().unwrap())
            .await
            .unwrap()
            .unwrap()
            .user_name,
        "taken-user"
    );
    assert_eq!(
        repo.get_scim_group(group_id)
            .await
            .unwrap()
            .unwrap()
            .display_name,
        "target-group"
    );
    assert_eq!(
        repo.get_scim_group(group_owner["id"].as_str().unwrap())
            .await
            .unwrap()
            .unwrap()
            .display_name,
        "taken-group"
    );
}
