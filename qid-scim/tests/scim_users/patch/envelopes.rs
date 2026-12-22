use super::*;

#[tokio::test]
async fn scim_no_target_patch_skips_save_and_preserves_resource_and_version() {
    let (app, repo, path) = setup_with_store().await;
    assert_no_target_patch(app, Some(path.with_added_extension("tmp"))).await;
    drop(repo);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();

    let fixture = SqliteTestDb::setup().await;
    fixture
        .repo
        .create_realm(
            &"tenant".into(),
            &"corp".into(),
            "https://corp.example.com",
            None,
        )
        .await
        .unwrap();
    assert_no_target_patch(test_app(fixture.repo.clone()), None).await;
    fixture.cleanup().await;
}

#[tokio::test]
async fn scim_patch_envelopes_and_operations_fail_closed_atomically() {
    use serde_json::json;

    let app = setup().await;
    let (_, user) = post(
        &app,
        "Users",
        json!({"realm": "corp", "userName": "patch-strict@example.com"}),
    )
    .await;
    let (_, group) = post(
        &app,
        "Groups",
        json!({"realm": "corp", "displayName": "patch-strict-group"}),
    )
    .await;
    let user_uri = format!("/scim/v2/Users/{}", user["id"].as_str().unwrap());
    let group_uri = format!("/scim/v2/Groups/{}", group["id"].as_str().unwrap());
    let replacement =
        |path: &str| json!({"op": "replace", "path": path, "value": "must-not-commit"});
    let equivalent_schema = PATCH_OP_SCHEMA.replacen("urn:ietf:", "UrN:IeTf:", 1);
    let wrong_schema = PATCH_OP_SCHEMA.replace("PatchOp", "patchOp");

    for (uri, body) in [
        (
            user_uri.as_str(),
            json!({"schemas": [PATCH_OP_SCHEMA], "Operations": [replacement("userName")], "unexpected": true}),
        ),
        (
            user_uri.as_str(),
            json!({"schemas": [wrong_schema], "Operations": [replacement("userName")]}),
        ),
        (
            user_uri.as_str(),
            json!({"Operations": [replacement("userName"), {"op": "replace", "path": "userName", "value": "must-not-commit", "unexpected": true}]}),
        ),
        (user_uri.as_str(), json!({"schemas": [PATCH_OP_SCHEMA]})),
        (user_uri.as_str(), json!({"Operations": []})),
        (
            user_uri.as_str(),
            json!({"Operations": [replacement("userName")], "operations": [replacement("userName")]}),
        ),
        (
            user_uri.as_str(),
            json!({"Operations": [["replace", "userName", "must-not-commit"]]}),
        ),
        (
            group_uri.as_str(),
            json!({"schemas": "not-an-array", "Operations": [replacement("displayName")]}),
        ),
        (
            group_uri.as_str(),
            json!({"schemas": [PATCH_OP_SCHEMA, "urn:example:unsupported"], "Operations": [replacement("displayName")]}),
        ),
        (
            group_uri.as_str(),
            json!({"Operations": [replacement("displayName")], "unexpected": true}),
        ),
        (
            group_uri.as_str(),
            json!({"Operations": [{"op": "replace", "path": "displayName", "value": "must-not-commit", "unexpected": true}]}),
        ),
        (
            group_uri.as_str(),
            json!({"Operations": [{"op": "replace", "Op": "replace", "path": "displayName", "value": "must-not-commit"}]}),
        ),
        (group_uri.as_str(), json!({"Operations": "not-an-array"})),
    ] {
        let (_, error) = custom_user_request(
            &app,
            Method::PATCH,
            uri,
            body,
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_scim_error_body(&error, None);
    }

    for (uri, data) in [
        (
            group_uri.as_str(),
            json!({"schemas": [wrong_schema], "Operations": [replacement("displayName")]}),
        ),
        (
            user_uri.as_str(),
            json!({"Operations": [replacement("userName"), {"op": "replace", "path": "userName", "value": "must-not-commit", "unexpected": true}]}),
        ),
        (
            group_uri.as_str(),
            json!({"Operations": [replacement("displayName")], "unexpected": true}),
        ),
    ] {
        let result = version_test_bulk(
            &app,
            json!({"Operations": [{"method": "PATCH", "path": uri, "data": data}]}),
        )
        .await;
        assert_eq!(result["Operations"][0]["status"], "400");
    }

    // A JSON sequence must not be mapped positionally onto the operations list.
    for (uri, body) in [
        (
            user_uri.as_str(),
            r#"[[{"op":"replace","path":"userName","value":"hacked"}]]"#,
        ),
        (user_uri.as_str(), "[]"),
        (
            group_uri.as_str(),
            r#"[[{"op":"replace","path":"displayName","value":"hacked"}]]"#,
        ),
        (group_uri.as_str(), "[]"),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri(uri)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "body must be rejected: {body}"
        );
    }

    let unchanged_user = version_test_get(&app, &user_uri).await;
    assert_eq!(unchanged_user["userName"], "patch-strict@example.com");
    assert_eq!(unchanged_user["meta"]["version"], user["meta"]["version"]);
    let unchanged_group = version_test_get(&app, &group_uri).await;
    assert_eq!(unchanged_group["displayName"], "patch-strict-group");
    assert_eq!(unchanged_group["meta"]["version"], group["meta"]["version"]);

    let bulk = version_test_bulk(
        &app,
        json!({"Operations": [{
            "method": "PATCH",
            "path": user_uri,
            "data": {"SCHEMAS": [equivalent_schema], "oPeRaTiOnS": [{"OP": "replace", "PATH": "userName", "VALUE": "bulk-case-insensitive"}]}
        }]}),
    )
    .await;
    assert_eq!(bulk["Operations"][0]["status"], "200");
    assert_eq!(
        bulk["Operations"][0]["response"]["userName"],
        "bulk-case-insensitive"
    );

    for (uri, body, field) in [
        (
            user_uri.as_str(),
            json!({"SCHEMAS": [equivalent_schema], "oPeRaTiOnS": [{"OP": "replace", "PATH": "userName", "VALUE": "must-not-commit"}]}),
            "userName",
        ),
        (
            group_uri.as_str(),
            json!({"schemas": [PATCH_OP_SCHEMA], "OPERATIONS": [{"Op": "replace", "Path": "displayName", "VaLuE": "must-not-commit"}]}),
            "displayName",
        ),
    ] {
        let (_, response) =
            custom_user_request(&app, Method::PATCH, uri, body, None, StatusCode::OK).await;
        assert_eq!(response[field], "must-not-commit");
    }
}
