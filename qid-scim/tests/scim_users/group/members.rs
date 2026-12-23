use super::super::support::*;

#[tokio::test]
async fn scim_group_member_writes_reject_unadvertised_fields_and_wrong_types() {
    use serde_json::json;

    let app = setup().await;
    let invalid_members = [json!([{ "value": 7 }]), json!([{ "display": "User" }])];
    for members in &invalid_members {
        let response = realm_request(
            &app,
            Method::POST,
            "Groups",
            "corp",
            json!({ "displayName": "invalid-member", "members": members }),
        )
        .await;
        assert_scim_bad_request(response, None).await;
    }

    let response = realm_request(
        &app,
        Method::POST,
        "Groups",
        "corp",
        json!({ "displayName": "shape-check", "members": [{ "value": "user-1" }] }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let created = response_json(response).await;
    let group_path = format!("Groups/{}", created["id"].as_str().unwrap());

    for members in invalid_members {
        let put = realm_request(
            &app,
            Method::PUT,
            &group_path,
            "corp",
            json!({ "displayName": "shape-check-put", "members": members }),
        )
        .await;
        assert_scim_bad_request(put, None).await;

        for op in ["replace", "add"] {
            let patch = realm_request(
                &app,
                Method::PATCH,
                &group_path,
                "corp",
                json!({ "Operations": [{ "op": op, "path": "members", "value": members }] }),
            )
            .await;
            assert_scim_bad_request(patch, None).await;
        }

        let current = get_json(&app, &format!("/scim/v2/{group_path}"), Some("corp")).await;
        assert_eq!(current, created, "invalid member write changed the Group");
    }
}

#[tokio::test]
async fn scim_group_members_accept_rfc9944_devices_on_file_and_sqlite() {
    let (file_app, file_repo, file_path) = setup_with_store().await;
    exercise_rfc9944_device_group_members(&file_app).await;
    drop((file_app, file_repo));
    std::fs::remove_dir_all(file_path.parent().unwrap()).unwrap();

    let sqlite = SqliteTestDb::setup().await;
    sqlite
        .repo
        .create_realm(
            &"tenant".into(),
            &"corp".into(),
            "https://corp.example.com",
            None,
        )
        .await
        .unwrap();
    exercise_rfc9944_device_group_members(&test_app(sqlite.repo.clone())).await;
    sqlite.cleanup().await;
}

#[tokio::test]
async fn scim_group_member_field_names_are_case_insensitive_and_canonicalized() {
    use serde_json::json;

    let app = setup().await;
    let response = realm_request(
        &app,
        Method::POST,
        "Groups",
        "corp",
        json!({ "displayName": "case-members", "members": [{ "Value": "user-1" }] }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let created = response_json(response).await;
    assert_eq!(created["members"], json!([{ "value": "user-1" }]));
    let group_path = format!("Groups/{}", created["id"].as_str().unwrap());

    let put = realm_request(
        &app,
        Method::PUT,
        &group_path,
        "corp",
        json!({ "displayName": "case-members", "members": [{ "VALUE": "user-2" }] }),
    )
    .await;
    assert_eq!(put.status(), StatusCode::OK);
    let replaced = response_json(put).await;
    assert_eq!(replaced["members"], json!([{ "value": "user-2" }]));

    let add = realm_request(
        &app,
        Method::PATCH,
        &group_path,
        "corp",
        json!({ "Operations": [{ "op": "add", "path": "members", "value": [{ "VaLuE": "user-3" }] }] }),
    )
    .await;
    assert_eq!(add.status(), StatusCode::OK);
    let added = response_json(add).await;
    assert_eq!(
        added["members"],
        json!([{ "value": "user-2" }, { "value": "user-3" }])
    );

    let replace = realm_request(
        &app,
        Method::PATCH,
        &group_path,
        "corp",
        json!({ "Operations": [{ "op": "replace", "path": "members", "value": [{ "vAlUe": "user-4" }] }] }),
    )
    .await;
    assert_eq!(replace.status(), StatusCode::OK);
    let replaced = response_json(replace).await;
    assert_eq!(replaced["members"], json!([{ "value": "user-4" }]));

    let duplicate = realm_request(
        &app,
        Method::POST,
        "Groups",
        "corp",
        json!({ "displayName": "duplicate-member", "members": [{ "value": "one", "Value": "two" }] }),
    )
    .await;
    assert_eq!(duplicate.status(), StatusCode::BAD_REQUEST);
}

async fn exercise_rfc9944_device_group_members(app: &Router) {
    use serde_json::json;

    let create = realm_request(
        app,
        Method::POST,
        "Groups",
        "corp",
        json!({
            "displayName": "device-members",
            "members": [{ "value": "device-1", "type": "dEvIcE" }]
        }),
    )
    .await;
    let status = create.status();
    let created = response_json(create).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(
        created["members"],
        json!([{ "value": "device-1", "type": "Device" }])
    );
    let group_path = format!("Groups/{}", created["id"].as_str().unwrap());

    let put = realm_request(
        app,
        Method::PUT,
        &group_path,
        "corp",
        json!({
            "displayName": "device-members-put",
            "members": [{ "value": "device-2", "type": "DEVICE" }]
        }),
    )
    .await;
    assert_eq!(put.status(), StatusCode::OK);
    let replaced = response_json(put).await;
    assert_eq!(
        replaced["members"],
        json!([{ "value": "device-2", "type": "Device" }])
    );

    let patch = realm_request(
        app,
        Method::PATCH,
        &group_path,
        "corp",
        json!({
            "Operations": [
                { "op": "add", "path": "members", "value": { "value": "device-3", "type": "device" } },
                { "op": "replace", "path": "members[value eq \"device-3\"].type", "value": "dEvIcE" }
            ]
        }),
    )
    .await;
    assert_eq!(patch.status(), StatusCode::OK);
    let patched = response_json(patch).await;
    assert_eq!(
        patched["members"],
        json!([
            { "value": "device-2", "type": "Device" },
            { "value": "device-3", "type": "Device" }
        ])
    );

    for method in [Method::POST, Method::PUT] {
        let path = if method == Method::POST {
            "Groups"
        } else {
            &group_path
        };
        let invalid = realm_request(
            app,
            method,
            path,
            "corp",
            json!({
                "displayName": "unsupported-member-type",
                "members": [{ "value": "unknown", "type": "EndpointApp" }]
            }),
        )
        .await;
        assert_scim_bad_request(invalid, None).await;
    }
    let invalid_patch = realm_request(
        app,
        Method::PATCH,
        &group_path,
        "corp",
        json!({
            "Operations": [{
                "op": "add",
                "path": "members",
                "value": { "value": "unknown", "type": "EndpointApp" }
            }]
        }),
    )
    .await;
    assert_scim_bad_request(invalid_patch, None).await;
    assert_eq!(
        get_json(app, &format!("/scim/v2/{group_path}"), Some("corp")).await,
        patched,
        "invalid member type writes must not mutate the Group"
    );
}
