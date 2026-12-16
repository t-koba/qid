use super::support::*;

#[tokio::test]
async fn scim_group_can_be_created_patched_filtered_and_deleted() {
    let app = setup().await;
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Groups")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","displayName":"engineering","externalId":"team-1","members":[{"value":"user-1"}]}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let created = response_json(create_response).await;
    let id = created["id"].as_str().unwrap();
    let created_version = created["meta"]["version"].as_str().unwrap().to_string();

    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Groups/{id}"))
        .header("Content-Type", "application/json")
        .header(IF_MATCH, created_version.as_str())
        .body(Body::from(
            r#"{"Operations":[{"op":"replace","path":"DiSpLaYnAmE","value":"platform"},{"op":"replace","path":"MeMbErS","value":[{"value":"user-2"}]}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let patched = response_json(patch_response).await;
    assert_eq!(patched["displayName"], "platform");
    assert_eq!(patched["externalId"], "team-1");
    assert_eq!(patched["members"][0]["value"], "user-2");
    assert_ne!(patched["meta"]["version"], created_version);

    let list_request = Request::builder()
        .method(Method::GET)
        .uri("/scim/v2/Groups?realm=corp&filter=DISPLAYNAME%20EQ%20%22platform%22")
        .body(Body::empty())
        .unwrap();
    let list_response = app.clone().oneshot(list_request).await.unwrap();
    assert_eq!(list_response.status(), StatusCode::OK);
    let listed = response_json(list_response).await;
    assert_eq!(listed["totalResults"], 1);

    let delete_request = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/scim/v2/Groups/{id}"))
        .body(Body::empty())
        .unwrap();
    let delete_response = app.oneshot(delete_request).await.unwrap();
    assert_eq!(delete_response.status(), StatusCode::NO_CONTENT);
}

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

#[tokio::test]
async fn scim_user_and_group_write_attribute_names_are_case_insensitive() {
    use serde_json::json;

    let (app, repo, path) = setup_with_store().await;
    let user_create = realm_request(
        &app,
        Method::POST,
        "Users",
        "corp",
        json!({
            "realm": "other",
            "USERNAME": "case-user@example.test",
            "EXTERNALID": "hr-case-user",
            "NAME": { "GivenName": "Ada" },
            "EMAILS": [{ "VALUE": "ada@example.test" }],
            "ACTIVE": true,
            "SCHEMAS": [CORE_USER_SCHEMA],
            "ID": "client-user-id",
            "META": { "resourceType": "forged" }
        }),
    )
    .await;
    assert_eq!(user_create.status(), StatusCode::CREATED);
    let created_user = response_json(user_create).await;
    assert_eq!(created_user["userName"], "case-user@example.test");
    assert_eq!(created_user["externalId"], "hr-case-user");
    assert_eq!(created_user["name"], json!({ "givenName": "Ada" }));
    assert_eq!(
        created_user["emails"],
        json!([{ "value": "ada@example.test" }])
    );
    assert_eq!(created_user["active"], true);
    assert_eq!(created_user["schemas"], json!([CORE_USER_SCHEMA]));
    assert_ne!(created_user["id"], "client-user-id");
    assert_eq!(created_user["meta"]["resourceType"], "User");
    let user_id = created_user["id"].as_str().unwrap().to_owned();
    assert_eq!(
        repo.get_scim_user(&user_id)
            .await
            .unwrap()
            .unwrap()
            .realm_id,
        "corp"
    );

    let user_put = realm_request(
        &app,
        Method::PUT,
        &format!("Users/{user_id}"),
        "corp",
        json!({
            "realm": "other",
            "USERNAME": "put-case-user@example.test",
            "NAME": { "FAMILYNAME": "Lovelace" },
            "EMAILS": [{ "VALUE": "put@example.test" }],
            "ID": "another-client-id",
            "META": { "resourceType": "forged" }
        }),
    )
    .await;
    assert_eq!(user_put.status(), StatusCode::OK);
    let replaced_user = response_json(user_put).await;
    assert_eq!(replaced_user["id"], user_id);
    assert_eq!(replaced_user["userName"], "put-case-user@example.test");
    assert_eq!(replaced_user["name"], json!({ "familyName": "Lovelace" }));
    assert_eq!(
        replaced_user["emails"],
        json!([{ "value": "put@example.test" }])
    );
    assert_eq!(replaced_user["meta"]["resourceType"], "User");

    let group_create = realm_request(
        &app,
        Method::POST,
        "Groups",
        "corp",
        json!({
            "realm": "other",
            "DISPLAYNAME": "case-group",
            "EXTERNALID": "hr-case-group",
            "MEMBERS": [{ "VALUE": "user-1" }],
            "SCHEMAS": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "ID": "client-group-id",
            "META": { "resourceType": "forged" }
        }),
    )
    .await;
    assert_eq!(group_create.status(), StatusCode::CREATED);
    let created_group = response_json(group_create).await;
    assert_eq!(created_group["displayName"], "case-group");
    assert_eq!(created_group["externalId"], "hr-case-group");
    assert_eq!(created_group["members"], json!([{ "value": "user-1" }]));
    assert_ne!(created_group["id"], "client-group-id");
    assert_eq!(created_group["meta"]["resourceType"], "Group");
    let group_id = created_group["id"].as_str().unwrap().to_owned();
    assert_eq!(
        repo.get_scim_group(&group_id)
            .await
            .unwrap()
            .unwrap()
            .realm_id,
        "corp"
    );

    let group_put = realm_request(
        &app,
        Method::PUT,
        &format!("Groups/{group_id}"),
        "corp",
        json!({
            "realm": "other",
            "DISPLAYNAME": "put-case-group",
            "MEMBERS": [{ "VaLuE": "user-2" }],
            "ID": "another-client-id",
            "META": { "resourceType": "forged" }
        }),
    )
    .await;
    assert_eq!(group_put.status(), StatusCode::OK);
    let replaced_group = response_json(group_put).await;
    assert_eq!(replaced_group["id"], group_id);
    assert_eq!(replaced_group["displayName"], "put-case-group");
    assert_eq!(replaced_group["members"], json!([{ "value": "user-2" }]));
    assert_eq!(replaced_group["meta"]["resourceType"], "Group");

    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_user_and_group_write_attributes_fail_closed() {
    use serde_json::json;

    let (app, repo, path) = setup_with_store().await;
    let user = realm_request(
        &app,
        Method::POST,
        "Users",
        "corp",
        json!({ "userName": "before@example.test" }),
    )
    .await;
    assert_eq!(user.status(), StatusCode::CREATED);
    let user = response_json(user).await;
    let user_id = user["id"].as_str().unwrap().to_owned();
    let group = realm_request(
        &app,
        Method::POST,
        "Groups",
        "corp",
        json!({ "displayName": "before-group" }),
    )
    .await;
    assert_eq!(group.status(), StatusCode::CREATED);
    let group = response_json(group).await;
    let group_id = group["id"].as_str().unwrap().to_owned();
    let users_before = repo.list_scim_users(&"corp".into()).await.unwrap();
    let groups_before = repo.list_scim_groups(&"corp".into()).await.unwrap();

    for (resource, body) in [
        (
            "Users",
            json!({ "userName": "unknown@example.test", "notAdvertised": true }),
        ),
        (
            "Groups",
            json!({ "displayName": "unknown-group", "notAdvertised": true }),
        ),
        (
            "Users",
            json!({ "userName": "one@example.test", "USERNAME": "two@example.test" }),
        ),
        (
            "Groups",
            json!({ "displayName": "one-group", "DISPLAYNAME": "two-group" }),
        ),
    ] {
        let response = realm_request(&app, Method::POST, resource, "corp", body).await;
        assert_scim_bad_request(response, None).await;
    }

    let user_put = realm_request(
        &app,
        Method::PUT,
        &format!("Users/{user_id}"),
        "corp",
        json!({ "userName": "changed@example.test", "notAdvertised": true }),
    )
    .await;
    assert_scim_bad_request(user_put, None).await;
    let group_put = realm_request(
        &app,
        Method::PUT,
        &format!("Groups/{group_id}"),
        "corp",
        json!({ "displayName": "changed-group", "notAdvertised": true }),
    )
    .await;
    assert_scim_bad_request(group_put, None).await;
    assert_eq!(
        repo.list_scim_users(&"corp".into()).await.unwrap(),
        users_before
    );
    assert_eq!(
        repo.list_scim_groups(&"corp".into()).await.unwrap(),
        groups_before
    );

    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_group_projection_selects_and_excludes_members() {
    use serde_json::json;

    let (app, repo, path) = setup_with_store().await;
    let members = json!([{ "value": "user-1", "type": "User" }, { "value": "user-2" }]);
    let response = realm_request(
        &app,
        Method::POST,
        "Groups",
        "corp",
        json!({ "displayName": "engineering", "externalId": "eng", "members": members }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let etag = response.headers()[ETAG].clone();
    let created = response_json(response).await;
    assert_eq!(created["members"], members);
    let group_path = format!("Groups/{}", created["id"].as_str().unwrap());
    let listed = get_json(&app, "/scim/v2/Groups", Some("corp")).await;
    assert_eq!(listed["Resources"], json!([created]));
    let group = get_json(&app, &format!("/scim/v2/{group_path}"), Some("corp")).await;
    assert_eq!(group, created);

    let required = json!({ "id": created["id"], "schemas": [CORE_GROUP_SCHEMA] });
    let with_members = |members| {
        let mut selected = required.clone();
        selected["members"] = members;
        selected
    };
    let values = json!([{ "value": "user-1" }, { "value": "user-2" }]);
    let types = json!([{ "type": "User" }, {}]);
    let mut without_values = created.clone();
    without_values["members"] = types.clone();
    let mut without_members = created.clone();
    without_members.as_object_mut().unwrap().remove("members");
    let qualified_members = format!("{}:MEMBERS", CORE_GROUP_SCHEMA.to_ascii_lowercase());
    let qualified_type = format!("{qualified_members}.Type");
    let qualified_value = format!("{qualified_members}.value").to_ascii_uppercase();
    let bare_schema = "URN:IETF:params:scim:schemas:core:2.0:Group";

    for (attributes, excluded, expected) in [
        (
            Some(format!("{qualified_members},DISPLAYNAME").as_str()),
            None,
            json!({
                "id": created["id"], "schemas": [CORE_GROUP_SCHEMA],
                "members": members, "displayName": "engineering",
            }),
        ),
        (Some("mEmBeRs.VaLuE"), None, with_members(values.clone())),
        (Some(qualified_type.as_str()), None, with_members(types)),
        (
            Some(format!("{qualified_value},Members.TYPE").as_str()),
            None,
            with_members(members),
        ),
        (None, Some("mEmBeRs.VaLuE"), without_values),
        (
            Some(qualified_members.as_str()),
            Some("MEMBERS.Type"),
            with_members(values),
        ),
        (
            Some("mEmBeRs.VaLuE"),
            Some(qualified_value.as_str()),
            with_members(json!([{}, {}])),
        ),
        (None, Some("MEMBERS,ID,SCHEMAS"), without_members),
        (
            Some("mEmBeRs.VaLuE"),
            Some(qualified_members.as_str()),
            required.clone(),
        ),
        (Some(bare_schema), None, created),
        (None, Some(bare_schema), required),
    ] {
        let mut search = json!({ "schemas": [SEARCH_SCHEMA] });
        let query = [("attributes", attributes), ("excludedAttributes", excluded)]
            .into_iter()
            .filter_map(|(field, paths)| {
                let paths = paths?;
                search[field] = json!(paths.split(',').collect::<Vec<_>>());
                // Exercise case-insensitive query parameter names as well.
                Some(format!("{}={paths}", field.to_ascii_uppercase()))
            })
            .collect::<Vec<_>>()
            .join("&");
        let response = realm_request(&app, Method::POST, "Groups/.search", "corp", search).await;
        assert_eq!(response.status(), StatusCode::OK);
        let searched = response_json(response).await;
        if attributes.is_some() && excluded.is_some() {
            // Combined selectors are supported only in the SearchRequest body.
            assert_eq!(searched["Resources"], json!([expected]), "{query}");
            continue;
        }
        let response = realm_request(
            &app,
            Method::GET,
            &format!("{group_path}?{query}"),
            "corp",
            json!(null),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "{query}");
        assert_eq!(response.headers()[ETAG], etag);
        assert_eq!(response_json(response).await, expected, "{query}");

        let listed = get_json(&app, &format!("/scim/v2/Groups?{query}"), Some("corp")).await;
        assert_eq!(listed["totalResults"], 1);
        assert_eq!(listed["Resources"], json!([expected]), "{query}");

        assert_eq!(searched, listed, "{query}");
    }

    drop(app);
    drop(repo);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_group_projection_rejects_unsupported_paths() {
    use serde_json::json;

    let (app, repo, path) = setup_with_store().await;
    // A missing resource still returns 400, not 404, for invalid selectors.
    for route in ["Groups", "Groups/missing"] {
        for query in [
            "attributes=",
            "excludedAttributes",
            "attributes=members,,displayName",
            "attributes=members&ATTRIBUTES=displayName",
            "excludedAttributes=members&excludedAttributes=displayName",
            "attributes%5B%5D=members",
            "excludedAttributes.value=members",
        ] {
            let response = realm_request(
                &app,
                Method::GET,
                &format!("{route}?{query}"),
                "corp",
                json!(null),
            )
            .await;
            assert_scim_bad_request(response, None).await;
        }
    }
    for (field, value) in [
        ("excludedAttributes", "members.display"),
        ("attributes", "members.value.extra"),
        ("attributes", "members."),
        ("excludedAttributes", "userName"),
        ("attributes", "urn:example:Unknown:members"),
        ("excludedAttributes", &format!("{CORE_USER_SCHEMA}:members")),
        ("attributes", "urn:ietf:params:scim:schemas:core:2.0:group"),
        (
            "excludedAttributes",
            "URN:IETF:PARAMS:scim:schemas:core:2.0:Group",
        ),
        ("attributes", &format!("{CORE_GROUP_SCHEMA}:")),
        (
            "excludedAttributes",
            &format!("{CORE_GROUP_SCHEMA}:members..type"),
        ),
    ] {
        for route in ["Groups", "Groups/missing"] {
            let request_path = format!("{route}?{field}={value}");
            let response =
                realm_request(&app, Method::GET, &request_path, "corp", json!(null)).await;
            assert_scim_bad_request(response, None).await;
        }
        let body = json!({ "schemas": [SEARCH_SCHEMA], (field): [value] });
        let response = post_search(&app, "Groups/.search", body.to_string()).await;
        assert_scim_bad_request(response, None).await;
    }
    drop(app);
    drop(repo);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_group_patch_add_members_appends_instead_of_replacing() {
    let app = setup().await;
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Groups")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","displayName":"append-group","members":[{"value":"user-1"}]}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let created = response_json(create_response).await;
    let id = created["id"].as_str().unwrap();
    let version = created["meta"]["version"].as_str().unwrap();

    // Direct PATCH add must keep the existing member.
    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Groups/{id}"))
        .header("Content-Type", "application/json")
        .header(IF_MATCH, version)
        .body(Body::from(
            r#"{"Operations":[{"op":"add","path":"members","value":[{"value":"user-2"}]}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let patched = response_json(patch_response).await;
    let members: Vec<&str> = patched["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["value"].as_str().unwrap())
        .collect();
    assert_eq!(members, vec!["user-1", "user-2"]);

    // Bulk PATCH shares the helper and must append as well.
    let bulk_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"schemas":["{BULK_REQUEST_SCHEMA}"],"Operations":[{{"method":"PATCH","path":"/Groups/{id}","data":{{"Operations":[{{"op":"add","path":"members","value":[{{"value":"user-3"}}]}}]}}}}]}}"#
        )))
        .unwrap();
    let bulk_response = app.clone().oneshot(bulk_request).await.unwrap();
    assert_eq!(bulk_response.status(), StatusCode::OK);
    let bulk = response_json(bulk_response).await;
    assert_eq!(bulk["Operations"][0]["status"], "200");
    let members: Vec<&str> = bulk["Operations"][0]["response"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["value"].as_str().unwrap())
        .collect();
    assert_eq!(members, vec!["user-1", "user-2", "user-3"]);
}

#[tokio::test]
async fn group_external_id_round_trips_filters_and_rejects_malformed_values() {
    let (app, repo, path) = setup_with_store().await;
    // An authenticated realm always overrides client-controlled realm values.
    async fn call(
        app: &Router,
        method: &str,
        uri: &str,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .extension(qid_scim::ScimRequestContext {
                realm_id: "corp".into(),
            })
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        (response.status(), response_json(response).await)
    }
    let (status, created) = call(
        &app,
        "POST",
        "/scim/v2/Groups",
        serde_json::json!({"realm":"other", "displayName":"Team", "externalId":"source-id"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created["externalId"], "source-id");
    let id = created["id"].as_str().unwrap();
    let uri = format!("/scim/v2/Groups/{id}");
    let mut foreign = repo.get_scim_group(id).await.unwrap().unwrap();
    assert_eq!(foreign.realm_id, "corp");
    foreign.id = "foreign".into();
    foreign.realm_id = "other".into();
    repo.create_scim_group(&foreign).await.unwrap();
    let (status, list) = call(
        &app,
        "GET",
        "/scim/v2/Groups?realm=other&filter=externalId%20eq%20%22source-id%22",
        serde_json::Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["totalResults"], 1);
    assert_eq!(list["Resources"][0]["id"], id);
    let (status, replaced) = call(
        &app,
        "PUT",
        &uri,
        serde_json::json!({"displayName":"Team", "externalId":"replaced"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replaced["externalId"], "replaced");
    assert_ne!(created["meta"]["version"], replaced["meta"]["version"]);
    let mut version = replaced["meta"]["version"].clone();
    for (op, value, expected) in [
        ("remove", serde_json::Value::Null, None),
        ("add", serde_json::json!("added"), Some("added")),
        ("replace", serde_json::json!("patched"), Some("patched")),
    ] {
        let (status, result) = call(
            &app,
            "PATCH",
            &uri,
            serde_json::json!({"Operations":[{"op":op,"path":"externalId","value":value}]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(result.get("externalId").and_then(|v| v.as_str()), expected);
        assert_ne!(version, result["meta"]["version"]);
        version = result["meta"]["version"].clone();
    }
    for bad in [
        serde_json::json!(4),
        serde_json::json!({}),
        serde_json::json!([]),
        serde_json::json!(false),
    ] {
        for method in ["POST", "PUT", "PATCH"] {
            let body = if method == "PATCH" {
                serde_json::json!({"Operations":[{"op":"replace","path":"externalId","value":bad}]})
            } else {
                serde_json::json!({"displayName":"Malformed", "externalId":bad})
            };
            let (status, _) = call(
                &app,
                method,
                if method == "POST" {
                    "/scim/v2/Groups"
                } else {
                    &uri
                },
                body,
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(
                repo.get_scim_group(id)
                    .await
                    .unwrap()
                    .unwrap()
                    .external_id
                    .as_deref(),
                Some("patched")
            );
        }
    }
    let (status, bulk) = call(&app, "POST", "/scim/v2/Bulk", serde_json::json!({"schemas": [BULK_REQUEST_SCHEMA], "Operations":[{"method":"POST", "path":"/Groups", "bulkId":"bulk-group", "data":{"displayName":"Bulk group", "externalId":"bulk-id"}}]})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bulk["Operations"][0]["status"], "201");
    assert!(
        repo.list_scim_groups(&"corp".into())
            .await
            .unwrap()
            .iter()
            .any(|g| g.external_id.as_deref() == Some("bulk-id"))
    );
    // Omission on PUT unassigns an optional externalId; legacy groups stay valid.
    let (status, legacy) = call(&app, "PUT", &uri, serde_json::json!({"displayName":"Team"})).await;
    assert_eq!(status, StatusCode::OK);
    assert!(legacy.get("externalId").is_none());
    let (_, schemas) = call(&app, "GET", "/scim/v2/Schemas", serde_json::Value::Null).await;
    let group = schemas["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "Group")
        .unwrap();
    assert!(
        group["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["name"] == "externalId" && a["type"] == "string" && a["required"] == false)
    );
    drop(app);
    repo.flush().await.unwrap();
    drop(repo);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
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
