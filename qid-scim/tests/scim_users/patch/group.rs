use super::*;

#[tokio::test]
async fn qualified_core_paths_dispatch_for_user_and_group_patch() {
    use serde_json::{Value, json};

    let app = setup()
        .await
        .layer(axum::Extension(qid_scim::ScimRequestContext {
            realm_id: "corp".into(),
        }));
    let user_schema = CORE_USER_SCHEMA.to_ascii_uppercase();
    let group_schema = CORE_GROUP_SCHEMA.to_ascii_uppercase();
    for bulk in [false, true] {
        let (_, created_user) = post(
            &app,
            "Users",
            json!({
                "realm": "corp",
                "userName": format!("qualified-patch-{bulk}@example.test"),
                "active": true,
                "name": {"familyName": "Before"},
                "emails": [{"value": "keep@example.test", "type": "work"}]
            }),
        )
        .await;
        let user_uri = format!("/scim/v2/Users/{}", created_user["id"].as_str().unwrap());
        let patch_user = async |before: &Value, operations: Value, status: StatusCode| {
            let version = before["meta"]["version"].as_str().unwrap();
            let data = json!({"Operations": operations});
            if bulk {
                let result = version_test_bulk(
                    &app,
                    json!({"Operations": [{
                        "method": "PATCH",
                        "path": format!("/Users/{}", before["id"].as_str().unwrap()),
                        "version": version,
                        "data": data
                    }]}),
                )
                .await;
                let operation = &result["Operations"][0];
                assert_eq!(operation["status"], status.as_str(), "{operation}");
                operation["response"].clone()
            } else {
                custom_user_request(&app, Method::PATCH, &user_uri, data, Some(version), status)
                    .await
                    .1
            }
        };
        let renamed_user = patch_user(
            &created_user,
            json!([{
                "op": "replace",
                "path": format!("{user_schema}:USERNAME"),
                "value": format!("qualified-patch-renamed-{bulk}@example.test")
            }]),
            StatusCode::OK,
        )
        .await;
        assert_eq!(
            renamed_user["userName"],
            format!("qualified-patch-renamed-{bulk}@example.test")
        );
        let mut user = patch_user(
            &renamed_user,
            json!([{"op": "replace", "path": format!("{user_schema}:ACTIVE"), "value": false}]),
            StatusCode::OK,
        )
        .await;
        assert_eq!(user["active"], false);
        user = patch_user(
            &user,
            json!([{
                "op": "replace",
                "path": format!("{user_schema}:NAME"),
                "value": {"givenName": "Ada"}
            }]),
            StatusCode::OK,
        )
        .await;
        assert_eq!(
            user["name"],
            json!({"familyName": "Before", "givenName": "Ada"})
        );
        user = patch_user(
            &user,
            json!([{
                "op": "replace",
                "path": format!("{user_schema}:EMAILS[VALUE EQ \"keep@example.test\"].TYPE"),
                "value": "home"
            }]),
            StatusCode::OK,
        )
        .await;
        assert_eq!(user["emails"][0]["type"], "home");
        patch_user(
            &user,
            json!([{
                "op": "replace",
                "path": format!("{group_schema}:ACTIVE"),
                "value": true
            }]),
            StatusCode::BAD_REQUEST,
        )
        .await;
        patch_user(
            &user,
            json!([{
                "op": "replace",
                "path": format!("{user_schema}:enterprise"),
                "value": {"department": "wrong-resource-attribute"}
            }]),
            StatusCode::BAD_REQUEST,
        )
        .await;
        let stored_user = version_test_get(&app, &user_uri).await;
        assert_eq!(stored_user["active"], false);
        assert_eq!(stored_user["emails"][0]["type"], "home");
        assert!(
            !stored_user["schemas"]
                .as_array()
                .unwrap()
                .contains(&json!(ENTERPRISE_USER_SCHEMA))
        );

        let (_, created_group) = post(
            &app,
            "Groups",
            json!({
                "realm": "corp",
                "displayName": format!("qualified-group-{bulk}"),
                "members": [{"value": "member-1", "type": "User"}]
            }),
        )
        .await;
        let mut group = patch_versioned_group(
            &app,
            bulk,
            &created_group,
            json!([{
                "op": "replace",
                "path": format!("{group_schema}:DISPLAYNAME"),
                "value": format!("qualified-group-renamed-{bulk}")
            }]),
            StatusCode::OK,
        )
        .await;
        assert_eq!(
            group["displayName"],
            format!("qualified-group-renamed-{bulk}")
        );
        group = patch_versioned_group(
            &app,
            bulk,
            &group,
            json!([{
                "op": "replace",
                "path": format!("{group_schema}:MEMBERS[VALUE EQ \"member-1\"].TYPE"),
                "value": "Group"
            }]),
            StatusCode::OK,
        )
        .await;
        assert_eq!(group["members"][0]["type"], "Group");
        if bulk {
            let bulk_result = version_test_bulk(
                &app,
                json!({"Operations": [
                    {
                        "method": "POST",
                        "path": "/Users",
                        "bulkId": "qualified-member",
                        "data": {"userName": "qualified-bulk-member@example.test"}
                    },
                    {
                        "method": "PATCH",
                        "path": format!("/Groups/{}", group["id"].as_str().unwrap()),
                        "version": group["meta"]["version"],
                        "data": {"Operations": [{
                            "op": "add",
                            "path": format!("{group_schema}:members"),
                            "value": {"value": "bulkId:qualified-member", "type": "User"}
                        }]}
                    }
                ]}),
            )
            .await;
            assert_eq!(bulk_result["Operations"][0]["status"], "201");
            assert_eq!(bulk_result["Operations"][1]["status"], "200");
            let created_id = bulk_result["Operations"][0]["response"]["id"].clone();
            group = bulk_result["Operations"][1]["response"].clone();
            assert_eq!(group["members"][1]["value"], created_id);
        }
        patch_versioned_group(
            &app,
            bulk,
            &group,
            json!([{
                "op": "replace",
                "path": format!("{user_schema}:DISPLAYNAME"),
                "value": "wrong-resource"
            }]),
            StatusCode::BAD_REQUEST,
        )
        .await;
        let group_uri = format!("/scim/v2/Groups/{}", group["id"].as_str().unwrap());
        let stored_group = version_test_get(&app, &group_uri).await;
        assert_eq!(
            stored_group["displayName"],
            format!("qualified-group-renamed-{bulk}")
        );
        assert_eq!(stored_group["members"][0]["type"], "Group");
    }
}

#[tokio::test]
async fn scim_patch_value_path_edits_group_member_type_direct_and_bulk() {
    use serde_json::{Value, json};

    let (app, repo, store) = setup_with_store().await;
    let foreign = app
        .clone()
        .layer(axum::Extension(qid_scim::ScimRequestContext {
            realm_id: "other".into(),
        }));
    let app = app.layer(axum::Extension(qid_scim::ScimRequestContext {
        realm_id: "corp".into(),
    }));
    let target = r#"MEMBERS[VALUE eq "MASSE"].TYPE"#;
    let remove = |path: &str| json!({"op": "remove", "path": path});
    for bulk in [false, true] {
        let patch = async |app: &Router, before: &Value, operations: Value, status: StatusCode| {
            patch_versioned_group(app, bulk, before, operations, status).await
        };

        // add appends a member and assigns its type through a case-insensitive filter.
        let (_, created) = post(
            &app,
            "Groups",
            json!({"displayName": format!("filtered-add-{bulk}"), "members": [
                {"value": "dup"}, {"value": "DUP"}, {"value": "keep", "type": "User"}
            ]}),
        )
        .await;
        let uri = format!("/scim/v2/Groups/{}", created["id"].as_str().unwrap());
        let set = json!({"op": "add", "path": target, "value": "uSeR"});
        let replace = json!({"op": "Add", "path": target, "value": "Group"});
        let add = json!({"op": "add", "path": "members", "value": {"value": "Maße"}});
        let added = patch(&app, &created, json!([add, set]), StatusCode::OK).await;
        let mut expected = created["members"].as_array().unwrap().clone();
        expected.push(json!({"value": "Maße", "type": "uSeR"}));
        assert_eq!(added["members"], json!(expected));
        let updated = patch(&app, &added, json!([replace]), StatusCode::OK).await;
        expected.last_mut().unwrap()["type"] = json!("Group");
        assert_eq!(updated["members"], json!(expected));
        assert_ne!(updated["meta"]["version"], added["meta"]["version"]);
        for (path, value, scim_type) in [
            (
                r#"members[value eq "absent"].type"#,
                Some(json!("User")),
                "noTarget",
            ),
            (
                r#"members[value eq "dup"].type"#,
                Some(json!("User")),
                "invalidPath",
            ),
            (
                r#"members[value eq "MASSE"].value"#,
                Some(json!("other")),
                "mutability",
            ),
            (r#"members[value eq "MASSE"].value"#, None, "mutability"),
            (r#"members[value eq "MASSE"]"#, None, "invalidPath"),
            (
                r#"members[type eq "User"].type"#,
                Some(json!("Group")),
                "invalidPath",
            ),
            (r#"members[value eq "MASSE"].display"#, None, "invalidPath"),
            (r#"members[value eq "MASSE".type"#, None, "invalidPath"),
            (
                "members[value eq true].type",
                Some(json!("User")),
                "invalidPath",
            ),
            (target, Some(Value::Null), "invalidValue"),
            (target, Some(json!(true)), "invalidValue"),
            (target, Some(json!("EndpointApp")), "invalidValue"),
            (target, None, "invalidValue"),
        ] {
            let mut invalid = json!({"op": "add", "path": path});
            if let Some(value) = value {
                invalid["value"] = value;
            }
            assert_group_patch_rejected(
                &app,
                bulk,
                &updated,
                json!([set, invalid]),
                scim_type,
                &uri,
            )
            .await;
        }
        assert_group_noops_do_not_save(
            &app,
            &store,
            bulk,
            &updated,
            std::slice::from_ref(&replace),
        )
        .await;
        assert_group_patch_guarded(&app, &foreign, bulk, &updated, &added, &replace).await;

        // replace applies to every case-insensitive match of the filter.
        let (_, created) = post(&app, "Groups", json!({"displayName": format!("filtered-replace-{bulk}"), "members": [
                {"value": "Maße", "type": "User"}, {"value": "keep", "type": "User"}, {"value": "Masse"}
            ]})).await;
        let uri = format!("/scim/v2/Groups/{}", created["id"].as_str().unwrap());
        let edit = json!({"op": "Replace", "path": target, "value": "gRoUp"});
        let undo = json!({"op": "replace", "path": target, "value": "User"});
        let updated = patch(&app, &created, json!([edit]), StatusCode::OK).await;
        assert_eq!(
            updated["members"],
            json!([
                {"value": "Maße", "type": "gRoUp"}, {"value": "keep", "type": "User"},
                {"value": "Masse", "type": "gRoUp"}
            ])
        );
        assert_ne!(updated["meta"]["version"], created["meta"]["version"]);
        assert_eq!(get_json(&app, &uri, None).await, updated);
        for (path, value, scim_type) in [
            (
                r#"members[value eq "absent"].type"#,
                Some(json!("User")),
                "noTarget",
            ),
            (
                r#"members[value eq "absent"].value"#,
                Some(json!("other")),
                "noTarget",
            ),
            (
                r#"members[value eq "MASSE"].value"#,
                Some(json!("other")),
                "mutability",
            ),
            (
                r#"members[value eq "MASSE"]"#,
                Some(json!({"value": "other"})),
                "invalidPath",
            ),
            (
                r#"members[value eq "absent"]"#,
                Some(json!({"value": "other"})),
                "invalidPath",
            ),
            (r#"members[value eq "MASSE"].display"#, None, "invalidPath"),
            (
                r#"members[type eq "User"].type"#,
                Some(json!("Group")),
                "invalidPath",
            ),
            (
                "members[value eq true].type",
                Some(json!("User")),
                "invalidPath",
            ),
            (target, Some(json!("EndpointApp")), "invalidValue"),
            (target, Some(json!(true)), "invalidValue"),
            (target, Some(Value::Null), "invalidValue"),
            (target, None, "invalidValue"),
        ] {
            let mut invalid = json!({"op": "replace", "path": path});
            if let Some(value) = value {
                invalid["value"] = value;
            }
            assert_group_patch_rejected(
                &app,
                bulk,
                &updated,
                json!([undo, invalid]),
                scim_type,
                &uri,
            )
            .await;
        }
        assert_group_noops_do_not_save(&app, &store, bulk, &updated, std::slice::from_ref(&edit))
            .await;
        assert_group_patch_guarded(&app, &foreign, bulk, &updated, &created, &edit).await;

        // remove deletes the selected subattribute and treats unmatched removals as no-ops.
        let (_, created) = post(
            &app,
            "Groups",
            json!({"displayName": format!("filtered-remove-{bulk}"), "members": [
                {"value": "Maße", "type": "Group"}, {"value": "keep", "type": "User"},
                {"value": "Masse", "type": "Group"}, {"value": "MASSE"}
            ]}),
        )
        .await;
        let uri = format!("/scim/v2/Groups/{}", created["id"].as_str().unwrap());
        for (path, scim_type) in [
            (r#"members[value eq "MASSE"].value"#, "mutability"),
            (r#"members[value eq "missing"].display"#, "invalidPath"),
            (r#"members[value eq "MASSE".type"#, "invalidPath"),
            (r#"members[display eq "MASSE"]"#, "invalidPath"),
            ("members[value eq true]", "invalidPath"),
        ] {
            assert_group_patch_rejected(
                &app,
                bulk,
                &created,
                json!([remove(target), remove(path)]),
                scim_type,
                &uri,
            )
            .await;
        }
        let updated = patch(&app, &created, json!([remove(target)]), StatusCode::OK).await;
        assert_eq!(
            updated["members"],
            json!([
                {"value": "Maße"}, {"value": "keep", "type": "User"},
                {"value": "Masse"}, {"value": "MASSE"}
            ])
        );
        assert_ne!(updated["meta"]["version"], created["meta"]["version"]);
        assert_eq!(get_json(&app, &uri, None).await, updated);
        assert_group_noops_do_not_save(
            &app,
            &store,
            bulk,
            &updated,
            &[
                remove(target),
                remove(r#"members[value eq "missing"].type"#),
                remove(r#"members[value eq "missing"].value"#),
                remove(r#"members[value eq "missing"]"#),
            ],
        )
        .await;
        assert_group_patch_guarded(
            &app,
            &foreign,
            bulk,
            &updated,
            &created,
            &remove(r#"members[value eq "missing"].type"#),
        )
        .await;

        let patched = patch(
            &app,
            &updated,
            json!([
                remove(r#"members[value eq "MASSE"]"#),
                remove(r#"members[type eq "user"].type"#),
            ]),
            StatusCode::OK,
        )
        .await;
        assert_eq!(patched["members"], json!([{"value": "keep"}]));
        assert_eq!(get_json(&app, &uri, None).await, patched);
    }
    drop((app, foreign, repo));
    std::fs::remove_dir_all(store.parent().unwrap()).unwrap();
}
