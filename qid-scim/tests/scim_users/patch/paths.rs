use super::*;

#[tokio::test]
async fn scim_patch_user_name_subattributes_direct_and_bulk() {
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
    let qualified = CORE_USER_SCHEMA.to_ascii_uppercase();
    for bulk in [false, true] {
        let (etag, mut current) = post(
            &app,
            "Users",
            json!({
                "userName": format!("name-patch-{bulk}"),
                "externalId": "preserve-id",
                "name": {"formatted": "Original Name", "familyName": "Name"},
                "emails": [{"value": "keep@example.test"}],
                (ENTERPRISE_USER_SCHEMA): {"department": "Keep"}
            }),
        )
        .await;
        let path = format!("/Users/{}", current["id"].as_str().unwrap());
        let uri = format!("/scim/v2{path}");
        let patch = async |app: &Router, version: &str, operations: Value, status: StatusCode| {
            let data = json!({"Operations": operations});
            if bulk {
                let mut result = version_test_bulk(
                    app,
                    json!({"Operations": [{
                        "method": "PATCH", "path": path, "version": version, "data": data
                    }]}),
                )
                .await;
                let op = &mut result["Operations"][0];
                assert_eq!(op["status"], status.as_str(), "{op}");
                op["response"].take()
            } else {
                let (tag, body) =
                    custom_user_request(app, Method::PATCH, &uri, data, Some(version), status)
                        .await;
                if status == StatusCode::OK {
                    assert_eq!(tag.as_deref(), body["meta"]["version"].as_str());
                }
                body
            }
        };

        for (i, key) in [
            "familyName",
            "givenName",
            "middleName",
            "honorificPrefix",
            "honorificSuffix",
            "formatted",
        ]
        .into_iter()
        .enumerate()
        {
            let bare = format!("NaMe.{}", key.to_ascii_uppercase());
            let full = format!("{qualified}:{bare}");
            let [first, second] = if i % 2 == 0 {
                [&bare, &full]
            } else {
                [&full, &bare]
            };
            // Exercise replace into an unassigned field as well as overwrite by add.
            let edits = if key == "givenName" {
                [
                    ("replace", first, Some("replaced")),
                    ("add", second, Some("added")),
                ]
            } else {
                [
                    ("add", first, Some("added")),
                    ("replace", second, Some("replaced")),
                ]
            };
            for (op, path, value) in edits.into_iter().chain([("remove", first, None)]) {
                let mut operation = json!({"op": op, "path": path});
                if let Some(value) = value {
                    operation["value"] = json!(value);
                }
                let after = patch(
                    &app,
                    current["meta"]["version"].as_str().unwrap(),
                    json!([operation]),
                    StatusCode::OK,
                )
                .await;
                assert_ne!(after["meta"]["version"], current["meta"]["version"]);
                if let Some(value) = value {
                    current["name"][key] = json!(value);
                } else {
                    current["name"].as_object_mut().unwrap().remove(key);
                }
                current["meta"] = after["meta"].clone();
                assert_eq!(after, current);
            }
        }

        let version = current["meta"]["version"].as_str().unwrap();
        let remove = json!([{"op": "remove", "path": format!("{qualified}:NAME.FORMATTED")}]);
        // Block File persistence so a net-zero PATCH must skip writing.
        let tmp = store.with_added_extension("tmp");
        std::fs::create_dir(&tmp).unwrap();
        assert_eq!(
            patch(&app, version, remove.clone(), StatusCode::OK).await,
            current
        );
        std::fs::remove_dir(&tmp).unwrap();
        patch(
            &app,
            etag.as_deref().unwrap(),
            remove.clone(),
            StatusCode::PRECONDITION_FAILED,
        )
        .await;
        patch(&foreign, version, remove, StatusCode::NOT_FOUND).await;

        let mut invalid = Vec::new();
        for (op, target) in [
            ("add", "name.givenName".to_owned()),
            ("replace", format!("{qualified}:NAME.GIVENNAME")),
        ] {
            for value in [
                None,
                Some(Value::Null),
                Some(json!(7)),
                Some(json!(true)),
                Some(json!([])),
                Some(json!({})),
            ] {
                let mut operation = json!({"op": op, "path": target});
                if let Some(value) = value {
                    operation["value"] = value;
                }
                invalid.push(operation);
            }
        }
        for target in [
            "name.unknown".to_owned(),
            format!("{CORE_USER_SCHEMA}:name.unknown"),
            format!("{CORE_USER_SCHEMA}:displayName"),
            format!("{CORE_GROUP_SCHEMA}:name.givenName"),
        ] {
            invalid.push(json!({"op": "replace", "path": target, "value": "unsupported"}));
        }
        invalid.push(json!({"op": "add", "value": {"name.givenName": "not a path"}}));
        for operation in invalid {
            let edits = json!([
                {"op": "add", "path": "name.honorificSuffix", "value": "Not committed"},
                operation,
            ]);
            patch(&app, version, edits, StatusCode::BAD_REQUEST).await;
            assert_eq!(version_test_get(&app, &uri).await, current);
        }
    }
    drop((app, foreign, repo));
    std::fs::remove_dir_all(store.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_patch_value_path_edits_selected_emails_in_order() {
    use serde_json::json;

    let app = setup().await;
    let response = realm_request(
        &app,
        Method::POST,
        "Users",
        "corp",
        json!({
            "userName": "filtered-emails",
            "emails": [
                {"value": "first@example.test", "type": "work"},
                {"value": "second@example.test", "type": "WORK"},
                {"value": "home@example.test", "display": "ΟΣ", "primary": true},
                {"value": "OLD@example.test", "display": "Superseded"},
                {"value": "drop@example.test", "primary": false}
            ]
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let created = response_json(response).await;
    let path = format!("Users/{}", created["id"].as_str().unwrap());
    let response = realm_request(&app, Method::PATCH, &path, "corp", json!({"Operations": [
        {"op": "replace", "path": r#"emails[TYPE EQ "WoRk"].display"#, "value": "Équipe ] and \"Team\""},
        {"op": "remove", "path": "emails[primary eq false]"},
        {"op": "replace", "path": r#"emails[display eq "équipe ] AND \"team\""].primary"#, "value": true},
        {"op": "remove", "path": "emails[primary eq true].display"},
        {"op": "replace", "path": r#"emails[value eq "old@example.test"]"#, "value": {"value": "new@example.test"}},
        {"op": "replace", "path": r#"emails[display eq "οσ"].display"#, "value": "Home"}
    ]})).await;
    assert_eq!(response.status(), StatusCode::OK);
    let patched = response_json(response).await;
    assert_eq!(
        patched["emails"],
        json!([
            {"value": "first@example.test", "type": "work", "display": "Équipe ] and \"Team\"", "primary": false},
            {"value": "second@example.test", "type": "WORK", "primary": true},
            {"value": "home@example.test", "display": "Home", "primary": false},
            {"value": "new@example.test"}
        ])
    );
    assert_ne!(patched["meta"]["version"], created["meta"]["version"]);
    let response = realm_request(
        &app,
        Method::PATCH,
        &path,
        "corp",
        json!({"Operations": [
            {"op": "remove", "path": r#"emails[value eq "missing@example.test"].display"#}
        ]}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response_json(response).await, patched);
}

#[tokio::test]
async fn scim_patch_value_path_adds_email_subattributes_direct_and_bulk() {
    use serde_json::json;

    let (app, repo, store) = setup_with_store().await;
    let edits = json!({"Operations": [
        {"op": "add", "path": r#"emails[type eq "WORK"].display"#, "value": "Office"},
        {"op": "Add", "path": r#"emails[display eq "office"].value"#, "value": "new@example.test"},
        {"op": "add", "path": r#"emails[value eq "new@example.test"].primary"#, "value": true},
        {"op": "add", "path": "emails[primary eq true].type", "value": "other"}
    ]});
    for bulk in [false, true] {
        let response = realm_request(
            &app,
            Method::POST,
            "Users",
            "corp",
            json!({
                "userName": format!("filtered-add-{bulk}"),
                "emails": [
                    {"value": "work@example.test", "type": "work"},
                    {"value": "home@example.test", "type": "home", "primary": true}
                ]
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let created = response_json(response).await;
        let path = format!("Users/{}", created["id"].as_str().unwrap());
        let updated = if bulk {
            let response = version_test_bulk(
                &app,
                json!({"Operations": [{
                    "method": "PATCH", "path": format!("/{path}"), "data": edits
                }]}),
            )
            .await;
            assert_eq!(response["Operations"][0]["status"], "200", "{response}");
            response["Operations"][0]["response"].clone()
        } else {
            let response = realm_request(&app, Method::PATCH, &path, "corp", edits.clone()).await;
            assert_eq!(response.status(), StatusCode::OK);
            response_json(response).await
        };
        assert_eq!(
            updated["emails"],
            json!([
                {"value": "new@example.test", "type": "other", "display": "Office", "primary": true},
                {"value": "home@example.test", "type": "home", "primary": false}
            ])
        );
        assert_eq!(
            get_json(&app, &format!("/scim/v2/{path}"), None).await,
            updated
        );
    }
    drop((app, repo));
    std::fs::remove_dir_all(store.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn sql_scim_patch_value_path_add_errors_match_bulk_and_roll_back() {
    use serde_json::{Value, json};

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
    let app = test_app(fixture.repo.clone());
    let response = realm_request(
        &app,
        Method::POST,
        "Users",
        "corp",
        json!({
            "userName": "filtered-add-errors",
            "emails": [
                {"value": "first@example.test", "type": "work", "display": "First"},
                {"value": "second@example.test", "type": "WORK"}
            ]
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let created = response_json(response).await;
    let id = created["id"].as_str().unwrap();
    let uri = format!("/scim/v2/Users/{id}");
    let version = created["meta"]["version"].as_str().unwrap();
    for (path, value, scim_type) in [
        (
            r#"emails[value eq "absent@example.test"].display"#,
            Some(json!("Missing")),
            "noTarget",
        ),
        (
            r#"emails[type eq "work"].display"#,
            Some(json!("Ambiguous")),
            "invalidPath",
        ),
        (
            r#"emails[display eq "Changed"].primary"#,
            Some(json!("true")),
            "invalidValue",
        ),
        (
            r#"emails[display eq "Changed"].type"#,
            Some(Value::Null),
            "invalidValue",
        ),
        (
            r#"emails[display eq "Changed"]"#,
            Some(json!({"display": "Whole"})),
            "invalidPath",
        ),
        (
            r#"emails[display eq "Changed".type"#,
            Some(json!("home")),
            "invalidPath",
        ),
        (
            r#"emails[display eq "Changed" and type eq "work"].type"#,
            Some(json!("home")),
            "invalidPath",
        ),
        (
            r#"emails[display ne "Changed"].type"#,
            Some(json!("home")),
            "invalidPath",
        ),
        (
            r#"emails[primary eq "true"].display"#,
            Some(json!("Wrong selector type")),
            "invalidPath",
        ),
        (
            r#"emails[display eq "Changed"].unknown"#,
            Some(json!("Unknown target")),
            "invalidPath",
        ),
        (
            r#"name[display eq "Changed"].value"#,
            Some(json!("Wrong collection")),
            "invalidPath",
        ),
        (r#"emails[type eq "work"]"#, None, "invalidPath"),
        (r#"emails[type eq "work""#, None, "invalidPath"),
        (
            r#"emails[value eq "first@example.test"].display"#,
            None,
            "invalidValue",
        ),
        (r#"name[display eq "Changed"].value"#, None, "invalidPath"),
    ] {
        let mut operation = json!({"op": "add", "path": path});
        if let Some(value) = value {
            operation["value"] = value;
        }
        let edits = json!({"Operations": [
            {"op": "add", "path": r#"emails[value eq "first@example.test"].display"#, "value": "Changed"},
            operation
        ]});
        let (_, error) = custom_user_request(
            &app,
            Method::PATCH,
            &uri,
            edits.clone(),
            Some(version),
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_eq!(
            error["schemas"],
            json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );
        assert_eq!(error["status"], "400");
        assert_eq!(error["scimType"], scim_type, "{path}");
        assert_eq!(get_json(&app, &uri, None).await, created, "direct {path}");

        let bulk = version_test_bulk(
            &app,
            json!({"Operations": [{
                "method": "PATCH", "path": format!("/Users/{id}"), "version": version, "data": edits
            }]}),
        )
        .await;
        assert_eq!(bulk["Operations"][0]["status"], "400", "{path}");
        assert_eq!(bulk["Operations"][0]["response"], error, "{path}");
        assert_eq!(get_json(&app, &uri, None).await, created, "Bulk {path}");
    }
    drop(app);
    fixture.cleanup().await;
}

#[tokio::test]
async fn scim_patch_value_path_rejects_invalid_or_missing_email_targets_atomically() {
    use serde_json::json;

    let app = setup().await;
    let response = realm_request(&app, Method::POST, "Users", "corp", json!({
        "userName": "atomic-filtered-emails", "emails": [{"value": "keep@example.test", "type": "work"}]
    })).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let created = response_json(response).await;
    let id = created["id"].as_str().unwrap();
    let path = format!("/scim/v2/Users/{id}");
    let version = &created["meta"]["version"];
    let remove = json!({"op": "remove", "path": r#"emails[VALUE EQ "keep@example.test"]"#});
    let mut rejected = vec![
        (
            json!({"op": "replace", "path": r#"emails[type eq "work"].primary"#, "value": "true"}),
            false,
        ),
        (
            json!({"op": "replace", "path": r#"emails[type eq "work"]"#, "value": [{"value": "other@example.test"}]}),
            false,
        ),
        (
            json!({"op": "replace", "path": r#"emails[value eq "keep@example.test"]"#, "value": {"value": "new@example.test"}}),
            true,
        ),
        (
            json!({"op": "replace", "path": "emails[primary eq true].display", "value": "Missing"}),
            true,
        ),
    ];
    rejected.extend(
        [
            r#"emails[type eq "work""#,
            r#"emails[type eq "work"][primary eq false]"#,
            r#"emails[type eq "work" and value eq "keep@example.test"]"#,
            r#"emails[type ne "home"]"#,
            r#"emails[value sw "keep"]"#,
            r#"emails[value ew "example.test"]"#,
            r#"emails[unknown eq "work"]"#,
            r#"emails[type eq "work"].unknown"#,
            r#"emails[primary eq "true"]"#,
            "emails[type eq false]",
            r#"name[value eq "keep@example.test"]"#,
        ]
        .into_iter()
        .map(|path| (json!({"op": "remove", "path": path}), false)),
    );
    for (operation, no_target) in rejected {
        let first_op = if no_target {
            remove.clone()
        } else {
            json!({"op": "replace", "path": r#"emails[TYPE EQ "work"].display"#, "value": "must-not-persist"})
        };
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri(&path)
                    .header("Content-Type", "application/json")
                    .header(IF_MATCH, version.as_str().unwrap())
                    .body(Body::from(
                        json!({"Operations": [first_op, operation]}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{operation}");
        let error = response_json(response).await;
        if no_target {
            assert_eq!(
                error["schemas"],
                json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
            );
            assert_eq!(error["status"], "400");
            assert_eq!(error["scimType"], "noTarget");
        } else {
            assert_ne!(error["scimType"], "noTarget");
        }
        assert_eq!(get_json(&app, &path, None).await, created);
    }

    let response = version_test_bulk(&app, json!({"Operations": [{
        "method": "PATCH", "path": format!("/Users/{id}"), "version": version,
        "data": {"Operations": [remove, {"op": "replace", "path": r#"emails[type eq "work"].display"#, "value": "Missing"}]}
    }]})).await;
    assert_eq!(response["Operations"][0]["status"], "400");
    assert_eq!(
        response["Operations"][0]["response"]["scimType"],
        "noTarget"
    );
    assert_eq!(get_json(&app, &path, None).await, created);
}
