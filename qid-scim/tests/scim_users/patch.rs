use super::support::*;

#[tokio::test]
async fn scim_item_get_honors_if_none_match_without_leaking_hidden_resources() {
    let app = setup().await;
    let user_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/scim/v2/Users")
                .header(CONTENT_TYPE, "application/scim+json")
                .body(Body::from(
                    r#"{"realm":"corp","userName":"conditional@example.test"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(user_response.status(), StatusCode::CREATED);
    let user_etag = user_response.headers()[ETAG].to_str().unwrap().to_owned();
    let user = response_json(user_response).await;
    let user_id = user["id"].as_str().unwrap();
    let strong_tag = user_etag.strip_prefix("W/").unwrap();

    let matching_user = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/scim/v2/Users/{user_id}"))
                .header(ACCEPT, "application/json")
                .header(IF_NONE_MATCH, format!("W/\"stale\", {strong_tag}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(matching_user.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(matching_user.headers()[ETAG], user_etag);
    assert_eq!(matching_user.headers()[VARY], "Accept");
    assert!(matching_user.headers().get(CONTENT_TYPE).is_none());
    assert!(
        matching_user
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );

    let stale_user = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/scim/v2/Users/{user_id}"))
                .header(IF_NONE_MATCH, "W/\"stale\"")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale_user.status(), StatusCode::OK);
    assert_eq!(stale_user.headers()[ETAG], user_etag);

    let wildcard_user = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/scim/v2/Users/{user_id}"))
                .header(IF_NONE_MATCH, "*")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wildcard_user.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(wildcard_user.headers()[ETAG], user_etag);

    let malformed_user = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/scim/v2/Users/{user_id}"))
                .header(IF_NONE_MATCH, "not-an-entity-tag")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_scim_bad_request(malformed_user, Some("invalid If-None-Match header")).await;

    let hidden_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/scim/v2/Users")
                .header(CONTENT_TYPE, "application/scim+json")
                .body(Body::from(
                    r#"{"realm":"other","userName":"hidden-conditional@example.test"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hidden_response.status(), StatusCode::CREATED);
    let hidden = response_json(hidden_response).await;
    let hidden_id = hidden["id"].as_str().unwrap();
    let mut hidden_get = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{hidden_id}"))
        .header(IF_NONE_MATCH, "*")
        .body(Body::empty())
        .unwrap();
    hidden_get
        .extensions_mut()
        .insert(qid_scim::ScimRequestContext {
            realm_id: "corp".into(),
        });
    let hidden_response = app.clone().oneshot(hidden_get).await.unwrap();
    assert!(hidden_response.headers().get(ETAG).is_none());
    assert_scim_not_found_response(hidden_response, hidden_id).await;

    let group_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/scim/v2/Groups")
                .header(CONTENT_TYPE, "application/scim+json")
                .body(Body::from(
                    r#"{"realm":"corp","displayName":"conditional-group"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(group_response.status(), StatusCode::CREATED);
    let group_etag = group_response.headers()[ETAG].clone();
    let group = response_json(group_response).await;
    let group_id = group["id"].as_str().unwrap();
    let group_get = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/scim/v2/Groups/{group_id}"))
                .header(IF_NONE_MATCH, group_etag.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(group_get.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(group_get.headers()[ETAG], group_etag);
}

#[tokio::test]
async fn scim_patch_requires_values_for_add_and_replace() {
    let (app, repo, path) = setup_with_store().await;
    assert_patch_requires_values(&app).await;
    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn sql_scim_patch_requires_values_for_add_and_replace() {
    let fixture = SqliteTestDb::setup().await;
    let repo = fixture.repo.clone();
    repo.create_realm(
        &"tenant".into(),
        &"corp".into(),
        "https://corp.example.com",
        None,
    )
    .await
    .unwrap();
    assert_patch_requires_values(&test_app(repo.clone())).await;
    drop(repo);
    fixture.cleanup().await;
}

#[tokio::test]
async fn scim_patch_replace_preserves_omitted_name_and_manager_subattributes() {
    let (app, repo, path) = setup_with_store().await;
    assert_complex_replace_preserves_omitted(&app).await;
    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn sql_scim_patch_replace_preserves_omitted_name_and_manager_subattributes() {
    let fixture = SqliteTestDb::setup().await;
    let repo = fixture.repo.clone();
    repo.create_realm(
        &"tenant".into(),
        &"corp".into(),
        "https://corp.example.com",
        None,
    )
    .await
    .unwrap();
    let app = test_app(repo.clone());
    assert_complex_replace_preserves_omitted(&app).await;
    drop((app, repo));
    fixture.cleanup().await;
}

#[tokio::test]
async fn scim_pathless_user_patch_combines_core_manager_and_extension_attributes() {
    use serde_json::{Value, json};

    let mut schema = custom_schema(CUSTOM_URN, "Profile", "label");
    let mut region = schema.attributes[0].clone();
    region.name = "region".into();
    schema.attributes.push(region);
    let (app, repo, dir) = setup_custom_users(schema).await;
    let (mut tag, created) = custom_user_request(
        &app,
        Method::POST,
        "/scim/v2/Users",
        json!({
            "userName": "before",
            (ENTERPRISE_USER_SCHEMA): {
                "department": "Engineering",
                "costCenter": "42",
                "manager": {"value": "manager-1"}
            },
            (CUSTOM_URN): {"label": "Ops", "region": "West"}
        }),
        None,
        StatusCode::CREATED,
    )
    .await;
    let uri = format!("/scim/v2/Users/{}", created["id"].as_str().unwrap());
    for (op, value, expected) in [
        (
            "add",
            json!({"userName": "core", "name": {"givenName": "Alice"}}),
            json!({"userName": "core", "name": {"givenName": "Alice"}}),
        ),
        (
            "replace",
            json!({"userName": "mixed", "active": false, (CUSTOM_URN): {"label": "Platform"}}),
            json!({"userName": "mixed", "active": false, (CUSTOM_URN): {"label": "Platform", "region": "West"}}),
        ),
        (
            "add",
            json!({
                "schemas": [CORE_USER_SCHEMA, ENTERPRISE_USER_SCHEMA, CUSTOM_URN],
                (ENTERPRISE_USER_SCHEMA): {"department": "Engineering"},
                (CUSTOM_URN): {"region": "East"}
            }),
            json!({
                (ENTERPRISE_USER_SCHEMA): {
                    "department": "Engineering",
                    "costCenter": "42",
                    "manager": {"value": "manager-1"}
                },
                (CUSTOM_URN): {"label": "Platform", "region": "East"}
            }),
        ),
        (
            "replace",
            json!({
                "schemas": [CORE_USER_SCHEMA, ENTERPRISE_ALIAS, CUSTOM_ALIAS],
                (ENTERPRISE_ALIAS): {
                    "Department": "Sales",
                    "Manager": {"$REF": "/scim/v2/Users/manager-1"}
                },
                (CUSTOM_URN): {"region": "Central"}
            }),
            json!({
                (ENTERPRISE_USER_SCHEMA): {
                    "department": "Sales",
                    "costCenter": "42",
                    "manager": {"value": "manager-1", "$ref": "/scim/v2/Users/manager-1"}
                },
                (CUSTOM_URN): {"label": "Platform", "region": "Central"}
            }),
        ),
    ] {
        let (next_tag, updated) = custom_user_request(
            &app,
            Method::PATCH,
            &uri,
            json!({"Operations": [{"op": op, "value": value}]}),
            tag.as_deref(),
            StatusCode::OK,
        )
        .await;
        for (key, expected) in expected.as_object().unwrap() {
            assert_eq!(&updated[key], expected, "{key}");
        }
        assert!(next_tag.is_some());
        assert_ne!(tag, next_tag);
        assert_eq!(
            custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await,
            (next_tag.clone(), updated)
        );
        tag = next_tag;
    }
    drop((app, repo));
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn scim_pathless_user_patch_rejects_invalid_mixed_manager_and_other_values_atomically() {
    use serde_json::{Value, json};

    let (app, repo, dir) = setup_custom_users(custom_schema(CUSTOM_URN, "Profile", "label")).await;
    let (tag, created) = custom_user_request(
        &app,
        Method::POST,
        "/scim/v2/Users",
        json!({"userName": "before", (CUSTOM_URN): {"label": "Ops"}}),
        None,
        StatusCode::CREATED,
    )
    .await;
    let id = created["id"].as_str().unwrap();
    let uri = format!("/scim/v2/Users/{id}");
    let stored = repo.get_scim_user(id).await.unwrap().unwrap();
    for (key, invalid, message) in [
        (
            "id",
            json!("forged"),
            "unsupported SCIM PATCH operation replace id",
        ),
        (
            "name",
            json!({"givenName": false}),
            "name.givenName must be a string",
        ),
        (
            ENTERPRISE_USER_SCHEMA,
            json!([]),
            "enterprise must be an object",
        ),
        (
            ENTERPRISE_USER_SCHEMA,
            json!({"department": "Sales", "Department": "Engineering"}),
            "enterprise attribute names must be unique ignoring case",
        ),
        (
            ENTERPRISE_USER_SCHEMA,
            json!({"manager": {"value": "a", "Value": "b"}}),
            "manager.value must be specified at most once (case-insensitively)",
        ),
        ("schemas", json!(["urn:example:unknown"]), UNSUPPORTED_ERROR),
        ("urn:example:unknown", json!({}), UNSUPPORTED_ERROR),
    ] {
        let mut value = json!({"active": false, (CUSTOM_URN): {"label": "not committed"}});
        value[key] = invalid;
        let (_, error) = custom_user_request(
            &app,
            Method::PATCH,
            &uri,
            json!({"Operations": [{"op": "replace", "value": value}]}),
            tag.as_deref(),
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_scim_error_body(&error, Some(message));
        assert_eq!(
            repo.get_scim_user(id).await.unwrap().as_ref(),
            Some(&stored)
        );
    }
    assert_eq!(
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await,
        (tag, created)
    );
    drop((app, repo));
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn scim_pathless_enterprise_replace_rejects_ambiguous_stored_names() {
    use serde_json::{Value, json};

    let (app, repo, dir) = setup_custom_users(custom_schema(CUSTOM_URN, "Profile", "label")).await;
    let (_, created) = custom_user_request(
        &app,
        Method::POST,
        "/scim/v2/Users",
        json!({
            "userName": "before",
            (ENTERPRISE_USER_SCHEMA): {"department": "Sales"}
        }),
        None,
        StatusCode::CREATED,
    )
    .await;
    let id = created["id"].as_str().unwrap();
    let uri = format!("/scim/v2/Users/{id}");
    let mut stored = repo.get_scim_user(id).await.unwrap().unwrap();
    stored.enterprise_json = json!({"department": "Sales", "Department": "Duplicate"});
    repo.update_scim_user(&stored).await.unwrap();
    let (tag, before) =
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await;

    let (_, error) = custom_user_request(
        &app,
        Method::PATCH,
        &uri,
        json!({
            "Operations": [{
                "op": "replace",
                "value": {(ENTERPRISE_USER_SCHEMA): {"department": "Research"}}
            }]
        }),
        tag.as_deref(),
        StatusCode::CONFLICT,
    )
    .await;
    assert!(
        error["error"]
            .as_str()
            .unwrap()
            .contains("ambiguous ignoring case")
    );
    assert_eq!(
        repo.get_scim_user(id).await.unwrap().as_ref(),
        Some(&stored)
    );
    assert_eq!(
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await,
        (tag, before)
    );
    drop((app, repo));
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn scim_patch_manager_and_extension_paths_keep_canonical_names_and_bare_urn_distinctions() {
    use serde_json::{Value, json};

    let custom_urn = CUSTOM_DISCOVERY_URN;
    let (app, repo, dir) = setup_custom_users(custom_schema(custom_urn, "Profile", "label")).await;
    let (_, created) = custom_user_request(
        &app,
        Method::POST,
        "/scim/v2/Users",
        json!({
            "userName": "before", "externalId": "user-1",
            (ENTERPRISE_USER_SCHEMA): {"department": "Sales", "manager": {"value": "before"}},
            (custom_urn): {"label": "initial"}
        }),
        None,
        StatusCode::CREATED,
    )
    .await;
    let path = format!("/Users/{}", created["id"].as_str().unwrap());
    let uri = format!("/scim/v2{path}");
    let qualified = ENTERPRISE_USER_SCHEMA.to_ascii_uppercase();
    let (_, patched) = custom_user_request(
        &app, Method::PATCH, &uri,
        json!({"Operations": [
            {"op": "replace", "path": "UsErNaMe", "value": "direct"},
            {"op": "replace", "path": format!("{qualified}:DePaRtMeNt"), "value": "IT"},
            {"op": "add", "path": format!("{qualified}:eMpLoYeEnUmBeR"), "value": "E1"},
            {"op": "replace", "path": format!("{}:LaBeL", custom_urn.to_ascii_uppercase()), "value": "qualified"}
        ]}), None, StatusCode::OK,
    ).await;
    let mut expected = created;
    expected["userName"] = json!("direct");
    expected[ENTERPRISE_USER_SCHEMA]["department"] = json!("IT");
    expected[ENTERPRISE_USER_SCHEMA]["employeeNumber"] = json!("E1");
    expected[custom_urn]["label"] = json!("qualified");
    expected["meta"] = patched["meta"].clone();
    assert_eq!(patched, expected);

    let bare_enterprise = ENTERPRISE_USER_SCHEMA.replacen("urn:ietf:", "URN:IeTf:", 1);
    let bulk = version_test_bulk(&app, json!({"Operations": [
        {"method": "POST", "path": "/Users", "bulkId": "manager", "data": {"userName": "manager"}},
        {"method": "PATCH", "path": path, "data": {"Operations": [
            {"op": "replace", "path": "uSeRnAmE", "value": "bulk"},
            {"op": "replace", "path": bare_enterprise, "value": {"costCenter": "C1"}},
            {"op": "replace", "path": format!("{qualified}:mAnAgEr.VaLuE"), "value": "bulkId:manager"},
            {"op": "add", "path": "EnTeRpRiSe.mAnAgEr.$REF", "value": "bulkId:manager"},
            {"op": "replace", "path": "URN:EXAMPLE:Profile/Region%2fUnit", "value": {"label": "bare"}}
        ]}},
        {"method": "PATCH", "path": path, "data": {"Operations": [
            {"op": "remove", "path": "enterprise.manager.$ref"},
            {"op": "add", "path": format!("{qualified}:MANAGER"), "value": {"$REF": "bulkId:manager"}}
        ]}},
        {"method": "PATCH", "path": path, "data": {"Operations": [
            {"op": "remove", "path": "enterprise.manager.value"},
            {"op": "remove", "path": "enterprise.manager.displayName"}
        ]}}
    ]})).await;
    let operations = &bulk["Operations"];
    assert_eq!(operations[0]["status"], "201", "{bulk}");
    assert_eq!(operations[1]["status"], "200", "{bulk}");
    assert_eq!(operations[2]["status"], "200", "{bulk}");
    assert_eq!(operations[3]["status"], "400", "{bulk}");
    assert_eq!(operations[3]["response"]["scimType"], "mutability");
    let (tag, stored) =
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await;
    expected["userName"] = json!("bulk");
    expected[ENTERPRISE_USER_SCHEMA]["costCenter"] = json!("C1");
    expected[ENTERPRISE_USER_SCHEMA]["manager"] = json!({
        "value": operations[0]["response"]["id"], "$ref": operations[0]["location"]
    });
    expected[custom_urn]["label"] = json!("bare");
    expected["meta"] = stored["meta"].clone();
    assert_eq!(stored, expected);
    for operation in &operations.as_array().unwrap()[1..=2] {
        assert_eq!(
            operation["response"][ENTERPRISE_USER_SCHEMA],
            expected[ENTERPRISE_USER_SCHEMA]
        );
    }
    assert_eq!(
        repo.get_scim_user(path.trim_start_matches("/Users/"))
            .await
            .unwrap()
            .unwrap()
            .enterprise_json,
        expected[ENTERPRISE_USER_SCHEMA]
    );

    for bare in [qualified, custom_urn.to_ascii_uppercase()] {
        let (_, error) = custom_user_request(
            &app,
            Method::PATCH,
            &uri,
            json!({"Operations": [
                {"op": "replace", "path": "UsErNaMe", "value": "not committed"},
                {"op": "remove", "path": bare}
            ]}),
            tag.as_deref(),
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_scim_error_body(&error, Some(UNSUPPORTED_ERROR));
    }
    assert_eq!(
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await,
        (tag, stored),
    );
    drop((app, repo));
    std::fs::remove_dir_all(dir).unwrap();
}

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
        let (etag, mut current) = custom_user_request(
            &app,
            Method::POST,
            "/scim/v2/Users",
            json!({
                "userName": format!("name-patch-{bulk}"),
                "externalId": "preserve-id",
                "name": {"formatted": "Original Name", "familyName": "Name"},
                "emails": [{"value": "keep@example.test"}],
                (ENTERPRISE_USER_SCHEMA): {"department": "Keep"}
            }),
            None,
            StatusCode::CREATED,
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
            json!("Missing"),
            "noTarget",
        ),
        (
            r#"emails[type eq "work"].display"#,
            json!("Ambiguous"),
            "invalidPath",
        ),
        (
            r#"emails[display eq "Changed"].primary"#,
            json!("true"),
            "invalidValue",
        ),
        (
            r#"emails[display eq "Changed"].type"#,
            Value::Null,
            "invalidValue",
        ),
        (
            r#"emails[display eq "Changed"]"#,
            json!({"display": "Whole"}),
            "invalidPath",
        ),
        (
            r#"emails[display eq "Changed".type"#,
            json!("home"),
            "invalidPath",
        ),
        (
            r#"emails[display eq "Changed" and type eq "work"].type"#,
            json!("home"),
            "invalidPath",
        ),
        (
            r#"emails[display ne "Changed"].type"#,
            json!("home"),
            "invalidPath",
        ),
        (
            r#"emails[primary eq "true"].display"#,
            json!("Wrong selector type"),
            "invalidPath",
        ),
        (
            r#"emails[display eq "Changed"].unknown"#,
            json!("Unknown target"),
            "invalidPath",
        ),
        (
            r#"name[display eq "Changed"].value"#,
            json!("Wrong collection"),
            "invalidPath",
        ),
    ] {
        let edits = json!({"Operations": [
            {"op": "add", "path": r#"emails[value eq "first@example.test"].display"#, "value": "Changed"},
            {"op": "add", "path": path, "value": value}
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

    for (path, scim_type) in [
        (r#"emails[type eq "work"]"#, "invalidPath"),
        (r#"emails[type eq "work""#, "invalidPath"),
        (
            r#"emails[value eq "first@example.test"].display"#,
            "invalidValue",
        ),
        (r#"name[display eq "Changed"].value"#, "invalidPath"),
    ] {
        let edits = json!({"Operations": [
            {"op": "add", "path": r#"emails[value eq "first@example.test"].display"#, "value": "Changed"},
            {"op": "add", "path": path}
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
        assert_eq!(error["scimType"], scim_type, "direct {path}");
        assert_eq!(get_json(&app, &uri, None).await, created, "direct {path}");

        let bulk = version_test_bulk(
            &app,
            json!({"Operations": [{
                "method": "PATCH", "path": format!("/Users/{id}"), "version": version, "data": edits
            }]}),
        )
        .await;
        assert_eq!(bulk["Operations"][0]["status"], "400", "Bulk {path}");
        assert_eq!(
            bulk["Operations"][0]["response"]["scimType"], scim_type,
            "Bulk {path}"
        );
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
        let (_, created_user) = custom_user_request(
            &app,
            Method::POST,
            "/scim/v2/Users",
            json!({
                "realm": "corp",
                "userName": format!("qualified-patch-{bulk}@example.test"),
                "active": true,
                "name": {"familyName": "Before"},
                "emails": [{"value": "keep@example.test", "type": "work"}]
            }),
            None,
            StatusCode::CREATED,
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

        let (_, created_group) = custom_user_request(
            &app,
            Method::POST,
            "/scim/v2/Groups",
            json!({
                "realm": "corp",
                "displayName": format!("qualified-group-{bulk}"),
                "members": [{"value": "member-1", "type": "User"}]
            }),
            None,
            StatusCode::CREATED,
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
async fn scim_patch_value_path_adds_group_member_type_direct_and_bulk() {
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
    let set = json!({"op": "add", "path": target, "value": "uSeR"});
    let replace = json!({"op": "Add", "path": target, "value": "Group"});
    for bulk in [false, true] {
        let (_, created) = custom_user_request(
            &app,
            Method::POST,
            "/scim/v2/Groups",
            json!({"displayName": format!("filtered-add-{bulk}"), "members": [
                {"value": "dup"}, {"value": "DUP"}, {"value": "keep", "type": "User"}
            ]}),
            None,
            StatusCode::CREATED,
        )
        .await;
        let path = format!("/Groups/{}", created["id"].as_str().unwrap());
        let uri = format!("/scim/v2{path}");
        let patch = async |app: &Router, before: &Value, operations: Value, status: StatusCode| {
            patch_versioned_group(app, bulk, before, operations, status).await
        };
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
            let error = patch(
                &app,
                &updated,
                json!([set, invalid]),
                StatusCode::BAD_REQUEST,
            )
            .await;
            assert_eq!(error["scimType"], scim_type, "Bulk={bulk}: {invalid}");
            assert_eq!(
                get_json(&app, &uri, None).await,
                updated,
                "Bulk={bulk}: {invalid}"
            );
        }

        // Prevent the file repository from saving: a same-value edit must not write.
        let tmp = store.with_added_extension("tmp");
        std::fs::create_dir(&tmp).unwrap();
        assert_eq!(
            patch(&app, &updated, json!([replace]), StatusCode::OK).await,
            updated
        );
        std::fs::remove_dir(tmp).unwrap();
        patch(
            &app,
            &added,
            json!([replace]),
            StatusCode::PRECONDITION_FAILED,
        )
        .await;
        patch(&foreign, &updated, json!([replace]), StatusCode::NOT_FOUND).await;
        assert_eq!(get_json(&app, &uri, None).await, updated);
    }
    drop((app, foreign, repo));
    std::fs::remove_dir_all(store.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_patch_value_path_replaces_group_member_type_direct_and_bulk() {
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
    let edit = json!({"op": "Replace", "path": target, "value": "gRoUp"});
    let undo = json!({"op": "replace", "path": target, "value": "User"});
    for bulk in [false, true] {
        let (_, created) = custom_user_request(
            &app,
            Method::POST,
            "/scim/v2/Groups",
            json!({"displayName": format!("filtered-replace-{bulk}"), "members": [
                {"value": "Maße", "type": "User"}, {"value": "keep", "type": "User"}, {"value": "Masse"}
            ]}),
            None,
            StatusCode::CREATED,
        )
        .await;
        let uri = format!("/scim/v2/Groups/{}", created["id"].as_str().unwrap());
        let patch = async |app: &Router, before: &Value, operations: Value, status: StatusCode| {
            patch_versioned_group(app, bulk, before, operations, status).await
        };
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
            let error = patch(
                &app,
                &updated,
                json!([undo, invalid]),
                StatusCode::BAD_REQUEST,
            )
            .await;
            assert_eq!(error["scimType"], scim_type, "Bulk={bulk}: {invalid}");
            assert_eq!(
                get_json(&app, &uri, None).await,
                updated,
                "Bulk={bulk}: {invalid}"
            );
        }

        // An idempotent replacement must succeed even if the repository cannot save.
        let tmp = store.with_added_extension("tmp");
        std::fs::create_dir(&tmp).unwrap();
        assert_eq!(
            patch(&app, &updated, json!([edit]), StatusCode::OK).await,
            updated
        );
        std::fs::remove_dir(tmp).unwrap();
        patch(
            &app,
            &created,
            json!([edit]),
            StatusCode::PRECONDITION_FAILED,
        )
        .await;
        patch(&foreign, &updated, json!([edit]), StatusCode::NOT_FOUND).await;
        assert_eq!(get_json(&app, &uri, None).await, updated);
    }
    drop((app, foreign, repo));
    std::fs::remove_dir_all(store.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_patch_value_path_removes_group_member_type_direct_and_bulk() {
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
    let remove = |path: &str| json!({"op": "remove", "path": path});
    let target = r#"MEMBERS[VALUE eq "MASSE"].TYPE"#;
    for bulk in [false, true] {
        let (_, created) = custom_user_request(
            &app,
            Method::POST,
            "/scim/v2/Groups",
            json!({"displayName": format!("filtered-remove-{bulk}"), "members": [
                {"value": "Maße", "type": "Group"}, {"value": "keep", "type": "User"},
                {"value": "Masse", "type": "Group"}, {"value": "MASSE"}
            ]}),
            None,
            StatusCode::CREATED,
        )
        .await;
        let uri = format!("/scim/v2/Groups/{}", created["id"].as_str().unwrap());
        let patch = async |app: &Router, before: &Value, operations: Value, status: StatusCode| {
            patch_versioned_group(app, bulk, before, operations, status).await
        };

        for (path, scim_type) in [
            (r#"members[value eq "MASSE"].value"#, "mutability"),
            (r#"members[value eq "missing"].display"#, "invalidPath"),
            (r#"members[value eq "MASSE".type"#, "invalidPath"),
            (r#"members[display eq "MASSE"]"#, "invalidPath"),
            ("members[value eq true]", "invalidPath"),
        ] {
            let error = patch(
                &app,
                &created,
                json!([remove(target), remove(path)]),
                StatusCode::BAD_REQUEST,
            )
            .await;
            assert_eq!(error["scimType"], scim_type, "Bulk={bulk}: {path}");
            assert_eq!(get_json(&app, &uri, None).await, created);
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

        // Successful no-ops must not attempt to save or change the version.
        let tmp = store.with_added_extension("tmp");
        std::fs::create_dir(&tmp).unwrap();
        for path in [
            target,
            r#"members[value eq "missing"].type"#,
            r#"members[value eq "missing"].value"#,
            r#"members[value eq "missing"]"#,
        ] {
            assert_eq!(
                patch(&app, &updated, json!([remove(path)]), StatusCode::OK).await,
                updated,
                "Bulk={bulk}: {path}"
            );
        }
        std::fs::remove_dir(tmp).unwrap();
        let no_match = json!([remove(r#"members[value eq "missing"].type"#)]);
        patch(
            &app,
            &created,
            no_match.clone(),
            StatusCode::PRECONDITION_FAILED,
        )
        .await;
        patch(&foreign, &updated, no_match, StatusCode::NOT_FOUND).await;
        assert_eq!(get_json(&app, &uri, None).await, updated);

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

#[tokio::test]
async fn file_scim_no_target_patch_skips_save() {
    let (app, repo, path) = setup_with_store().await;
    assert_no_target_patch(app, Some(path.with_added_extension("tmp"))).await;
    drop(repo);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn sqlite_scim_no_target_patch_preserves_resource_and_version() {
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
async fn scim_patch_bodies_must_be_json_objects() {
    let app = setup().await;
    let user_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Users")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","userName":"alice@example.com"}"#,
        ))
        .unwrap();
    let user_response = app.clone().oneshot(user_request).await.unwrap();
    assert_eq!(user_response.status(), StatusCode::CREATED);
    let user_id = response_json(user_response).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let group_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Groups")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","displayName":"engineering"}"#,
        ))
        .unwrap();
    let group_response = app.clone().oneshot(group_request).await.unwrap();
    assert_eq!(group_response.status(), StatusCode::CREATED);
    let group_id = response_json(group_response).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    // A JSON sequence must not be mapped positionally onto the operations list.
    for (resource, id, body) in [
        (
            "Users",
            &user_id,
            r#"[[{"op":"replace","path":"userName","value":"hacked"}]]"#,
        ),
        ("Users", &user_id, "[]"),
        (
            "Groups",
            &group_id,
            r#"[[{"op":"replace","path":"displayName","value":"hacked"}]]"#,
        ),
        ("Groups", &group_id, "[]"),
    ] {
        let request = Request::builder()
            .method(Method::PATCH)
            .uri(format!("/scim/v2/{resource}/{id}"))
            .header("Content-Type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "body must be rejected: {body}"
        );
    }

    let user = get_json(&app, &format!("/scim/v2/Users/{user_id}"), None).await;
    assert_eq!(user["userName"], "alice@example.com");
    let group = get_json(&app, &format!("/scim/v2/Groups/{group_id}"), None).await;
    assert_eq!(group["displayName"], "engineering");
}

#[tokio::test]
async fn scim_patch_envelopes_and_operations_fail_closed_atomically() {
    use serde_json::json;

    let app = setup().await;
    let (_, user) = custom_user_request(
        &app,
        Method::POST,
        "/scim/v2/Users",
        json!({"realm": "corp", "userName": "patch-strict@example.com"}),
        None,
        StatusCode::CREATED,
    )
    .await;
    let (_, group) = custom_user_request(
        &app,
        Method::POST,
        "/scim/v2/Groups",
        json!({"realm": "corp", "displayName": "patch-strict-group"}),
        None,
        StatusCode::CREATED,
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

#[tokio::test]
async fn scim_patch_rejects_a_non_object_enterprise_container() {
    let app = setup().await;
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Users")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","userName":"alice@example.com"}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let created = response_json(create_response).await;
    let id = created["id"].as_str().unwrap().to_string();
    let version = created["meta"]["version"].as_str().unwrap().to_string();

    for body in [
        r#"{"Operations":[{"op":"replace","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User","value":["x","y"]}]}"#,
        r#"{"Operations":[{"op":"add","path":"enterprise","value":["x","y"]}]}"#,
    ] {
        let request = Request::builder()
            .method(Method::PATCH)
            .uri(format!("/scim/v2/Users/{id}"))
            .header("Content-Type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "body must be rejected: {body}"
        );
    }

    let get_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let get_response = app.clone().oneshot(get_request).await.unwrap();
    assert_eq!(get_response.status(), StatusCode::OK);
    let fetched = response_json(get_response).await;
    assert_eq!(fetched["meta"]["version"], version);
    assert!(fetched.get(ENTERPRISE_USER_SCHEMA).is_none());
}

async fn assert_patch_requires_values(app: &Router) {
    use serde_json::json;

    let (_, user) = custom_user_request(
        app,
        Method::POST,
        "/scim/v2/Users",
        json!({"realm": "corp", "externalId": "external-1", "userName": "value-check@example.com",
            "name": {"givenName": "Alice"}, "emails": [{"value": "alice@example.com"}]}),
        None,
        StatusCode::CREATED,
    )
    .await;
    let user_uri = format!("/scim/v2/Users/{}", user["id"].as_str().unwrap());
    let user_version = user["meta"]["version"].as_str().unwrap();
    let missing_value_error = "SCIM PATCH add and replace operations require a value";

    for missing in [
        json!({"op": "replace", "path": "emails"}),
        json!({"op": "replace", "path": "name"}),
        json!({"op": "replace", "path": ENTERPRISE_USER_SCHEMA}),
        json!({"op": "replace"}),
        json!({"op": "add", "path": "emails"}),
    ] {
        let (_, error) = custom_user_request(
            app,
            Method::PATCH,
            &user_uri,
            json!({"Operations": [
                {"op": "replace", "path": "userName", "value": "must-not-commit"},
                missing
            ]}),
            Some(user_version),
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_scim_error_body(&error, Some(missing_value_error));
        let current = version_test_get(app, &user_uri).await;
        assert_eq!(current["meta"]["version"], user["meta"]["version"]);
        assert_eq!(current["userName"], "value-check@example.com");
        assert_eq!(current["externalId"], "external-1");
        assert_eq!(current["emails"][0]["value"], "alice@example.com");
        assert_eq!(current["name"]["givenName"], "Alice");
    }

    let (_, null_error) = custom_user_request(
        app,
        Method::PATCH,
        &user_uri,
        json!({"Operations": [{"op": "replace", "path": "active", "value": null}]}),
        Some(user_version),
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_scim_error_body(&null_error, None);

    // Bulk uses the same mutation path and reports the invalid PATCH per operation.
    let bulk = version_test_bulk(
        app,
        json!({"Operations": [{
            "method": "PATCH",
            "path": format!("/Users/{}", user["id"].as_str().unwrap()),
            "data": {"Operations": [{"op": "replace", "path": "emails"}]}
        }]}),
    )
    .await;
    assert_eq!(bulk["Operations"][0]["status"], "400");
    assert_eq!(
        version_test_get(app, &user_uri).await["meta"]["version"],
        user["meta"]["version"]
    );

    let (_, removed) = custom_user_request(
        app,
        Method::PATCH,
        &user_uri,
        json!({"Operations": [{"op": "remove", "path": "externalId"}]}),
        Some(user_version),
        StatusCode::OK,
    )
    .await;
    assert!(removed.get("externalId").is_none());

    let (_, group) = custom_user_request(
        app,
        Method::POST,
        "/scim/v2/Groups",
        json!({"realm": "corp", "displayName": "value-check-group", "members": [{"value": "member-1"}]}),
        None,
        StatusCode::CREATED,
    )
    .await;
    let group_uri = format!("/scim/v2/Groups/{}", group["id"].as_str().unwrap());
    let group_version = group["meta"]["version"].as_str().unwrap();
    for missing in [
        json!({"op": "replace", "path": "members"}),
        json!({"op": "add", "path": "members"}),
    ] {
        let (_, error) = custom_user_request(
            app,
            Method::PATCH,
            &group_uri,
            json!({"Operations": [
                {"op": "replace", "path": "displayName", "value": "must-not-commit"},
                missing
            ]}),
            Some(group_version),
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_scim_error_body(&error, Some(missing_value_error));
        let current = version_test_get(app, &group_uri).await;
        assert_eq!(current["meta"]["version"], group["meta"]["version"]);
        assert_eq!(current["displayName"], "value-check-group");
        assert_eq!(current["members"][0]["value"], "member-1");
    }

    let (_, removed) = custom_user_request(
        app,
        Method::PATCH,
        &group_uri,
        json!({"Operations": [{"op": "remove", "path": "members"}]}),
        Some(group_version),
        StatusCode::OK,
    )
    .await;
    assert!(removed["members"].as_array().unwrap().is_empty());
}

async fn assert_complex_replace_preserves_omitted(app: &Router) {
    use serde_json::{Value, json};

    let (tag, created) = custom_user_request(
        app,
        Method::POST,
        "/scim/v2/Users",
        json!({
            "userName": "partial-replace@example.com",
            "name": {"givenName": "Ada", "familyName": "Lovelace"},
            (ENTERPRISE_USER_SCHEMA): {
                "department": "Engineering",
                "employeeNumber": "E1",
                "manager": {"value": "manager-1"}
            }
        }),
        None,
        StatusCode::CREATED,
    )
    .await;
    let uri = format!("/scim/v2/Users/{}", created["id"].as_str().unwrap());
    let (tag, pathless) = custom_user_request(
        app,
        Method::PATCH,
        &uri,
        json!({"Operations": [{
            "op": "replace",
            "value": {
                "name": {"givenName": "Grace"},
                (ENTERPRISE_USER_SCHEMA): {
                    "department": "Research",
                    "manager": {"$ref": "/scim/v2/Users/manager-1"}
                }
            }
        }]}),
        tag.as_deref(),
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        pathless["name"],
        json!({"givenName": "Grace", "familyName": "Lovelace"})
    );
    assert_eq!(
        pathless[ENTERPRISE_USER_SCHEMA],
        json!({
            "department": "Research",
            "employeeNumber": "E1",
            "manager": {"value": "manager-1", "$ref": "/scim/v2/Users/manager-1"}
        })
    );
    assert_eq!(
        custom_user_request(app, Method::GET, &uri, Value::Null, None, StatusCode::OK)
            .await
            .1,
        pathless
    );

    let (tag, explicit) = custom_user_request(
        app,
        Method::PATCH,
        &uri,
        json!({"Operations": [
            {"op": "replace", "path": "name", "value": {"middleName": "Byron"}},
            {
                "op": "replace",
                "path": ENTERPRISE_USER_SCHEMA,
                "value": {"organization": "Research Labs"}
            }
        ]}),
        tag.as_deref(),
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        explicit["name"],
        json!({"givenName": "Grace", "familyName": "Lovelace", "middleName": "Byron"})
    );
    assert_eq!(
        explicit[ENTERPRISE_USER_SCHEMA],
        json!({
            "department": "Research",
            "employeeNumber": "E1",
            "manager": {"value": "manager-1", "$ref": "/scim/v2/Users/manager-1"},
            "organization": "Research Labs"
        })
    );
    assert_eq!(
        custom_user_request(app, Method::GET, &uri, Value::Null, None, StatusCode::OK)
            .await
            .1,
        explicit
    );

    let (_, error) = custom_user_request(
        app,
        Method::PATCH,
        &uri,
        json!({"Operations": [{
            "op": "replace",
            "value": {"active": false, "name": {"givenName": false}}
        }]}),
        tag.as_deref(),
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_scim_error_body(&error, Some("name.givenName must be a string"));
    assert_eq!(
        custom_user_request(app, Method::GET, &uri, Value::Null, None, StatusCode::OK)
            .await
            .1,
        explicit
    );
}

async fn patch_versioned_group(
    app: &Router,
    bulk: bool,
    before: &serde_json::Value,
    operations: serde_json::Value,
    status: StatusCode,
) -> serde_json::Value {
    let path = format!("/Groups/{}", before["id"].as_str().unwrap());
    let data = serde_json::json!({"Operations": operations});
    let version = before["meta"]["version"].as_str().unwrap();
    if bulk {
        let mut result = version_test_bulk(
            app,
            serde_json::json!({"Operations": [{
                "method": "PATCH", "path": path, "version": version, "data": data
            }]}),
        )
        .await;
        let op = &mut result["Operations"][0];
        assert_eq!(op["status"], status.as_str(), "{op}");
        op["response"].take()
    } else {
        let (tag, body) = custom_user_request(
            app,
            Method::PATCH,
            &format!("/scim/v2{path}"),
            data,
            Some(version),
            status,
        )
        .await;
        if status == StatusCode::OK {
            assert_eq!(tag.as_deref(), body["meta"]["version"].as_str());
        }
        body
    }
}

async fn assert_no_target_patch(app: Router, file_tmp: Option<PathBuf>) {
    use qid_core::event::{EventBus, EventKind, GLOBAL_EVENT_BUS};
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    let foreign = app
        .clone()
        .layer(axum::Extension(qid_scim::ScimRequestContext {
            realm_id: "other".into(),
        }));
    let app = app.layer(axum::Extension(qid_scim::ScimRequestContext {
        realm_id: "corp".into(),
    }));
    for (collection, name, values, present) in [
        ("Users", "userName", "emails", "keep@example.test"),
        ("Groups", "displayName", "members", "keep"),
    ] {
        for bulk in [false, true] {
            let initial = format!("initial-{bulk}");
            let changed = format!("changed-{bulk}");
            let (etag, before) = custom_user_request(
                &app,
                Method::POST,
                &format!("/scim/v2/{collection}"),
                json!({name: initial, values: [{"value": present}]}),
                None,
                StatusCode::CREATED,
            )
            .await;
            let version = etag.as_deref().unwrap();
            let id = before["id"].as_str().unwrap();
            let path = format!("/{collection}/{id}");
            let uri = format!("/scim/v2{path}");
            let events = Arc::new(AtomicUsize::new(0));
            if collection == "Users" {
                let id = id.to_owned();
                let events = Arc::downgrade(&events);
                GLOBAL_EVENT_BUS.subscribe(move |event| {
                    if event.kind == EventKind::ScimProvisioned
                        && event.payload["scim_user_id"] == id
                        && let Some(events) = events.upgrade()
                    {
                        events.fetch_add(1, Relaxed);
                    }
                });
            }
            let remove = json!({"op": "remove", "path": format!(r#"{values}[value eq "absent"]"#)});
            let replace = json!({"op": "replace", "path": name, "value": changed});
            let revert = json!({"op": "replace", "path": name, "value": initial});
            let patch = async |app: &Router, operations: serde_json::Value, status: StatusCode| {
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

            // If File tries to persist either net-zero PATCH, opening the temp file fails.
            if let Some(tmp) = &file_tmp {
                std::fs::create_dir(tmp).unwrap();
            }
            for ops in [json!([remove]), json!([remove, replace, revert])] {
                assert_eq!(patch(&app, ops, StatusCode::OK).await, before);
            }
            if let Some(tmp) = &file_tmp {
                std::fs::remove_dir(tmp).unwrap();
            }
            assert_eq!(events.load(Relaxed), 0);
            patch(&foreign, json!([remove]), StatusCode::NOT_FOUND).await;
            let after = patch(&app, json!([remove, replace]), StatusCode::OK).await;
            assert_eq!(after[name], changed);
            assert_eq!(after[values], before[values]);
            assert_ne!(after["meta"]["version"], version);
            patch(&app, json!([remove]), StatusCode::PRECONDITION_FAILED).await;
            assert_eq!(version_test_get(&app, &uri).await, after);
            assert_eq!(events.load(Relaxed), usize::from(collection == "Users"));
        }
    }
}
