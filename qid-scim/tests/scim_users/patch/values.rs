use super::*;

#[tokio::test]
async fn scim_patch_requires_values_for_add_and_replace() {
    let (app, repo, path) = setup_with_store().await;
    assert_patch_requires_values(&app).await;
    drop((app, repo));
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
    assert_patch_requires_values(&test_app(fixture.repo.clone())).await;
    fixture.cleanup().await;
}

#[tokio::test]
async fn scim_patch_replace_preserves_omitted_name_and_manager_subattributes() {
    let (app, repo, path) = setup_with_store().await;
    assert_complex_replace_preserves_omitted(&app).await;
    drop((app, repo));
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
    assert_complex_replace_preserves_omitted(&test_app(fixture.repo.clone())).await;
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
    let (mut tag, created) = post(
        &app,
        "Users",
        json!({
            "userName": "before",
            (ENTERPRISE_USER_SCHEMA): {
                "department": "Engineering",
                "costCenter": "42",
                "manager": {"value": "manager-1"}
            },
            (CUSTOM_URN): {"label": "Ops", "region": "West"}
        }),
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
        let (next_tag, updated) = patch(
            &app,
            &uri,
            json!([{"op": op, "value": value}]),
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
async fn scim_user_patch_rejects_invalid_values_atomically() {
    use serde_json::{Value, json};

    let (app, repo, dir) = setup_custom_users(custom_schema(CUSTOM_URN, "Profile", "label")).await;
    let (tag, created) = post(
        &app,
        "Users",
        json!({"userName": "before", (CUSTOM_URN): {"label": "Ops"}}),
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
        let (_, error) = patch(
            &app,
            &uri,
            json!([{"op": "replace", "value": value}]),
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
    for operation in [
        json!({"op": "replace", "path": ENTERPRISE_USER_SCHEMA, "value": ["x", "y"]}),
        json!({"op": "add", "path": "enterprise", "value": ["x", "y"]}),
    ] {
        let (_, error) = patch(
            &app,
            &uri,
            json!([operation]),
            tag.as_deref(),
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_scim_error_body(&error, None);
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
    let (_, created) = post(
        &app,
        "Users",
        json!({
            "userName": "before",
            (ENTERPRISE_USER_SCHEMA): {"department": "Sales"}
        }),
    )
    .await;
    let id = created["id"].as_str().unwrap();
    let uri = format!("/scim/v2/Users/{id}");
    let mut stored = repo.get_scim_user(id).await.unwrap().unwrap();
    stored.enterprise_json = json!({"department": "Sales", "Department": "Duplicate"});
    repo.update_scim_user(&stored).await.unwrap();
    let (tag, before) =
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await;

    let (_, error) = patch(
        &app,
        &uri,
        json!([{
            "op": "replace",
            "value": {(ENTERPRISE_USER_SCHEMA): {"department": "Research"}}
        }]),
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
    let (_, created) = post(
        &app,
        "Users",
        json!({
            "userName": "before", "externalId": "user-1",
            (ENTERPRISE_USER_SCHEMA): {"department": "Sales", "manager": {"value": "before"}},
            (custom_urn): {"label": "initial"}
        }),
    )
    .await;
    let path = format!("/Users/{}", created["id"].as_str().unwrap());
    let uri = format!("/scim/v2{path}");
    let qualified = ENTERPRISE_USER_SCHEMA.to_ascii_uppercase();
    let (_, patched) = patch(&app, &uri, json!([
            {"op": "replace", "path": "UsErNaMe", "value": "direct"},
            {"op": "replace", "path": format!("{qualified}:DePaRtMeNt"), "value": "IT"},
            {"op": "add", "path": format!("{qualified}:eMpLoYeEnUmBeR"), "value": "E1"},
            {"op": "replace", "path": format!("{}:LaBeL", custom_urn.to_ascii_uppercase()), "value": "qualified"}
        ]) , None, StatusCode::OK).await;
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
        let (_, error) = patch(
            &app,
            &uri,
            json!([
                {"op": "replace", "path": "UsErNaMe", "value": "not committed"},
                {"op": "remove", "path": bare}
            ]),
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
