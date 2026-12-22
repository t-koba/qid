use super::*;

#[tokio::test]
async fn configured_custom_user_extensions_round_trip_and_obey_metadata() {
    use serde_json::{Value, json};
    const USERS: &str = "/scim/v2/Users";
    let mut schema = custom_schema(CUSTOM_URN, "Custom", "label");
    schema.attributes[0].required = true;
    schema.attributes[0].case_exact = true;
    for (name, ty, multi, mutability, returned) in [
        ("badges", "integer", true, "", ""),
        ("enabled", "boolean", false, "", "always"),
        ("score", "decimal", false, "", ""),
        ("expires", "dateTime", false, "", ""),
        ("picture", "binary", false, "", ""),
        ("link", "reference", false, "", ""),
        ("key", "string", false, "immutable", ""),
        ("memo", "string", false, "", "request"),
        ("secret", "string", false, "writeOnly", ""),
    ] {
        schema
            .attributes
            .push(qid_core::config::CustomScimAttributeConfig {
                name: name.into(),
                r#type: ty.into(),
                multi_valued: multi,
                required: false,
                case_exact: false,
                mutability: mutability.into(),
                returned: returned.into(),
            });
    }
    let (app, repo, dir) = setup_custom_users(schema).await;
    let other_scope = app
        .clone()
        .layer(axum::Extension(qid_scim::ScimRequestContext {
            realm_id: "other".into(),
        }));
    let (_, discovery) = custom_user_request(
        &app,
        Method::GET,
        "/scim/v2/Schemas",
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    let found = discovery["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == CUSTOM_URN)
        .unwrap();
    assert_eq!(
        found["attributes"][0],
        json!({"name": "label", "type": "string", "multiValued": false, "caseExact": true, "required": true, "mutability": "readWrite", "returned": "default"})
    );
    let (_, types) = custom_user_request(
        &app,
        Method::GET,
        "/scim/v2/ResourceTypes",
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        types["Resources"][0]["schemaExtensions"][1],
        json!({"schema": CUSTOM_URN, "required": false})
    );
    let (_, other_discovery) = custom_user_request(
        &other_scope,
        Method::GET,
        "/scim/v2/Schemas?realm=corp",
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert!(!other_discovery.to_string().contains(CUSTOM_URN));

    let create = json!({"userName": "custom", "schemas": ["URN:IETF:params:scim:schemas:core:2.0:User", ENTERPRISE_ALIAS, CUSTOM_ALIAS],
        (CUSTOM_ALIAS): {"LABEL": "Ops", "badges": [1, 2], "enabled": false, "score": 2.5,
          "expires": "2031-01-02T03:04:05Z", "picture": "-w", "link": "/Users/123", "key": "once",
          "secret": "private", "memo": "by request"}, (ENTERPRISE_ALIAS): {"department": "Engineering"}});
    for invalid in [
        json!({"schemas": ["urn:example:custom"]}),
        json!({"urn:example:custom": {"label": "wrong NSS"}}),
        json!({(CUSTOM_URN): {"label": "duplicate"}}),
        json!({(ENTERPRISE_USER_SCHEMA): {"department": "duplicate"}}),
    ] {
        let mut payload = create.clone();
        payload
            .as_object_mut()
            .unwrap()
            .extend(invalid.as_object().unwrap().clone());
        custom_user_request(
            &app,
            Method::POST,
            USERS,
            payload,
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
    }
    custom_user_request(
        &other_scope,
        Method::POST,
        USERS,
        create.clone(),
        None,
        StatusCode::BAD_REQUEST,
    )
    .await;
    let (tag, created) =
        custom_user_request(&app, Method::POST, USERS, create, None, StatusCode::CREATED).await;
    let tag = tag.unwrap();
    let id = created["id"].as_str().unwrap();
    let uri = format!("{USERS}/{id}");
    assert_eq!(
        created["schemas"],
        json!([CORE_USER_SCHEMA, ENTERPRISE_USER_SCHEMA, CUSTOM_URN])
    );
    assert_eq!(created["meta"]["version"], tag);
    assert_eq!(created[CUSTOM_URN]["memo"], "by request");
    assert_eq!(created[ENTERPRISE_USER_SCHEMA]["department"], "Engineering");
    assert!(created.get(ENTERPRISE_ALIAS).is_none());
    assert!(created.get(CUSTOM_ALIAS).is_none());
    assert!(created[CUSTOM_URN].get("secret").is_none());
    let (_, full) =
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await;
    assert_eq!(
        full[CUSTOM_URN],
        json!({"label": "Ops", "badges": [1, 2], "enabled": false, "score": 2.5,
          "expires": "2031-01-02T03:04:05Z", "picture": "-w", "link": "/Users/123", "key": "once"})
    );
    let (_, selected) = custom_user_request(
        &app,
        Method::GET,
        &format!("{uri}?attributes={CUSTOM_URN}:memo,{CUSTOM_URN}:secret"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        selected[CUSTOM_URN],
        json!({"memo": "by request", "enabled": false})
    );

    assert_custom_search_selection(&app).await;

    let (_, list) = custom_user_request(
        &app,
        Method::GET,
        &format!(
            "{USERS}?filter={}:LaBeL%20eq%20%22Ops%22",
            CUSTOM_URN.to_ascii_uppercase()
        ),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(list["totalResults"], 1);
    assert_eq!(list["Resources"][0], full);

    for extension in [
        json!({"badges": [1]}),
        json!({"label": "x", "badges": [1.5]}),
        json!({"label": "x", "enabled": "true"}),
        json!({"label": "x", "expires": "2025-02-30T00:00:00Z"}),
        json!({"label": "x", "picture": "%%%"}),
        json!({"label": "x", "link": "http://"}),
        json!({"label": "x", "other": "unknown"}),
        json!({"label": "x", "LABEL": "duplicate"}),
        json!(["positionally invalid"]),
        Value::Null,
    ] {
        custom_user_request(
            &app,
            Method::POST,
            USERS,
            json!({"userName": "not-created", (CUSTOM_URN): extension}),
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
    }
    for path in [format!("{CUSTOM_URN}:label"), CUSTOM_URN.into()] {
        custom_user_request(&app, Method::PATCH, &uri, json!({"Operations": [
            {"op": "replace", "path": "userName", "value": "not-committed"}, {"op": "remove", "path": path}
        ]}), Some(&tag), StatusCode::BAD_REQUEST).await;
    }
    custom_user_request(
        &app,
        Method::PUT,
        &uri,
        json!({"userName": "not-committed", (CUSTOM_URN): {"label": "Ops", "key": "changed"}}),
        Some(&tag),
        StatusCode::BAD_REQUEST,
    )
    .await;

    let (updated_tag, updated) = custom_user_request(
        &app,
        Method::PATCH,
        &uri,
        json!({"Operations": [
            {"op": "add", "path": format!("{CUSTOM_URN}:badges"), "value": [3]},
            {"op": "replace", "value": {(CUSTOM_URN): {"memo": "explicit edit"}}},
            {"op": "remove", "path": format!("{CUSTOM_URN}:score")}
        ]}),
        Some(&tag),
        StatusCode::OK,
    )
    .await;
    let updated_tag = updated_tag.unwrap();
    assert_ne!(tag, updated_tag);
    assert_eq!(updated["userName"], "custom");
    assert_eq!(updated[CUSTOM_URN]["badges"], json!([1, 2, 3]));
    assert_eq!(updated[CUSTOM_URN]["memo"], "explicit edit");
    assert!(updated[CUSTOM_URN].get("score").is_none());

    let (_, bulk) = custom_user_request(&app, Method::POST, "/scim/v2/Bulk", json!({"schemas": [BULK_REQUEST_SCHEMA], "failOnErrors": 0, "Operations": [
        {"method": "PUT", "path": format!("/Users/{id}"), "version": tag, "data": {"userName": "stale"}},
        {"method": "PUT", "path": format!("/Users/{id}"), "version": updated_tag,
            "data": {"userName": "custom", (CUSTOM_URN): {"label": "Platform"}}},
        {"method": "PATCH", "path": format!("/Users/{id}"), "data": {"Operations": [
            {"op": "replace", "path": format!("{CUSTOM_URN}:secret"), "value": "new private value"}]}},
        {"method": "POST", "path": "/Users", "bulkId": "other", "data": {"userName": "other", (CUSTOM_URN): {"label": "new"}}}
    ]}), None, StatusCode::OK).await;
    let operations = bulk["Operations"].as_array().unwrap();
    assert_eq!(
        operations
            .iter()
            .map(|op| op["status"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["412", "200", "200", "201"]
    );
    assert_ne!(
        operations[1]["response"]["meta"]["version"],
        operations[2]["response"]["meta"]["version"]
    );
    let attrs = &operations[2]["response"][CUSTOM_URN];
    assert_eq!(attrs["label"], "Platform");
    assert_eq!(attrs["badges"], json!([1, 2, 3]));
    assert!(attrs.get("secret").is_none());
    let stored = repo.get_scim_user(id).await.unwrap().unwrap();
    assert_eq!(
        stored.custom_attributes[&CUSTOM_URN.to_ascii_lowercase()]["secret"],
        "new private value"
    );
    drop((app, other_scope, repo));
    let reopened = FileRepository::new(dir.join("store.json").to_str().unwrap())
        .await
        .unwrap();
    assert_eq!(reopened.get_scim_user(id).await.unwrap(), Some(stored));
    drop(reopened);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn custom_user_schema_case_variant_paths_resolve_one_schema_with_canonical_output() {
    use serde_json::{Value, json};
    const USERS: &str = "/scim/v2/Users";
    let mut schema = custom_schema(CUSTOM_URN, "Custom", "label");
    schema
        .attributes
        .extend(custom_schema(CUSTOM_URN, "Custom", "region").attributes);
    let (app, repo, dir) = setup_custom_users(schema).await;
    let variant = CUSTOM_URN.to_ascii_uppercase();

    let (_, created) = custom_user_request(
        &app,
        Method::POST,
        USERS,
        json!({"userName": "case-variant", (CUSTOM_URN): {"label": "Ops", "region": "East"}}),
        None,
        StatusCode::CREATED,
    )
    .await;
    assert_eq!(
        created[CUSTOM_URN],
        json!({"label": "Ops", "region": "East"})
    );
    assert!(created.get(&variant).is_none(), "{created}");
    let id = created["id"].as_str().unwrap();
    let uri = format!("{USERS}/{id}");

    let (_, selected) = custom_user_request(
        &app,
        Method::GET,
        &format!("{uri}?attributes={variant}:LABEL"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(selected[CUSTOM_URN], json!({"label": "Ops"}));
    assert!(selected.get(&variant).is_none(), "{selected}");
    assert_eq!(selected["schemas"], json!([CORE_USER_SCHEMA, CUSTOM_URN]));

    let (_, whole) = custom_user_request(
        &app,
        Method::GET,
        &format!("{uri}?attributes={variant}"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(whole[CUSTOM_URN], json!({"label": "Ops", "region": "East"}));
    assert!(whole.get(&variant).is_none(), "{whole}");

    let (_, patched) = custom_user_request(
        &app,
        Method::PATCH,
        &uri,
        json!({"Operations": [
            {"op": "replace", "path": format!("{variant}:LABEL"), "value": "Platform"},
            {"op": "replace", "path": format!("{variant}:rEgIoN"), "value": "West"}
        ]}),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        patched[CUSTOM_URN],
        json!({"label": "Platform", "region": "West"})
    );
    assert!(patched.get(&variant).is_none(), "{patched}");
    assert_eq!(patched["schemas"], json!([CORE_USER_SCHEMA, CUSTOM_URN]));

    let (_, page) = custom_user_request(
        &app,
        Method::GET,
        &format!("{USERS}?filter={variant}:rEgIoN%20eq%20%22West%22"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(page["totalResults"], 1);
    let resource = &page["Resources"][0];
    assert_eq!(
        resource[CUSTOM_URN],
        json!({"label": "Platform", "region": "West"})
    );
    assert!(resource.get(&variant).is_none(), "{page}");

    let stored = repo.get_scim_user(id).await.unwrap().unwrap();
    assert_eq!(stored.custom_attributes.len(), 1);
    let stored_attrs = &stored.custom_attributes[&CUSTOM_URN.to_ascii_lowercase()];
    assert_eq!(stored_attrs["label"], "Platform");
    assert_eq!(stored_attrs["region"], "West");
    drop((app, repo));
    std::fs::remove_dir_all(dir).unwrap();
}
