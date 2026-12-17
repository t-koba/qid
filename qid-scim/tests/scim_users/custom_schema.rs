use super::support::*;

#[test]
fn scim_custom_schema_config_rejects_ambiguous_or_unsupported_definitions() {
    let mut config = scim_test_config();
    config.realms.truncate(1);
    config.realms[0].issuer = "https://id.example.com/realms/corp".into();
    config.realms[0].protocols.scim.enabled = true;
    let valid = custom_schema(CUSTOM_URN, "Custom", "customAttr");
    let lower = custom_schema(LOWER_CUSTOM_URN, "Other", "customAttr");
    config.realms[0].protocols.scim.custom_schemas = vec![
        qid_core::config::CustomScimSchemaConfig {
            storage_key: Some("custom-key".into()),
            ..valid.clone()
        },
        custom_schema(CUSTOM_DISCOVERY_URN, "Profile", "label"),
    ];
    config.validate().unwrap();

    // Disabled protocol configuration is still validated.
    config.realms[0].protocols.scim.enabled = false;
    let mut lower_with_distinct_key = lower.clone();
    lower_with_distinct_key.storage_key = Some("custom-case-variant".into());
    let mut invalid = vec![
        (vec![valid.clone(), lower], "schema URN"),
        (vec![valid.clone(), lower_with_distinct_key], "schema URN"),
    ];
    let mut duplicate_key = custom_schema(CUSTOM_DISCOVERY_URN, "Profile", "label");
    duplicate_key.storage_key = Some(LOWER_CUSTOM_URN.into());
    invalid.push((vec![valid.clone(), duplicate_key], "unique storage key"));
    for key in [
        "",
        " ",
        "surrounding ",
        "tab\tkey",
        "quote\"key",
        "slash\\key",
    ] {
        let mut schema = valid.clone();
        schema.storage_key = Some(key.into());
        invalid.push((vec![schema], "non-blank storage key"));
    }
    for id in [
        "urn:x:bad",
        "urn:example:",
        "urn:example:bad%q",
        CORE_USER_SCHEMA,
        ENTERPRISE_USER_SCHEMA,
        &ENTERPRISE_USER_SCHEMA.to_ascii_uppercase(),
    ] {
        invalid.push((
            vec![custom_schema(id, "Custom", "customAttr")],
            "schema URN",
        ));
    }
    invalid.push((
        vec![
            valid.clone(),
            custom_schema(CUSTOM_ALIAS, "Duplicate", "ok"),
        ],
        "schema URN",
    ));
    invalid.push((
        vec![
            custom_schema(CUSTOM_DISCOVERY_URN, "Profile", "label"),
            custom_schema("urn:example:Profile/Region%2fUnit", "Duplicate", "ok"),
        ],
        "schema URN",
    ));
    invalid.push((
        vec![
            valid.clone(),
            custom_schema(&format!("{CUSTOM_URN}:customAttr"), "Collision", "ok"),
        ],
        "attribute path",
    ));
    invalid.push((vec![custom_schema(CUSTOM_URN, " ", "ok")], "schema name"));
    invalid.push((
        vec![custom_schema(CUSTOM_URN, "Custom", "invalid.name")],
        "attribute name",
    ));
    let mut duplicate = valid.clone();
    duplicate
        .attributes
        .push(qid_core::config::CustomScimAttributeConfig {
            name: "CUSTOMATTR".into(),
            ..valid.attributes[0].clone()
        });
    invalid.push((vec![duplicate], "attribute name"));
    for (field, value, detail) in [
        ("type", "complex", "subattributes"),
        ("type", "number", "type"),
        ("mutability", "ignored", "mutability"),
        ("returned", "ignored", "returned"),
        ("mutability", "writeOnly", "returned"),
    ] {
        let mut schema = valid.clone();
        let attr = &mut schema.attributes[0];
        *match field {
            "type" => &mut attr.r#type,
            "mutability" => &mut attr.mutability,
            _ => &mut attr.returned,
        } = value.into();
        invalid.push((vec![schema], detail));
    }
    for (schemas, detail) in invalid {
        config.realms[0].protocols.scim.custom_schemas = schemas;
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains(detail), "{detail}: {error}");
    }
}

#[tokio::test]
async fn scim_discovery_custom_lookup_decodes_one_segment_in_the_authenticated_realm() {
    let (app, _, dir) =
        setup_custom_users(custom_schema(CUSTOM_DISCOVERY_URN, "Profile", "label")).await;
    // The path escape %2F represents a slash, but %252F represents the literal %2F in the URN.
    let detail = "Schemas/urn%3Aexample%3AProfile%2FRegion%252FUnit";
    let uri = format!("/scim/v2/{detail}");
    let schemas = get_json(&app, "/scim/v2/Schemas", Some("corp")).await;
    let advertised = schemas["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == CUSTOM_DISCOVERY_URN)
        .unwrap();
    assert_eq!(
        advertised["schemas"],
        serde_json::json!(["urn:ietf:params:scim:schemas:core:2.0:Schema"])
    );
    assert_eq!(&get_json(&app, &uri, Some("corp")).await, advertised);
    assert_eq!(
        &get_json(
            &app,
            "/scim/v2/Schemas/URN:EXAMPLE:Profile%2FRegion%252fUnit",
            Some("corp")
        )
        .await,
        advertised
    );
    for id in [
        "urn:example:profile%2FRegion%252FUnit",
        "urn:example:Profile%2FRegion%2FUnit",
    ] {
        assert_scim_discovery_not_found(&app, &format!("Schemas/{id}"), "corp").await;
    }
    assert_scim_discovery_not_found(&app, &format!("{detail}?realm=corp"), "other").await;

    for realm in ["corp", "other"] {
        let types = get_json(&app, "/scim/v2/ResourceTypes", Some(realm)).await;
        let advertised_user = types["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == "User")
            .unwrap();
        let user = get_json(&app, "/scim/v2/ResourceTypes/User?realm=corp", Some(realm)).await;
        assert_eq!(
            user["schemas"],
            serde_json::json!(["urn:ietf:params:scim:schemas:core:2.0:ResourceType"])
        );
        assert_eq!(user["name"], "User");
        assert_eq!(&user, advertised_user);
        let custom_extension =
            serde_json::json!({"schema": CUSTOM_DISCOVERY_URN, "required": false});
        assert_eq!(
            user["schemaExtensions"]
                .as_array()
                .unwrap()
                .contains(&custom_extension),
            realm == "corp"
        );
    }
    drop(app);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn scim_decimal_attributes_distinguish_objects_from_numbers() {
    use serde_json::{Value, json};

    let mut schema = custom_schema(CUSTOM_URN, "Custom", "score");
    schema.attributes[0].r#type = "decimal".into();
    let (app, _, dir) = setup_custom_users(schema).await;
    let marker = json!({"$serde_json::private::Number": "1.0"});
    let exact_decimal = |digit| {
        format!("9007199254740992.00000000000000000{digit}")
            .parse::<serde_json::Number>()
            .unwrap()
    };
    let user = |score| json!({"userName": "decimals", (CUSTOM_URN): {"score": score}});
    let patch = |score| {
        json!({"Operations": [{
            "op": "replace", "path": format!("{CUSTOM_URN}:score"), "value": score
        }]})
    };
    let mut uri = "/scim/v2/Users".to_owned();
    for (index, method) in [Method::POST, Method::PUT, Method::PATCH]
        .into_iter()
        .enumerate()
    {
        let number = exact_decimal(index + 1);
        let payload = |score| {
            if method == Method::PATCH {
                patch(score)
            } else {
                user(score)
            }
        };
        let (_, rejected) = custom_user_request(
            &app,
            method.clone(),
            &uri,
            payload(marker.clone()),
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert!(
            rejected
                .to_string()
                .contains("invalid SCIM custom attribute value"),
            "{rejected}"
        );
        let expected = if method == Method::POST {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        };
        let (_, accepted) = custom_user_request(
            &app,
            method.clone(),
            &uri,
            payload(Value::Number(number.clone())),
            None,
            expected,
        )
        .await;
        assert_eq!(accepted[CUSTOM_URN]["score"].as_number(), Some(&number));
        if method == Method::POST {
            uri.push('/');
            uri.push_str(accepted["id"].as_str().unwrap());
        }
    }

    let number = exact_decimal(4);
    let path = uri.strip_prefix("/scim/v2").unwrap();
    let bulk = version_test_bulk(
        &app,
        json!({"failOnErrors": 0, "Operations": [
            {"method": "POST", "path": "/Users", "bulkId": "bad", "data": user(marker.clone())},
            {"method": "PUT", "path": path, "data": user(marker.clone())},
            {"method": "PATCH", "path": path, "data": patch(marker)},
            {"method": "PATCH", "path": path, "data": patch(Value::Number(number.clone()))}
        ]}),
    )
    .await;
    let results = bulk["Operations"].as_array().unwrap();
    assert_eq!(results.len(), 4);
    for result in &results[..3] {
        assert_eq!(result["status"], "400", "{result}");
        assert!(
            result["response"]["detail"]
                .as_str()
                .unwrap()
                .contains("invalid SCIM custom attribute value"),
            "{result}"
        );
    }
    assert_eq!(results[3]["status"], "200", "{bulk}");
    let stored = version_test_get(&app, &uri).await;
    assert_eq!(stored[CUSTOM_URN]["score"].as_number(), Some(&number));
    drop(app);
    std::fs::remove_dir_all(dir).unwrap();
}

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

#[tokio::test]
async fn legacy_lowercase_custom_storage_stays_visible_and_filterable() {
    use qid_core::models::ScimUser;
    use serde_json::{Value, json};
    const USERS: &str = "/scim/v2/Users";
    let schema = custom_schema(CUSTOM_URN, "Custom", "label");
    let (app, repo, dir) = setup_custom_users(schema).await;
    // A pre-change row stores the lowercased schema URN.
    let legacy_key = CUSTOM_URN.to_ascii_lowercase();
    assert_ne!(legacy_key, CUSTOM_URN);
    repo.create_scim_user(&ScimUser {
        id: "legacy-1".into(),
        realm_id: "corp".into(),
        user_name: "legacy".into(),
        external_id: None,
        name_json: json!({}),
        emails_json: json!([]),
        enterprise_json: json!({}),
        custom_attributes: serde_json::from_value(
            json!({(legacy_key.as_str()): {"label": "legacy"}}),
        )
        .unwrap(),
        directory_provider_id: None,
        deprovisioned_at: None,
        active: true,
    })
    .await
    .unwrap();
    // The wire keeps the canonical spelling, not the storage key.
    let (_, got) = custom_user_request(
        &app,
        Method::GET,
        &format!("{USERS}/legacy-1"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(got[CUSTOM_URN]["label"], "legacy");
    assert!(
        got.get(&legacy_key).is_none(),
        "SCIM output must use the canonical schema ID"
    );
    // Canonical and alias filter spellings both match the legacy row.
    for filter in [
        format!("{CUSTOM_URN}:label%20eq%20%22legacy%22"),
        format!(
            "{}:LABEL%20eq%20%22legacy%22",
            CUSTOM_URN.to_ascii_uppercase()
        ),
    ] {
        let (_, page) = custom_user_request(
            &app,
            Method::GET,
            &format!("{USERS}?filter={filter}"),
            Value::Null,
            None,
            StatusCode::OK,
        )
        .await;
        assert_eq!(page["totalResults"], 1, "{filter}");
        assert_eq!(page["Resources"][0]["id"], "legacy-1");
        assert_eq!(page["Resources"][0][CUSTOM_URN]["label"], "legacy");
    }
    // New writes preserve the lowercase storage key for a unique spelling.
    let (_, created) = custom_user_request(
        &app,
        Method::POST,
        USERS,
        json!({"userName": "fresh", (CUSTOM_URN): {"label": "fresh" }}),
        None,
        StatusCode::CREATED,
    )
    .await;
    let fresh_id = created["id"].as_str().unwrap();
    assert_eq!(created[CUSTOM_URN]["label"], "fresh");
    let stored = repo.get_scim_user(fresh_id).await.unwrap().unwrap();
    assert_eq!(
        stored.custom_attributes[&legacy_key]["label"], "fresh",
        "single-schema writes must keep the legacy lowercase key"
    );
    assert!(
        !stored.custom_attributes.contains_key(CUSTOM_URN),
        "single-schema storage must not duplicate the canonical key"
    );
    drop((app, repo));
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn custom_storage_keys_preserve_ownership_across_schema_changes() {
    use serde_json::{Value, json};
    const USERS: &str = "/scim/v2/Users";
    let mut upper = custom_schema(CUSTOM_URN, "Upper", "label");
    upper
        .attributes
        .extend(custom_schema(CUSTOM_URN, "Upper", "staffCode").attributes);
    let (initial, fixture) = setup_custom_sql_users(upper.clone()).await;
    // Write a row before configuring either explicit key.
    let (_, legacy) = custom_user_request(
        &initial,
        Method::POST,
        USERS,
        json!({"userName": "legacy", (CUSTOM_URN): {"label": "legacy", "staffCode": "A1"}}),
        None,
        StatusCode::CREATED,
    )
    .await;
    drop(initial);
    let legacy_id = legacy["id"].as_str().unwrap();
    let legacy_uri = format!("{USERS}/{legacy_id}");

    upper.storage_key = Some(LOWER_CUSTOM_URN.into());
    let upper_only = upper.clone();
    // Share the label attribute so reading from the wrong storage key would expose it.
    const SECOND_CUSTOM_URN: &str = "urn:example:Second";
    let mut second = custom_schema(SECOND_CUSTOM_URN, "Second", "label");
    second.storage_key = Some("second-custom-key".into());
    let app = custom_user_app(fixture.repo.clone(), vec![upper, second.clone()]);
    let (_, got) = custom_user_request(
        &app,
        Method::GET,
        &legacy_uri,
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(got[CUSTOM_URN], legacy[CUSTOM_URN]);
    assert!(got.get(SECOND_CUSTOM_URN).is_none(), "{got}");
    // staffCode resolves only to Upper; Second has no stored values for this row.
    let (_, page) = custom_user_request(
        &app,
        Method::GET,
        &format!("{USERS}?filter={CUSTOM_URN}:staffCode%20eq%20%22A1%22"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(page["totalResults"], 1);
    assert_eq!(page["Resources"][0]["id"], legacy_id);
    assert_eq!(page["Resources"][0][CUSTOM_URN], legacy[CUSTOM_URN]);
    assert!(page["Resources"][0].get(SECOND_CUSTOM_URN).is_none());

    let (_, fresh) = custom_user_request(
        &app,
        Method::POST,
        USERS,
        json!({"userName": "fresh", (SECOND_CUSTOM_URN): {"label": "fresh"}}),
        None,
        StatusCode::CREATED,
    )
    .await;
    assert_eq!(fresh[SECOND_CUSTOM_URN]["label"], "fresh");
    let (_, upper_fresh) = custom_user_request(
        &app,
        Method::POST,
        USERS,
        json!({"userName": "upper-fresh", (CUSTOM_URN): {"label": "upper", "staffCode": "B2"}}),
        None,
        StatusCode::CREATED,
    )
    .await;
    drop(app);

    // Removing Second does not change Upper's explicit key or hide data written
    // while both schemas were configured.
    let app = custom_user_app(fixture.repo.clone(), vec![upper_only]);
    let upper_uri = format!("{USERS}/{}", upper_fresh["id"].as_str().unwrap());
    let (_, got) = custom_user_request(
        &app,
        Method::GET,
        &upper_uri,
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(got[CUSTOM_URN]["label"], "upper");
    assert!(got.get(SECOND_CUSTOM_URN).is_none(), "{got}");
    let (_, page) = custom_user_request(
        &app,
        Method::GET,
        &format!("{USERS}?filter={CUSTOM_URN}:staffCode%20eq%20%22B2%22"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(page["totalResults"], 1);
    assert_eq!(page["Resources"][0]["id"], upper_fresh["id"]);
    drop(app);

    // Remove Upper without changing Second's configuration. The old key must
    // not be inherited, and data written to Second's explicit key must match.
    let app = custom_user_app(fixture.repo.clone(), vec![second]);
    let (_, got) = custom_user_request(
        &app,
        Method::GET,
        &legacy_uri,
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert!(got.get(SECOND_CUSTOM_URN).is_none(), "{got}");
    for (label, count) in [("legacy", 0), ("fresh", 1)] {
        let (_, page) = custom_user_request(
            &app,
            Method::GET,
            &format!("{USERS}?filter={SECOND_CUSTOM_URN}:label%20eq%20%22{label}%22"),
            Value::Null,
            None,
            StatusCode::OK,
        )
        .await;
        assert_eq!(page["totalResults"], count, "{label}: {page}");
        if count == 1 {
            assert_eq!(page["Resources"][0]["id"], fresh["id"]);
            assert_eq!(page["Resources"][0][SECOND_CUSTOM_URN]["label"], "fresh");
        }
    }
    drop(app);
    fixture.cleanup().await;
}

#[tokio::test]
async fn direct_write_projection_only_changes_the_response_body() {
    use serde_json::json;
    let (app, _, dir) = setup_custom_users(search_projection_schema()).await;
    let write =
        async |method, path: String, body| realm_request(&app, method, &path, "corp", body).await;
    for (collection, name, payload) in [
        (
            "Users",
            "userName",
            json!({"userName":"first", "schemas":[CORE_USER_SCHEMA,CUSTOM_URN],
            (CUSTOM_URN):{"label":"stored", "enabled":true, "memo":"saved", "secret":"hidden"}}),
        ),
        ("Groups", "displayName", json!({"displayName":"first"})),
    ] {
        let response = write(Method::POST, format!("{collection}?attributes=id"), payload).await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let location = response.headers()[LOCATION].to_str().unwrap().to_owned();
        let etag = response.headers()[ETAG].clone();
        let created = response_json(response).await;
        assert!(created.get(name).is_none());
        if collection == "Users" {
            assert_eq!(created[CUSTOM_URN], json!({"enabled":true}));
        }
        let path = format!("{collection}/{}", created["id"].as_str().unwrap());
        assert_eq!(location, format!("/scim/v2/{path}"));
        let full = get_json(&app, &location, Some("corp")).await;
        assert_eq!(full[name], "first");
        assert_eq!(full["meta"]["version"], etag.to_str().unwrap());

        let put = json!({(name):"second"});
        let response = write(
            Method::PUT,
            format!("{path}?excludedAttributes={name}"),
            put,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response_json(response).await.get(name).is_none());

        let patch = json!({"Operations":[{"op":"replace","path":name,"value":"third"}]});
        let response = write(
            Method::PATCH,
            format!("{path}?attributes=unknown"),
            patch.clone(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            get_json(&app, &location, Some("corp")).await[name],
            "second"
        );
        let selected = if collection == "Users" {
            CUSTOM_URN
        } else {
            "id"
        };
        let response = write(
            Method::PATCH,
            format!("{path}?attributes={selected}"),
            patch,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let patched = response_json(response).await;
        assert!(patched.get(name).is_none());
        if collection == "Users" {
            assert_eq!(
                patched[CUSTOM_URN],
                json!({"enabled":true, "memo":"saved", "label":"stored"})
            );
        }
        assert_eq!(get_json(&app, &location, Some("corp")).await[name], "third");
    }
    drop(app);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn configured_custom_user_get_projection_works_on_file() {
    let (app, _, dir) = setup_custom_users(search_projection_schema()).await;
    assert_custom_user_get_selection(&app).await;
    drop(app);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn configured_custom_user_get_projection_works_on_sqlite() {
    let (app, fixture) = setup_custom_sql_users(search_projection_schema()).await;
    assert_custom_user_get_selection(&app).await;
    drop(app);
    fixture.cleanup().await;
}

#[tokio::test]
async fn configured_custom_user_search_projection_works_on_sqlite() {
    let (app, fixture) = setup_custom_sql_users(search_projection_schema()).await;
    assert_custom_search_selection(&app).await;
    drop(app);
    fixture.cleanup().await;
}

#[tokio::test]
async fn custom_user_writes_validate_required_and_read_only_attributes() {
    use serde_json::{Value, json};
    const USERS: &str = "/scim/v2/Users";
    let mut schema = custom_schema(CUSTOM_URN, "Custom", "label");
    schema.attributes[0].required = true;
    let mut server = custom_schema(CUSTOM_URN, "Custom", "server")
        .attributes
        .remove(0);
    server.mutability = "readOnly".into();
    schema.attributes.push(server);
    let (app, repo, dir) = setup_custom_users(schema).await;

    let (_, created) = custom_user_request(
        &app,
        Method::POST,
        USERS,
        json!({"userName": "custom", (CUSTOM_URN): {"label": "Ops", "SERVER": 123}}),
        None,
        StatusCode::CREATED,
    )
    .await;
    assert_eq!(created[CUSTOM_URN], json!({"label": "Ops"}));
    let id = created["id"].as_str().unwrap();
    let uri = format!("{USERS}/{id}");
    let mut stored = repo.get_scim_user(id).await.unwrap().unwrap();
    let attrs = stored
        .custom_attributes
        .get_mut(&CUSTOM_URN.to_ascii_lowercase())
        .unwrap();
    assert_eq!(attrs.insert("server".into(), json!("owned")), None);
    repo.update_scim_user(&stored).await.unwrap();

    let (tag, preserved) = custom_user_request(
        &app,
        Method::PUT,
        &uri,
        json!({"userName": "custom"}),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        preserved[CUSTOM_URN],
        json!({"label": "Ops", "server": "owned"})
    );

    let (tag, updated) = custom_user_request(
        &app,
        Method::PUT,
        &uri,
        json!({"userName": "custom", (CUSTOM_URN): {"label": "Platform", "server": "forged"}}),
        tag.as_deref(),
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        updated[CUSTOM_URN],
        json!({"label": "Platform", "server": "owned"})
    );
    let stored = repo.get_scim_user(id).await.unwrap().unwrap();
    assert_eq!(
        stored.custom_attributes[&CUSTOM_URN.to_ascii_lowercase()]["server"],
        "owned"
    );

    for body in [
        json!({"userName": "not-committed", (CUSTOM_URN): {}}),
        json!({"userName": "not-committed", "schemas": [CORE_USER_SCHEMA, CUSTOM_URN]}),
    ] {
        let (_, error) = custom_user_request(
            &app,
            Method::PUT,
            &uri,
            body,
            tag.as_deref(),
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_scim_error_body(&error, Some("missing required SCIM custom attribute"));
    }
    let server_path = format!("{CUSTOM_URN}:server");
    for op in [
        json!({"op": "replace", "path": server_path, "value": "forged"}),
        json!({"op": "remove", "path": server_path}),
        json!({"op": "add", "value": {(CUSTOM_URN): {"server": "forged"}}}),
        json!({"op": "replace", "path": CUSTOM_URN, "value": {"label": "not-committed"}}),
    ] {
        let (_, error) = custom_user_request(
            &app,
            Method::PATCH,
            &uri,
            json!({"Operations": [op]}),
            tag.as_deref(),
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_scim_error_body(&error, Some("SCIM custom attribute is not mutable"));
    }
    assert_eq!(repo.get_scim_user(id).await.unwrap(), Some(stored));
    assert_eq!(
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await,
        (tag, updated)
    );
    drop((app, repo));
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn scim_rejects_unsupported_user_extensions_on_post() {
    let (app, repo, _path) = setup_with_store().await;
    let before = repo.list_scim_users(&"corp".into()).await.unwrap().len();
    for body in [
        format!(
            r#"{{"realm":"corp","userName":"custom@example.com","{CUSTOM_URN}":{{"customAttr":"x"}}}}"#
        ),
        format!(
            r#"{{"realm":"corp","userName":"custom@example.com","schemas":["urn:ietf:params:scim:schemas:core:2.0:User","{CUSTOM_URN}"]}}"#
        ),
    ] {
        let (status, json) = post_user(&app, &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_scim_error_body(&json, Some(UNSUPPORTED_ERROR));
        assert!(
            !json.to_string().contains(CUSTOM_URN),
            "error must not echo values: {json}"
        );
    }
    assert_eq!(
        repo.list_scim_users(&"corp".into()).await.unwrap().len(),
        before,
        "rejected POST must persist nothing"
    );

    let (status, created) = post_user(
        &app,
        r#"{"realm":"corp","userName":"supported@example.com","schemas":["urn:ietf:params:scim:schemas:core:2.0:User","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"Engineering"}}"#,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created[ENTERPRISE_USER_SCHEMA]["department"], "Engineering");
}

#[tokio::test]
async fn scim_rejects_unsupported_user_extensions_on_put() {
    let (app, repo, _path) = setup_with_store().await;
    let (_, created) = post_user(&app, r#"{"realm":"corp","userName":"put@example.com"}"#).await;
    let id = created["id"].as_str().unwrap().to_string();
    let version = created["meta"]["version"].as_str().unwrap().to_string();
    for body in [
        format!(
            r#"{{"realm":"corp","userName":"put@example.com","{CUSTOM_URN}":{{"customAttr":"x"}}}}"#
        ),
        format!(
            r#"{{"realm":"corp","userName":"put@example.com","schemas":["urn:ietf:params:scim:schemas:core:2.0:User","{CUSTOM_URN}"]}}"#
        ),
    ] {
        let request = Request::builder()
            .method(Method::PUT)
            .uri(format!("/scim/v2/Users/{id}"))
            .header("Content-Type", "application/json")
            .header(IF_MATCH, &version)
            .body(Body::from(body))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = response_json(response).await;
        assert_eq!(
            json["schemas"],
            serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );
        assert_eq!(json["status"], "400");
        assert_eq!(json["detail"], UNSUPPORTED_ERROR);
        assert!(!json.to_string().contains(CUSTOM_URN));
    }
    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.user_name, "put@example.com");
    let get = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let get_response = app.clone().oneshot(get).await.unwrap();
    assert_eq!(
        get_response.headers().get(ETAG).unwrap().to_str().unwrap(),
        version,
        "rejected PUT must not change the version"
    );
}

#[tokio::test]
async fn scim_bulk_rejects_unsupported_user_extensions() {
    let (app, repo, _path) = setup_with_store().await;
    let before = repo.list_scim_users(&"corp".into()).await.unwrap().len();
    let bulk = format!(
        r#"{{"schemas":["{BULK_REQUEST_SCHEMA}"],"failOnErrors":0,"Operations":[{{"method":"POST","path":"/Users","bulkId":"bad","data":{{"realm":"corp","userName":"bulk-custom@example.com","{CUSTOM_URN}":{{"customAttr":"x"}}}}}},{{"method":"POST","path":"/Users","bulkId":"good","data":{{"realm":"corp","userName":"bulk-ok@example.com"}}}}]}}"#
    );
    let request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(bulk))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = response_json(response).await;
    assert_eq!(json["Operations"][0]["status"], "400");
    assert_eq!(
        json["Operations"][0]["response"]["detail"],
        format!("bad request: {UNSUPPORTED_ERROR}")
    );
    assert!(!json.to_string().contains(CUSTOM_URN));
    assert_eq!(json["Operations"][1]["status"], "201");
    let users = repo.list_scim_users(&"corp".into()).await.unwrap();
    assert_eq!(users.len(), before + 1);
    assert!(users.iter().any(|u| u.user_name == "bulk-ok@example.com"));
    assert!(
        users
            .iter()
            .all(|u| u.user_name != "bulk-custom@example.com"),
        "rejected Bulk user must persist nothing"
    );
}

#[tokio::test]
async fn scim_patch_rejects_custom_extension_without_partial_mutation() {
    let (app, repo, _path) = setup_with_store().await;
    let (_, created) = post_user(&app, r#"{"realm":"corp","userName":"patch@example.com"}"#).await;
    let id = created["id"].as_str().unwrap().to_string();
    let version = created["meta"]["version"].as_str().unwrap().to_string();

    let custom_path = format!(
        r#"{{"Operations":[{{"op":"replace","path":"userName","value":"changed@example.com"}},{{"op":"replace","path":"{CUSTOM_URN}:customAttr","value":"x"}}]}}"#
    );
    let request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .header(IF_MATCH, &version)
        .body(Body::from(custom_path))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let json = response_json(response).await;
    assert_scim_error_body(&json, Some(UNSUPPORTED_ERROR));
    assert!(!json.to_string().contains(CUSTOM_URN));

    let pathless = format!(
        r#"{{"Operations":[{{"op":"replace","path":"userName","value":"changed@example.com"}},{{"op":"add","value":{{"{CUSTOM_URN}":{{"customAttr":"x"}}}}}}]}}"#
    );
    let request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .header(IF_MATCH, &version)
        .body(Body::from(pathless))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let json = response_json(response).await;
    assert!(!json.to_string().contains(CUSTOM_URN));

    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.user_name, "patch@example.com");
    let get = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let get_response = app.oneshot(get).await.unwrap();
    assert_eq!(
        get_response.headers().get(ETAG).unwrap().to_str().unwrap(),
        version,
        "rejected PATCH must not change the version"
    );
}

fn search_projection_schema() -> qid_core::config::CustomScimSchemaConfig {
    let mut schema = custom_schema(CUSTOM_URN, "Profile", "label");
    schema.attributes[0].required = true;
    for (name, ty, mutability, returned) in [
        ("enabled", "boolean", "", "always"),
        ("memo", "string", "", "request"),
        ("secret", "string", "writeOnly", ""),
    ] {
        schema
            .attributes
            .push(qid_core::config::CustomScimAttributeConfig {
                name: name.into(),
                r#type: ty.into(),
                multi_valued: false,
                required: false,
                case_exact: false,
                mutability: mutability.into(),
                returned: returned.into(),
            });
    }
    schema
}

const LOWER_CUSTOM_URN: &str = "urn:example:custom";

async fn assert_custom_user_get_selection(app: &Router) {
    use serde_json::{Value, json};

    let (_, created) = custom_user_request(
        app,
        Method::POST,
        "/scim/v2/Users",
        json!({
            "userName": "get-projection",
            "name": {"givenName": "Ada", "familyName": "Lovelace"},
            "emails": [{"value": "ada@example.test"}],
            "schemas": [CORE_USER_SCHEMA, ENTERPRISE_USER_SCHEMA, CUSTOM_URN],
            (ENTERPRISE_USER_SCHEMA): {"department": "Search Team"},
            (CUSTOM_URN): {
                "label": "Profile",
                "enabled": false,
                "memo": "requested",
                "secret": "private"
            }
        }),
        None,
        StatusCode::CREATED,
    )
    .await;
    let id = created["id"].as_str().unwrap();
    let uri = format!("/scim/v2/Users/{id}");

    let (_, selected) = custom_user_request(
        app,
        Method::GET,
        &format!("{uri}?attributes=userName"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(selected["id"], id);
    assert_eq!(selected["userName"], "get-projection");
    assert_eq!(selected[CUSTOM_URN], json!({"enabled": false}));
    assert_eq!(selected["schemas"], json!([CORE_USER_SCHEMA, CUSTOM_URN]));
    for field in ["active", "name", "emails", "meta", ENTERPRISE_USER_SCHEMA] {
        assert!(selected.get(field).is_none(), "{field} is not selected");
    }

    let selectors = format!("userName,schemas,meta,{CUSTOM_URN}:memo,{ENTERPRISE_USER_SCHEMA}");
    let (_, selected) = custom_user_request(
        app,
        Method::GET,
        &format!("{uri}?attributes={selectors}"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(selected["userName"], "get-projection");
    assert_eq!(
        selected[ENTERPRISE_USER_SCHEMA]["department"],
        "Search Team"
    );
    assert_eq!(
        selected[CUSTOM_URN],
        json!({"enabled": false, "memo": "requested"})
    );
    assert!(
        selected["schemas"]
            .as_array()
            .unwrap()
            .iter()
            .any(|schema| schema == CUSTOM_URN)
    );
    assert!(selected.get("active").is_none());
    assert!(selected.get("name").is_none());
    assert!(selected.get("emails").is_none());
    assert!(selected.get("id").is_some());
    assert!(selected.get("meta").is_some());
    assert!(selected[CUSTOM_URN].get("label").is_none());
    assert!(selected[CUSTOM_URN].get("secret").is_none());

    let (_, excluded) = custom_user_request(
        app,
        Method::GET,
        &format!(
            "{uri}?excludedAttributes=userName,emails,meta,schemas,{CUSTOM_URN}:label,{CUSTOM_URN}:enabled"
        ),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    for field in ["userName", "emails", "meta"] {
        assert!(excluded.get(field).is_none(), "{field} is excluded");
    }
    assert!(excluded.get("id").is_some());
    assert_eq!(
        excluded["schemas"],
        json!([CORE_USER_SCHEMA, ENTERPRISE_USER_SCHEMA, CUSTOM_URN])
    );
    assert!(excluded.get("active").is_some());
    assert!(excluded.get("name").is_some());
    assert_eq!(excluded[CUSTOM_URN], json!({"enabled": false}));

    let (_, list) = custom_user_request(
        app,
        Method::GET,
        "/scim/v2/Users?filter=userName%20eq%20%22get-projection%22&attributes=userName",
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    let listed = &list["Resources"][0];
    assert_eq!(listed["id"], id);
    assert_eq!(listed["userName"], "get-projection");
    assert!(listed.get("active").is_none());
    assert_eq!(listed["schemas"], json!([CORE_USER_SCHEMA, CUSTOM_URN]));
    assert_eq!(listed[CUSTOM_URN], json!({"enabled": false}));

    for (suffix, target) in [
        ("attributes=notSupported", "user"),
        ("attributes=name.givenName", "list"),
        ("excludedAttributes=urn:example:Custom:unknown", "user"),
        ("attributes=userName,,active", "list"),
    ] {
        let uri = if target == "list" {
            format!("/scim/v2/Users?{suffix}")
        } else {
            format!("{uri}?{suffix}")
        };
        custom_user_request(
            app,
            Method::GET,
            &uri,
            Value::Null,
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
    }
}

async fn assert_custom_search_selection(app: &Router) {
    use serde_json::json;

    for (user_name, memo) in [("projection-a", "by request"), ("projection-b", "second")] {
        custom_user_request(
            app,
            Method::POST,
            "/scim/v2/Users",
            json!({
                "userName": user_name,
                "schemas": [CORE_USER_SCHEMA, ENTERPRISE_USER_SCHEMA, CUSTOM_URN],
                (ENTERPRISE_USER_SCHEMA): {"department": "Search Team"},
                (CUSTOM_URN): {
                    "label": "Projection",
                    "memo": memo,
                    "secret": "hidden",
                    "enabled": false
                }
            }),
            None,
            StatusCode::CREATED,
        )
        .await;
    }

    let body = json!({
        "schemas": [SEARCH_SCHEMA],
        "filter": r#"userName sw "projection-""#,
        "count": 1,
        "attributes": [format!("{CUSTOM_URN}:memo"), format!("{CUSTOM_URN}:secret")],
        "excludedAttributes": [format!("{CUSTOM_URN}:enabled")]
    });
    let (_, first) = custom_user_request(
        app,
        Method::POST,
        "/scim/v2/Users/.search",
        body.clone(),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(first["totalResults"], 2);
    assert_eq!(first["itemsPerPage"], 1);
    let first_resource = &first["Resources"][0];
    assert_eq!(
        first_resource[CUSTOM_URN]["enabled"],
        serde_json::Value::Bool(false),
        "always-returned attributes are not removed by excludedAttributes"
    );
    assert!(first_resource[CUSTOM_URN].get("secret").is_none());
    assert!(first_resource[CUSTOM_URN].get("label").is_none());
    assert!(first_resource.get(ENTERPRISE_USER_SCHEMA).is_none());
    assert_eq!(
        first_resource["schemas"],
        json!([CORE_USER_SCHEMA, CUSTOM_URN])
    );
    assert!(first_resource.get("meta").is_none());
    for field in ["userName", "active", "name", "emails"] {
        assert!(
            first_resource.get(field).is_none(),
            "{field} is not selected"
        );
    }
    let first_memo = first_resource[CUSTOM_URN]["memo"].as_str().unwrap();

    let cursor = first["nextCursor"].as_str().unwrap();
    let (_, second) = custom_user_request(
        app,
        Method::POST,
        &format!("/scim/v2/Users/.search?cursor={cursor}"),
        body,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(second["totalResults"], 2);
    assert_eq!(second["startIndex"], 2);
    assert_eq!(second["itemsPerPage"], 1);
    assert!(second.get("nextCursor").is_none());
    let second_resource = &second["Resources"][0];
    assert_eq!(
        second_resource[CUSTOM_URN]["enabled"],
        serde_json::Value::Bool(false)
    );
    assert!(second_resource[CUSTOM_URN].get("secret").is_none());
    assert!(second_resource[CUSTOM_URN].get("label").is_none());
    let second_memo = second_resource[CUSTOM_URN]["memo"].as_str().unwrap();
    let mut memos = [first_memo, second_memo];
    memos.sort_unstable();
    assert_eq!(memos, ["by request", "second"]);

    let (_, selected_core) = custom_user_request(
        app,
        Method::POST,
        "/scim/v2/Users/.search",
        json!({
            "schemas": [SEARCH_SCHEMA],
            "filter": r#"userName eq "projection-a""#,
            "attributes": ["userName"]
        }),
        None,
        StatusCode::OK,
    )
    .await;
    let resource = &selected_core["Resources"][0];
    assert_eq!(resource["userName"], "projection-a");
    assert!(resource.get("active").is_none());
    assert!(resource.get("name").is_none());
    assert!(resource.get("emails").is_none());
    assert!(resource.get("id").is_some());
    assert_eq!(resource["schemas"], json!([CORE_USER_SCHEMA, CUSTOM_URN]));
    assert!(resource.get("meta").is_none());
    assert_eq!(
        resource[CUSTOM_URN]["enabled"],
        serde_json::Value::Bool(false)
    );
    assert!(resource[CUSTOM_URN].get("label").is_none());
    assert!(resource.get(ENTERPRISE_USER_SCHEMA).is_none());

    let (_, enterprise_selected) = custom_user_request(
        app,
        Method::POST,
        "/scim/v2/Users/.search",
        json!({
            "schemas": [SEARCH_SCHEMA],
            "filter": r#"userName eq "projection-a""#,
            "attributes": [ENTERPRISE_USER_SCHEMA, "schemas"]
        }),
        None,
        StatusCode::OK,
    )
    .await;
    let resource = &enterprise_selected["Resources"][0];
    assert_eq!(
        resource[ENTERPRISE_USER_SCHEMA]["department"],
        "Search Team"
    );
    assert!(resource.get("userName").is_none());
    assert!(resource[CUSTOM_URN].get("enabled").is_some());
    assert!(
        resource["schemas"]
            .as_array()
            .unwrap()
            .iter()
            .any(|schema| schema == CUSTOM_URN)
    );
    assert!(
        resource["schemas"]
            .as_array()
            .unwrap()
            .iter()
            .any(|schema| schema == ENTERPRISE_USER_SCHEMA)
    );

    let (_, excluded_core) = custom_user_request(
        app,
        Method::POST,
        "/scim/v2/Users/.search",
        json!({
            "schemas": [SEARCH_SCHEMA],
            "filter": r#"userName eq "projection-a""#,
            "excludedAttributes": ["emails", "schemas", "meta", "id"]
        }),
        None,
        StatusCode::OK,
    )
    .await;
    let resource = &excluded_core["Resources"][0];
    assert!(resource.get("emails").is_none());
    assert_eq!(
        resource["schemas"],
        json!([CORE_USER_SCHEMA, ENTERPRISE_USER_SCHEMA, CUSTOM_URN])
    );
    assert!(resource.get("meta").is_none());
    assert!(resource.get("id").is_some());
    assert!(resource.get("userName").is_some());
    assert!(resource.get("active").is_some());
    assert!(resource.get(ENTERPRISE_USER_SCHEMA).is_some());

    let (_, enterprise_excluded) = custom_user_request(
        app,
        Method::POST,
        "/scim/v2/Users/.search",
        json!({
            "schemas": [SEARCH_SCHEMA],
            "filter": r#"userName eq "projection-a""#,
            "excludedAttributes": [ENTERPRISE_USER_SCHEMA]
        }),
        None,
        StatusCode::OK,
    )
    .await;
    let resource = &enterprise_excluded["Resources"][0];
    assert!(resource.get(ENTERPRISE_USER_SCHEMA).is_none());
    assert!(
        !resource["schemas"]
            .as_array()
            .unwrap()
            .iter()
            .any(|schema| schema == ENTERPRISE_USER_SCHEMA)
    );

    for path in ["name.givenName", "notSupported"] {
        custom_user_request(
            app,
            Method::POST,
            "/scim/v2/Users/.search",
            json!({
                "schemas": [SEARCH_SCHEMA],
                "attributes": [path]
            }),
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
    }
}

async fn setup_custom_sql_users(
    schema: qid_core::config::CustomScimSchemaConfig,
) -> (Router, SqliteTestDb) {
    let fixture = SqliteTestDb::setup().await;
    for realm in ["corp", "other"] {
        fixture
            .repo
            .create_realm(
                &"tenant".into(),
                &realm.into(),
                &format!("https://{realm}.example.com"),
                None,
            )
            .await
            .unwrap();
    }
    let app = custom_user_app(fixture.repo.clone(), vec![schema]);
    (app, fixture)
}
