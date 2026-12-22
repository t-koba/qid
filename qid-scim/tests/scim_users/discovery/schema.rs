use super::*;

#[tokio::test]
async fn scim_schema_discovery_advertises_only_supported_schemas() {
    let app = setup().await;
    for realm in [Some("corp"), Some("other"), None, Some("unknown")] {
        let schemas = get_json(&app, "/scim/v2/Schemas", realm).await;
        assert_eq!(schemas["totalResults"], 6);
        let ids: Vec<&str> = schemas["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_str().unwrap())
            .collect();
        assert!(ids.contains(&"urn:ietf:params:scim:schemas:core:2.0:User"));
        assert!(ids.contains(&"urn:ietf:params:scim:schemas:core:2.0:Group"));
        assert!(ids.contains(&ENTERPRISE_USER_SCHEMA));
        assert!(ids.contains(&CORE_DEVICE_SCHEMA));
        assert!(ids.contains(&DEVICE_EXTENSION_SCHEMA));
        assert!(!ids.contains(&"urn:ietf:params:scim:schemas:extension:device:2.0:Device"));
        assert!(ids.contains(&EVENT_SUBSCRIPTION_SCHEMA));
        assert!(
            !schemas.to_string().contains("example:"),
            "no custom extension is advertised"
        );
        let types = get_json(&app, "/scim/v2/ResourceTypes", realm).await;
        assert!(types.to_string().contains(ENTERPRISE_USER_SCHEMA));
        assert!(
            !types.to_string().contains("example:"),
            "no custom extension is advertised"
        );
        assert_eq!(
            types["Resources"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["id"] == "User")
                .unwrap()["schemaExtensions"],
            serde_json::json!([{"schema": ENTERPRISE_USER_SCHEMA, "required": false}])
        );
    }
    let schemas = get_json(&app, "/scim/v2/Schemas", None).await;
    for (schema, attributes) in [
        (
            CORE_USER_SCHEMA,
            &[("userName", false), ("externalId", true)][..],
        ),
        (
            "urn:ietf:params:scim:schemas:core:2.0:Group",
            &[("displayName", false), ("externalId", true)][..],
        ),
        (
            ENTERPRISE_USER_SCHEMA,
            &[
                ("department", false),
                ("employeeNumber", false),
                ("costCenter", false),
                ("organization", false),
                ("division", false),
            ][..],
        ),
    ] {
        let definition = schemas["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|definition| definition["id"] == schema)
            .unwrap();
        for (name, case_exact) in attributes {
            let attribute = definition["attributes"]
                .as_array()
                .unwrap()
                .iter()
                .find(|attribute| attribute["name"] == *name)
                .unwrap();
            assert_eq!(attribute["caseExact"], *case_exact, "{schema}:{name}");
        }
    }
    let members = schemas["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|schema| schema["id"] == "urn:ietf:params:scim:schemas:core:2.0:Group")
        .unwrap()["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|attribute| attribute["name"] == "members")
        .unwrap();
    assert_eq!(
        members["subAttributes"],
        serde_json::json!([
            {
                "name": "value", "type": "string", "multiValued": false, "required": false,
                "caseExact": false, "mutability": "immutable"
            },
            {
                "name": "type", "type": "string", "multiValued": false, "required": false,
                "canonicalValues": ["User", "Group", "Device"]
            }
        ])
    );
}

#[tokio::test]
async fn scim_discovery_looks_up_builtin_definitions_by_id() {
    let (app, _, path) = setup_with_store().await;
    for (collection, unknown, resource_schema) in [
        (
            "Schemas",
            "urn:example:Missing",
            "urn:ietf:params:scim:schemas:core:2.0:Schema",
        ),
        (
            "ResourceTypes",
            "Missing",
            "urn:ietf:params:scim:schemas:core:2.0:ResourceType",
        ),
    ] {
        let prefix = format!("/scim/v2/{collection}");
        let list = get_json(&app, &prefix, Some("corp")).await;
        for definition in list["Resources"].as_array().unwrap() {
            assert_eq!(
                definition["schemas"],
                serde_json::json!([resource_schema]),
                "{collection} resource schemas"
            );
            if collection == "ResourceTypes" {
                assert_eq!(definition["name"], definition["id"]);
            }
            let id = definition["id"].as_str().unwrap();
            let path_id = id.replace(':', "%3A").replace('/', "%2F");
            let uri = format!("{prefix}/{path_id}");
            assert_eq!(
                &get_json(&app, &uri, Some("corp")).await,
                definition,
                "{uri}"
            );
        }
        assert_scim_discovery_not_found(&app, &format!("{collection}/{unknown}"), "corp").await;
    }
    drop(app);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_resource_types_resolve_in_schemas_with_scoped_subset() {
    let app = setup().await;
    let schemas = get_json(&app, "/scim/v2/Schemas", None).await;
    let by_id = |id: &str| {
        schemas["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id)
            .unwrap_or_else(|| panic!("{id} is advertised"))
            .clone()
    };
    let names = |schema: &serde_json::Value| {
        let mut names: Vec<String> = schema["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["name"].as_str().unwrap().to_string())
            .collect();
        names.sort_unstable();
        names
    };
    let types = get_json(&app, "/scim/v2/ResourceTypes", None).await;
    let resources = types["Resources"].as_array().unwrap();
    assert_eq!(resources.len(), 4);
    for resource in resources {
        let schema = resource["schema"].as_str().unwrap();
        assert!(
            by_id(schema)["id"] == schema,
            "ResourceTypes schema {schema} resolves in /Schemas"
        );
        for extension in resource
            .get("schemaExtensions")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            let schema = extension["schema"].as_str().unwrap();
            assert!(
                by_id(schema)["id"] == schema,
                "ResourceTypes extension {schema} resolves in /Schemas"
            );
        }
    }
    let device = resources
        .iter()
        .find(|r| r["id"] == "Device")
        .expect("Device resource type is advertised");
    assert_eq!(device["schema"], CORE_DEVICE_SCHEMA);
    assert_eq!(
        device["schemaExtensions"],
        serde_json::json!([{"schema": DEVICE_EXTENSION_SCHEMA, "required": false}])
    );
    let subscription = resources
        .iter()
        .find(|r| r["id"] == "EventSubscription")
        .expect("EventSubscription resource type is advertised");
    assert_eq!(subscription["schema"], EVENT_SUBSCRIPTION_SCHEMA);
    assert!(subscription.get("schemaExtensions").is_none());
    let core_device = by_id(CORE_DEVICE_SCHEMA);
    assert_eq!(
        names(&core_device),
        [
            "active".to_string(),
            "displayName".to_string(),
            "externalId".to_string(),
            "mudUrl".to_string(),
        ]
    );
    let core_attribute = |name: &str| {
        core_device["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|attribute| attribute["name"] == name)
            .unwrap_or_else(|| panic!("Device {name} is advertised"))
            .clone()
    };
    let active = core_attribute("active");
    assert_eq!(active["type"], "boolean");
    assert_eq!(active["required"], true);
    assert_eq!(active["mutability"], "readWrite");
    assert_eq!(active["returned"], "default");
    for name in ["displayName", "externalId", "mudUrl"] {
        let attribute = core_attribute(name);
        assert_eq!(attribute["type"], "string");
        assert_eq!(attribute["required"], false);
        assert_eq!(attribute["mutability"], "readWrite");
        assert_eq!(attribute["returned"], "default");
    }
    assert_eq!(core_attribute("displayName")["caseExact"], false);
    assert_eq!(core_attribute("externalId")["caseExact"], true);
    assert_eq!(core_attribute("mudUrl")["caseExact"], true);
    assert!(
        core_device["description"]
            .as_str()
            .unwrap()
            .contains("RFC 9944 core subset"),
        "scoped Device description must identify the implemented RFC core subset"
    );
    let extension = by_id(DEVICE_EXTENSION_SCHEMA);
    assert_eq!(
        names(&extension),
        [
            "lastSeen".to_string(),
            "manufacturer".to_string(),
            "model".to_string(),
            "os".to_string(),
            "osVersion".to_string()
        ]
    );
    assert!(
        extension["description"]
            .as_str()
            .unwrap()
            .contains("QID Device metadata"),
        "QID metadata must not be advertised as an RFC 9944 extension"
    );
    for attribute in extension["attributes"].as_array().unwrap() {
        assert_eq!(attribute["required"], false);
        assert_eq!(attribute["mutability"], "readWrite");
        assert_eq!(attribute["returned"], "default");
    }
    assert_eq!(
        EVENT_SUBSCRIPTION_SCHEMA,
        "https://github.com/t-koba/qid/scim/schemas/EventSubscription"
    );
    let subscription_schema = by_id(EVENT_SUBSCRIPTION_SCHEMA);
    assert_eq!(
        names(&subscription_schema),
        [
            "callback".to_string(),
            "createdAt".to_string(),
            "enabled".to_string(),
            "eventTypes".to_string()
        ]
    );
    assert_eq!(
        subscription_schema["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|attribute| attribute["name"] == "eventTypes")
            .unwrap()["caseExact"],
        true
    );
    assert_eq!(
        subscription_schema["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|attribute| attribute["name"] == "enabled")
            .unwrap()["required"],
        false
    );
    assert!(
        subscription_schema["description"]
            .as_str()
            .unwrap()
            .contains("implemented subset"),
        "scoped subscription description must not claim full conformance"
    );
}

#[tokio::test]
async fn scim_user_schema_discovery_matches_created_and_returned_name_and_emails() {
    let app = setup().await;
    let schemas = get_json(&app, "/scim/v2/Schemas", None).await;
    let user_schema = schemas["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|resource| resource["id"] == CORE_USER_SCHEMA)
        .expect("core User schema is advertised");
    let user_attributes = user_schema["attributes"].as_array().unwrap();
    let discovered = |name: &str| {
        user_attributes
            .iter()
            .find(|attribute| attribute["name"] == name)
            .unwrap_or_else(|| panic!("{name} is advertised"))
    };

    assert_eq!(
        discovered("name"),
        &serde_json::json!({
            "name": "name",
            "type": "complex",
            "multiValued": false,
            "required": false,
            "subAttributes": [
                {"name": "formatted", "type": "string", "multiValued": false, "required": false},
                {"name": "familyName", "type": "string", "multiValued": false, "required": false},
                {"name": "givenName", "type": "string", "multiValued": false, "required": false},
                {"name": "middleName", "type": "string", "multiValued": false, "required": false},
                {"name": "honorificPrefix", "type": "string", "multiValued": false, "required": false},
                {"name": "honorificSuffix", "type": "string", "multiValued": false, "required": false}
            ]
        })
    );
    assert_eq!(
        discovered("emails"),
        &serde_json::json!({
            "name": "emails",
            "type": "complex",
            "multiValued": true,
            "required": false,
            "subAttributes": [
                {"name": "value", "type": "string", "multiValued": false, "required": false},
                {"name": "display", "type": "string", "multiValued": false, "required": false},
                {"name": "type", "type": "string", "multiValued": false, "required": false},
                {"name": "primary", "type": "boolean", "multiValued": false, "required": false}
            ]
        })
    );

    let request = serde_json::json!({
        "realm": "corp",
        "schemas": [CORE_USER_SCHEMA],
        "userName": "schema-discovery@example.com",
        "name": {
            "formatted": "Dr. Ada Lovelace",
            "familyName": "Lovelace",
            "givenName": "Ada",
            "middleName": "Byron",
            "honorificPrefix": "Dr.",
            "honorificSuffix": "III"
        },
        "emails": [
            {"value": "ada@example.com", "display": "Work", "type": "work", "primary": true},
            {"value": "ada.home@example.com", "display": "Home", "type": "home", "primary": false}
        ]
    });
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/scim/v2/Users")
                .header("Content-Type", "application/json")
                .body(Body::from(request.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let created = response_json(response).await;
    assert_eq!(created["name"], request["name"]);
    assert_eq!(created["emails"], request["emails"]);
}

#[tokio::test]
async fn scim_discovery_rejects_malformed_realm_query_keys() {
    let (app, _, dir) =
        setup_custom_users(custom_schema(CUSTOM_DISCOVERY_URN, "Profile", "label")).await;
    let detail = "urn%3Aexample%3AProfile%2FRegion%252FUnit";

    for path in [
        "/scim/v2/Schemas?realm%5B%5D=other",
        &format!("/scim/v2/Schemas/{detail}?realm.foo=other"),
        "/scim/v2/ResourceTypes?realm%5D=other",
        "/scim/v2/ResourceTypes/User?realm%5B=other",
    ] {
        custom_user_request(
            &app,
            Method::GET,
            path,
            serde_json::Value::Null,
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
    }

    let (_, corp) = custom_user_request(
        &app,
        Method::GET,
        "/scim/v2/Schemas?realm=corp",
        serde_json::Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert!(corp.to_string().contains(CUSTOM_DISCOVERY_URN));
    let (_, other) = custom_user_request(
        &app,
        Method::GET,
        "/scim/v2/Schemas?realm=other",
        serde_json::Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert!(!other.to_string().contains(CUSTOM_DISCOVERY_URN));
    let (_, case_variant) = custom_user_request(
        &app,
        Method::GET,
        "/scim/v2/Schemas?Realm%5B%5D=other",
        serde_json::Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert!(case_variant.to_string().contains(CUSTOM_DISCOVERY_URN));
    let (_, unrelated) = custom_user_request(
        &app,
        Method::GET,
        "/scim/v2/Schemas?trace=kept",
        serde_json::Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert!(unrelated.to_string().contains(CUSTOM_DISCOVERY_URN));

    drop(app);
    std::fs::remove_dir_all(dir).unwrap();
}
