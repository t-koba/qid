use super::support::*;
use axum::http::header::ALLOW;

#[tokio::test]
async fn scim_discovery_negotiates_response_media_type() {
    let app = setup().await;
    let scim = "application/scim+json";
    let json = "application/json";
    let mut default_body = None;
    for (accept, expected) in [
        (&[][..], scim),
        (&["*/*"], scim),
        (&["application/*"], scim),
        (&[scim], scim),
        (&["Application/JSON"], json),
        (&["application/json, */*"], json),
        (
            &["application/json;q=0.701", "application/scim+json;q=0.700"],
            json,
        ),
        (
            &["application/json;q=0.3, application/scim+json;q=0.6"],
            scim,
        ),
        (
            &["application/scim+json;q=0, application/*;q=0.5, */*"],
            json,
        ),
        (&["application/*;q=0, application/json;q=0.1"], json),
    ] {
        let mut request = Request::builder().uri("/scim/v2/ServiceProviderConfig");
        for value in accept {
            request = request.header(ACCEPT, *value);
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{accept:?}");
        assert_eq!(response.headers()[CONTENT_TYPE], expected, "{accept:?}");
        assert_eq!(response.headers()[VARY], "Accept");
        let body = response_json(response).await;
        assert_eq!(
            body["schemas"][0],
            "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
        );
        assert_eq!(default_body.get_or_insert_with(|| body.clone()), &body);
    }
}

#[tokio::test]
async fn scim_negotiates_error_responses() {
    let app = setup().await;
    for (method, path, accept, status, content_type) in [
        (
            Method::GET,
            "Users/missing",
            None,
            StatusCode::NOT_FOUND,
            "application/scim+json",
        ),
        (
            Method::POST,
            "Users",
            Some("application/json"),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "application/json",
        ),
        (
            Method::GET,
            "Schemas",
            Some("text/html"),
            StatusCode::NOT_ACCEPTABLE,
            "application/scim+json",
        ),
        (
            Method::GET,
            "Schemas",
            Some("application/json;q=0, application/*;q=0, */*"),
            StatusCode::NOT_ACCEPTABLE,
            "application/scim+json",
        ),
        (
            Method::GET,
            "Schemas",
            Some(r#"text/html;note=",application/json,""#),
            StatusCode::NOT_ACCEPTABLE,
            "application/scim+json",
        ),
    ] {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/scim/v2/{path}"));
        if let Some(accept) = accept {
            request = request.header(ACCEPT, accept);
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), status, "{path}, {accept:?}");
        assert_eq!(response.headers()[CONTENT_TYPE], content_type);
        let body = response_json(response).await;
        assert_eq!(
            body["schemas"],
            serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );
        assert_eq!(body["status"], status.as_str());
        assert!(
            body["detail"]
                .as_str()
                .is_some_and(|detail| !detail.is_empty())
        );
    }
}

#[tokio::test]
async fn scim_collection_query_validation_returns_scim_errors() {
    use serde_json::json;

    let app = setup().await;
    for (realm, name) in [
        ("corp", "filter-target@example.test"),
        ("corp", "filter-other@example.test"),
        ("other", "realm-other@example.test"),
    ] {
        let response = realm_request(
            &app,
            Method::POST,
            "Users",
            realm,
            json!({ "userName": name }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
    }
    for (realm, name) in [
        ("corp", "filter-target-group"),
        ("corp", "filter-other-group"),
        ("other", "realm-other-group"),
    ] {
        let response = realm_request(
            &app,
            Method::POST,
            "Groups",
            realm,
            json!({ "displayName": name }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    for (uri, detail) in [
        (
            "/scim/v2/Users?realm=corp&filter%5B%5D=userName%20eq%20%22filter-target@example.test%22",
            "malformed filter query parameter",
        ),
        (
            "/scim/v2/Users?realm=corp&filter.value=ignored",
            "malformed filter query parameter",
        ),
        (
            "/scim/v2/Groups?realm=corp&filter%5B%5D=displayName%20eq%20%22filter-target-group%22",
            "malformed filter query parameter",
        ),
        (
            "/scim/v2/Groups?realm=corp&filter.value=ignored",
            "malformed filter query parameter",
        ),
        (
            "/scim/v2/Users?realm%5B%5D=other",
            "malformed realm query parameter",
        ),
        (
            "/scim/v2/Users?realm.foo=other",
            "malformed realm query parameter",
        ),
        (
            "/scim/v2/Groups?realm%5D=other",
            "malformed realm query parameter",
        ),
        (
            "/scim/v2/Groups?realm%5B=other",
            "malformed realm query parameter",
        ),
        (
            "/scim/v2/Users?attributes.foo=userName",
            "malformed SCIM projection query parameter",
        ),
        (
            "/scim/v2/Groups?excludedAttributes%5B%5D=members",
            "malformed SCIM projection query parameter",
        ),
    ] {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_scim_bad_request(response, Some(detail)).await;
    }

    for uri in [
        "/scim/v2/Users?filter=userName%20eq",
        "/scim/v2/Groups?filter=displayName%20eq",
    ] {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_scim_bad_request(response, None).await;
    }

    let users = get_json(
        &app,
        "/scim/v2/Users?realm=corp&filter=userName%20eq%20%22filter-target@example.test%22&other=ignored",
        None,
    )
    .await;
    assert_eq!(users["totalResults"], 1);
    let groups = get_json(
        &app,
        "/scim/v2/Groups?realm=corp&filter=displayName%20eq%20%22filter-target-group%22&other=ignored",
        None,
    )
    .await;
    assert_eq!(groups["totalResults"], 1);
    assert_eq!(
        get_json(&app, "/scim/v2/Users?realm=other", None).await["totalResults"],
        1
    );
    assert_eq!(
        get_json(&app, "/scim/v2/Groups?realm=other", None).await["totalResults"],
        1
    );

    let search = json!({"schemas":[SEARCH_SCHEMA]}).to_string();
    for path in [
        "Users/.search?realm%5B%5D=other",
        "Groups/.search?realm.foo=other",
    ] {
        let response = post_search(&app, path, search.clone()).await;
        assert_scim_bad_request(response, Some("Malformed SCIM query parameter")).await;
    }

    let invalid_user_search = json!({
        "schemas":[SEARCH_SCHEMA],
        "filter":"userName eq"
    })
    .to_string();
    assert_scim_bad_request(
        post_search(&app, "Users/.search", invalid_user_search).await,
        None,
    )
    .await;
    let invalid_group_search = json!({
        "schemas":[SEARCH_SCHEMA],
        "sortBy":"unsupported"
    })
    .to_string();
    assert_scim_bad_request(
        post_search(&app, "Groups/.search", invalid_group_search).await,
        Some("Group sortBy must be id, displayName or externalId"),
    )
    .await;
}

#[tokio::test]
async fn file_scim_resource_not_found_errors_use_scim_envelopes() {
    let (_, repo, path) = setup_with_store().await;
    assert_core_resource_not_found_contract(repo).await;
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn sql_scim_resource_not_found_errors_use_scim_envelopes() {
    let fixture = SqliteTestDb::setup().await;
    assert_core_resource_not_found_contract(fixture.repo.clone()).await;
    fixture.cleanup().await;
}

#[tokio::test]
async fn sqlite_backend_failures_use_scim_errors_at_resource_and_collection_routes() {
    let fixture = SqliteTestDb::setup().await;
    let app = test_app(fixture.repo.clone());
    let url = format!("sqlite:{}", fixture.dir.join("store.db").display());
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .expect("connect fault-injection SQLite pool");
    sqlx::query("PRAGMA foreign_keys=OFF")
        .execute(&pool)
        .await
        .expect("disable foreign keys for isolated fault injection");
    for statement in [
        "DROP TABLE scim_event_subscriptions",
        "DROP TABLE scim_devices",
        "DROP TABLE scim_groups",
        "DROP TABLE scim_users",
    ] {
        sqlx::query(statement)
            .execute(&pool)
            .await
            .unwrap_or_else(|error| panic!("{statement} for fault injection: {error}"));
    }
    pool.close().await;

    // Invalid projection is rejected before accessing the missing tables.
    for uri in [
        "/scim/v2/Users?attributes=userName&excludedAttributes=emails",
        "/scim/v2/Users/missing-user?excludedAttributes=emails&ATTRIBUTES=userName",
        "/scim/v2/Groups?attributes=members&excludedAttributes=members.type",
        "/scim/v2/Groups/missing-group?attributes=members&excludedAttributes=members.type",
        "/scim/v2/Devices?attributes=displayName&EXCLUDEDATTRIBUTES=meta",
        "/scim/v2/EventSubscriptions?excludedAttributes=meta&attributes=eventTypes",
        "/scim/v2/Devices?attributes=callback",
        "/scim/v2/Devices?excludedAttributes=model",
        "/scim/v2/Devices?attributes=urn:ietf:params:scim:schemas:core:2.0:DEVICE",
        "/scim/v2/EventSubscriptions?excludedAttributes=active",
        "/scim/v2/EventSubscriptions?attributes=id&ATTRIBUTES=meta",
        "/scim/v2/EventSubscriptions?attributes=callback,",
        "/scim/v2/Devices?excludedAttributes%5B%5D=displayName",
    ] {
        let response = app
            .clone()
            .oneshot(Request::get(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_scim_bad_request(response, None).await;
    }

    for uri in [
        "/scim/v2/Users",
        "/scim/v2/Groups",
        "/scim/v2/Devices",
        "/scim/v2/EventSubscriptions",
        "/scim/v2/Users/missing-user",
        "/scim/v2/Groups/missing-group",
        "/scim/v2/Devices/missing-device",
        "/scim/v2/EventSubscriptions/missing-subscription",
    ] {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_scim_backend_error_response(
            response,
            StatusCode::SERVICE_UNAVAILABLE,
            "SCIM service temporarily unavailable",
        )
        .await;
    }

    let bulk = version_test_bulk(
        &app,
        serde_json::json!({
            "Operations": [
                {"method": "DELETE", "path": "/Users/missing-user", "version": "v1"},
                {"method": "DELETE", "path": "/Groups/missing-group", "version": "v1"}
            ]
        }),
    )
    .await;
    let operations = bulk["Operations"].as_array().expect("Bulk operations");
    assert_eq!(operations.len(), 2);
    for operation in operations {
        assert_eq!(operation["status"], "503");
        assert_eq!(
            operation["response"]["schemas"],
            serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );
        assert_eq!(operation["response"]["status"], "503");
        assert_eq!(
            operation["response"]["detail"],
            "SCIM service temporarily unavailable"
        );
        assert!(operation["response"].get("error").is_none());
        assert!(!operation.to_string().contains("no such table"));
    }

    drop(app);
    fixture.cleanup().await;
}

#[tokio::test]
async fn sqlite_write_backend_failures_use_redacted_scim_errors() {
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

    let (user_status, user) = post_user(
        &app,
        r#"{"realm":"corp","userName":"write-fault@example.test"}"#,
    )
    .await;
    assert_eq!(
        user_status,
        StatusCode::CREATED,
        "unexpected create error: {user}"
    );
    let user_id = user["id"].as_str().expect("created user id").to_string();
    let group_response = realm_request(
        &app,
        Method::POST,
        "Groups",
        "corp",
        serde_json::json!({"displayName":"write-fault-group"}),
    )
    .await;
    assert_eq!(group_response.status(), StatusCode::CREATED);
    let group = response_json(group_response).await;
    let group_id = group["id"].as_str().expect("created group id").to_string();
    for (resource, body) in [
        (
            "Devices",
            serde_json::json!({"realm":"corp","id":"write-fault-device","active":true,"displayName":"seed device"}),
        ),
        (
            "EventSubscriptions",
            serde_json::json!({"realm":"corp","id":"write-fault-sub","callback":"https://events.example.com/hook","eventTypes":["user.created"]}),
        ),
    ] {
        let response = realm_request(&app, Method::POST, resource, "corp", body).await;
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    let url = format!("sqlite:{}", fixture.dir.join("store.db").display());
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .expect("connect write fault-injection SQLite pool");
    for statement in [
        "CREATE TRIGGER fail_scim_user_insert BEFORE INSERT ON scim_users BEGIN SELECT RAISE(ABORT, 'fault-injected backend secret'); END",
        "CREATE TRIGGER fail_scim_group_insert BEFORE INSERT ON scim_groups BEGIN SELECT RAISE(ABORT, 'fault-injected backend secret'); END",
        "CREATE TRIGGER fail_scim_user_update BEFORE UPDATE ON scim_users BEGIN SELECT RAISE(ABORT, 'fault-injected backend secret'); END",
        "CREATE TRIGGER fail_scim_user_delete BEFORE DELETE ON scim_users BEGIN SELECT RAISE(ABORT, 'fault-injected backend secret'); END",
        "CREATE TRIGGER fail_scim_group_update BEFORE UPDATE ON scim_groups BEGIN SELECT RAISE(ABORT, 'fault-injected backend secret'); END",
        "CREATE TRIGGER fail_scim_group_delete BEFORE DELETE ON scim_groups BEGIN SELECT RAISE(ABORT, 'fault-injected backend secret'); END",
        "CREATE TRIGGER fail_scim_device_insert BEFORE INSERT ON scim_devices BEGIN SELECT RAISE(ABORT, 'fault-injected backend secret'); END",
        "CREATE TRIGGER fail_scim_device_delete BEFORE DELETE ON scim_devices BEGIN SELECT RAISE(ABORT, 'fault-injected backend secret'); END",
        "CREATE TRIGGER fail_scim_event_subscription_insert BEFORE INSERT ON scim_event_subscriptions BEGIN SELECT RAISE(ABORT, 'fault-injected backend secret'); END",
        "CREATE TRIGGER fail_scim_event_subscription_delete BEFORE DELETE ON scim_event_subscriptions BEGIN SELECT RAISE(ABORT, 'fault-injected backend secret'); END",
    ] {
        sqlx::query(statement)
            .execute(&pool)
            .await
            .unwrap_or_else(|error| panic!("{statement} for fault injection: {error}"));
    }
    pool.close().await;

    let requests = [
        (
            Method::POST,
            "Users".to_string(),
            serde_json::json!({"userName":"insert-fault@example.test"}),
        ),
        (
            Method::POST,
            "Groups".to_string(),
            serde_json::json!({"displayName":"insert-fault-group"}),
        ),
        (
            Method::PATCH,
            format!("Users/{user_id}"),
            serde_json::json!({"Operations":[{"op":"replace","path":"active","value":false}]}),
        ),
        (
            Method::PUT,
            format!("Users/{user_id}"),
            serde_json::json!({"userName":"replace-fault@example.test"}),
        ),
        (
            Method::DELETE,
            format!("Users/{user_id}"),
            serde_json::json!({}),
        ),
        (
            Method::PATCH,
            format!("Groups/{group_id}"),
            serde_json::json!({"Operations":[{"op":"replace","path":"displayName","value":"patch-fault-group"}]}),
        ),
        (
            Method::PUT,
            format!("Groups/{group_id}"),
            serde_json::json!({"displayName":"replace-fault-group"}),
        ),
        (
            Method::DELETE,
            format!("Groups/{group_id}"),
            serde_json::json!({}),
        ),
        (
            Method::POST,
            "Devices".to_string(),
            serde_json::json!({"realm":"corp","id":"failed-device","active":true,"displayName":"failed create"}),
        ),
        (
            Method::POST,
            "EventSubscriptions".to_string(),
            serde_json::json!({"realm":"corp","id":"failed-sub","callback":"https://events.example.com/hook","eventTypes":["user.created"]}),
        ),
        (
            Method::DELETE,
            "Devices/write-fault-device".to_string(),
            serde_json::json!({}),
        ),
        (
            Method::DELETE,
            "EventSubscriptions/write-fault-sub".to_string(),
            serde_json::json!({}),
        ),
    ];
    for (method, path, body) in requests {
        let response = realm_request(&app, method, &path, "corp", body).await;
        assert_scim_backend_error_response(
            response,
            StatusCode::SERVICE_UNAVAILABLE,
            "SCIM service temporarily unavailable",
        )
        .await;
    }
    assert!(
        fixture
            .repo
            .get_scim_device("write-fault-device")
            .await
            .unwrap()
            .is_some(),
        "a failed device deletion must retain the record"
    );
    assert!(
        fixture
            .repo
            .get_scim_event_subscription("write-fault-sub")
            .await
            .unwrap()
            .is_some(),
        "a failed subscription deletion must retain the record"
    );

    drop(app);
    fixture.cleanup().await;
}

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

#[tokio::test]
async fn scim_complex_containers_are_validated_before_storage() {
    let app = setup().await;

    // A User create with a malformed container is a client error and stores nothing.
    for body in [
        r#"{"realm":"corp","userName":"a@example.com","name":"Alice"}"#,
        r#"{"realm":"corp","userName":"a@example.com","name":{"givenName":42}}"#,
        r#"{"realm":"corp","userName":"a@example.com","name":{"nickName":"Al"}}"#,
        r#"{"realm":"corp","userName":"a@example.com","emails":"a@example.com"}"#,
        r#"{"realm":"corp","userName":"a@example.com","emails":[{"value":"a@example.com","primary":"yes"}]}"#,
    ] {
        let request = Request::builder()
            .method(Method::POST)
            .uri("/scim/v2/Users")
            .header("Content-Type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_scim_bad_request(response, None).await;
    }

    // The valid shape still round-trips.
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Users")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","userName":"a@example.com","name":{"givenName":"Alice"},"emails":[{"value":"a@example.com","primary":true}]}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let created = response_json(create_response).await;
    let id = created["id"].as_str().unwrap().to_string();
    let version = created["meta"]["version"].as_str().unwrap().to_string();

    // A malformed replace keeps the stored record.
    let replace_request = Request::builder()
        .method(Method::PUT)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","userName":"a@example.com","emails":{"value":"a@example.com"}}"#,
        ))
        .unwrap();
    let replace_response = app.clone().oneshot(replace_request).await.unwrap();
    assert_scim_bad_request(replace_response, None).await;

    // A malformed patch keeps the stored record.
    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"Operations":[{"op":"replace","path":"name","value":["Alice"]}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_scim_bad_request(patch_response, None).await;

    let get_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let get_response = app.clone().oneshot(get_request).await.unwrap();
    assert_eq!(get_response.status(), StatusCode::OK);
    let fetched = response_json(get_response).await;
    assert_eq!(fetched["name"]["givenName"], "Alice");
    assert_eq!(fetched["emails"][0]["value"], "a@example.com");
    assert_eq!(fetched["meta"]["version"], version);

    // Bulk shares the validation and creates nothing for a malformed body.
    let bulk_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"failOnErrors":0,"Operations":[{"method":"POST","path":"/Users","bulkId":"bad","data":{"realm":"corp","userName":"b@example.com","emails":"b@example.com"}}]}"#,
        ))
        .unwrap();
    let bulk_response = app.clone().oneshot(bulk_request).await.unwrap();
    assert_eq!(bulk_response.status(), StatusCode::OK);
    let bulk = response_json(bulk_response).await;
    assert_eq!(bulk["Operations"][0]["status"], "400");

    // A Group container is validated the same way.
    for body in [
        r#"{"realm":"corp","displayName":"engineering","members":"user-1"}"#,
        r#"{"realm":"corp","displayName":"engineering","members":["user-1"]}"#,
    ] {
        let request = Request::builder()
            .method(Method::POST)
            .uri("/scim/v2/Groups")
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

    let group_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Groups")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","displayName":"engineering","members":[{"value":"user-1"}]}"#,
        ))
        .unwrap();
    let group_response = app.clone().oneshot(group_request).await.unwrap();
    assert_eq!(group_response.status(), StatusCode::CREATED);
    let group = response_json(group_response).await;
    let group_id = group["id"].as_str().unwrap().to_string();
    let group_version = group["meta"]["version"].as_str().unwrap().to_string();

    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Groups/{group_id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"Operations":[{"op":"add","path":"members","value":"user-2"}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::BAD_REQUEST);

    let group_get_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Groups/{group_id}"))
        .body(Body::empty())
        .unwrap();
    let group_get_response = app.clone().oneshot(group_get_request).await.unwrap();
    assert_eq!(group_get_response.status(), StatusCode::OK);
    let fetched_group = response_json(group_get_response).await;
    assert_eq!(
        fetched_group["members"],
        serde_json::json!([{"value": "user-1"}])
    );
    assert_eq!(fetched_group["meta"]["version"], group_version);
}

#[tokio::test]
async fn scim_write_bodies_must_be_json_objects() {
    let app = setup().await;
    // A JSON sequence must never be mapped positionally onto a payload, and
    // a complex container must never be a sequence either.
    for (path, body) in [
        ("/scim/v2/Users", r#"[]"#),
        ("/scim/v2/Users", r#"["corp","alice@example.com"]"#),
        (
            "/scim/v2/Users",
            r#"{"userName":"a@example.com","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":["x"]}"#,
        ),
        ("/scim/v2/Groups", r#"["corp","engineering"]"#),
        (
            "/scim/v2/Devices",
            r#"["corp","dev-positional",null,"Positional display",{"manufacturer":"acme"}]"#,
        ),
        (
            "/scim/v2/Devices",
            r#"{"active":true,"https://github.com/t-koba/qid/scim/schemas/DeviceMetadata":[]}"#,
        ),
        (
            "/scim/v2/Devices",
            r#"{"active":true,"https://github.com/t-koba/qid/scim/schemas/DeviceMetadata":["acme","model-x"]}"#,
        ),
        (
            "/scim/v2/EventSubscriptions",
            r#"["corp","sub-positional",null,1,"https://events.example.com/h",["user.created"],false]"#,
        ),
    ] {
        let request = Request::builder()
            .method(Method::POST)
            .uri(path)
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

    for path in [
        "/scim/v2/Users",
        "/scim/v2/Groups",
        "/scim/v2/Devices",
        "/scim/v2/EventSubscriptions",
    ] {
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!("{path}?realm=corp"))
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let listed = response_json(response).await;
        assert_eq!(listed["totalResults"], 0, "a rejected write stores nothing");
    }
}

#[tokio::test]
async fn scim_json_body_extraction_errors_use_the_scim_error_envelope() {
    let app = setup().await;
    for (method, path, body, detail) in [
        (
            Method::POST,
            "/Users",
            r#"{"realm":"corp","userName":"scim-duplicate-json-no-write","userName":"scim-duplicate-json-no-write"}"#,
            "duplicate JSON member name: userName",
        ),
        (
            Method::POST,
            "/Users",
            r#"{"realm":"corp","userName":"alice","name":{"givenName":"A","givenName":"B"}}"#,
            "duplicate JSON member name: givenName",
        ),
        (
            Method::PUT,
            "/Users/not-created",
            "{",
            "the request body is not valid JSON",
        ),
        (
            Method::PATCH,
            "/Groups/not-created",
            "[]",
            "the request body must be a JSON object",
        ),
        (
            Method::POST,
            "/Groups",
            "[]",
            "the request body must be a JSON object",
        ),
        (
            Method::POST,
            "/Users/.search",
            r#"{"schemas":"not-an-array"}"#,
            "the request body does not match the expected shape",
        ),
        (
            Method::POST,
            "/Bulk",
            r#"{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[{"method":"POST","path":"/Users","bulkId":"duplicate-data","data":{"userName":"first","userName":"second"}}]}"#,
            "BulkRequest body must be valid JSON with unique object members",
        ),
        (
            Method::POST,
            "/Devices",
            "{",
            "the request body is not valid JSON",
        ),
        (
            Method::POST,
            "/EventSubscriptions",
            "[]",
            "the request body must be a JSON object",
        ),
    ] {
        let request = Request::builder()
            .method(method)
            .uri(format!("/scim/v2{path}"))
            .header("Content-Type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        let error = response_json(response).await;
        assert_eq!(
            error["schemas"],
            serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"]),
            "{path}"
        );
        assert_eq!(error["status"], "400", "{path}");
        assert!(
            error["detail"]
                .as_str()
                .is_some_and(|actual| actual.contains(detail)),
            "{path}: {:?}",
            error["detail"]
        );
    }

    let response = app
        .oneshot(
            Request::get(
                "/scim/v2/Users?filter=userName%20eq%20%22scim-duplicate-json-no-write%22",
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    let list = response_json(response).await;
    assert_eq!(list["totalResults"], 0);
}

#[tokio::test]
async fn scim_writes_require_json_media_type_and_accept_scim_media_type() {
    let app = setup().await;
    let body = r#"{"realm":"corp","userName":"media-type-user"}"#;
    for (method, path) in [
        (Method::POST, "/scim/v2/Users"),
        (Method::PUT, "/scim/v2/Users/not-created"),
        (Method::PATCH, "/scim/v2/Users/not-created"),
    ] {
        for content_type in [None, Some("text/plain"), Some("not-a-media-type")] {
            let mut builder = Request::builder().method(method.clone()).uri(path);
            if let Some(content_type) = content_type {
                builder = builder.header("Content-Type", content_type);
            }
            let response = app
                .clone()
                .oneshot(builder.body(Body::from(body)).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
            let error = response_json(response).await;
            assert_eq!(
                error["schemas"],
                serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
            );
            assert_eq!(error["status"], "415");
            assert_eq!(error["detail"], "SCIM requests require a JSON Content-Type");
        }
    }

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/scim/v2/Users")
                .header("Content-Type", "application/json")
                .header("Content-Type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let error = response_json(response).await;
    assert_eq!(
        error["schemas"],
        serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
    );
    assert_eq!(error["status"], "400");
    assert_eq!(error["detail"], "Malformed SCIM Content-Type header");

    // Rejected media types must stop before the create handler mutates storage.
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/scim/v2/Users")
                .header("Content-Type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    for (index, content_type) in [
        "application/scim+json; charset=utf-8",
        "Application/SCIM+JSON",
        "APPLICATION/scim+json",
    ]
    .into_iter()
    .enumerate()
    {
        let scoped_body = format!(r#"{{"realm":"corp","userName":"media-type-user-{index}"}}"#);
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/scim/v2/Users")
                    .header("Content-Type", content_type)
                    .body(Body::from(scoped_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/scim/v2/Users")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    r#"{"realm":"corp","userName":"first","userName":"second"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn scim_query_extractor_rejections_use_the_scim_error_envelope() {
    let app = setup().await;
    let responses = [
        app.clone()
            .oneshot(
                Request::get("/scim/v2/Users?count=invalid")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
        app.clone()
            .oneshot(
                Request::get("/scim/v2/Users?sortBy=userName&sortBy=externalId")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
        app.clone()
            .oneshot(
                Request::get("/scim/v2/Groups?count=invalid")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
        post_search(
            &app,
            "Users/.search?unsupported=value",
            serde_json::json!({"schemas": [SEARCH_SCHEMA]}).to_string(),
        )
        .await,
        post_search(
            &app,
            "Groups/.search?unsupported=value",
            serde_json::json!({"schemas": [SEARCH_SCHEMA]}).to_string(),
        )
        .await,
        app.clone()
            .oneshot(
                Request::get("/scim/v2/Schemas?realm=corp&realm=other")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    ];

    for response in responses {
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let error = response_json(response).await;
        assert_eq!(
            error["schemas"],
            serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );
        assert_eq!(error["status"], "400");
        assert_eq!(error["detail"], "Malformed SCIM query parameter");
    }
}

#[tokio::test]
async fn scim_path_extractor_rejections_use_the_scim_error_envelope() {
    let app = setup().await;
    for path in ["/scim/v2/Schemas/%FF", "/scim/v2/Users/%FF"] {
        let response = app
            .clone()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let error = response_json(response).await;
        assert_eq!(
            error["schemas"],
            serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );
        assert_eq!(error["status"], "400");
        assert_eq!(error["detail"], "Malformed SCIM path parameter");
    }
}

#[tokio::test]
async fn scim_router_fallthrough_errors_use_the_error_envelope() {
    let app = setup().await;
    let not_found = app
        .clone()
        .oneshot(
            Request::get("/scim/v2/Unknown")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(not_found.status(), StatusCode::NOT_FOUND);
    assert_eq!(not_found.headers()[CONTENT_TYPE], "application/scim+json");
    let not_found_body = response_json(not_found).await;
    assert_eq!(not_found_body["status"], "404");
    assert_eq!(not_found_body["detail"], "SCIM endpoint not found");
    assert_eq!(
        not_found_body["schemas"],
        serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
    );

    let unknown_write = app
        .clone()
        .oneshot(
            Request::post("/scim/v2/Unknown")
                .header(ACCEPT, "application/json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unknown_write.status(), StatusCode::NOT_FOUND);
    assert_eq!(unknown_write.headers()[CONTENT_TYPE], "application/json");
    assert_eq!(response_json(unknown_write).await["status"], "404");

    let not_allowed = app
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/scim/v2/ServiceProviderConfig")
                .header(CONTENT_TYPE, "application/json")
                .header(ACCEPT, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(not_allowed.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(not_allowed.headers()[ALLOW], "GET,HEAD");
    assert_eq!(not_allowed.headers()[CONTENT_TYPE], "application/json");
    let not_allowed_body = response_json(not_allowed).await;
    assert_eq!(not_allowed_body["status"], "405");
    assert_eq!(
        not_allowed_body["detail"],
        "SCIM method not allowed for this endpoint"
    );
    assert_eq!(
        not_allowed_body["schemas"],
        serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
    );
}

#[tokio::test]
async fn scim_fallthrough_routes_merge_across_base_paths() {
    let (_, repo, path) = setup_with_store().await;
    let state = scim_test_state(repo.clone());
    let app = qid_scim::scim_routes_at::<FileRepository>("/scim/v2")
        .merge(qid_scim::scim_routes_at::<FileRepository>(
            "/scim/v2/tenant",
        ))
        .with_state(state);

    for uri in ["/scim/v2/Unknown", "/scim/v2/tenant/Unknown"] {
        let response = app
            .clone()
            .oneshot(Request::get(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(response.headers()[CONTENT_TYPE], "application/scim+json");
        assert_eq!(response_json(response).await["status"], "404");
    }

    drop(app);
    drop(repo);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_resource_locations_follow_default_and_custom_mounts() {
    use serde_json::json;

    let (default_app, repo, store) = setup_with_store().await;
    let custom_app = Router::new().nest(
        "/directory",
        qid_scim::scim_routes_at("/provisioning/scim").with_state(scim_test_state(repo.clone())),
    );
    let encoded_id = "caf%C3%A9%2Fa%3Fb%23c%25%20d%2B";
    let supplied_id = "café/a?b#c% d+";
    for (app, base) in [
        (&default_app, "/scim/v2"),
        (&custom_app, "/directory/provisioning/scim"),
    ] {
        for (resource, body, encoded) in [
            ("Users", json!({"userName":base,"realm":"corp"}), None),
            ("Groups", json!({"displayName":base,"realm":"corp"}), None),
            (
                "Devices",
                json!({"id":format!("{supplied_id}{base}"),"active":true,"displayName":"Test device","realm":"corp"}),
                Some(format!("{encoded_id}{}", base.replace('/', "%2F"))),
            ),
            (
                "EventSubscriptions",
                json!({"id":format!("{supplied_id}{base}"),"callback":"https://events.example.com/updates","eventTypes":["user.created"],"realm":"corp"}),
                Some(format!("{encoded_id}{}", base.replace('/', "%2F"))),
            ),
        ] {
            let collection = format!("{base}/{resource}");
            let created = app
                .clone()
                .oneshot(
                    Request::post(format!("https://request.example{collection}?ignored=1"))
                        .header(CONTENT_TYPE, "application/scim+json")
                        .header("host", "host.example")
                        .header("forwarded", "host=forwarded.example;proto=https")
                        .header("x-forwarded-host", "proxy.example")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(created.status(), StatusCode::CREATED, "{collection}");
            let created_headers = created.headers().clone();
            let body = response_json(created).await;
            let id = body["id"].as_str().unwrap();
            let location = format!("{collection}/{}", encoded.as_deref().unwrap_or(id));
            let etag = created_headers[ETAG].to_str().unwrap();
            assert_eq!(created_headers[LOCATION], location);
            assert_eq!(created_headers[CONTENT_LOCATION], location);
            assert_eq!(body["meta"]["location"], location);
            assert_eq!(body["meta"]["version"], etag);

            // Use noncanonical percent escapes on the item request; not the raw URI in the header.
            let item_uri = format!("{}?realm=corp", location.replace("%2F", "%2f"));
            let fetched = app
                .clone()
                .oneshot(Request::get(&item_uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(fetched.status(), StatusCode::OK);
            assert_eq!(fetched.headers()[CONTENT_LOCATION], location);
            assert!(!fetched.headers().contains_key(LOCATION));
            assert_eq!(fetched.headers()[ETAG], etag);
            assert_eq!(response_json(fetched).await["meta"], body["meta"]);
            let not_modified = app
                .clone()
                .oneshot(
                    Request::get(item_uri)
                        .header(IF_NONE_MATCH, etag)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(not_modified.status(), StatusCode::NOT_MODIFIED);
            assert_eq!(not_modified.headers()[CONTENT_LOCATION], location);

            let listed = get_json(app, &format!("{collection}?realm=corp"), None).await;
            let listed = listed["Resources"]
                .as_array()
                .unwrap()
                .iter()
                .find(|item| item["id"] == id)
                .unwrap();
            assert_eq!(listed["meta"], body["meta"]);
        }
    }
    drop((default_app, custom_app, repo));
    std::fs::remove_dir_all(store.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_resource_locations_match_search_mutation_and_bulk_bodies() {
    use serde_json::json;

    let (_, repo, store) = setup_with_store().await;
    let base = "/provisioning";
    let app = qid_scim::scim_routes_at(base).with_state(scim_test_state(repo.clone()));
    // Exercise both Bulk renderers: an acyclic User and a self-referencing Group.
    let bulk = |operations| {
        Request::post(format!("{base}/Bulk"))
            .header(CONTENT_TYPE, "application/scim+json")
            .body(Body::from(
                json!({"schemas":[BULK_REQUEST_SCHEMA],"Operations":operations}).to_string(),
            ))
            .unwrap()
    };
    let created = app.clone().oneshot(bulk(json!([
        {"method":"POST","path":"/Users","bulkId":"user","data":{"realm":"corp","userName":"original"}},
        {"method":"POST","path":"/Groups","bulkId":"group","data":{"realm":"corp","displayName":"original","members":[{"value":"bulkId:group"}]}}
    ]))).await.unwrap();
    assert_eq!(created.status(), StatusCode::OK);
    assert!(!created.headers().contains_key(CONTENT_LOCATION));
    let created = response_json(created).await;
    for (index, (resource, attribute)) in [("Users", "userName"), ("Groups", "displayName")]
        .into_iter()
        .enumerate()
    {
        let op = &created["Operations"][index];
        assert_eq!(op["status"], "201", "{op}");
        let id = op["response"]["id"].as_str().unwrap();
        let location = format!("{base}/{resource}/{id}");
        let version = op["response"]["meta"]["version"].as_str().unwrap();
        assert_eq!(op["location"], location);
        assert_eq!(op["response"]["meta"]["location"], location);
        let search = app
            .clone()
            .oneshot(
                Request::post(format!("{base}/{resource}/.search?realm=corp"))
                    .header(CONTENT_TYPE, "application/scim+json")
                    .body(Body::from(json!({"schemas":[SEARCH_SCHEMA]}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(search.status(), StatusCode::OK);
        assert_eq!(
            response_json(search).await["Resources"][0]["meta"],
            op["response"]["meta"]
        );

        let patch = json!({"schemas":[PATCH_OP_SCHEMA], "Operations":[{"op":"replace","path":attribute,"value":"updated"}]});
        let patched = app
            .clone()
            .oneshot(
                Request::patch(&location)
                    .header(CONTENT_TYPE, "application/scim+json")
                    .header(IF_MATCH, version)
                    .body(Body::from(patch.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(patched.status(), StatusCode::OK);
        assert_eq!(patched.headers()[CONTENT_LOCATION], location);
        assert!(!patched.headers().contains_key(LOCATION));
        let version = patched.headers()[ETAG].to_str().unwrap().to_owned();
        let patched = response_json(patched).await;
        assert_eq!(patched["meta"]["location"], location);
        assert_eq!(patched["meta"]["version"], version);

        let replaced = app
            .clone()
            .oneshot(bulk(json!([{
                "method":"PUT", "path":format!("/{resource}/{id}"),"version":version,
                "data":{"realm":"corp", (attribute):"replaced"}
            }])))
            .await
            .unwrap();
        assert_eq!(replaced.status(), StatusCode::OK);
        let replaced = response_json(replaced).await;
        let op = &replaced["Operations"][0];
        assert_eq!(op["status"], "200", "{op}");
        assert_eq!(op["location"], location);
        assert_eq!(op["response"]["meta"]["location"], location);
        assert_eq!(
            get_json(&app, &location, None).await["meta"],
            op["response"]["meta"]
        );
    }

    drop((app, repo));
    std::fs::remove_dir_all(store.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_rename_collisions_are_scim_uniqueness_conflicts_on_file_and_sql() {
    let (app, repo, path) = setup_with_store().await;
    assert_scim_rename_conflicts(&app, repo.as_ref()).await;
    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();

    let fixture = SqliteTestDb::setup().await;
    let app = test_app(fixture.repo.clone());
    assert_scim_rename_conflicts(&app, fixture.repo.as_ref()).await;
    drop(app);
    fixture.cleanup().await;
}

#[tokio::test]
async fn scim_root_search_serves_empty_page_for_documented_subset() {
    use serde_json::json;

    let app = setup().await;
    let (_, page) = custom_user_request(
        &app,
        Method::POST,
        "/scim/v2/.search",
        json!({"schemas": [SEARCH_SCHEMA]}),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        page["schemas"],
        json!(["urn:ietf:params:scim:api:messages:2.0:ListResponse"])
    );
    assert_eq!(page["totalResults"], 0);
    assert_eq!(page["Resources"], json!([]));
}

async fn assert_scim_backend_error_response(
    response: axum::response::Response,
    expected_status: StatusCode,
    expected_detail: &str,
) {
    assert_eq!(response.status(), expected_status);
    let body = response_json(response).await;
    assert_eq!(
        body["schemas"],
        serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
    );
    assert_eq!(body["status"], expected_status.as_str());
    assert_eq!(body["detail"], expected_detail);
    assert!(body.get("error").is_none());
    assert!(!body.to_string().contains("no such table"));
    assert!(!body.to_string().contains("fault-injected backend secret"));
}

async fn assert_core_resource_not_found_contract<R: Repository>(repo: Arc<R>) {
    for realm in ["corp", "other"] {
        repo.create_realm(
            &"tenant".into(),
            &realm.into(),
            &format!("https://{realm}.example.com"),
            None,
        )
        .await
        .unwrap();
    }
    let app = test_app(repo);
    let user_response = realm_request(
        &app,
        Method::POST,
        "Users",
        "other",
        serde_json::json!({"userName":"hidden-user"}),
    )
    .await;
    assert_eq!(user_response.status(), StatusCode::CREATED);
    let user_id = response_json(user_response).await["id"]
        .as_str()
        .unwrap()
        .to_string();
    let group_response = realm_request(
        &app,
        Method::POST,
        "Groups",
        "other",
        serde_json::json!({"displayName":"hidden-group"}),
    )
    .await;
    assert_eq!(group_response.status(), StatusCode::CREATED);
    let group_id = response_json(group_response).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    for (resource, id, put_body, patch_body) in [
        (
            "Users",
            user_id,
            serde_json::json!({"userName":"replacement-user"}),
            serde_json::json!({"schemas":[PATCH_OP_SCHEMA],"Operations":[{"op":"replace","path":"active","value":false}]}),
        ),
        (
            "Groups",
            group_id,
            serde_json::json!({"displayName":"replacement-group"}),
            serde_json::json!({"schemas":[PATCH_OP_SCHEMA],"Operations":[{"op":"replace","path":"displayName","value":"replacement-group"}]}),
        ),
    ] {
        for method in [Method::GET, Method::PUT, Method::PATCH, Method::DELETE] {
            let body = if method == Method::PUT {
                put_body.clone()
            } else if method == Method::PATCH {
                patch_body.clone()
            } else {
                serde_json::Value::Null
            };
            for path_id in [id.as_str(), "missing-id"] {
                let path = format!("{resource}/{path_id}");
                let response =
                    realm_request(&app, method.clone(), &path, "corp", body.clone()).await;
                assert_scim_not_found_response(response, path_id).await;
            }
        }
        let path = format!("{resource}/{id}");
        let visible =
            realm_request(&app, Method::GET, &path, "other", serde_json::Value::Null).await;
        assert_eq!(visible.status(), StatusCode::OK);
    }
}

async fn create_scim_test_resource(
    app: &Router,
    resource: &str,
    realm: &str,
    body: serde_json::Value,
) -> serde_json::Value {
    let response = realm_request(app, Method::POST, resource, realm, body).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    response_json(response).await
}

async fn assert_scim_rename_conflicts<R: Repository>(app: &Router, repo: &R) {
    use serde_json::json;

    for realm in ["corp", "other"] {
        repo.create_realm(
            &"tenant".into(),
            &realm.into(),
            &format!("https://id.example.com/{realm}"),
            None,
        )
        .await
        .unwrap();
    }

    let user_target = create_scim_test_resource(
        app,
        "Users",
        "corp",
        json!({"schemas": [CORE_USER_SCHEMA], "userName": "target-user"}),
    )
    .await;
    let user_owner = create_scim_test_resource(
        app,
        "Users",
        "corp",
        json!({"schemas": [CORE_USER_SCHEMA], "userName": "taken-user"}),
    )
    .await;
    let group_target = create_scim_test_resource(
        app,
        "Groups",
        "corp",
        json!({"schemas": [CORE_GROUP_SCHEMA], "displayName": "target-group"}),
    )
    .await;
    let group_owner = create_scim_test_resource(
        app,
        "Groups",
        "corp",
        json!({"schemas": [CORE_GROUP_SCHEMA], "displayName": "taken-group"}),
    )
    .await;
    let user_id = user_target["id"].as_str().unwrap();
    let group_id = group_target["id"].as_str().unwrap();

    for (method, path, body) in [
        (
            Method::PUT,
            format!("Users/{user_id}"),
            json!({"schemas": [CORE_USER_SCHEMA], "userName": "taken-user"}),
        ),
        (
            Method::PATCH,
            format!("Users/{user_id}"),
            json!({
                "schemas": [PATCH_OP_SCHEMA],
                "Operations": [{"op": "replace", "path": "userName", "value": "taken-user"}]
            }),
        ),
        (
            Method::PUT,
            format!("Groups/{group_id}"),
            json!({"schemas": [CORE_GROUP_SCHEMA], "displayName": "taken-group"}),
        ),
        (
            Method::PATCH,
            format!("Groups/{group_id}"),
            json!({
                "schemas": [PATCH_OP_SCHEMA],
                "Operations": [{"op": "replace", "path": "displayName", "value": "taken-group"}]
            }),
        ),
    ] {
        let response = realm_request(app, method, &path, "corp", body).await;
        assert_scim_uniqueness_conflict(response, "SCIM resource name already exists").await;
    }

    let bulk = realm_request(
        app,
        Method::POST,
        "Bulk",
        "corp",
        json!({
            "schemas": [BULK_REQUEST_SCHEMA],
            "Operations": [
                {"method": "PUT", "path": format!("/Users/{user_id}"), "bulkId": "user-put",
                    "data": {"schemas": [CORE_USER_SCHEMA], "userName": "taken-user"}},
                {"method": "PATCH", "path": format!("/Users/{user_id}"), "bulkId": "user-patch",
                    "data": {"schemas": [PATCH_OP_SCHEMA], "Operations": [{"op": "replace", "path": "userName", "value": "taken-user"}]}},
                {"method": "PUT", "path": format!("/Groups/{group_id}"), "bulkId": "group-put",
                    "data": {"schemas": [CORE_GROUP_SCHEMA], "displayName": "taken-group"}},
                {"method": "PATCH", "path": format!("/Groups/{group_id}"), "bulkId": "group-patch",
                    "data": {"schemas": [PATCH_OP_SCHEMA], "Operations": [{"op": "replace", "path": "displayName", "value": "taken-group"}]}}
            ]
        }),
    )
    .await;
    assert_eq!(bulk.status(), StatusCode::OK);
    let operations = response_json(bulk).await["Operations"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(operations.len(), 4);
    for operation in operations {
        assert_eq!(operation["status"], "409", "{operation}");
        assert_eq!(operation["response"]["status"], "409", "{operation}");
        assert_eq!(
            operation["response"]["scimType"], "uniqueness",
            "{operation}"
        );
        assert_eq!(
            operation["response"]["detail"], "SCIM resource name already exists",
            "{operation}"
        );
    }

    let reused_user = create_scim_test_resource(
        app,
        "Users",
        "other",
        json!({"schemas": [CORE_USER_SCHEMA], "userName": "taken-user"}),
    )
    .await;
    let reused_group = create_scim_test_resource(
        app,
        "Groups",
        "other",
        json!({"schemas": [CORE_GROUP_SCHEMA], "displayName": "taken-group"}),
    )
    .await;
    assert_eq!(reused_user["userName"], "taken-user");
    assert_eq!(reused_group["displayName"], "taken-group");

    assert_eq!(
        repo.get_scim_user(user_id)
            .await
            .unwrap()
            .unwrap()
            .user_name,
        "target-user"
    );
    assert_eq!(
        repo.get_scim_user(user_owner["id"].as_str().unwrap())
            .await
            .unwrap()
            .unwrap()
            .user_name,
        "taken-user"
    );
    assert_eq!(
        repo.get_scim_group(group_id)
            .await
            .unwrap()
            .unwrap()
            .display_name,
        "target-group"
    );
    assert_eq!(
        repo.get_scim_group(group_owner["id"].as_str().unwrap())
            .await
            .unwrap()
            .unwrap()
            .display_name,
        "taken-group"
    );
}
