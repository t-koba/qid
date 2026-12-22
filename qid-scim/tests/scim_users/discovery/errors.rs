use super::*;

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
        let response = get(&app, uri).await;
        assert_scim_bad_request(response, Some(detail)).await;
    }

    for uri in [
        "/scim/v2/Users?filter=userName%20eq",
        "/scim/v2/Groups?filter=displayName%20eq",
    ] {
        let response = get(&app, uri).await;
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
        "Users/.search?unsupported=value",
    ] {
        let response = post_search(&app, path, search.clone()).await;
        assert_scim_bad_request(response, Some("Malformed SCIM query parameter")).await;
    }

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
async fn scim_resource_not_found_errors_use_scim_envelopes() {
    let (_, repo, path) = setup_with_store().await;
    assert_core_resource_not_found_contract(repo).await;
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();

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
        let response = get(&app, uri).await;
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
        let response = get(&app, uri).await;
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
