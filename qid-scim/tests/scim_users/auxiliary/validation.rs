use super::*;

#[tokio::test]
async fn scim_device_create_requires_active_and_rejects_the_unimplemented_rfc_extension() {
    let app = setup().await;
    for body in [
        r#"{"realm":"corp","displayName":"Lab device"}"#,
        r#"{"realm":"corp","active":true,"schemas":["urn:ietf:params:scim:schemas:extension:device:2.0:Device"]}"#,
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/scim/v2/Devices")
                    .header("Content-Type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_scim_bad_request(response, None).await;
    }
    let list = get_json(&app, "/scim/v2/Devices", None).await;
    assert_eq!(list["totalResults"], 0);
}

#[tokio::test]
async fn scim_device_create_rejects_unknown_attribute_names() {
    let app = setup().await;
    for body in [
        r#"{"realm":"corp","active":true,"display_name":"Lab device"}"#,
        r#"{"realm":"corp","active":true,"realm_id":"corp"}"#,
        r#"{"realm":"corp","active":true,"https://github.com/t-koba/qid/scim/schemas/DeviceMetadata":{"osVersionExtra":"13"}}"#,
        r#"{"realm":"corp","active":true,"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"]}"#,
    ] {
        let request = Request::builder()
            .method(Method::POST)
            .uri("/scim/v2/Devices")
            .header("Content-Type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_scim_bad_request(response, None).await;
    }

    let list_request = Request::builder()
        .method(Method::GET)
        .uri("/scim/v2/Devices")
        .body(Body::empty())
        .unwrap();
    let list_response = app.clone().oneshot(list_request).await.unwrap();
    assert_eq!(list_response.status(), StatusCode::OK);
    let listed = response_json(list_response).await;
    assert_eq!(listed["totalResults"], 0, "a rejected write stores nothing");
}

#[tokio::test]
async fn scim_event_subscription_create_accepts_the_advertised_attribute_names() {
    let app = setup().await;
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/EventSubscriptions")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","schemas":["https://github.com/t-koba/qid/scim/schemas/EventSubscription"],"callback":"https://events.example.com/hook","eventTypes":["user.created"],"enabled":true}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let create_etag = create_response.headers()[ETAG].to_str().unwrap().to_owned();
    let created = response_json(create_response).await;
    assert_eq!(created["meta"]["resourceType"], "EventSubscription");
    assert_eq!(created["meta"]["version"], create_etag.as_str());
    let id = created["id"].as_str().unwrap().to_string();
    assert!(
        !id.is_empty(),
        "the server assigns an id when none is supplied"
    );
    assert_eq!(
        created["schemas"],
        serde_json::json!([EVENT_SUBSCRIPTION_SCHEMA])
    );
    assert_eq!(created["callback"], "https://events.example.com/hook");
    assert_eq!(created["eventTypes"][0], "user.created");
    assert_eq!(created["enabled"], true);
    assert!(created["createdAt"].as_u64().unwrap() > 0);
    assert!(
        created.get("realm").is_none(),
        "the response carries no unadvertised realm attribute"
    );

    let get_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/EventSubscriptions/{id}"))
        .body(Body::empty())
        .unwrap();
    let get_response = app.clone().oneshot(get_request).await.unwrap();
    assert_eq!(get_response.status(), StatusCode::OK);
    assert_eq!(get_response.headers()[ETAG], create_etag);
    let fetched = response_json(get_response).await;
    assert_eq!(fetched["meta"]["version"], create_etag.as_str());
    assert_eq!(
        fetched["schemas"],
        serde_json::json!([EVENT_SUBSCRIPTION_SCHEMA])
    );
    assert_eq!(fetched["callback"], "https://events.example.com/hook");
    assert_eq!(fetched["eventTypes"][0], "user.created");
    assert_auxiliary_item(
        &app,
        &format!("/scim/v2/EventSubscriptions/{id}"),
        &fetched,
        EVENT_SUBSCRIPTION_SCHEMA,
        "eventTypes",
        "displayName",
    )
    .await;
}

#[tokio::test]
async fn scim_auxiliary_deletes_honor_if_match_on_file_and_sqlite() {
    let cases = [
        (
            "/scim/v2/Devices",
            serde_json::json!({
                "realm": "corp",
                "active": true,
                "externalId": "inventory-1",
                "displayName": "Lab device",
                "mudUrl": "https://example.com/device.mud",
                DEVICE_EXTENSION_SCHEMA: {
                    "manufacturer": "acme",
                    "model": "m1",
                    "os": "linux",
                    "osVersion": "13",
                    "lastSeen": 1700000000
                }
            }),
            serde_json::json!({
                "realm": "corp",
                "active": false,
                "externalId": "inventory-2",
                "displayName": "Updated lab device",
                "mudUrl": "https://example.com/updated-device.mud",
                DEVICE_EXTENSION_SCHEMA: {
                    "manufacturer": "acme",
                    "model": "m1",
                    "os": "linux",
                    "osVersion": "13",
                    "lastSeen": 1700000000
                }
            }),
        ),
        (
            "/scim/v2/EventSubscriptions",
            serde_json::json!({
                "realm": "corp",
                "schemas": [EVENT_SUBSCRIPTION_SCHEMA],
                "callback": "https://events.example.com/hook",
                "eventTypes": ["user.created"],
                "enabled": true
            }),
            serde_json::json!({
                "realm": "corp",
                "schemas": [EVENT_SUBSCRIPTION_SCHEMA],
                "callback": "https://events.example.com/hook-updated",
                "eventTypes": ["user.created"],
                "enabled": true
            }),
        ),
    ];

    let (file_app, file_repo, store_path) = setup_with_store().await;
    for (collection, initial, updated) in &cases {
        assert_auxiliary_delete_if_match(&file_app, collection, initial.clone(), updated.clone())
            .await;
    }
    drop(file_app);
    drop(file_repo);
    std::fs::remove_dir_all(store_path.parent().unwrap()).unwrap();

    let db = SqliteTestDb::setup().await;
    let sql_app = test_app(db.repo.clone());
    for (collection, initial, updated) in &cases {
        assert_auxiliary_delete_if_match(&sql_app, collection, initial.clone(), updated.clone())
            .await;
    }
    drop(sql_app);
    db.cleanup().await;
}

#[tokio::test]
async fn scim_event_subscription_created_at_is_server_owned() {
    let app = setup().await;
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/EventSubscriptions")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","callback":"https://events.example.com/hook","eventTypes":["user.created"],"createdAt":1}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let created = response_json(create_response).await;
    assert_ne!(
        created["createdAt"], 1,
        "a supplied createdAt is ignored in favour of the server time"
    );
}

#[tokio::test]
async fn scim_event_subscription_create_rejects_invalid_payloads() {
    let app = setup().await;
    for body in [
        r#"{"realm":"corp","eventTypes":["user.created"]}"#,
        r#"{"realm":"corp","callback":"https://events.example.com/hook"}"#,
        r#"{"realm":"corp","callback":"https://events.example.com/hook","eventTypes":["user.created"],"callBack":"https://events.example.com/other"}"#,
        r#"{"realm":"corp","callback":"https://events.example.com/hook","eventTypes":"user.created"}"#,
        r#"{"realm":"corp","callback":"https://events.example.com/hook","eventTypes":["user.created"],"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"]}"#,
        r#"{"realm":"corp","callback":"https://events.example.com/hook","eventTypes":["user.created"],"schemas":["urn:ietf:params:scim:schemas:core:2.0:EventSubscription"]}"#,
        r#"{"realm":"corp","callback":"http://events.example.com/hook","eventTypes":["user.created"]}"#,
    ] {
        let request = Request::builder()
            .method(Method::POST)
            .uri("/scim/v2/EventSubscriptions")
            .header("Content-Type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_scim_bad_request(response, None).await;
    }

    let list_request = Request::builder()
        .method(Method::GET)
        .uri("/scim/v2/EventSubscriptions")
        .body(Body::empty())
        .unwrap();
    let list_response = app.clone().oneshot(list_request).await.unwrap();
    assert_eq!(list_response.status(), StatusCode::OK);
    let listed = response_json(list_response).await;
    assert_eq!(listed["totalResults"], 0, "a rejected write stores nothing");
}
