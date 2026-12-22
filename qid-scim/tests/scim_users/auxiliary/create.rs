use super::*;

#[tokio::test]
async fn file_scim_auxiliary_posts_are_create_only() {
    let (_, repo, path) = setup_with_store().await;
    assert_auxiliary_create_only_contract(repo).await;
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn sqlite_scim_auxiliary_posts_are_create_only() {
    let fixture = SqliteTestDb::setup().await;
    assert_auxiliary_create_only_contract(fixture.repo.clone()).await;
    fixture.cleanup().await;
}

#[tokio::test]
async fn scim_device_create_accepts_the_advertised_attribute_names() {
    let app = setup().await;
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Devices")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","active":true,"externalId":"inventory-1","displayName":"Lab device","mudUrl":"https://example.com/device.mud","https://github.com/t-koba/qid/scim/schemas/DeviceMetadata":{"manufacturer":"acme","model":"m1","os":"linux","osVersion":"13","lastSeen":1700000000}}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let create_etag = create_response.headers()[ETAG].to_str().unwrap().to_owned();
    let created = response_json(create_response).await;
    assert_eq!(created["meta"]["resourceType"], "Device");
    assert_eq!(created["meta"]["version"], create_etag.as_str());
    let id = created["id"].as_str().unwrap().to_string();
    assert!(
        !id.is_empty(),
        "the server assigns an id when none is supplied"
    );
    assert_eq!(created["active"], true);
    assert_eq!(created["externalId"], "inventory-1");
    assert_eq!(created["displayName"], "Lab device");
    assert_eq!(created["mudUrl"], "https://example.com/device.mud");
    assert_eq!(
        created["schemas"],
        serde_json::json!([CORE_DEVICE_SCHEMA, DEVICE_EXTENSION_SCHEMA])
    );
    assert_eq!(created[DEVICE_EXTENSION_SCHEMA]["manufacturer"], "acme");
    assert_eq!(created[DEVICE_EXTENSION_SCHEMA]["model"], "m1");
    assert_eq!(created[DEVICE_EXTENSION_SCHEMA]["os"], "linux");
    assert_eq!(created[DEVICE_EXTENSION_SCHEMA]["osVersion"], "13");
    assert_eq!(created[DEVICE_EXTENSION_SCHEMA]["lastSeen"], 1700000000);
    assert!(
        created.get("realm").is_none(),
        "the response carries no unadvertised realm attribute"
    );

    let get_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Devices/{id}"))
        .body(Body::empty())
        .unwrap();
    let get_response = app.clone().oneshot(get_request).await.unwrap();
    assert_eq!(get_response.status(), StatusCode::OK);
    assert_eq!(get_response.headers()[ETAG], create_etag);
    let fetched = response_json(get_response).await;
    assert_eq!(fetched["meta"]["version"], create_etag.as_str());
    assert_eq!(fetched["active"], true);
    assert_eq!(fetched["externalId"], "inventory-1");
    assert_eq!(fetched["displayName"], "Lab device");
    assert_eq!(fetched["mudUrl"], "https://example.com/device.mud");
    assert_eq!(fetched[DEVICE_EXTENSION_SCHEMA]["osVersion"], "13");
    assert_eq!(fetched[DEVICE_EXTENSION_SCHEMA]["lastSeen"], 1700000000);
    assert_auxiliary_item(
        &app,
        &format!("/scim/v2/Devices/{id}"),
        &fetched,
        CORE_DEVICE_SCHEMA,
        "displayName",
        "eventTypes",
    )
    .await;
}

#[tokio::test]
async fn scim_device_create_canonicalizes_case_insensitive_attribute_names() {
    let app = setup().await;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/scim/v2/Devices")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    r#"{"realm":"corp","AcTiVe":true,"displayname":"Lab","https://github.com/t-koba/qid/scim/schemas/DeviceMetadata":{"OSVERSION":"13"}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let created = response_json(response).await;
    assert_eq!(created["active"], true);
    assert_eq!(created["displayName"], "Lab");
    assert_eq!(created[DEVICE_EXTENSION_SCHEMA]["osVersion"], "13");
}

#[tokio::test]
async fn scim_device_create_uses_a_supplied_id() {
    let app = setup().await;
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Devices")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","id":"device-1","active":true,"displayName":"Lab"}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let created = response_json(create_response).await;
    assert_eq!(created["id"], "device-1");
    assert_eq!(created["active"], true);
    assert_eq!(created["schemas"], serde_json::json!([CORE_DEVICE_SCHEMA]));
    assert!(created.get("externalId").is_none());
    assert!(created.get("mudUrl").is_none());
    assert!(created.get(DEVICE_EXTENSION_SCHEMA).is_none());
}

#[tokio::test]
async fn scim_auxiliary_collection_pagination_on_file() {
    let (app, repo, path) = setup_with_store().await;
    exercise_auxiliary_collection_pagination(&app).await;
    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_auxiliary_collection_pagination_on_sqlite() {
    let db = SqliteTestDb::setup().await;
    let app = test_app(db.repo.clone());
    exercise_auxiliary_collection_pagination(&app).await;
    drop(app);
    db.cleanup().await;
}
