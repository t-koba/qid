use super::support::*;

#[tokio::test]
async fn scim_auxiliary_over_cap_index_is_capped_with_followable_cursor() {
    use qid_storage::{ScimDeviceRecord, ScimEventSubscriptionRecord};

    let (app, repo, path) = setup_with_store().await;
    for index in 0..201 {
        let id = format!("aux-{index:03}");
        repo.create_scim_device(&ScimDeviceRecord {
            id: id.clone(),
            realm_id: "corp".into(),
            active: true,
            external_id: None,
            display_name: Some(format!("device {id}")),
            mud_url: None,
            manufacturer: None,
            model: None,
            os: None,
            os_version: None,
            last_seen: None,
        })
        .await
        .unwrap();
        repo.create_scim_event_subscription(&ScimEventSubscriptionRecord {
            id,
            realm_id: "corp".into(),
            callback_url: "https://events.example.com/hook".to_string(),
            event_types: vec!["user.created".to_string()],
            enabled: true,
            created_at: qid_core::util::now_seconds(),
        })
        .await
        .unwrap();
    }

    for resource in ["Devices", "EventSubscriptions"] {
        // An ordinary small index page keeps its shape with no cursor.
        let small = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&count=100"),
            None,
        )
        .await;
        assert_eq!(small["totalResults"], 201, "{resource}");
        assert_eq!(small["itemsPerPage"], 100, "{resource}");
        assert!(small.get("nextCursor").is_none(), "{resource}");

        // An over-cap index request is capped but offers a cursor that is
        // followed with the original count.
        let first = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&count=201"),
            None,
        )
        .await;
        assert_eq!(first["totalResults"], 201, "{resource}");
        assert_eq!(first["itemsPerPage"], 200, "{resource}");
        assert_eq!(
            first["Resources"].as_array().unwrap().len(),
            200,
            "{resource}"
        );
        assert_eq!(first["Resources"][0]["id"], "aux-000", "{resource}");
        assert_eq!(first["Resources"][199]["id"], "aux-199", "{resource}");
        let cursor = first["nextCursor"]
            .as_str()
            .expect("over-cap auxiliary index page must offer a cursor");
        let second = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&cursor={cursor}&count=201"),
            None,
        )
        .await;
        assert_eq!(second["startIndex"], 201, "{resource}");
        assert_eq!(second["itemsPerPage"], 1, "{resource}");
        assert_eq!(second["Resources"][0]["id"], "aux-200", "{resource}");
        assert!(second.get("nextCursor").is_none(), "{resource}");

        // An explicitly empty cursor with an over-cap count stays invalid,
        // as does a continuation with a mismatched or omitted count above
        // the cap.
        for uri in [
            format!("/scim/v2/{resource}?realm=corp&cursor=&count=201"),
            format!("/scim/v2/{resource}?realm=corp&cursor={cursor}"),
            format!("/scim/v2/{resource}?realm=corp&cursor={cursor}&count=0"),
            format!("/scim/v2/{resource}?realm=corp&cursor={cursor}&count=200"),
            format!("/scim/v2/{resource}?realm=corp&cursor={cursor}&count=1000"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri.clone())
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "{resource} {uri}"
            );
            assert_eq!(
                response_json(response).await["scimType"],
                "invalidCount",
                "{resource} {uri}"
            );
        }
    }

    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_auxiliary_cursor_pagination_file() {
    let (app_holder, repo, path) = setup_with_store().await;
    drop(app_holder);
    assert_auxiliary_cursor_contract(repo).await;
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_auxiliary_cursor_pagination_sqlite() {
    let fixture = SqliteTestDb::setup().await;
    assert_auxiliary_cursor_contract(fixture.repo.clone()).await;
    fixture.cleanup().await;
}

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

async fn assert_auxiliary_cursor_contract<R: Repository>(repo: std::sync::Arc<R>) {
    use qid_storage::{ScimDeviceRecord, ScimEventSubscriptionRecord};
    use serde_json::json;
    for (id, realm) in [
        ("dev-001", "corp"),
        ("dev-002", "corp"),
        ("dev-003", "corp"),
        ("dev-other", "other"),
    ] {
        repo.create_scim_device(&ScimDeviceRecord {
            id: id.to_string(),
            realm_id: realm.to_string(),
            active: true,
            external_id: (id != "dev-002").then(|| "Ref".into()),
            display_name: Some(format!("device {id}")),
            mud_url: None,
            manufacturer: Some("Lab".into()),
            model: Some("A".into()),
            os: None,
            os_version: None,
            last_seen: None,
        })
        .await
        .unwrap();
    }
    for (id, realm) in [
        ("sub-001", "corp"),
        ("sub-002", "corp"),
        ("sub-003", "corp"),
        ("sub-other", "other"),
    ] {
        repo.create_scim_event_subscription(&ScimEventSubscriptionRecord {
            id: id.to_string(),
            realm_id: realm.to_string(),
            callback_url: "https://events.example.com/hook".to_string(),
            event_types: vec!["user.created".to_string()],
            enabled: true,
            created_at: qid_core::util::now_seconds(),
        })
        .await
        .unwrap();
    }
    let app = test_app(repo.clone());
    let unsupported = realm_request(
        &app,
        Method::GET,
        "EventSubscriptions?filter=externalId+eq+%22Ref%22",
        "corp",
        json!({}),
    )
    .await;
    assert_scim_bad_request(unsupported, None).await;
    let devices = "/scim/v2/Devices?realm=corp&count=1&attributes=displayName";
    let filtered = format!("{devices}&filter=externalId+eq+%22Ref%22");
    let first = get_json(&app, &format!("{filtered}&cursor="), None).await;
    assert_eq!(first["totalResults"], 2);
    assert_eq!(first["Resources"][0]["id"], "dev-001");
    assert!(first["Resources"][0].get("externalId").is_none());
    let cursor = first["nextCursor"].as_str().unwrap();
    let next = get_json(&app, &format!("{filtered}&cursor={cursor}"), None).await;
    assert_eq!(next["Resources"][0]["id"], "dev-003");
    assert!(next.get("nextCursor").is_none());
    for changed in [
        filtered.replace("Ref", "ref"),
        filtered.replace("displayName", "meta"),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::get(format!("{changed}&cursor={cursor}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(response_json(response).await["scimType"], "invalidCursor");
    }
    let qualified =
        format!("{devices}&filter={CORE_DEVICE_SCHEMA}:EXTERNALID+EQ+%22Ref%22&startIndex=2");
    assert_eq!(
        get_json(&app, &qualified, None).await["Resources"],
        next["Resources"]
    );
    assert_eq!(
        get_json(&app, &filtered.replace("Ref", "ref"), None).await["totalResults"],
        0
    );
    for (resource, first_id, second_id, third_id) in [
        ("Devices", "dev-001", "dev-002", "dev-003"),
        ("EventSubscriptions", "sub-001", "sub-002", "sub-003"),
    ] {
        // Index mode keeps its exact shape with no nextCursor.
        let index = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&count=1"),
            None,
        )
        .await;
        assert_eq!(index["totalResults"], 3, "{resource}");
        assert_eq!(index["startIndex"], 1, "{resource}");
        assert_eq!(index["itemsPerPage"], 1, "{resource}");
        assert_eq!(index["Resources"][0]["id"], first_id, "{resource}");
        assert!(index.get("nextCursor").is_none(), "{resource}");

        let (schema, field) = if resource == "Devices" {
            (CORE_DEVICE_SCHEMA, "displayName")
        } else {
            (EVENT_SUBSCRIPTION_SCHEMA, "eventTypes")
        };
        let qualified = format!("{schema}:{field}");
        let base = format!("/scim/v2/{resource}?realm=other&count=1");
        for name in [
            "id".to_owned(),
            format!("{}:ID", schema.to_ascii_uppercase()),
        ] {
            let uri = format!("{base}&filter={name}+EQ+%22{second_id}%22");
            let page = get_json(&app, &uri, Some("corp")).await;
            assert_eq!(page["totalResults"], 1);
            assert_eq!(page["Resources"][0]["id"], second_id);
            assert_eq!(get_json(&app, &uri, None).await["totalResults"], 0);
        }
        let selected = get_json(
            &app,
            &format!(
                "{base}&cursor=&ATTRIBUTES={},META",
                qualified.to_ascii_uppercase()
            ),
            Some("corp"),
        )
        .await;
        let full = &index["Resources"][0];
        assert_eq!(
            selected["Resources"],
            json!([{
                "id": first_id, "schemas": [schema], "meta": full["meta"], (field): full[field]
            }])
        );
        let resume = format!("{base}&cursor={}", selected["nextCursor"].as_str().unwrap());
        let continued = get_json(
            &app,
            &format!("{resume}&attributes=meta,{qualified}"),
            Some("corp"),
        )
        .await;
        assert_eq!(continued["Resources"][0]["id"], second_id);
        assert!(continued["Resources"][0].get(field).is_some());
        for changed in [
            "attributes=meta".to_owned(),
            format!("excludedAttributes=meta,{qualified}"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::get(format!("{resume}&{changed}"))
                        .extension(qid_scim::ScimRequestContext {
                            realm_id: "corp".into(),
                        })
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert_eq!(response_json(response).await["scimType"], "invalidCursor");
        }
        let excluded = get_json(
            &app,
            &format!("{base}&cursor=&excludedAttributes={schema},id,schemas"),
            Some("corp"),
        )
        .await;
        let row = &excluded["Resources"][0];
        assert_eq!(row["id"], first_id);
        assert!(row.get(field).is_none() && row.get("meta").is_none());
        let cursor = excluded["nextCursor"].as_str().unwrap();
        let next = get_json(
            &app,
            &format!("{base}&cursor={cursor}&excludedAttributes=schemas,id,{schema}"),
            Some("corp"),
        )
        .await;
        assert_eq!(next["Resources"][0]["id"], second_id);
        assert!(next["Resources"][0].get(field).is_none());
        if resource == "Devices" {
            assert_eq!(row[DEVICE_EXTENSION_SCHEMA], full[DEVICE_EXTENSION_SCHEMA]);
            let extension = DEVICE_EXTENSION_SCHEMA.to_ascii_uppercase();
            let partial = get_json(
                &app,
                &format!("{base}&attributes={extension}:MODEL"),
                Some("corp"),
            )
            .await;
            assert_eq!(
                partial["Resources"],
                json!([{
                    "id": first_id, "schemas": [schema, DEVICE_EXTENSION_SCHEMA], DEVICE_EXTENSION_SCHEMA: {"model":"A"}
                }])
            );
            let pruned = get_json(
                &app,
                &format!("{base}&excludedAttributes={extension}:manufacturer"),
                Some("corp"),
            )
            .await;
            assert_eq!(
                pruned["Resources"][0][DEVICE_EXTENSION_SCHEMA],
                json!({"model":"A"})
            );
            let removed = get_json(
                &app,
                &format!("{base}&excludedAttributes={extension}"),
                Some("corp"),
            )
            .await;
            let row = &removed["Resources"][0];
            assert_eq!(row["schemas"], json!([schema]));
            assert!(row.get(DEVICE_EXTENSION_SCHEMA).is_none());
            assert_eq!(row[field], full[field]);
        }

        // An empty cursor starts cursor pagination at the first page.
        let first = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&cursor=&count=1"),
            None,
        )
        .await;
        assert_eq!(first["totalResults"], 3, "{resource}");
        assert_eq!(first["startIndex"], 1, "{resource}");
        assert_eq!(first["itemsPerPage"], 1, "{resource}");
        assert_eq!(first["Resources"][0]["id"], first_id, "{resource}");
        assert_eq!(first["Resources"], index["Resources"], "{resource}");
        let cursor = first["nextCursor"].as_str().expect("cursor").to_string();

        // A nonempty cursor follows the token and reports the next page.
        let second = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&cursor={cursor}&count=1"),
            None,
        )
        .await;
        assert_eq!(second["startIndex"], 2, "{resource}");
        assert_eq!(second["Resources"][0]["id"], second_id, "{resource}");
        let cursor2 = second["nextCursor"].as_str().expect("cursor").to_string();
        let third = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&cursor={cursor2}&count=1"),
            None,
        )
        .await;
        assert_eq!(third["startIndex"], 3, "{resource}");
        assert_eq!(third["Resources"][0]["id"], third_id, "{resource}");
        assert!(third.get("nextCursor").is_none(), "{resource}");

        // Tenant isolation: the other realm sees only its own resource.
        let other = get_json(&app, &format!("/scim/v2/{resource}?realm=other"), None).await;
        assert_eq!(other["totalResults"], 1, "{resource}");
        assert!(other.get("nextCursor").is_none(), "{resource}");

        // The cursor takes precedence over startIndex under the resolved realm.
        let via_auth = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=other&cursor={cursor}&startIndex=1&count=1"),
            Some("corp"),
        )
        .await;
        assert_eq!(via_auth, second, "{resource}");

        // Repeating with a different effective count is rejected.
        for uri in [
            format!("/scim/v2/{resource}?realm=corp&cursor={cursor}&count=0"),
            format!("/scim/v2/{resource}?realm=corp&cursor={cursor}"),
            format!("/scim/v2/{resource}?realm=corp&cursor={cursor}&count=2"),
            format!("/scim/v2/{resource}?realm=corp&cursor=&count=201"),
            format!("/scim/v2/{resource}?realm=corp&cursor={cursor}&count=201"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri.clone())
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "{resource} {uri}"
            );
            assert_eq!(
                response_json(response).await["scimType"],
                "invalidCount",
                "{resource} {uri}"
            );
        }

        // Invalid cursors report invalidCursor.
        let bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/scim/v2/{resource}?realm=corp&cursor=invalid&count=1"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST, "{resource}");
        assert_eq!(
            response_json(bad).await["scimType"],
            "invalidCursor",
            "{resource}"
        );

        // Cross-realm and cross-collection reuse is rejected.
        let other_resource = if resource == "Devices" {
            "EventSubscriptions"
        } else {
            "Devices"
        };
        for uri in [
            format!("/scim/v2/{resource}?realm=other&cursor={cursor}&count=1"),
            format!("/scim/v2/{other_resource}?realm=corp&cursor={cursor}&count=1"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri.clone())
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "{resource} {uri}"
            );
            assert_eq!(
                response_json(response).await["scimType"],
                "invalidCursor",
                "{resource} {uri}"
            );
        }
        // The authenticated realm binds the token as well.
        let cross_realm_auth = realm_request(
            &app,
            Method::GET,
            &format!("{resource}?realm=corp&cursor={cursor}&count=1"),
            "other",
            serde_json::json!({}),
        )
        .await;
        assert_eq!(
            cross_realm_auth.status(),
            StatusCode::BAD_REQUEST,
            "{resource}"
        );
        assert_eq!(
            response_json(cross_realm_auth).await["scimType"],
            "invalidCursor",
            "{resource}"
        );

        // Unrelated query keys are still rejected.
        let unknown = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/scim/v2/{resource}?realm=corp&cursor=&count=1&bogus=1"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unknown.status(), StatusCode::BAD_REQUEST, "{resource}");
    }
}

async fn stored_resource<R: Repository>(repo: &R, resource: &str) -> serde_json::Value {
    if resource == "Devices" {
        serde_json::to_value(repo.get_scim_device("shared-id").await.unwrap().unwrap()).unwrap()
    } else {
        serde_json::to_value(
            repo.get_scim_event_subscription("shared-id")
                .await
                .unwrap()
                .unwrap(),
        )
        .unwrap()
    }
}

async fn assert_auxiliary_create_only_contract<R: Repository>(repo: Arc<R>) {
    use serde_json::{Value, json};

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
    let app = test_app(repo.clone());
    for (resource, error_resource, mut initial, mut changed) in [
        (
            "Devices",
            "Device",
            json!({"active":true,"displayName":"Original device", DEVICE_EXTENSION_SCHEMA:{"osVersion":"1"}}),
            json!({"active":true,"displayName":"Changed device", DEVICE_EXTENSION_SCHEMA:{"osVersion":"2"}}),
        ),
        (
            "EventSubscriptions",
            "EventSubscription",
            json!({"callback":"https://events.example.com/original","eventTypes":["user.created"]}),
            json!({"callback":"https://events.example.com/changed","eventTypes":["user.deleted"],"enabled":false}),
        ),
    ] {
        initial["id"] = "shared-id".into();
        initial["realm"] = "other".into();
        let response = realm_request(&app, Method::POST, resource, "corp", initial).await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let etag = response.headers()[ETAG].to_str().unwrap().to_owned();
        let created = response_json(response).await;
        assert_eq!(created["id"], "shared-id");
        assert_eq!(created["meta"]["version"], etag);
        let incumbent = stored_resource(repo.as_ref(), resource).await;
        assert_eq!(incumbent["realm_id"], "corp");

        changed["id"] = "shared-id".into();
        for (realm, body_realm) in [("corp", "other"), ("other", "corp")] {
            changed["realm"] = body_realm.into();
            let response =
                realm_request(&app, Method::POST, resource, realm, changed.clone()).await;
            assert_scim_uniqueness_conflict(
                response,
                &format!("SCIM {error_resource} identifier already exists"),
            )
            .await;
            assert_eq!(stored_resource(repo.as_ref(), resource).await, incumbent);
        }

        let path = format!("{resource}/shared-id");
        for method in [Method::GET, Method::DELETE] {
            let response = realm_request(&app, method.clone(), &path, "other", Value::Null).await;
            assert_scim_not_found_response(response, "shared-id").await;
            let missing_path = format!("{resource}/missing-id");
            let response = realm_request(&app, method, &missing_path, "corp", Value::Null).await;
            assert_scim_not_found_response(response, "missing-id").await;
        }
        let response = realm_request(&app, Method::GET, &path, "corp", Value::Null).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[ETAG], etag);
        assert_eq!(response_json(response).await, created);
    }
}

async fn assert_auxiliary_item(
    app: &Router,
    uri: &str,
    full: &serde_json::Value,
    schema: &str,
    field: &str,
    foreign: &str,
) {
    let etag = full["meta"]["version"].as_str().unwrap();
    let selected = format!("{uri}?ATTRIBUTES={schema}:{}", field.to_ascii_uppercase());
    let strong_tag = etag.strip_prefix("W/").unwrap();
    let matching = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&selected)
                .header(ACCEPT, "application/json")
                .header(IF_NONE_MATCH, format!("W/\"stale\", {strong_tag}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(matching.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(matching.headers()[ETAG], etag);
    assert_eq!(matching.headers()[CONTENT_LOCATION], uri);
    assert_eq!(matching.headers()[VARY], "Accept");
    assert!(matching.headers().get(CONTENT_TYPE).is_none());
    assert!(
        matching
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );

    let stale = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&selected)
                .header(IF_NONE_MATCH, "W/\"stale\"")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale.status(), StatusCode::OK);
    assert_eq!(stale.headers()[ETAG], etag);

    assert_eq!(stale.headers()[CONTENT_LOCATION], uri);
    assert_eq!(
        response_json(stale).await,
        serde_json::json!({"id": full["id"], "schemas": [schema], (field): full[field]})
    );
    let mut expected = full.clone();
    expected.as_object_mut().unwrap().remove(field);
    assert_eq!(
        get_json(
            app,
            &format!("{uri}?excludedAttributes=id,schemas,{field}"),
            None
        )
        .await,
        expected
    );

    let (collection, id) = uri.rsplit_once('/').unwrap();
    for query in [
        format!("excludedAttributes={foreign}"),
        "attributes=id&excludedAttributes=meta".into(),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::get(format!("{collection}/missing?{query}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_scim_bad_request(response, None).await;
    }
    let hidden = app
        .clone()
        .oneshot(
            Request::get(&selected)
                .extension(qid_scim::ScimRequestContext {
                    realm_id: "other".into(),
                })
                .header(IF_NONE_MATCH, "*")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(!hidden.headers().contains_key(ETAG));
    assert_scim_not_found_response(hidden, id).await;

    let wildcard = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header(IF_NONE_MATCH, "*")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wildcard.status(), StatusCode::NOT_MODIFIED);

    let malformed = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header(IF_NONE_MATCH, "not-an-entity-tag")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_scim_bad_request(malformed, Some("invalid If-None-Match header")).await;
}

async fn exercise_auxiliary_collection_pagination(app: &Router) {
    use serde_json::json;

    for (path, template) in [
        (
            "/scim/v2/Devices",
            json!({"active": true, "displayName": "Lab device"}),
        ),
        (
            "/scim/v2/EventSubscriptions",
            json!({"callback": "https://events.example.com/hook", "eventTypes": ["user.created"]}),
        ),
    ] {
        // Reverse insertion order and mix realms so neither insertion order
        // nor the offset of a row in the unscoped collection gives the page.
        for (realm, id) in std::iter::once(("other", "000-other".to_owned()))
            .chain((0..201).rev().map(|i| ("corp", format!("{i:03}"))))
        {
            let mut body = template.clone();
            body["id"] = json!(id);
            body["realm"] = json!(realm);
            let response = app
                .clone()
                .oneshot(
                    Request::post(path)
                        .header(CONTENT_TYPE, "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::CREATED, "{path}: {id}");
        }

        for (query, start_index, expected_ids) in [
            ("", 1, 0..100),
            ("?startIndex=2&count=2", 2, 1..3),
            ("?sortBy=ID&count=2", 1, 0..2),
            (
                "?sortBy=id&sortOrder=descending&startIndex=2&count=1",
                2,
                199..200,
            ),
            ("?startIndex=201&count=2", 201, 200..201),
            ("?startIndex=2&count=0", 2, 0..0),
            ("?startIndex=-2&count=1", 1, 0..1),
            ("?startIndex=0&count=-2", 1, 0..0),
            ("?startIndex=202", 202, 0..0),
        ] {
            let uri = format!("{path}{query}");
            let page = get_json(app, &uri, None).await;
            let resources = page["Resources"].as_array().unwrap();
            assert_eq!(
                page,
                json!({
                    "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
                    "totalResults": 201,
                    "startIndex": start_index,
                    "itemsPerPage": expected_ids.len(),
                    "Resources": resources,
                }),
                "{uri}"
            );
            assert_eq!(
                resources
                    .iter()
                    .map(|row| row["id"].as_str().unwrap())
                    .collect::<Vec<_>>(),
                expected_ids.map(|i| format!("{i:03}")).collect::<Vec<_>>(),
                "{uri}"
            );
        }

        let scoped_query = format!("{path}?realm=other&count=1");
        let other = get_json(app, &scoped_query, None).await;
        assert_eq!(other["totalResults"], 1);
        assert_eq!(other["Resources"][0]["id"], "000-other");
        let corp = get_json(app, &scoped_query, Some("corp")).await;
        assert_eq!(corp["totalResults"], 201);
        // Paging keeps the same resource representation, including meta.version
        // and meta.location, as an item GET.
        let item = get_json(app, &format!("{path}/000"), Some("corp")).await;
        assert_eq!(corp["Resources"], json!([item]));

        let hidden_item = app
            .clone()
            .oneshot(
                Request::get(format!("{path}/000-other"))
                    .extension(qid_scim::ScimRequestContext {
                        realm_id: "corp".into(),
                    })
                    .header(IF_NONE_MATCH, "*")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hidden_item.status(), StatusCode::NOT_FOUND);
        assert_eq!(response_json(hidden_item).await["status"], "404");

        for query in [
            "filter=displayName%20eq%20%22Other%20device%22",
            "filter=id+eq+true",
            "filter=id+ne+%22000%22",
            "filter=urn:other:id+eq+%22000%22",
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::get(format!("{path}?{query}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_filter_error(response).await;
        }
        for query in [
            "realm%5B%5D=other",
            "realm.foo=other",
            "realm%5D=other",
            "realm=corp&realm=other",
            "Realm=other",
            "filter=id+eq+%22000%22&filter=id+eq+%22001%22",
            "filter%5B%5D=id+eq+%22000%22",
            "sortBy=externalId",
            "sortBy=id&sortOrder=desc",
            "sortBy=id&sortBy=id",
            "cursor=opaque",
            "start_index=2",
            "startIndex=1.5",
            "count=-2.5",
            "count=1&count=2",
            "count%5B%5D=1",
        ] {
            let uri = format!("{path}?{query}");
            let response = app
                .clone()
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
            let error = response_json(response).await;
            assert_eq!(
                error["schemas"],
                json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
            );
            assert_ne!(error["scimType"], "invalidFilter", "{uri}");
            assert_eq!(error["status"], "400");
        }
    }
}

async fn assert_scim_precondition_failed(
    response: axum::response::Response,
    expected_detail: &str,
) {
    assert_eq!(response.status(), StatusCode::PRECONDITION_FAILED);
    let body = response_json(response).await;
    assert_eq!(
        body["schemas"],
        serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
    );
    assert_eq!(body["status"], "412");
    assert_eq!(body["detail"], expected_detail);
}

async fn assert_auxiliary_delete_if_match(
    app: &Router,
    collection: &str,
    initial: serde_json::Value,
    mut updated: serde_json::Value,
) {
    let create_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(collection)
                .header("Content-Type", "application/json")
                .body(Body::from(initial.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let old_etag = create_response.headers()[ETAG].to_str().unwrap().to_owned();
    let created = response_json(create_response).await;
    let id = created["id"].as_str().unwrap().to_owned();

    // Recreate the ID with new attributes so the original ETag is stale.
    let deleted = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("{collection}/{id}"))
                .header(IF_MATCH, &old_etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);

    updated["id"] = serde_json::json!(id);
    let recreated = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(collection)
                .header("Content-Type", "application/json")
                .body(Body::from(updated.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(recreated.status(), StatusCode::CREATED);
    let current_etag = recreated.headers()[ETAG].to_str().unwrap().to_owned();
    assert_ne!(current_etag, old_etag);

    let stale_delete = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("{collection}/{id}"))
                .header(IF_MATCH, &old_etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_scim_precondition_failed(stale_delete, "SCIM resource version mismatch").await;

    let hidden_delete = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("{collection}/{id}"))
                .header(IF_MATCH, "not-an-entity-tag")
                .extension(qid_scim::ScimRequestContext {
                    realm_id: "other".into(),
                })
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_scim_not_found_response(hidden_delete, &id).await;

    let malformed_delete = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("{collection}/{id}"))
                .header(IF_MATCH, "not-an-entity-tag")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_scim_precondition_failed(malformed_delete, "invalid If-Match header").await;

    let current = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("{collection}/{id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(current.status(), StatusCode::OK);
    assert_eq!(current.headers()[ETAG], current_etag);
    let current_body = response_json(current).await;
    if collection == "/scim/v2/Devices" {
        assert_eq!(current_body["active"], false);
        assert_eq!(current_body["externalId"], "inventory-2");
        assert_eq!(
            current_body["mudUrl"],
            "https://example.com/updated-device.mud"
        );
        assert_eq!(current_body[DEVICE_EXTENSION_SCHEMA]["osVersion"], "13");
    }

    let matching_delete = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("{collection}/{id}"))
                .header(IF_MATCH, &current_etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(matching_delete.status(), StatusCode::NO_CONTENT);

    let wildcard_create = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(collection)
                .header("Content-Type", "application/json")
                .body(Body::from(initial.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wildcard_create.status(), StatusCode::CREATED);
    let wildcard_created = response_json(wildcard_create).await;
    let wildcard_id = wildcard_created["id"].as_str().unwrap();
    let wildcard_delete = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("{collection}/{wildcard_id}"))
                .header(IF_MATCH, "*")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wildcard_delete.status(), StatusCode::NO_CONTENT);
}
