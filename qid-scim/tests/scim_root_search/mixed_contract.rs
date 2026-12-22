use super::*;

pub(super) async fn assert_mixed_contract<R: Repository>(repo: Arc<R>) {
    seed_mixed(repo.as_ref()).await;
    let app = test_app(repo.clone());

    // Default ordering: type-then-ID.
    let body = search_body(serde_json::json!({}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    assert_eq!(page["totalResults"], 8);
    assert_eq!(page["startIndex"], 1);
    assert_eq!(page["itemsPerPage"], 8);
    assert!(page.get("nextCursor").is_none());
    let ids: Vec<(String, u8)> = page["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(resource_key)
        .collect();
    assert_eq!(
        ids,
        vec![
            ("a1".into(), 0),
            ("shared".into(), 0),
            ("b1".into(), 1),
            ("shared".into(), 1),
            ("c1".into(), 2),
            ("shared".into(), 2),
            ("d1".into(), 3),
            ("shared".into(), 3),
        ]
    );

    // Heterogeneous rendering: locations, meta/version, schemas.
    for resource in page["Resources"].as_array().unwrap() {
        let (id, rank) = resource_key(resource);
        let (collection, resource_type) = match rank {
            0 => ("Users", "User"),
            1 => ("Groups", "Group"),
            2 => ("Devices", "Device"),
            _ => ("EventSubscriptions", "EventSubscription"),
        };
        assert_eq!(
            resource["meta"]["location"],
            format!("/scim/v2/{collection}/{id}")
        );
        assert_eq!(resource["meta"]["resourceType"], resource_type);
        assert!(
            resource["meta"]["version"]
                .as_str()
                .is_some_and(|v| !v.is_empty()),
            "missing version for {resource_type} {id}"
        );
        assert!(resource["id"].as_str() == Some(id.as_str()));
        assert!(
            resource["schemas"]
                .as_array()
                .is_some_and(|s| !s.is_empty())
        );
        match rank {
            0 => {
                assert!(
                    resource["userName"]
                        .as_str()
                        .is_some_and(|name| name.contains('@')),
                    "{resource}"
                );
                assert!(resource.get("displayName").is_none());
            }
            1 => {
                assert!(resource["displayName"].as_str().is_some());
                assert!(resource["members"].as_array().is_some());
            }
            2 => {
                assert_eq!(resource["active"], true);
                assert!(resource[DEVICE_METADATA_SCHEMA]["manufacturer"].is_string());
            }
            _ => {
                assert_eq!(resource["callback"], "https://events.example.com/hook");
                assert_eq!(resource["eventTypes"], serde_json::json!(["user.created"]));
                assert_eq!(resource["createdAt"], 1700000000);
            }
        }
    }

    // Global ordering: sortBy=id ascending with type-rank tie-break.
    let body = search_body(serde_json::json!({"sortBy": "id"}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    let ids: Vec<(String, u8)> = page["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(resource_key)
        .collect();
    assert_eq!(
        ids,
        vec![
            ("a1".into(), 0),
            ("b1".into(), 1),
            ("c1".into(), 2),
            ("d1".into(), 3),
            ("shared".into(), 0),
            ("shared".into(), 1),
            ("shared".into(), 2),
            ("shared".into(), 3),
        ]
    );
    // Explicit ascending matches the bare sortBy=id cursor scope.
    let body = search_body(serde_json::json!({"sortBy": "ID", "sortOrder": "ASCENDING"}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response_json(response).await["totalResults"], 8);

    // Only ID reverses; cursor boundaries can split the four shared IDs.
    let mut expected = ids.clone();
    expected.sort_by(|a, b| b.0.cmp(&a.0));
    let mut request = serde_json::json!({"sortBy":"ID", "sortOrder":"DESCENDING", "count":3});
    for (index, chunk) in expected.chunks(3).enumerate() {
        let response = root_post(&app, "", search_body(request.clone()), Some("corp")).await;
        assert_eq!(response.status(), StatusCode::OK);
        let page = response_json(response).await;
        assert_eq!(page["totalResults"], 8);
        assert_eq!(
            page["Resources"]
                .as_array()
                .unwrap()
                .iter()
                .map(resource_key)
                .collect::<Vec<_>>(),
            chunk
        );
        if index == 0 {
            for mut wrong in [serde_json::json!({}), serde_json::json!({"sortBy":"id"})] {
                wrong["cursor"] = page["nextCursor"].clone();
                wrong["count"] = 3.into();
                assert_eq!(
                    root_post(&app, "", search_body(wrong), Some("corp"))
                        .await
                        .status(),
                    StatusCode::BAD_REQUEST
                );
            }
        }
        request["sortOrder"] = "descending".into();
        request["cursor"] = page["nextCursor"].clone();
    }
    assert!(request["cursor"].is_null());

    // Global-ID cursor pages preserve type-rank ties across the boundary.
    let body = search_body(serde_json::json!({"sortBy": "id", "count": 3}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let first = response_json(response).await;
    assert_eq!(
        first["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(resource_key)
            .collect::<Vec<_>>(),
        vec![("a1".into(), 0), ("b1".into(), 1), ("c1".into(), 2)]
    );
    let cursor = first["nextCursor"].as_str().expect("nextCursor").to_owned();
    let body = search_body(serde_json::json!({"sortBy": "id", "cursor": cursor, "count": 3}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let second = response_json(response).await;
    assert_eq!(
        second["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(resource_key)
            .collect::<Vec<_>>(),
        vec![("d1".into(), 3), ("shared".into(), 0), ("shared".into(), 1)]
    );
    let cursor = second["nextCursor"]
        .as_str()
        .expect("nextCursor")
        .to_owned();
    let body = search_body(serde_json::json!({"sortBy": "id", "cursor": cursor, "count": 3}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let third = response_json(response).await;
    assert_eq!(
        third["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(resource_key)
            .collect::<Vec<_>>(),
        vec![("shared".into(), 2), ("shared".into(), 3)]
    );
    assert!(third.get("nextCursor").is_none());

    // Exact id filter returns the same ID across types without collapsing.
    let body = search_body(serde_json::json!({"filter": "id eq \"shared\""}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    assert_eq!(page["totalResults"], 4);
    let ids: Vec<(String, u8)> = page["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(resource_key)
        .collect();
    assert_eq!(
        ids,
        vec![
            ("shared".into(), 0),
            ("shared".into(), 1),
            ("shared".into(), 2),
            ("shared".into(), 3),
        ]
    );
    // Filter attribute and operator are case-insensitive; value is exact.
    let body = search_body(serde_json::json!({"filter": "ID EQ \"shared\""}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response_json(response).await["totalResults"], 4);

    // Index pagination: exact count/page.
    let body = search_body(serde_json::json!({"startIndex": 2, "count": 3}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    assert_eq!(page["totalResults"], 8);
    assert_eq!(page["startIndex"], 2);
    assert_eq!(page["itemsPerPage"], 3);
    let ids: Vec<(String, u8)> = page["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(resource_key)
        .collect();
    assert_eq!(
        ids,
        vec![("shared".into(), 0), ("b1".into(), 1), ("shared".into(), 1)]
    );
    assert!(page.get("nextCursor").is_some());

    // A zero count reports the exact total without returning resources.
    let body = search_body(serde_json::json!({"count": 0}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    assert_eq!(page["totalResults"], 8);
    assert_eq!(page["startIndex"], 1);
    assert_eq!(page["itemsPerPage"], 0);
    assert_eq!(page["Resources"], serde_json::json!([]));

    // Cursor pagination follows RFC 9865 with exact count.
    let body = search_body(serde_json::json!({"count": 3}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let first = response_json(response).await;
    assert_eq!(first["totalResults"], 8);
    assert_eq!(first["itemsPerPage"], 3);
    let cursor = first["nextCursor"].as_str().expect("nextCursor").to_owned();
    let body = search_body(serde_json::json!({"cursor": cursor.clone(), "count": 3}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let second = response_json(response).await;
    assert_eq!(second["startIndex"], 4);
    assert_eq!(second["itemsPerPage"], 3);
    assert_eq!(
        second["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(resource_key)
            .collect::<Vec<_>>(),
        vec![("shared".into(), 1), ("c1".into(), 2), ("shared".into(), 2)]
    );
    let cursor2 = second["nextCursor"]
        .as_str()
        .expect("nextCursor")
        .to_owned();
    let body = search_body(serde_json::json!({"cursor": cursor2, "count": 3}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let third = response_json(response).await;
    assert_eq!(third["startIndex"], 7);
    assert_eq!(third["itemsPerPage"], 2);
    assert!(third.get("nextCursor").is_none());
    // Cursor takes precedence over startIndex and requires the repeated count.
    let body = search_body(serde_json::json!({"cursor": cursor, "count": 3, "startIndex": 1}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response_json(response).await, second);
    for bad in [
        search_body(serde_json::json!({"cursor": cursor, "count": 2})),
        search_body(serde_json::json!({"cursor": cursor})),
        search_body(serde_json::json!({"cursor": "invalid", "count": 3})),
        search_body(serde_json::json!({"cursor": "", "count": 201})),
    ] {
        let response = root_post(&app, "", bad, Some("corp")).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    // Empty cursor starts cursor pagination.
    let body = search_body(serde_json::json!({"cursor": "", "count": 3}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response_json(response).await["Resources"],
        first["Resources"]
    );

    // Cursor scope binds resolved realm, raw filter, and normalized sort.
    let body = search_body(serde_json::json!({"count": 1}));
    let response = root_post(&app, "", body, Some("corp")).await;
    let scoped = response_json(response).await["nextCursor"]
        .as_str()
        .unwrap()
        .to_owned();
    // Other realm (even with the same cursor key) must not replay.
    let body = search_body(serde_json::json!({"cursor": scoped.clone(), "count": 1}));
    let response = root_post(&app, "", body, Some("other")).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    // Other filter must not replay.
    let body = search_body(
        serde_json::json!({"cursor": scoped.clone(), "count": 1, "filter": "id eq \"shared\""}),
    );
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    // Other sort must not replay.
    let body =
        search_body(serde_json::json!({"cursor": scoped.clone(), "count": 1, "sortBy": "id"}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    // Other collection must not replay: a Users cursor is not a Root cursor.
    let users_cursor = {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/scim/v2/Users/.search?realm=corp")
            .header("Content-Type", "application/scim+json")
            .extension(qid_scim::ScimRequestContext {
                realm_id: "corp".into(),
            })
            .body(Body::from(
                serde_json::json!({"schemas": [SEARCH_SCHEMA], "count": 1}).to_string(),
            ))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        response_json(resp).await["nextCursor"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let body = search_body(serde_json::json!({"cursor": users_cursor, "count": 1}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Per-type projection: no over-return, id/schemas always kept.
    let body = search_body(serde_json::json!({"attributes": ["userName"]}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    for resource in page["Resources"].as_array().unwrap() {
        assert!(resource["id"].is_string());
        assert!(
            resource["schemas"]
                .as_array()
                .is_some_and(|s| !s.is_empty())
        );
        let (_, rank) = resource_key(resource);
        if rank == 0 {
            assert!(resource.get("userName").is_some(), "{resource}");
            assert!(resource.get("displayName").is_none());
        } else {
            assert!(resource.get("userName").is_none(), "{resource}");
        }
    }
    let body = search_body(serde_json::json!({"attributes": ["displayName"]}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    for resource in page["Resources"].as_array().unwrap() {
        let (_, rank) = resource_key(resource);
        if rank == 1 || rank == 2 {
            assert!(resource.get("displayName").is_some(), "{resource}");
        } else {
            assert!(resource.get("displayName").is_none(), "{resource}");
        }
    }
    let body = search_body(serde_json::json!({"excludedAttributes": ["displayName"]}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    for resource in page["Resources"].as_array().unwrap() {
        assert!(resource.get("displayName").is_none(), "{resource}");
        assert!(resource["id"].is_string());
    }
    // Auxiliary extensions follow selection.
    let body = search_body(serde_json::json!({"attributes": [DEVICE_METADATA_SCHEMA]}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    for resource in page["Resources"].as_array().unwrap() {
        let (_, rank) = resource_key(resource);
        if rank == 2 {
            assert!(resource[DEVICE_METADATA_SCHEMA].is_object(), "{resource}");
            assert!(
                resource["schemas"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|s| s == DEVICE_METADATA_SCHEMA)
            );
        } else {
            assert!(resource.get(DEVICE_METADATA_SCHEMA).is_none(), "{resource}");
        }
    }
    // Selecting/excluding the core Device schema must not select/exclude its
    // separate QID DeviceMetadata extension.
    let body = search_body(serde_json::json!({"attributes": [CORE_DEVICE_SCHEMA]}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    for resource in page["Resources"].as_array().unwrap() {
        if resource_key(resource).1 == 2 {
            assert!(resource.get("active").is_some(), "{resource}");
            assert!(resource.get("meta").is_some(), "{resource}");
            assert!(resource.get(DEVICE_METADATA_SCHEMA).is_none(), "{resource}");
        }
    }
    let body = search_body(serde_json::json!({"excludedAttributes": [CORE_DEVICE_SCHEMA]}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    for resource in page["Resources"].as_array().unwrap() {
        if resource_key(resource).1 == 2 {
            assert!(resource.get("active").is_none(), "{resource}");
            assert!(resource.get("meta").is_none(), "{resource}");
            assert!(resource[DEVICE_METADATA_SCHEMA].is_object(), "{resource}");
        }
    }
    let qualified_core = format!("{CORE_DEVICE_SCHEMA}:active");
    let body = search_body(serde_json::json!({"attributes": [qualified_core]}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    for resource in page["Resources"].as_array().unwrap() {
        if resource_key(resource).1 == 2 {
            assert_eq!(resource["active"], true, "{resource}");
            assert!(resource.get("displayName").is_none(), "{resource}");
            assert!(resource.get("meta").is_none(), "{resource}");
        }
    }
    let qualified = format!("{DEVICE_METADATA_SCHEMA}:manufacturer");
    let body = search_body(serde_json::json!({"attributes": [qualified.clone()]}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    for resource in page["Resources"].as_array().unwrap() {
        if resource_key(resource).1 == 2 {
            assert_eq!(
                resource[DEVICE_METADATA_SCHEMA],
                serde_json::json!({"manufacturer": "Acme"}),
                "{resource}"
            );
        }
    }
    let body = search_body(serde_json::json!({"excludedAttributes": [qualified]}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    for resource in page["Resources"].as_array().unwrap() {
        if resource_key(resource) == ("c1".to_string(), 2) {
            assert!(
                resource[DEVICE_METADATA_SCHEMA]
                    .get("manufacturer")
                    .is_none(),
                "{resource}"
            );
            assert!(
                resource[DEVICE_METADATA_SCHEMA].get("model").is_some(),
                "{resource}"
            );
        }
    }
    // Group member subattributes follow selection.
    let body = search_body(serde_json::json!({"attributes": ["members.value"]}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    for resource in page["Resources"].as_array().unwrap() {
        if resource_key(resource).1 == 1 {
            for member in resource["members"].as_array().unwrap() {
                assert!(member.get("value").is_some());
                assert!(member.get("type").is_none(), "{member}");
            }
        }
    }
    // EventSubscription bare and schema-qualified paths project the same field.
    let event_callback = format!("{EVENT_SUBSCRIPTION_SCHEMA}:callback");
    for path in ["callback".to_owned(), event_callback] {
        let body = search_body(serde_json::json!({"attributes": [path]}));
        let response = root_post(&app, "", body, Some("corp")).await;
        assert_eq!(response.status(), StatusCode::OK);
        let page = response_json(response).await;
        for resource in page["Resources"].as_array().unwrap() {
            if resource_key(resource).1 == 3 {
                assert!(resource.get("callback").is_some(), "{resource}");
                assert!(resource.get("eventTypes").is_none(), "{resource}");
            }
        }
    }
    let body = search_body(serde_json::json!({"attributes": [EVENT_SUBSCRIPTION_SCHEMA]}));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    for resource in page["Resources"].as_array().unwrap() {
        if resource_key(resource).1 == 3 {
            assert_eq!(resource["callback"], "https://events.example.com/hook");
            assert_eq!(resource["eventTypes"], serde_json::json!(["user.created"]));
        }
    }

    // Malformed and unsupported requests are SCIM 400, never ignored.
    for bad in [
        serde_json::json!({"schemas": [], "filter": "id eq \"shared\""}),
        serde_json::json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:BulkRequest"]}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "unknown": 1}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "filter": 1}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "count": "1"}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "filter": "userName eq \"a\""}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "filter": "id ne \"shared\""}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "filter": "externalId ne \"shared\""}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "filter": "externalId pr"}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "filter": "id pr"}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "filter": "id co \"s\""}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "filter": "id eq true"}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "filter": "externalId eq true"}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "filter": "id eq shared"}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "filter": "id eq \"a\" and id eq \"b\""}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "sortBy": "userName"}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "sortBy": "displayName"}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "sortBy": "nope"}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "sortOrder": "descending"}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "sortBy": "id", "sortOrder": "sideways"}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "sortOrder": "ascending"}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "attributes": ["nope"]}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "attributes": "userName"}),
        serde_json::json!({"schemas": [SEARCH_SCHEMA], "excludedAttributes": ["userName", "bogus"]}),
    ] {
        let response = root_post(&app, "", bad, Some("corp")).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "expected 400");
        let body = response_json(response).await;
        assert_eq!(
            body["schemas"],
            serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );
        assert_eq!(body["status"], "400");
    }
    // Malformed query and mismatched cursors are 400.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/.search?realm=corp&bogus=1")
        .header("Content-Type", "application/scim+json")
        .extension(qid_scim::ScimRequestContext {
            realm_id: "corp".into(),
        })
        .body(Body::from(search_body(serde_json::json!({})).to_string()))
        .unwrap();
    let response = app.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let req = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/.search?cursor=aaa")
        .header("Content-Type", "application/scim+json")
        .extension(qid_scim::ScimRequestContext {
            realm_id: "corp".into(),
        })
        .body(Body::from(
            search_body(serde_json::json!({"cursor": "bbb"})).to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Cross-realm isolation via the test context (no Bearer auth claimed).
    let response = root_post(&app, "", search_body(serde_json::json!({})), Some("corp")).await;
    assert_eq!(response_json(response).await["totalResults"], 8);
    let response = root_post(&app, "", search_body(serde_json::json!({})), Some("other")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    assert_eq!(page["totalResults"], 2);
    // The context realm overrides the query realm.
    let response = root_post(
        &app,
        "realm=other",
        search_body(serde_json::json!({})),
        Some("corp"),
    )
    .await;
    assert_eq!(response_json(response).await["totalResults"], 8);
    // Without a context, the query realm selects the realm.
    let response = root_post(
        &app,
        "realm=other",
        search_body(serde_json::json!({})),
        None,
    )
    .await;
    assert_eq!(response_json(response).await["totalResults"], 2);
    // Realm-scoped id filtering does not leak across realms.
    let body = search_body(serde_json::json!({"filter": "id eq \"shared\""}));
    let response = root_post(&app, "", body, Some("other")).await;
    assert_eq!(response_json(response).await["totalResults"], 0);
}
