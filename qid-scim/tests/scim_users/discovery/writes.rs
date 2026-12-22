use super::*;

#[tokio::test]
async fn scim_complex_containers_are_validated_before_storage() {
    let app = setup().await;

    // A User create with a malformed container is a client error and stores nothing.
    for body in [
        r#"{"realm":"corp","userName":"a@example.com","name":"Alice"}"#,
        r#"{"realm":"corp","userName":"a@example.com","name":{"givenName":42}}"#,
        r#"{"realm":"corp","userName":"a@example.com","emails":"a@example.com"}"#,
        r#"{"realm":"corp","userName":"a@example.com","emails":[{"value":"a@example.com","primary":"yes"}]}"#,
    ] {
        let response = send_json(&app, Method::POST, "/scim/v2/Users", body).await;
        assert_scim_bad_request(response, None).await;
    }
    assert_eq!(
        get_json(&app, "/scim/v2/Users?realm=corp", None).await["totalResults"],
        0,
        "rejected creates store nothing"
    );

    // The valid shape still round-trips.
    let response = send_json(
        &app,
        Method::POST,
        "/scim/v2/Users",
        r#"{"realm":"corp","userName":"a@example.com","name":{"givenName":"Alice"},"emails":[{"value":"a@example.com","primary":true}]}"#,
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let created = response_json(response).await;
    let id = created["id"].as_str().unwrap().to_string();
    let version = created["meta"]["version"].as_str().unwrap().to_string();

    // A malformed replace keeps the stored record and its version.
    let response = send_json(
        &app,
        Method::PUT,
        &format!("/scim/v2/Users/{id}"),
        r#"{"realm":"corp","userName":"a@example.com","emails":{"value":"a@example.com"}}"#,
    )
    .await;
    assert_scim_bad_request(response, None).await;

    let fetched = get_json(&app, &format!("/scim/v2/Users/{id}"), None).await;
    assert_eq!(fetched["name"]["givenName"], "Alice");
    assert_eq!(fetched["emails"][0]["value"], "a@example.com");
    assert_eq!(fetched["meta"]["version"], version);

    // Bulk shares the validation and creates nothing for a malformed body.
    let response = send_json(
        &app,
        Method::POST,
        "/scim/v2/Bulk",
        r#"{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"failOnErrors":0,"Operations":[{"method":"POST","path":"/Users","bulkId":"bad","data":{"realm":"corp","userName":"b@example.com","emails":"b@example.com"}}]}"#,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response_json(response).await["Operations"][0]["status"],
        "400"
    );
}

#[tokio::test]
async fn scim_invalid_json_bodies_use_the_scim_error_envelope_without_writing() {
    let app = setup().await;
    // A JSON sequence must never be mapped positionally onto a payload, and
    // a complex container must never be a sequence either.
    for (method, path, body, detail) in [
        (Method::POST, "/Users", r#"[]"#, None),
        (
            Method::POST,
            "/Users",
            r#"["corp","alice@example.com"]"#,
            None,
        ),
        (
            Method::POST,
            "/Users",
            r#"{"userName":"a@example.com","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":["x"]}"#,
            None,
        ),
        (Method::POST, "/Groups", r#"["corp","engineering"]"#, None),
        (
            Method::POST,
            "/Devices",
            r#"["corp","dev-positional",null,"Positional display",{"manufacturer":"acme"}]"#,
            None,
        ),
        (
            Method::POST,
            "/Devices",
            r#"{"active":true,"https://github.com/t-koba/qid/scim/schemas/DeviceMetadata":[]}"#,
            None,
        ),
        (
            Method::POST,
            "/Devices",
            r#"{"active":true,"https://github.com/t-koba/qid/scim/schemas/DeviceMetadata":["acme","model-x"]}"#,
            None,
        ),
        (
            Method::POST,
            "/EventSubscriptions",
            r#"["corp","sub-positional",null,1,"https://events.example.com/h",["user.created"],false]"#,
            None,
        ),
        (
            Method::POST,
            "/Users",
            r#"{"realm":"corp","userName":"scim-duplicate-json-no-write","userName":"scim-duplicate-json-no-write"}"#,
            Some("duplicate JSON member name: userName"),
        ),
        (
            Method::POST,
            "/Users",
            r#"{"realm":"corp","userName":"alice","name":{"givenName":"A","givenName":"B"}}"#,
            Some("duplicate JSON member name: givenName"),
        ),
        (
            Method::PUT,
            "/Users/not-created",
            "{",
            Some("the request body is not valid JSON"),
        ),
        (
            Method::PATCH,
            "/Groups/not-created",
            "[]",
            Some("the request body must be a JSON object"),
        ),
        (
            Method::POST,
            "/Users/.search",
            r#"{"schemas":"not-an-array"}"#,
            Some("the request body does not match the expected shape"),
        ),
        (
            Method::POST,
            "/Bulk",
            r#"{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[{"method":"POST","path":"/Users","bulkId":"duplicate-data","data":{"userName":"first","userName":"second"}}]}"#,
            Some("BulkRequest body must be valid JSON with unique object members"),
        ),
        (
            Method::POST,
            "/EventSubscriptions",
            "[]",
            Some("the request body must be a JSON object"),
        ),
    ] {
        let response = send_json(&app, method, &format!("/scim/v2{path}"), body).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}: {body}");
        let error = response_json(response).await;
        assert_eq!(
            error["schemas"],
            serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"]),
            "{path}"
        );
        assert_eq!(error["status"], "400", "{path}");
        if let Some(detail) = detail {
            assert!(
                error["detail"]
                    .as_str()
                    .is_some_and(|actual| actual.contains(detail)),
                "{path}: {:?}",
                error["detail"]
            );
        }
    }

    for path in ["/Users", "/Groups", "/Devices", "/EventSubscriptions"] {
        let listed = get_json(&app, &format!("/scim/v2{path}?realm=corp"), None).await;
        assert_eq!(listed["totalResults"], 0, "a rejected write stores nothing");
    }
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
async fn scim_path_extractor_rejections_use_the_scim_error_envelope() {
    let app = setup().await;
    for path in ["/scim/v2/Schemas/%FF", "/scim/v2/Users/%FF"] {
        let response = get(&app, path).await;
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
async fn scim_fallthrough_errors_use_the_error_envelope_across_merged_base_paths() {
    let (_, repo, path) = setup_with_store().await;
    let app = qid_scim::scim_routes_at::<FileRepository>("/scim/v2")
        .merge(qid_scim::scim_routes_at::<FileRepository>(
            "/scim/v2/tenant",
        ))
        .with_state(scim_test_state(repo.clone()));

    for base in ["/scim/v2", "/scim/v2/tenant"] {
        let not_found = get(&app, &format!("{base}/Unknown")).await;
        assert_eq!(not_found.status(), StatusCode::NOT_FOUND);
        assert_eq!(not_found.headers()[CONTENT_TYPE], "application/scim+json");
        let body = response_json(not_found).await;
        assert_eq!(body["status"], "404");
        assert_eq!(body["detail"], "SCIM endpoint not found");
        assert_eq!(
            body["schemas"],
            serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );

        let unknown_write = app
            .clone()
            .oneshot(
                Request::post(format!("{base}/Unknown"))
                    .header(ACCEPT, "application/json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unknown_write.status(), StatusCode::NOT_FOUND);
        assert_eq!(unknown_write.headers()[CONTENT_TYPE], "application/json");
        assert_eq!(response_json(unknown_write).await["status"], "404");
    }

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
    let body = response_json(not_allowed).await;
    assert_eq!(body["status"], "405");
    assert_eq!(body["detail"], "SCIM method not allowed for this endpoint");
    assert_eq!(
        body["schemas"],
        serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
    );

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
