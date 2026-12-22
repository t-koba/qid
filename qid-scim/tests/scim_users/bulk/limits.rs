use super::super::support::*;

#[tokio::test]
async fn scim_bulk_enforces_the_limits_advertised_for_the_authenticated_realm() {
    use axum::body::Bytes;
    use serde_json::json;

    let (_, repo, path) = setup_with_store().await;
    let mut config = scim_test_config();
    config.realms[0].protocols.scim.max_bulk_operations = 2;
    let limits = &mut config.realms[1].protocols.scim;
    limits.max_bulk_operations = 1;
    limits.max_bulk_payload_size_bytes = 256;
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    let state = Arc::new(SharedState::new(config, repo.clone(), signer, json!({})).unwrap());
    let app = qid_scim::scim_routes().with_state(state);
    let scope = |realm: &str| {
        app.clone()
            .layer(axum::Extension(qid_scim::ScimRequestContext {
                realm_id: realm.into(),
            }))
    };
    let corp = scope("corp");
    let other = scope("other");
    let no_context = app.clone();
    let discover = async |app: &Router| {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/scim/v2/ServiceProviderConfig?realm=corp")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        response_json(response).await["bulk"].clone()
    };
    let corp_limits = json!({"supported": true, "maxOperations": 2, "maxPayloadSize": 1_048_576});
    assert_eq!(discover(&corp).await, corp_limits);
    assert_eq!(discover(&no_context).await, corp_limits);
    let advertised = discover(&other).await;
    assert_eq!(
        advertised,
        json!({"supported": true, "maxOperations": 1, "maxPayloadSize": 256})
    );
    let max_bytes = usize::try_from(advertised["maxPayloadSize"].as_u64().unwrap()).unwrap();

    let create = |user_name| json!({"method": "POST", "path": "/Users", "bulkId": user_name, "data": {"userName": user_name}});
    let two_operations =
        json!({"schemas": [BULK_REQUEST_SCHEMA], "failOnErrors": 0, "Operations": [create("one"), create("two")]}).to_string();
    assert!(two_operations.len() < max_bytes);
    let mut at_limit = json!({"schemas": [BULK_REQUEST_SCHEMA], "Operations": [create("cafè")]})
        .to_string()
        .into_bytes();
    assert!(at_limit.len() < max_bytes);
    at_limit.resize(max_bytes, b' ');

    // Cross the byte limit in a second frame, with no Content-Length. The
    // final byte is not valid JSON, so 413 also proves limiting precedes parsing.
    let (mut tx, stream) = http_body_util::Channel::<Bytes, std::convert::Infallible>::new(2);
    tx.send_data(Bytes::copy_from_slice(&at_limit))
        .await
        .unwrap();
    tx.send_data(Bytes::from_static(b"!")).await.unwrap();
    drop(tx);
    let request = |body| {
        Request::builder()
            .method(Method::POST)
            .uri("/scim/v2/Bulk?realm=corp")
            .header("Content-Type", "application/scim+json")
            .body(body)
            .unwrap()
    };
    let mut over_limit = at_limit.clone();
    over_limit.push(b' ');
    for (body, detail) in [
        (Body::from(two_operations.clone()), "maxOperations (1)"),
        (Body::from(r#"{"Operations":[{},{}]}"#), "maxOperations (1)"),
        (Body::from(over_limit), "maxPayloadSize (256 bytes)"),
        (Body::new(stream), "maxPayloadSize (256 bytes)"),
    ] {
        let response = other.clone().oneshot(request(body)).await.unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let error = response_json(response).await;
        assert_eq!(
            error["schemas"],
            json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );
        assert_eq!(error["status"], "413");
        assert!(
            error["detail"].as_str().unwrap().contains(detail),
            "{error}"
        );
    }
    assert!(
        repo.list_scim_users(&"other".into())
            .await
            .unwrap()
            .is_empty()
    );

    let response = other.oneshot(request(Body::from(at_limit))).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response_json(response).await["Operations"][0]["status"],
        "201"
    );
    let response = corp
        .oneshot(request(Body::from(two_operations)))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let result = response_json(response).await;
    assert_eq!(result["Operations"][0]["status"], "201");
    assert_eq!(result["Operations"][1]["status"], "201");

    let too_many =
        json!({"schemas": [BULK_REQUEST_SCHEMA], "Operations": [create("third"), create("fourth"), create("fifth")]}).to_string();
    let response = no_context
        .oneshot(request(Body::from(too_many)))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(
        response_json(response).await["detail"]
            .as_str()
            .unwrap()
            .contains("maxOperations (2)")
    );
    assert_eq!(repo.list_scim_users(&"corp".into()).await.unwrap().len(), 2);

    drop(app);
    repo.flush().await.unwrap();
    drop(repo);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_bulk_stops_after_server_error_at_threshold() {
    let (app, _repo, store_path) = setup_with_store().await;
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Groups")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","displayName":"fail-stop-group"}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let created = response_json(create_response).await;
    let id = created["id"].as_str().unwrap().to_string();

    // Inject a repository failure: replace the store file with a directory so
    // the atomic temp-to-store rename on the next persisted write fails with
    // a server error on every platform.
    std::fs::remove_file(&store_path).unwrap();
    std::fs::create_dir(&store_path).unwrap();

    let bulk_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"schemas":["{BULK_REQUEST_SCHEMA}"],"failOnErrors":1,"Operations":[{{"method":"PATCH","path":"/Groups/{id}","data":{{"Operations":[{{"op":"replace","path":"displayName","value":"mutated"}}]}}}},{{"method":"POST","path":"/Groups","bulkId":"skipped","data":{{"realm":"corp","displayName":"must-not-run"}}}}]}}"#
        )))
        .unwrap();
    let bulk_response = app.oneshot(bulk_request).await.unwrap();
    assert_eq!(bulk_response.status(), StatusCode::OK);
    let bulk = response_json(bulk_response).await;
    assert_eq!(bulk["Operations"][0]["status"], "500");
    // The server failure counts toward failOnErrors, so the later mutation
    // must not run.
    assert_eq!(bulk["Operations"].as_array().unwrap().len(), 1);

    std::fs::remove_dir(&store_path).unwrap();
    let _ = std::fs::remove_file(store_path.with_added_extension("tmp"));
}

#[tokio::test]
async fn scim_bulk_version_failure_counts_toward_fail_on_errors() {
    let app = setup().await;
    let created = version_test_bulk(
        &app,
        serde_json::json!({"Operations": [{
            "method": "POST", "path": "/Users", "bulkId": "unchanged", "data": {"realm": "corp", "userName": "unchanged"}
        }]}),
    )
    .await;
    let path = created["Operations"][0]["location"].as_str().unwrap();
    let before = version_test_get(&app, path).await;
    let result = version_test_bulk(&app, serde_json::json!({"failOnErrors": 1, "Operations": [
        {"method": "PATCH", "path": path, "version": "\"stale\"", "data": {
            "Operations": [{"op": "replace", "path": "userName", "value": "must-not-change"}]
        }},
        {"method": "POST", "path": "/Groups", "bulkId": "skipped", "data": {"realm": "corp", "displayName": "must-not-run"}}
    ]})).await;
    assert_eq!(result["Operations"].as_array().unwrap().len(), 1);
    assert_eq!(result["Operations"][0]["status"], "412");
    assert_eq!(version_test_get(&app, path).await, before);
    assert_eq!(
        version_test_get(&app, "/scim/v2/Groups?realm=corp").await["totalResults"],
        0
    );
}

#[tokio::test]
async fn scim_bulk_rejects_versions_on_create_without_creating_records() {
    let app = setup().await;
    for (resource, attribute) in [("Users", "userName"), ("Groups", "displayName")] {
        let result = version_test_bulk(&app, serde_json::json!({"failOnErrors": 0, "Operations": [
            {"method": "POST", "path": format!("/{resource}"), "version": "*", "bulkId": "rejected",
             "data": {"realm": "corp", attribute: "must-not-exist"}},
            {"method": "POST", "path": format!("/{resource}"), "bulkId": "created",
             "data": {"realm": "corp", attribute: "unversioned"}}
        ]})).await;
        assert_eq!(result["Operations"][0]["status"], "400");
        assert_eq!(result["Operations"][0]["bulkId"], "rejected");
        assert_eq!(result["Operations"][1]["status"], "201");
        let listed = version_test_get(&app, &format!("/scim/v2/{resource}?realm=corp")).await;
        assert_eq!(listed["totalResults"], 1);
        assert_eq!(listed["Resources"][0][attribute], "unversioned");
    }
}

#[tokio::test]
async fn scim_bulk_version_checks_preserve_realm_isolation_and_missing_status() {
    let app = setup().await;
    let scoped = app
        .clone()
        .layer(axum::Extension(qid_scim::ScimRequestContext {
            realm_id: "other".into(),
        }));
    for (resource, attribute) in [("Users", "userName"), ("Groups", "displayName")] {
        let created = version_test_bulk(
            &app,
            serde_json::json!({"Operations": [{
                "method": "POST", "path": format!("/{resource}"), "bulkId": "created",
                "data": {"realm": "corp", attribute: "private"}
            }]}),
        )
        .await;
        let path = created["Operations"][0]["location"].as_str().unwrap();
        let before = version_test_get(&app, path).await;
        for method in ["PUT", "PATCH", "DELETE"] {
            for version in [
                before["meta"]["version"].as_str().unwrap(),
                "\"stale\"",
                "*",
            ] {
                let result = version_test_bulk(
                    &scoped,
                    serde_json::json!({"Operations": [{
                        "method": method, "path": path, "version": version,
                        "data": {"realm": "other", attribute: "must-not-change", "Operations": []}
                    }]}),
                )
                .await;
                assert_eq!(
                    result["Operations"][0]["status"], "404",
                    "{resource} {method}"
                );
            }
            let missing = version_test_bulk(&app, serde_json::json!({"Operations": [{
                "method": method, "path": format!("/{resource}/missing"), "version": "*", "data": {}
            }]})).await;
            assert_eq!(missing["Operations"][0]["status"], "404");
        }
        assert_eq!(version_test_get(&app, path).await, before);
    }
}
