use super::support::*;

#[tokio::test]
async fn scim_item_get_honors_if_none_match_without_leaking_hidden_resources() {
    let app = setup().await;
    let user_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/scim/v2/Users")
                .header(CONTENT_TYPE, "application/scim+json")
                .body(Body::from(
                    r#"{"realm":"corp","userName":"conditional@example.test"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(user_response.status(), StatusCode::CREATED);
    let user_etag = user_response.headers()[ETAG].to_str().unwrap().to_owned();
    let user = response_json(user_response).await;
    let user_id = user["id"].as_str().unwrap();
    let strong_tag = user_etag.strip_prefix("W/").unwrap();

    let matching_user = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/scim/v2/Users/{user_id}"))
                .header(ACCEPT, "application/json")
                .header(IF_NONE_MATCH, format!("W/\"stale\", {strong_tag}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(matching_user.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(matching_user.headers()[ETAG], user_etag);
    assert_eq!(matching_user.headers()[VARY], "Accept");
    assert!(matching_user.headers().get(CONTENT_TYPE).is_none());
    assert!(
        matching_user
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );

    let stale_user = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/scim/v2/Users/{user_id}"))
                .header(IF_NONE_MATCH, "W/\"stale\"")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale_user.status(), StatusCode::OK);
    assert_eq!(stale_user.headers()[ETAG], user_etag);

    let wildcard_user = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/scim/v2/Users/{user_id}"))
                .header(IF_NONE_MATCH, "*")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wildcard_user.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(wildcard_user.headers()[ETAG], user_etag);

    let malformed_user = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/scim/v2/Users/{user_id}"))
                .header(IF_NONE_MATCH, "not-an-entity-tag")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_scim_bad_request(malformed_user, Some("invalid If-None-Match header")).await;

    let hidden_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/scim/v2/Users")
                .header(CONTENT_TYPE, "application/scim+json")
                .body(Body::from(
                    r#"{"realm":"other","userName":"hidden-conditional@example.test"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hidden_response.status(), StatusCode::CREATED);
    let hidden = response_json(hidden_response).await;
    let hidden_id = hidden["id"].as_str().unwrap();
    let mut hidden_get = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{hidden_id}"))
        .header(IF_NONE_MATCH, "*")
        .body(Body::empty())
        .unwrap();
    hidden_get
        .extensions_mut()
        .insert(qid_scim::ScimRequestContext {
            realm_id: "corp".into(),
        });
    let hidden_response = app.clone().oneshot(hidden_get).await.unwrap();
    assert!(hidden_response.headers().get(ETAG).is_none());
    assert_scim_not_found_response(hidden_response, hidden_id).await;

    let group_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/scim/v2/Groups")
                .header(CONTENT_TYPE, "application/scim+json")
                .body(Body::from(
                    r#"{"realm":"corp","displayName":"conditional-group"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(group_response.status(), StatusCode::CREATED);
    let group_etag = group_response.headers()[ETAG].clone();
    let group = response_json(group_response).await;
    let group_id = group["id"].as_str().unwrap();
    let group_get = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/scim/v2/Groups/{group_id}"))
                .header(IF_NONE_MATCH, group_etag.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(group_get.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(group_get.headers()[ETAG], group_etag);
}

mod envelopes;
mod group;
mod paths;
mod values;

async fn patch(
    app: &Router,
    uri: &str,
    operations: serde_json::Value,
    version: Option<&str>,
    status: StatusCode,
) -> (Option<String>, serde_json::Value) {
    custom_user_request(
        app,
        Method::PATCH,
        uri,
        serde_json::json!({"Operations": operations}),
        version,
        status,
    )
    .await
}

async fn post(
    app: &Router,
    collection: &str,
    body: serde_json::Value,
) -> (Option<String>, serde_json::Value) {
    custom_user_request(
        app,
        Method::POST,
        &format!("/scim/v2/{collection}"),
        body,
        None,
        StatusCode::CREATED,
    )
    .await
}

async fn assert_patch_requires_values(app: &Router) {
    use serde_json::json;

    let (_, user) = post(
        app,
        "Users",
        json!({"realm": "corp", "externalId": "external-1", "userName": "value-check@example.com",
            "name": {"givenName": "Alice"}, "emails": [{"value": "alice@example.com"}]}),
    )
    .await;
    let user_uri = format!("/scim/v2/Users/{}", user["id"].as_str().unwrap());
    let user_version = user["meta"]["version"].as_str().unwrap();
    let missing_value_error = "SCIM PATCH add and replace operations require a value";

    for missing in [
        json!({"op": "replace", "path": "emails"}),
        json!({"op": "replace", "path": "name"}),
        json!({"op": "replace", "path": ENTERPRISE_USER_SCHEMA}),
        json!({"op": "replace"}),
        json!({"op": "add", "path": "emails"}),
    ] {
        let (_, error) = patch(
            app,
            &user_uri,
            json!([
                {"op": "replace", "path": "userName", "value": "must-not-commit"},
                missing
            ]),
            Some(user_version),
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_scim_error_body(&error, Some(missing_value_error));
        let current = version_test_get(app, &user_uri).await;
        assert_eq!(current["meta"]["version"], user["meta"]["version"]);
        assert_eq!(current["userName"], "value-check@example.com");
        assert_eq!(current["externalId"], "external-1");
        assert_eq!(current["emails"][0]["value"], "alice@example.com");
        assert_eq!(current["name"]["givenName"], "Alice");
    }

    let (_, null_error) = patch(
        app,
        &user_uri,
        json!([{"op": "replace", "path": "active", "value": null}]),
        Some(user_version),
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_scim_error_body(&null_error, None);

    // Bulk uses the same mutation path and reports the invalid PATCH per operation.
    let bulk = version_test_bulk(
        app,
        json!({"Operations": [{
            "method": "PATCH",
            "path": format!("/Users/{}", user["id"].as_str().unwrap()),
            "data": {"Operations": [{"op": "replace", "path": "emails"}]}
        }]}),
    )
    .await;
    assert_eq!(bulk["Operations"][0]["status"], "400");
    assert_eq!(
        version_test_get(app, &user_uri).await["meta"]["version"],
        user["meta"]["version"]
    );

    let (_, removed) = patch(
        app,
        &user_uri,
        json!([{"op": "remove", "path": "externalId"}]),
        Some(user_version),
        StatusCode::OK,
    )
    .await;
    assert!(removed.get("externalId").is_none());

    let (_, group) = post(app, "Groups", json!({"realm": "corp", "displayName": "value-check-group", "members": [{"value": "member-1"}]})).await;
    let group_uri = format!("/scim/v2/Groups/{}", group["id"].as_str().unwrap());
    let group_version = group["meta"]["version"].as_str().unwrap();
    for missing in [
        json!({"op": "replace", "path": "members"}),
        json!({"op": "add", "path": "members"}),
    ] {
        let (_, error) = patch(
            app,
            &group_uri,
            json!([
                {"op": "replace", "path": "displayName", "value": "must-not-commit"},
                missing
            ]),
            Some(group_version),
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_scim_error_body(&error, Some(missing_value_error));
        let current = version_test_get(app, &group_uri).await;
        assert_eq!(current["meta"]["version"], group["meta"]["version"]);
        assert_eq!(current["displayName"], "value-check-group");
        assert_eq!(current["members"][0]["value"], "member-1");
    }

    let (_, removed) = patch(
        app,
        &group_uri,
        json!([{"op": "remove", "path": "members"}]),
        Some(group_version),
        StatusCode::OK,
    )
    .await;
    assert!(removed["members"].as_array().unwrap().is_empty());
}

async fn assert_complex_replace_preserves_omitted(app: &Router) {
    use serde_json::{Value, json};

    let (tag, created) = post(
        app,
        "Users",
        json!({
            "userName": "partial-replace@example.com",
            "name": {"givenName": "Ada", "familyName": "Lovelace"},
            (ENTERPRISE_USER_SCHEMA): {
                "department": "Engineering",
                "employeeNumber": "E1",
                "manager": {"value": "manager-1"}
            }
        }),
    )
    .await;
    let uri = format!("/scim/v2/Users/{}", created["id"].as_str().unwrap());
    let (tag, pathless) = patch(
        app,
        &uri,
        json!([{
            "op": "replace",
            "value": {
                "name": {"givenName": "Grace"},
                (ENTERPRISE_USER_SCHEMA): {
                    "department": "Research",
                    "manager": {"$ref": "/scim/v2/Users/manager-1"}
                }
            }
        }]),
        tag.as_deref(),
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        pathless["name"],
        json!({"givenName": "Grace", "familyName": "Lovelace"})
    );
    assert_eq!(
        pathless[ENTERPRISE_USER_SCHEMA],
        json!({
            "department": "Research",
            "employeeNumber": "E1",
            "manager": {"value": "manager-1", "$ref": "/scim/v2/Users/manager-1"}
        })
    );
    assert_eq!(
        custom_user_request(app, Method::GET, &uri, Value::Null, None, StatusCode::OK)
            .await
            .1,
        pathless
    );

    let (tag, explicit) = patch(
        app,
        &uri,
        json!([
            {"op": "replace", "path": "name", "value": {"middleName": "Byron"}},
            {
                "op": "replace",
                "path": ENTERPRISE_USER_SCHEMA,
                "value": {"organization": "Research Labs"}
            }
        ]),
        tag.as_deref(),
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        explicit["name"],
        json!({"givenName": "Grace", "familyName": "Lovelace", "middleName": "Byron"})
    );
    assert_eq!(
        explicit[ENTERPRISE_USER_SCHEMA],
        json!({
            "department": "Research",
            "employeeNumber": "E1",
            "manager": {"value": "manager-1", "$ref": "/scim/v2/Users/manager-1"},
            "organization": "Research Labs"
        })
    );
    assert_eq!(
        custom_user_request(app, Method::GET, &uri, Value::Null, None, StatusCode::OK)
            .await
            .1,
        explicit
    );

    let (_, error) = patch(
        app,
        &uri,
        json!([{
            "op": "replace",
            "value": {"active": false, "name": {"givenName": false}}
        }]),
        tag.as_deref(),
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_scim_error_body(&error, Some("name.givenName must be a string"));
    assert_eq!(
        custom_user_request(app, Method::GET, &uri, Value::Null, None, StatusCode::OK)
            .await
            .1,
        explicit
    );
}

async fn patch_versioned_group(
    app: &Router,
    bulk: bool,
    before: &serde_json::Value,
    operations: serde_json::Value,
    status: StatusCode,
) -> serde_json::Value {
    let path = format!("/Groups/{}", before["id"].as_str().unwrap());
    let data = serde_json::json!({"Operations": operations});
    let version = before["meta"]["version"].as_str().unwrap();
    if bulk {
        let mut result = version_test_bulk(
            app,
            serde_json::json!({"Operations": [{
                "method": "PATCH", "path": path, "version": version, "data": data
            }]}),
        )
        .await;
        let op = &mut result["Operations"][0];
        assert_eq!(op["status"], status.as_str(), "{op}");
        op["response"].take()
    } else {
        let (tag, body) = custom_user_request(
            app,
            Method::PATCH,
            &format!("/scim/v2{path}"),
            data,
            Some(version),
            status,
        )
        .await;
        if status == StatusCode::OK {
            assert_eq!(tag.as_deref(), body["meta"]["version"].as_str());
        }
        body
    }
}

async fn assert_group_patch_rejected(
    app: &Router,
    bulk: bool,
    before: &serde_json::Value,
    operations: serde_json::Value,
    scim_type: &str,
    uri: &str,
) {
    let error = patch_versioned_group(
        app,
        bulk,
        before,
        operations.clone(),
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_eq!(error["scimType"], scim_type, "Bulk={bulk}: {operations}");
    assert_eq!(
        get_json(app, uri, None).await,
        *before,
        "Bulk={bulk}: {operations}"
    );
}

async fn assert_group_noops_do_not_save(
    app: &Router,
    store: &std::path::Path,
    bulk: bool,
    current: &serde_json::Value,
    noops: &[serde_json::Value],
) {
    use serde_json::json;

    // A successful no-op must not attempt to save: block the file repository from writing.
    let tmp = store.with_added_extension("tmp");
    std::fs::create_dir(&tmp).unwrap();
    for operation in noops {
        assert_eq!(
            patch_versioned_group(app, bulk, current, json!([operation]), StatusCode::OK).await,
            *current,
            "Bulk={bulk}: {operation}"
        );
    }
    std::fs::remove_dir(tmp).unwrap();
}

async fn assert_group_patch_guarded(
    app: &Router,
    foreign: &Router,
    bulk: bool,
    current: &serde_json::Value,
    stale: &serde_json::Value,
    stale_op: &serde_json::Value,
) {
    use serde_json::json;

    let uri = format!("/scim/v2/Groups/{}", current["id"].as_str().unwrap());
    patch_versioned_group(
        app,
        bulk,
        stale,
        json!([stale_op]),
        StatusCode::PRECONDITION_FAILED,
    )
    .await;
    patch_versioned_group(
        foreign,
        bulk,
        current,
        json!([stale_op]),
        StatusCode::NOT_FOUND,
    )
    .await;
    assert_eq!(get_json(app, &uri, None).await, *current);
}

async fn assert_no_target_patch(app: Router, file_tmp: Option<PathBuf>) {
    use qid_core::event::{EventBus, EventKind, GLOBAL_EVENT_BUS};
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    let foreign = app
        .clone()
        .layer(axum::Extension(qid_scim::ScimRequestContext {
            realm_id: "other".into(),
        }));
    let app = app.layer(axum::Extension(qid_scim::ScimRequestContext {
        realm_id: "corp".into(),
    }));
    for (collection, name, values, present) in [
        ("Users", "userName", "emails", "keep@example.test"),
        ("Groups", "displayName", "members", "keep"),
    ] {
        for bulk in [false, true] {
            let initial = format!("initial-{bulk}");
            let changed = format!("changed-{bulk}");
            let (etag, before) = custom_user_request(
                &app,
                Method::POST,
                &format!("/scim/v2/{collection}"),
                json!({name: initial, values: [{"value": present}]}),
                None,
                StatusCode::CREATED,
            )
            .await;
            let version = etag.as_deref().unwrap();
            let id = before["id"].as_str().unwrap();
            let path = format!("/{collection}/{id}");
            let uri = format!("/scim/v2{path}");
            let events = Arc::new(AtomicUsize::new(0));
            if collection == "Users" {
                let id = id.to_owned();
                let events = Arc::downgrade(&events);
                GLOBAL_EVENT_BUS.subscribe(move |event| {
                    if event.kind == EventKind::ScimProvisioned
                        && event.payload["scim_user_id"] == id
                        && let Some(events) = events.upgrade()
                    {
                        events.fetch_add(1, Relaxed);
                    }
                });
            }
            let remove = json!({"op": "remove", "path": format!(r#"{values}[value eq "absent"]"#)});
            let replace = json!({"op": "replace", "path": name, "value": changed});
            let revert = json!({"op": "replace", "path": name, "value": initial});
            let patch = async |app: &Router, operations: serde_json::Value, status: StatusCode| {
                let data = json!({"Operations": operations});
                if bulk {
                    let mut result = version_test_bulk(
                        app,
                        json!({"Operations": [{
                            "method": "PATCH", "path": path, "version": version, "data": data
                        }]}),
                    )
                    .await;
                    let op = &mut result["Operations"][0];
                    assert_eq!(op["status"], status.as_str(), "{op}");
                    op["response"].take()
                } else {
                    let (tag, body) =
                        custom_user_request(app, Method::PATCH, &uri, data, Some(version), status)
                            .await;
                    if status == StatusCode::OK {
                        assert_eq!(tag.as_deref(), body["meta"]["version"].as_str());
                    }
                    body
                }
            };

            // If File tries to persist either net-zero PATCH, opening the temp file fails.
            if let Some(tmp) = &file_tmp {
                std::fs::create_dir(tmp).unwrap();
            }
            for ops in [json!([remove]), json!([remove, replace, revert])] {
                assert_eq!(patch(&app, ops, StatusCode::OK).await, before);
            }
            if let Some(tmp) = &file_tmp {
                std::fs::remove_dir(tmp).unwrap();
            }
            assert_eq!(events.load(Relaxed), 0);
            patch(&foreign, json!([remove]), StatusCode::NOT_FOUND).await;
            let after = patch(&app, json!([remove, replace]), StatusCode::OK).await;
            assert_eq!(after[name], changed);
            assert_eq!(after[values], before[values]);
            assert_ne!(after["meta"]["version"], version);
            patch(&app, json!([remove]), StatusCode::PRECONDITION_FAILED).await;
            assert_eq!(version_test_get(&app, &uri).await, after);
            assert_eq!(events.load(Relaxed), usize::from(collection == "Users"));
        }
    }
}
