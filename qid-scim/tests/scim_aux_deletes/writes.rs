use super::*;

#[tokio::test]
async fn scim_aux_put_and_patch_preserve_identity_and_enforce_conditions() {
    let dir = std::env::temp_dir().join(format!("qid-scim-aux-{}", ulid::Ulid::new()));
    let repo = Arc::new(
        FileRepository::new(dir.join("store.json").to_str().unwrap())
            .await
            .unwrap(),
    );
    let app = test_app(repo.clone());
    exercise_projected_writes(&app).await;

    assert_write_rejections(
        &app,
        DEVICE,
        "id",
        json!({"displayName": "invalid"}),
        json!({"op":"replace", "path":"displayName", "value":"invalid"}),
    )
    .await;
    assert_write_rejections(
        &app,
        SUB,
        "createdAt",
        json!({"callback":"https://events.example.com/unused", "eventTypes":["uncommitted"]}),
        json!({"op":"replace", "path":"enabled", "value":true}),
    )
    .await;
    exercise_device_updates(&app).await;
    exercise_subscription_updates(&app).await;

    let (_, before, initial) = request(&app, Method::GET, SUB, "corp", None, Value::Null).await;
    for (method, body) in [
        (
            Method::PUT,
            json!({"realm":"other", "callback":"https://other.example.com/hook", "eventTypes":["user.created"]}),
        ),
        (
            Method::PATCH,
            patch(
                json!([{"op":"replace", "path":"callback", "value":"https://other.example.com/hook"}]),
            ),
        ),
    ] {
        let (status, _, error) = request(&app, method, SUB, "corp", None, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
        assert_eq!(error["status"], "400");
    }
    let (_, current, body) = request(&app, Method::GET, SUB, "corp", None, Value::Null).await;
    assert_eq!(current[header::ETAG], before[header::ETAG]);
    assert_eq!(body, initial);
    assert_eq!(
        repo.get_scim_device("item")
            .await
            .unwrap()
            .unwrap()
            .realm_id,
        "corp"
    );
    assert_eq!(
        repo.get_scim_event_subscription("item")
            .await
            .unwrap()
            .unwrap()
            .realm_id,
        "corp"
    );
    drop(app);
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

async fn assert_canonical(
    app: &Router,
    path: &str,
    status: StatusCode,
    headers: HeaderMap,
    body: &Value,
) -> String {
    assert_eq!(status, StatusCode::OK, "{body}");
    let tag = headers[header::ETAG].to_str().unwrap();
    assert!(tag.starts_with("W/\""));
    assert_eq!(headers[header::CONTENT_LOCATION], path);
    assert_eq!(body["id"], "item");
    assert_eq!(body["meta"]["location"], path);
    assert_eq!(body["meta"]["version"], tag);
    let (status, current, current_body) =
        request(app, Method::GET, path, "corp", None, Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(current[header::ETAG], tag);
    assert_eq!(&current_body, body);
    tag.to_owned()
}

async fn exercise_device_updates(app: &Router) {
    let (_, initial, _) = request(app, Method::GET, DEVICE, "corp", None, Value::Null).await;
    let (status, response, body) = request(
        app,
        Method::PUT,
        DEVICE,
        "corp",
        Some(initial[header::ETAG].to_str().unwrap()),
        json!({
            "id": "different", "realm": "other", "meta": {"version": "fake"},
            "active": false, "externalId": "inventory-1", "mudUrl": "https://example.com/device.mud",
            EXT: {"Model":"One", "lastSeen":100},
        }),
    )
    .await;
    let tag = assert_canonical(app, DEVICE, status, response, &body).await;
    assert_ne!(tag, initial[header::ETAG]);
    assert!(body.get("displayName").is_none());
    assert_eq!(body["active"], false);
    assert_eq!(body["externalId"], "inventory-1");
    assert_eq!(body["mudUrl"], "https://example.com/device.mud");
    assert_eq!(body[EXT], json!({"model": "One", "lastSeen": 100}));
    let (status, response, body) = request(app, Method::PATCH, DEVICE, "corp", Some(&tag), patch(json!([
        {"op": "Add", "value": {"displayName": "tablet", EXT: {"manufacturer": "Acme", "os": "Example OS"}}},
        {"op": "replace", "path": format!("{EXT}:osVersion"), "value": "release"},
        {"op": "replace", "path": format!("{}:MoDeL", EXT.to_ascii_uppercase()), "value": "Two"},
        {"op": "replace", "path": "active", "value": true},
        {"op": "replace", "path": "externalId", "value": "inventory-2"},
        {"op": "remove", "path": "mudUrl"},
        {"op": "remove", "path": format!("{EXT}:lastSeen")}
    ]))).await;
    assert_ne!(
        assert_canonical(app, DEVICE, status, response, &body).await,
        tag
    );
    assert_eq!(body["displayName"], "tablet");
    assert_eq!(body["active"], true);
    assert_eq!(body["externalId"], "inventory-2");
    assert!(body.get("mudUrl").is_none());
    assert_eq!(
        body[EXT],
        json!({"manufacturer": "Acme", "model": "Two", "os": "Example OS", "osVersion": "release"})
    );
    let tag = body["meta"]["version"].as_str().unwrap();
    let (status, _, error) = request(
        app,
        Method::PATCH,
        DEVICE,
        "corp",
        Some(tag),
        patch(json!([{"op": "remove", "path": "active"}])),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error["scimType"], "mutability");
    let (_, headers, current) = request(app, Method::GET, DEVICE, "corp", None, Value::Null).await;
    assert_eq!(headers[header::ETAG], tag);
    assert_eq!(current["active"], true);
}

async fn exercise_subscription_updates(app: &Router) {
    let (_, initial, before) = request(app, Method::GET, SUB, "corp", None, Value::Null).await;
    let (status, response, body) = request(app, Method::PUT, SUB, "corp", Some("*"), json!({
        "id": "different", "realm": "other", "createdAt": 999,
        "callback": "https://events.example.com/new", "eventTypes": ["user.updated", "user.removed"],
    })).await;
    let tag = assert_canonical(app, SUB, status, response, &body).await;
    assert_ne!(tag, initial[header::ETAG]);
    assert_eq!(body["createdAt"], before["createdAt"]);
    assert_eq!(body["enabled"], true);
    assert_eq!(body["callback"], "https://events.example.com/new");
    let (status, response, body) = request(app, Method::PATCH, SUB, "corp", Some(&tag), patch(json!([
        {"op": "add", "path": "eventTypes", "value": "group.created"},
        {"op": "add", "path": "eventTypes", "value": ["user.updated", "group.created"]},
        {"op": "replace", "value": {"ENABLED": false, "callback": "https://events.example.com/patched"}},
        {"op": "replace", "path": "eventTypes", "value": ["user.updated", "group.created"]}
    ]))).await;
    let mut next_tag = assert_canonical(app, SUB, status, response, &body).await;
    assert_ne!(next_tag, tag);
    assert_eq!(body["createdAt"], before["createdAt"]);
    assert_eq!(body["eventTypes"], json!(["user.updated", "group.created"]));
    assert_eq!(body["callback"], "https://events.example.com/patched");
    assert_eq!(body["enabled"], false);

    let schema = qid_scim::QID_EVENT_SUBSCRIPTION_SCHEMA;
    for (operation, enabled) in [
        (json!({"op": "remove", "path": "enabled"}), true),
        (
            json!({"op": "replace", "path": format!("{schema}:enabled"), "value": false}),
            false,
        ),
        (
            json!({
                "op": "replace",
                "path": "hTtPs://github.com/t-koba/qid/scim/ScHeMaS/eVeNtSuBsCrIpTiOn:eNaBlEd",
                "value": true,
            }),
            true,
        ),
    ] {
        let (status, response, body) = request(
            app,
            Method::PATCH,
            SUB,
            "corp",
            Some(&next_tag),
            patch(json!([operation])),
        )
        .await;
        let tag = assert_canonical(app, SUB, status, response, &body).await;
        assert_ne!(tag, next_tag);
        assert_eq!(body["enabled"], enabled);
        assert_eq!(body["eventTypes"], json!(["user.updated", "group.created"]));
        next_tag = tag;
    }
}

async fn assert_write_rejections(
    app: &Router,
    path: &str,
    read_only: &str,
    put: Value,
    first_patch: Value,
) {
    let (_, original_headers, original_body) =
        request(app, Method::GET, path, "corp", None, Value::Null).await;
    let valid_patch = patch(json!([first_patch]));
    for (method, payload) in [(Method::PUT, put), (Method::PATCH, valid_patch)] {
        for (realm, tag, expected) in [
            ("other", "invalid", StatusCode::NOT_FOUND),
            ("corp", r#"W/"stale""#, StatusCode::PRECONDITION_FAILED),
            ("corp", "invalid", StatusCode::PRECONDITION_FAILED),
        ] {
            let (status, _, error) =
                request(app, method.clone(), path, realm, Some(tag), payload.clone()).await;
            assert_eq!(status, expected, "{error}");
            assert_eq!(error["status"], expected.as_str());
        }
        let missing = path.replace("/item", "/missing");
        let (status, _, _) = request(app, method, &missing, "corp", None, payload).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    for (path_name, scim_type) in [(read_only, "mutability"), ("unsupported", "invalidPath")] {
        let (status, _, error) = request(
            app,
            Method::PATCH,
            path,
            "corp",
            None,
            patch(json!([
                first_patch, {"op": "replace", "path": path_name, "value": "invalid"}
            ])),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
        assert_eq!(error["scimType"], scim_type);
    }
    let (_, current, body) = request(app, Method::GET, path, "corp", None, Value::Null).await;
    assert_eq!(current[header::ETAG], original_headers[header::ETAG]);
    assert_eq!(body, original_body);
}

async fn exercise_projected_writes(app: &Router) {
    for (path, field, initial, payload) in [
        (
            DEVICE,
            "active",
            true,
            json!({"id":"item", "active":true, "displayName":"phone", EXT:{"manufacturer":"Old manufacturer"}}),
        ),
        (
            SUB,
            "enabled",
            false,
            json!({"id":"item", "enabled":false, "callback":"https://events.example.com/hook", "eventTypes":["user.created"]}),
        ),
    ] {
        let collection = path.trim_end_matches("/item");
        let mut replacement = payload.clone();
        replacement[field] = json!(!initial);
        for (method, url, body, expected) in [
            (Method::POST, collection, payload, initial),
            (Method::PUT, path, replacement, !initial),
            (
                Method::PATCH,
                path,
                patch(json!([{"op":"replace", "path":field, "value":initial}])),
                initial,
            ),
        ] {
            let (status, _, error) = request(
                app,
                method.clone(),
                &format!("{url}?attributes=id&excludedAttributes={field}"),
                "corp",
                None,
                body.clone(),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
            let (status, _, before) =
                request(app, Method::GET, path, "corp", None, Value::Null).await;
            if method == Method::POST {
                assert_eq!(status, StatusCode::NOT_FOUND);
            } else {
                assert_eq!(before[field], !expected);
            }
            let query = if method == Method::PUT {
                format!("excludedAttributes={field}")
            } else {
                "attributes=ID".into()
            };
            let (status, headers, selected) = request(
                app,
                method.clone(),
                &format!("{url}?{query}"),
                "corp",
                None,
                body,
            )
            .await;
            if method == Method::POST {
                assert_eq!(status, StatusCode::CREATED, "{selected}");
                assert_eq!(headers[header::LOCATION], path);
            } else {
                assert_eq!(status, StatusCode::OK, "{selected}");
            }
            assert_eq!(headers[header::CONTENT_LOCATION], path);
            let (_, current, full) =
                request(app, Method::GET, path, "corp", None, Value::Null).await;
            assert_eq!(headers[header::ETAG], current[header::ETAG]);
            assert_eq!(full[field], expected);
            assert!(selected.get(field).is_none());
            let (_, _, projected) = request(
                app,
                Method::GET,
                &format!("{path}?{query}"),
                "corp",
                None,
                Value::Null,
            )
            .await;
            assert_eq!(selected, projected);
        }
    }
}
