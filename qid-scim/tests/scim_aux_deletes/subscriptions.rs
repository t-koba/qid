use super::*;

#[tokio::test]
async fn scim_event_subscription_value_path_selectors_are_invalid_path() {
    let dir = std::env::temp_dir().join(format!("qid-scim-aux-{}", ulid::Ulid::new()));
    let repo = Arc::new(
        FileRepository::new(dir.join("store.json").to_str().unwrap())
            .await
            .unwrap(),
    );
    repo.migrate().await.unwrap();
    repo.create_scim_event_subscription(&subscription("item", "corp"))
        .await
        .unwrap();
    let app = test_app(repo.clone());
    let (_, before_headers, before_body) =
        request(&app, Method::GET, SUB, "corp", None, Value::Null).await;

    // `eventTypes` is a multi-valued string (see Schemas), not a complex
    // attribute, so RFC 7644 §3.5.2 value-path selectors do not apply.
    for path in [
        "eventTypes[value eq \"user.created\"]".to_string(),
        "eventTypes[value eq \"missing\"]".to_string(),
        format!(
            "{}:eventTypes[value eq \"user.created\"]",
            qid_scim::QID_EVENT_SUBSCRIPTION_SCHEMA
        ),
    ] {
        for (op, value) in [
            ("add", Some(json!(["user.updated"]))),
            ("replace", Some(json!(["user.updated"]))),
            ("remove", None),
        ] {
            let mut operation = json!({"op": op, "path": path});
            if let Some(value) = value {
                operation["value"] = value;
            }
            let (status, _, error) = request(
                &app,
                Method::PATCH,
                SUB,
                "corp",
                None,
                patch(json!([operation])),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{error} for {path} {op}");
            assert_eq!(error["scimType"], "invalidPath", "{error}");
        }
    }

    let (_, current_headers, current_body) =
        request(&app, Method::GET, SUB, "corp", None, Value::Null).await;
    assert_eq!(current_headers[header::ETAG], before_headers[header::ETAG]);
    assert_eq!(current_body, before_body);
    drop(app);
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn scim_event_subscription_add_accepts_single_string_idempotently() {
    let dir = std::env::temp_dir().join(format!("qid-scim-aux-{}", ulid::Ulid::new()));
    let repo = Arc::new(
        FileRepository::new(dir.join("store.json").to_str().unwrap())
            .await
            .unwrap(),
    );
    repo.migrate().await.unwrap();
    repo.create_scim_event_subscription(&subscription("item", "corp"))
        .await
        .unwrap();
    let app = test_app(repo.clone());

    // A single string appends one entry.
    let (status, _, body) = request(
        &app,
        Method::PATCH,
        SUB,
        "corp",
        None,
        patch(json!([{"op": "add", "path": "eventTypes", "value": "user.updated"}])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["eventTypes"], json!(["user.created", "user.updated"]));

    // Adding the same string again is a no-op duplicate that still succeeds.
    let (status, _, duplicate) = request(
        &app,
        Method::PATCH,
        SUB,
        "corp",
        None,
        patch(json!([{"op": "add", "path": "eventTypes", "value": "user.created"}])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{duplicate}");
    assert_eq!(
        duplicate["eventTypes"],
        json!(["user.created", "user.updated"])
    );

    // An array with a duplicate is also idempotent.
    let (status, _, body) = request(
        &app,
        Method::PATCH,
        SUB,
        "corp",
        None,
        patch(json!([{"op": "add", "path": "eventTypes", "value": ["user.updated", "group.created"]}])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["eventTypes"],
        json!(["user.created", "user.updated", "group.created"])
    );

    // Event type identifiers are case-exact, as advertised by the schema.
    let (status, _, body) = request(
        &app,
        Method::PATCH,
        SUB,
        "corp",
        None,
        patch(json!([{"op": "add", "path": "eventTypes", "value": "User.Created"}])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["eventTypes"],
        json!([
            "user.created",
            "user.updated",
            "group.created",
            "User.Created"
        ])
    );

    // A non-string entry is `invalidValue`.
    let (status, _, error) = request(
        &app,
        Method::PATCH,
        SUB,
        "corp",
        None,
        patch(json!([{"op": "add", "path": "eventTypes", "value": [42]}])),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert_eq!(error["scimType"], "invalidValue");
    drop(app);
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn scim_event_subscription_empty_event_types_are_rejected_without_mutation() {
    let dir = std::env::temp_dir().join(format!("qid-scim-aux-{}", ulid::Ulid::new()));
    let repo = Arc::new(
        FileRepository::new(dir.join("store.json").to_str().unwrap())
            .await
            .unwrap(),
    );
    repo.migrate().await.unwrap();
    repo.create_scim_event_subscription(&subscription("item", "corp"))
        .await
        .unwrap();
    let app = test_app(repo.clone());
    let (_, _before_headers, before_body) =
        request(&app, Method::GET, SUB, "corp", None, Value::Null).await;
    let created_at = before_body["createdAt"].clone();

    // PUT with an empty array is a validation error, not a stored empty.
    let (status, _, error) = request(
        &app,
        Method::PUT,
        SUB,
        "corp",
        None,
        json!({"callback": "https://events.example.com/hook", "eventTypes": []}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert!(error.get("scimType").is_none(), "{error}");

    // PUT without `enabled` still defaults to true while preserving `createdAt`.
    let (status, put_headers, body) = request(
        &app,
        Method::PUT,
        SUB,
        "corp",
        None,
        json!({"callback": "https://events.example.com/patched-hook", "eventTypes": ["user.created"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], true);
    assert_eq!(body["createdAt"], created_at);
    assert_eq!(body["callback"], "https://events.example.com/patched-hook");
    let put_tag = put_headers[header::ETAG].to_str().unwrap().to_owned();

    for patch_body in [
        patch(json!([{"op": "replace", "path": "eventTypes", "value": []}])),
        patch(json!([{"op": "replace", "value": {"eventTypes": []}}])),
        patch(
            json!([{"op": "replace", "value": {"callback": "https://events.example.com/hook", "eventTypes": []}}]),
        ),
    ] {
        let (status, _, error) = request(&app, Method::PATCH, SUB, "corp", None, patch_body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
        assert!(error.get("scimType").is_none(), "{error}");
    }

    let (_, current_headers, current_body) =
        request(&app, Method::GET, SUB, "corp", None, Value::Null).await;
    assert_eq!(current_body["eventTypes"], json!(["user.created"]));
    assert_eq!(current_body["createdAt"], created_at);
    assert_eq!(current_body["enabled"], true);
    assert_eq!(
        current_body["callback"],
        "https://events.example.com/patched-hook"
    );
    assert_eq!(
        current_headers[header::ETAG].to_str().unwrap(),
        current_body["meta"]["version"].as_str().unwrap()
    );
    // The rejected PATCH batch left the last successful PUT intact.
    assert_eq!(current_headers[header::ETAG].to_str().unwrap(), put_tag);
    drop(app);
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}
