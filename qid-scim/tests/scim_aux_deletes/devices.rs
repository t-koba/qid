use super::*;

#[tokio::test]
async fn scim_device_metadata_replace_clears_omitted_fields() {
    let dir = std::env::temp_dir().join(format!("qid-scim-aux-{}", ulid::Ulid::new()));
    let repo = Arc::new(
        FileRepository::new(dir.join("store.json").to_str().unwrap())
            .await
            .unwrap(),
    );
    repo.migrate().await.unwrap();
    repo.create_scim_device(&ScimDeviceRecord {
        id: "item".into(),
        realm_id: "corp".into(),
        active: true,
        external_id: None,
        mud_url: None,
        display_name: Some("phone".into()),
        manufacturer: Some("Acme".into()),
        model: Some("One".into()),
        os: Some("Example OS".into()),
        os_version: Some("1".into()),
        last_seen: Some(100),
    })
    .await
    .unwrap();
    let app = test_app(repo.clone());

    // `add` merges the supplied extension object.
    let (status, _, body) = request(
        &app,
        Method::PATCH,
        DEVICE,
        "corp",
        None,
        patch(json!([{"op": "add", "path": EXT, "value": {"os": "Merged OS"}}])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body[EXT]["manufacturer"], "Acme");
    assert_eq!(body[EXT]["model"], "One");
    assert_eq!(body[EXT]["os"], "Merged OS");

    // `replace` on the whole extension clears omitted old values.
    let (status, _, body) = request(
        &app,
        Method::PATCH,
        DEVICE,
        "corp",
        None,
        patch(json!([{"op": "replace", "path": EXT, "value": {"os": "Replaced OS"}}])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body[EXT],
        json!({"os": "Replaced OS"}),
        "replace must not preserve omitted extension values or return nulls"
    );

    // `remove` on the whole extension clears it.
    let (status, _, body) = request(
        &app,
        Method::PATCH,
        DEVICE,
        "corp",
        None,
        patch(json!([{"op": "remove", "path": EXT}])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.get(EXT).is_none());
    assert_eq!(
        body["schemas"],
        json!(["urn:ietf:params:scim:schemas:core:2.0:Device"])
    );
    drop(app);
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn scim_device_whole_extension_patch_matches_schema_case_insensitively() {
    let dir = std::env::temp_dir().join(format!("qid-scim-aux-{}", ulid::Ulid::new()));
    let repo = Arc::new(
        FileRepository::new(dir.join("store.json").to_str().unwrap())
            .await
            .unwrap(),
    );
    repo.migrate().await.unwrap();
    repo.create_scim_device(&ScimDeviceRecord {
        id: "item".into(),
        realm_id: "corp".into(),
        active: true,
        external_id: None,
        mud_url: None,
        display_name: Some("phone".into()),
        manufacturer: Some("Acme".into()),
        model: Some("One".into()),
        os: Some("Example OS".into()),
        os_version: Some("1".into()),
        last_seen: Some(100),
    })
    .await
    .unwrap();
    let app = test_app(repo.clone());

    // Whole-extension `add` through an alternate-case schema URN merges and
    // renders under the canonical schema key.
    let folded = EXT.to_ascii_uppercase();
    let (status, _, body) = request(
        &app,
        Method::PATCH,
        DEVICE,
        "corp",
        None,
        patch(json!([{"op": "add", "path": folded, "value": {"os": "Folded OS"}}])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body[EXT]["manufacturer"], "Acme");
    assert_eq!(body[EXT]["model"], "One");
    assert_eq!(body[EXT]["os"], "Folded OS");
    assert!(body.get(&folded).is_none());

    // Whole-extension `replace` through the folded spelling clears omitted fields.
    let (status, _, body) = request(
        &app,
        Method::PATCH,
        DEVICE,
        "corp",
        None,
        patch(json!([{"op": "replace", "path": folded, "value": {"os": "Replaced OS"}}])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body[EXT], json!({"os": "Replaced OS"}));

    // Whole-extension `remove` through the folded spelling clears the extension.
    let (status, _, body) = request(
        &app,
        Method::PATCH,
        DEVICE,
        "corp",
        None,
        patch(json!([{"op": "remove", "path": folded}])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.get(EXT).is_none());
    assert_eq!(
        body["schemas"],
        json!(["urn:ietf:params:scim:schemas:core:2.0:Device"])
    );

    // The canonical spelling still works after the folded-spelling operations.
    let (status, _, body) = request(
        &app,
        Method::PATCH,
        DEVICE,
        "corp",
        None,
        patch(json!([{"op": "add", "path": EXT, "value": {"model": "Two"}}])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body[EXT], json!({"model": "Two"}));

    // A similar-but-different URN is still an unknown path.
    let other = EXT.replace("DeviceMetadata", "DeviceMetadatum");
    assert_ne!(other, EXT);
    for operation in [
        json!({"op": "add", "path": other, "value": {"os": "x"}}),
        json!({"op": "replace", "path": other, "value": {"os": "x"}}),
        json!({"op": "remove", "path": other}),
    ] {
        let (status, _, error) = request(
            &app,
            Method::PATCH,
            DEVICE,
            "corp",
            None,
            patch(json!([operation])),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
        assert_eq!(error["scimType"], "invalidPath", "{error}");
    }
    // A qualified subattribute under the similar-but-different URN is also unknown.
    let (status, _, error) = request(
        &app,
        Method::PATCH,
        DEVICE,
        "corp",
        None,
        patch(json!([{"op": "replace", "path": format!("{other}:os"), "value": "x"}])),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert_eq!(error["scimType"], "invalidPath", "{error}");

    // EventSubscriptions have no whole-extension object: the bare schema URN
    // (canonical or folded) stays an unknown path, while qualified attributes
    // already match case-insensitively (see exercise_subscription_updates).
    repo.create_scim_event_subscription(&subscription("sub-item", "corp"))
        .await
        .unwrap();
    const SUB_ITEM: &str = "/scim/v2/EventSubscriptions/sub-item";
    let schema = qid_scim::QID_EVENT_SUBSCRIPTION_SCHEMA;
    for path in [schema.to_string(), schema.to_ascii_uppercase()] {
        let (status, _, error) = request(
            &app,
            Method::PATCH,
            SUB_ITEM,
            "corp",
            None,
            patch(json!([{"op": "replace", "path": path, "value": {"enabled": false}}])),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
        assert_eq!(error["scimType"], "invalidPath", "{error}");
    }
    // A similar-but-different subscription schema URN is likewise unknown.
    let other_schema = schema.replace("EventSubscription", "EventSubscriptions");
    let (status, _, error) = request(
        &app,
        Method::PATCH,
        SUB_ITEM,
        "corp",
        None,
        patch(
            json!([{"op": "replace", "path": format!("{other_schema}:enabled"), "value": false}]),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert_eq!(error["scimType"], "invalidPath", "{error}");

    drop(app);
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}
