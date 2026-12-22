use super::*;

pub(super) async fn assert_external_id_search<R: Repository>(repo: Arc<R>) {
    seed_mixed(repo.as_ref()).await;
    repo.create_scim_group(&ScimGroup {
        id: "a-group".into(),
        realm_id: "corp".into(),
        external_id: Some("global".into()),
        display_name: "external group".into(),
        members_json: serde_json::json!([]),
    })
    .await
    .unwrap();
    repo.create_scim_device(&ScimDeviceRecord {
        id: "m-device".into(),
        realm_id: "corp".into(),
        active: true,
        external_id: Some("global".into()),
        display_name: Some("external device".into()),
        mud_url: None,
        manufacturer: None,
        model: None,
        os: None,
        os_version: None,
        last_seen: None,
    })
    .await
    .unwrap();
    repo.create_scim_user(&ScimUser {
        id: "z-user".into(),
        realm_id: "corp".into(),
        external_id: Some("global".into()),
        user_name: "external@example.test".into(),
        name_json: serde_json::json!({}),
        emails_json: serde_json::json!([]),
        enterprise_json: serde_json::json!({}),
        custom_attributes: Default::default(),
        directory_provider_id: None,
        deprovisioned_at: None,
        active: true,
    })
    .await
    .unwrap();
    let app = test_app(repo.clone());

    let filter = r#"externalId EQ "ext-shared""#;
    let response = root_post(
        &app,
        "",
        search_body(serde_json::json!({"filter": filter, "count": 1})),
        Some("corp"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let first = response_json(response).await;
    assert_eq!(first["totalResults"], 3);
    assert_eq!(first["Resources"][0]["id"], "shared");
    assert_eq!(first["Resources"][0]["externalId"], "ext-shared");
    assert!(first["schemas"].as_array().is_some());
    let cursor = first["nextCursor"]
        .as_str()
        .expect("next cursor")
        .to_owned();
    let response = root_post(
        &app,
        "",
        search_body(serde_json::json!({
            "filter": "externalId eq \"ext-shared\"",
            "cursor": cursor,
            "count": 1
        })),
        Some("corp"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        repo.delete_scim_user("shared", Some("corp"))
            .await
            .unwrap()
            .is_some()
    );

    let cursor = first["nextCursor"]
        .as_str()
        .expect("next cursor")
        .to_owned();
    let response = root_post(
        &app,
        "",
        search_body(serde_json::json!({"filter": filter, "cursor": cursor, "count": 1})),
        Some("corp"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let second = response_json(response).await;
    assert_eq!(second["totalResults"], 2);
    assert_eq!(resource_key(&second["Resources"][0]), ("shared".into(), 1));
    let cursor = second["nextCursor"]
        .as_str()
        .expect("third resource cursor")
        .to_owned();

    let response = root_post(
        &app,
        "",
        search_body(serde_json::json!({"filter": filter, "cursor": cursor, "count": 1})),
        Some("corp"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let third = response_json(response).await;
    assert_eq!(third["totalResults"], 2);
    assert_eq!(resource_key(&third["Resources"][0]), ("shared".into(), 2));
    assert!(third.get("nextCursor").is_none());

    // Global ID order differs from the default resource-type order.
    let global_filter = "externalID eq \"global\"";
    let response = root_post(
        &app,
        "",
        search_body(serde_json::json!({
            "filter": global_filter,
            "sortBy": "id",
            "count": 1
        })),
        Some("corp"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let global_first = response_json(response).await;
    assert_eq!(global_first["totalResults"], 3);
    assert_eq!(
        resource_key(&global_first["Resources"][0]),
        ("a-group".into(), 1)
    );
    let mut cursor = global_first["nextCursor"]
        .as_str()
        .expect("global cursor")
        .to_owned();
    for expected in [("m-device", 2), ("z-user", 0)] {
        let response = root_post(
            &app,
            "",
            search_body(serde_json::json!({
                "filter": global_filter,
                "sortBy": "id",
                "cursor": cursor,
                "count": 1
            })),
            Some("corp"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let page = response_json(response).await;
        assert_eq!(
            resource_key(&page["Resources"][0]),
            (expected.0.into(), expected.1)
        );
        if expected.0 == "m-device" {
            cursor = page["nextCursor"]
                .as_str()
                .expect("last global cursor")
                .to_owned();
        } else {
            assert!(page.get("nextCursor").is_none());
        }
    }

    for value in ["EXT-SHARED", "unassigned"] {
        let response = root_post(
            &app,
            "",
            search_body(serde_json::json!({"filter": format!("externalId eq \"{value}\"")})),
            Some("corp"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response_json(response).await;
        assert_eq!(body["totalResults"], 0);
        assert!(body["Resources"].as_array().unwrap().is_empty());
    }
    let response = root_post(
        &app,
        "",
        search_body(serde_json::json!({"filter": filter})),
        Some("other"),
    )
    .await;
    assert_eq!(response_json(response).await["totalResults"], 2);
}
