use super::*;

#[tokio::test]
async fn file_root_search_filters_resource_type() {
    let dir = std::env::temp_dir().join(format!("qid-root-type-{}", ulid::Ulid::new()));
    let path = dir.join("store.json");
    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    repo.migrate().await.unwrap();
    assert_resource_type_search(repo).await;
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn sql_root_search_filters_resource_type() {
    let fixture = SqliteTestDb::setup().await;
    assert_resource_type_search(fixture.repo.clone()).await;
    fixture.cleanup().await;
}

async fn assert_resource_type_search<R: Repository>(repo: Arc<R>) {
    seed_mixed(repo.as_ref()).await;
    let app = test_app(repo.clone());

    // Each canonical value selects exactly its realm-local type in ID order.
    for (value, expected) in [
        ("User", vec![("a1", 0u8), ("shared", 0)]),
        ("Group", vec![("b1", 1), ("shared", 1)]),
        ("Device", vec![("c1", 2), ("shared", 2)]),
        ("EventSubscription", vec![("d1", 3), ("shared", 3)]),
    ] {
        let body =
            search_body(serde_json::json!({"filter": format!("meta.resourceType eq \"{value}\"")}));
        let response = root_post(&app, "", body, Some("corp")).await;
        assert_eq!(response.status(), StatusCode::OK, "{value}");
        let page = response_json(response).await;
        assert_eq!(page["totalResults"], 2, "{value}");
        assert_eq!(
            page["Resources"]
                .as_array()
                .unwrap()
                .iter()
                .map(resource_key)
                .collect::<Vec<_>>(),
            expected
                .into_iter()
                .map(|(id, rank)| (id.to_owned(), rank))
                .collect::<Vec<_>>(),
            "{value}"
        );
    }
    // Attribute name and operator are case-insensitive; the value is exact.
    for filter in [
        "META.RESOURCETYPE EQ \"Group\"".to_owned(),
        "meta.resourcetype eq \"Group\"".to_owned(),
    ] {
        let body = search_body(serde_json::json!({"filter": filter}));
        let response = root_post(&app, "", body, Some("corp")).await;
        assert_eq!(response.status(), StatusCode::OK, "{filter}");
        assert_eq!(response_json(response).await["totalResults"], 2, "{filter}");
    }
    // Unknown quoted values match nothing instead of failing.
    for value in ["user", "USER", "Bogus", "", "Users"] {
        let body =
            search_body(serde_json::json!({"filter": format!("meta.resourceType eq \"{value}\"")}));
        let response = root_post(&app, "", body, Some("corp")).await;
        assert_eq!(response.status(), StatusCode::OK, "{value}");
        let page = response_json(response).await;
        assert_eq!(page["totalResults"], 0, "{value}");
        assert_eq!(page["Resources"], serde_json::json!([]), "{value}");
        assert!(page.get("nextCursor").is_none(), "{value}");
    }

    // Unknown-type index pagination still reports the exact zero total.
    let body = search_body(serde_json::json!({
        "filter": "meta.resourceType eq \"Bogus\"",
        "startIndex": 2,
        "count": 5,
    }));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    assert_eq!(page["totalResults"], 0);
    assert_eq!(page["Resources"], serde_json::json!([]));

    // Index pagination slices the selected type.
    let body = search_body(serde_json::json!({
        "filter": "meta.resourceType eq \"Device\"",
        "startIndex": 2,
        "count": 1,
    }));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response_json(response).await;
    assert_eq!(page["totalResults"], 2);
    assert_eq!(page["startIndex"], 2);
    assert_eq!(page["itemsPerPage"], 1);
    assert_eq!(page["Resources"][0]["id"], "shared");

    // Type-then-ID cursor continuation stays inside the selected type.
    let body = search_body(serde_json::json!({
        "filter": "meta.resourceType eq \"User\"",
        "count": 1,
    }));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let first = response_json(response).await;
    assert_eq!(first["totalResults"], 2);
    assert_eq!(first["Resources"][0]["id"], "a1");
    let cursor = first["nextCursor"].as_str().expect("nextCursor").to_owned();
    let body = search_body(serde_json::json!({
        "filter": "meta.resourceType eq \"User\"",
        "cursor": cursor,
        "count": 1,
    }));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let second = response_json(response).await;
    assert_eq!(second["totalResults"], 2);
    assert_eq!(second["Resources"][0]["id"], "shared");
    assert!(second.get("nextCursor").is_none());

    // Global-ID order keeps the single-type ascending order across cursors.
    let body = search_body(serde_json::json!({
        "filter": "meta.resourceType eq \"Device\"",
        "sortBy": "id",
        "count": 1,
    }));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let first = response_json(response).await;
    assert_eq!(first["Resources"][0]["id"], "c1");
    let cursor = first["nextCursor"].as_str().expect("nextCursor").to_owned();
    let body = search_body(serde_json::json!({
        "filter": "meta.resourceType eq \"Device\"",
        "sortBy": "id",
        "cursor": cursor,
        "count": 1,
    }));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let second = response_json(response).await;
    assert_eq!(second["Resources"][0]["id"], "shared");
    assert!(second.get("nextCursor").is_none());

    // Cursor scope binds the raw type filter: a User cursor never replays as Device.
    let body = search_body(serde_json::json!({
        "filter": "meta.resourceType eq \"User\"",
        "count": 1,
    }));
    let response = root_post(&app, "", body, Some("corp")).await;
    let scoped = response_json(response).await["nextCursor"]
        .as_str()
        .unwrap()
        .to_owned();
    let body = search_body(serde_json::json!({
        "filter": "meta.resourceType eq \"Device\"",
        "cursor": scoped,
        "count": 1,
    }));
    let response = root_post(&app, "", body, Some("corp")).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Realm isolation follows the resolved realm.
    for (realm, value, expected) in [
        ("other", "User", 1),
        ("other", "Device", 1),
        ("other", "Group", 0),
        ("other", "EventSubscription", 0),
        ("other", "Bogus", 0),
        ("corp", "EventSubscription", 2),
    ] {
        let body =
            search_body(serde_json::json!({"filter": format!("meta.resourceType eq \"{value}\"")}));
        let response = root_post(&app, "", body, Some(realm)).await;
        assert_eq!(response.status(), StatusCode::OK, "{realm} {value}");
        assert_eq!(
            response_json(response).await["totalResults"],
            expected,
            "{realm} {value}"
        );
    }

    for (filter, rank) in [
        (r#"meta.resourceType eq "User" and id eq "shared""#, 0),
        (
            r#"ID Eq "shared" AnD META.RESOURCETYPE eq "EventSubscription""#,
            3,
        ),
        (
            r#"EXTERNALID EQ "ext-shared" AND meta.resourceType eq "Device""#,
            2,
        ),
        (
            r#"meta.resourceType eq "Group" and externalId eq "ext-shared""#,
            1,
        ),
    ] {
        let body = search_body(serde_json::json!({"filter":filter}));
        let response = root_post(&app, "", body, Some("corp")).await;
        assert_eq!(response.status(), StatusCode::OK, "{filter}");
        let page = response_json(response).await;
        assert_eq!(page["totalResults"], 1);
        assert_eq!(resource_key(&page["Resources"][0]), ("shared".into(), rank));
    }
    for filter in [
        r#"meta.resourceType eq "user" and id eq "shared""#,
        r#"meta.resourceType eq "User" and id eq "SHARED""#,
        r#"meta.resourceType eq "EventSubscription" and externalId eq "ext-shared""#,
    ] {
        let body = search_body(serde_json::json!({"filter":filter}));
        let response = root_post(&app, "", body, Some("corp")).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response_json(response).await["totalResults"], 0);
    }

    for id in ["one", "two"] {
        repo.create_scim_group(&ScimGroup {
            id: id.into(),
            realm_id: "corp".into(),
            display_name: id.into(),
            external_id: Some("é \" and or".into()),
            members_json: serde_json::json!([]),
        })
        .await
        .unwrap();
    }
    let filter = r#"externalId eq "é \" and or" and meta.resourceType eq "Group""#;
    let mut body = search_body(
        serde_json::json!({"filter":filter, "sortBy":"id", "sortOrder":"descending", "count":1}),
    );
    let first = response_json(root_post(&app, "", body.clone(), Some("corp")).await).await;
    assert_eq!(first["totalResults"], 2);
    assert_eq!(first["Resources"][0]["id"], "two");
    body["cursor"] = first["nextCursor"].clone();
    let second = response_json(root_post(&app, "", body.clone(), Some("corp")).await).await;
    assert_eq!(second["Resources"][0]["id"], "one");
    body["filter"] = filter.replace("Group", "Device").into();
    assert_eq!(
        root_post(&app, "", body, Some("corp")).await.status(),
        StatusCode::BAD_REQUEST
    );

    // The narrow grammar still rejects non-equality and mistyped predicates.
    for bad in [
        r#"meta.resourceType eq true"#,
        r#"meta.resourceType ne "User""#,
        r#"resourceType eq "User""#,
        "meta.resourceType pr",
        r#"meta.resourceType eq "User" or id eq "a1""#,
        r#"meta.resourceType eq "User" and id ne "a1""#,
        r#"meta.resourceType eq "User" and id eq true"#,
        r#"meta.resourceType eq "User" and meta.resourceType eq "User""#,
        r#"id eq "a1" and externalId eq "a1""#,
        r#"meta.resourceType eq "User" and id eq "a1" and id eq "a1""#,
        &format!(
            r#"meta.resourceType eq "User" and id eq "{}""#,
            "x".repeat(2020)
        ),
    ] {
        let body = search_body(serde_json::json!({"filter":bad}));
        let response = root_post(&app, "", body, Some("corp")).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response_json(response).await["scimType"],
            "invalidFilter",
            "{bad}"
        );
    }
}
