use super::*;

#[tokio::test]
pub(super) async fn scim_user_sort_routes() {
    let (app, repo, path) = setup_with_store().await;
    assert_user_sort_routes(&app, repo.as_ref()).await;
    drop(app);
    drop(repo);

    // Reopen from the unchanged JSON representation and rebuild the index.
    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    let app = test_app(repo);
    let page = get_json(&app, "/scim/v2/Users?realm=corp&sortBy=userName", None).await;
    assert_sorted_page(&page, 7, 1, &["a", "f", "e", "b", "c", "h", "i"]);
    let page = get_json(&app, "/scim/v2/Users?realm=corp&sortBy=externalId", None).await;
    assert_sorted_page(&page, 7, 1, &["f", "e", "a", "c", "b", "h", "i"]);
    drop(app);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();

    let db = SqliteTestDb::setup().await;
    let app = test_app(db.repo.clone());
    assert_user_sort_routes(&app, db.repo.as_ref()).await;
    drop(app);
    db.cleanup().await;
}

#[tokio::test]
pub(super) async fn scim_group_sort_routes() {
    both_backends!(assert_group_sort_routes);
}

#[tokio::test]
pub(super) async fn scim_group_sort_rejects_invalid_requests() {
    use serde_json::json;

    let (app, repo, path) = setup_with_store().await;
    for parameters in [
        "sortOrder=ascending",
        "sortBy=members",
        "sortBy=userName",
        "sortBy=displayName,externalId",
        "sortBy=",
        "sortBy=displayName&sortOrder=asc",
        "sortBy=displayName&sortOrder=",
        "sortBy=displayName&sortBy=externalId",
        "sortBy=displayName&sortOrder=ascending&sortOrder=descending",
        "SortBy=displayName",
        "sortBy=displayName&sort_order=ascending",
        "sortBy%5B%5D=displayName",
        "sortOrder%5D=ascending",
        "sortOrder.value=ascending",
    ] {
        assert_eq!(
            get_status(&app, &format!("/scim/v2/Groups?realm=corp&{parameters}")).await,
            StatusCode::BAD_REQUEST,
            "{parameters}"
        );
    }
    for sort_by in [
        format!("{CORE_USER_SCHEMA}:userName"),
        format!("{CORE_USER_SCHEMA}:id"),
    ] {
        assert_eq!(
            get_status(
                &app,
                &format!("/scim/v2/Groups?realm=corp&sortBy={sort_by}")
            )
            .await,
            StatusCode::BAD_REQUEST,
            "{sort_by}"
        );
        let post = post_search(
            &app,
            "Groups/.search?realm=corp",
            json!({"schemas": [SEARCH_SCHEMA], "sortBy": sort_by}).to_string(),
        )
        .await;
        assert_eq!(post.status(), StatusCode::BAD_REQUEST, "{sort_by}");
    }
    for sort_fields in [
        r#""sortOrder":"descending""#,
        r#""sortBy":"members.value""#,
        r#""sortBy":"externalId","sortOrder":"desc""#,
        r#""sortBy":"externalId","sortOrder":null"#,
        r#""sortBy":"externalId","sortOrder":"ascending","sortOrder":"descending""#,
        r#""sortBy":"displayName","sortBy":"externalId""#,
        r#""sortBy":["displayName"]"#,
        r#""sort_by":"displayName""#,
    ] {
        let response = post_search(
            &app,
            "Groups/.search?realm=corp",
            format!(r#"{{"schemas":["{SEARCH_SCHEMA}"],{sort_fields}}}"#),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{sort_fields}");
    }
    drop(app);
    drop(repo);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}
