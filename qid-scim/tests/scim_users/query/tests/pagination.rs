use super::*;

#[tokio::test]
pub(super) async fn scim_users_support_external_id_filter_and_pagination() {
    let app = setup().await;
    for i in 0..3 {
        let response = realm_request(
            &app,
            Method::POST,
            "Users",
            "corp",
            serde_json::json!({
                "externalId": format!("hr-{i}"),
                "userName": format!("user{i}@example.com"),
                "active": i != 2,
                (ENTERPRISE_USER_SCHEMA): {
                    "department": if i == 1 { "Engineering" } else { "Operations" },
                    "employeeNumber": format!("E{i}"),
                },
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    for (filter, total) in [
        (r#"externalId eq "hr-1""#.into(), 1),
        (r#"USERName EQ "user0@example.com""#.into(), 1),
        ("active eq false".into(), 1),
        (r#"ACTIVE EQ "false""#.into(), 0),
        (
            format!(r#"{ENTERPRISE_USER_SCHEMA}:DEPARTMENT EQ "Engineering""#),
            1,
        ),
        (r#"enterprise.department eq "Operations""#.into(), 2),
    ] {
        let uri = list_filter_uri("Users", &filter, "");
        assert_eq!(
            get_json(&app, &uri, None).await["totalResults"],
            total,
            "{filter}"
        );
    }
    let inactive = get_json(&app, &list_filter_uri("Users", "active eq false", ""), None).await;
    assert_eq!(inactive["Resources"][0]["active"], false);
    assert_eq!(inactive["Resources"][0]["externalId"], "hr-2");

    let page = get_json(&app, "/scim/v2/Users?realm=corp&startIndex=2&count=1", None).await;
    assert_eq!(page["totalResults"], 3);
    assert_eq!(page["startIndex"], 2);
    assert_eq!(page["itemsPerPage"], 1);
    assert_eq!(page["Resources"].as_array().unwrap().len(), 1);

    assert_eq!(
        get_status(
            &app,
            "/scim/v2/Users?realm=corp&filter=title%20eq%20%22Manager%22"
        )
        .await,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
pub(super) async fn scim_pagination_cursor_is_bound_to_collection_resolved_realm_and_filter() {
    let (app, repo, path) = setup_with_store().await;
    for (realm, name) in [("corp", "alice"), ("corp", "bob"), ("other", "carol")] {
        let response = realm_request(
            &app,
            Method::POST,
            "Users",
            realm,
            serde_json::json!({"userName": name, "externalId": name}),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    let filter = "externalId%20pr"; // Valid for both Users and Groups.
    let first = get_json(
        &app,
        &format!("/scim/v2/Users?realm=corp&filter={filter}&startIndex=1&count=1"),
        Some("corp"),
    )
    .await;
    assert_eq!(first["totalResults"], 2);
    assert_eq!(first["startIndex"], 1);
    assert_eq!(first["itemsPerPage"], 1);
    let cursor = first["nextCursor"]
        .as_str()
        .expect("cursor for second page");

    // The authenticated realm overrides the query realm. The cursor takes
    // precedence over startIndex, and the effective count must match the cursor.
    let next = get_json(
        &app,
        &format!("/scim/v2/Users?realm=other&filter={filter}&cursor={cursor}&startIndex=1&count=1"),
        Some("corp"),
    )
    .await;
    let indexed = get_json(
        &app,
        &format!("/scim/v2/Users?realm=corp&filter={filter}&startIndex=2&count=1"),
        Some("corp"),
    )
    .await;
    assert_eq!(next, indexed);
    assert_eq!(next["startIndex"], 2);
    assert_eq!(next["itemsPerPage"], 1);
    assert_ne!(first["Resources"][0]["id"], next["Resources"][0]["id"]);
    assert!(next.get("nextCursor").is_none());
    // RFC 9865 §4: continuing with a different effective count is rejected.
    for uri in [
        format!("/scim/v2/Users?realm=corp&filter={filter}&cursor={cursor}&count=0"),
        format!("/scim/v2/Users?realm=corp&filter={filter}&cursor={cursor}"),
        format!("/scim/v2/Users?realm=corp&filter={filter}&cursor={cursor}&count=201"),
    ] {
        let response = realm_request(
            &app,
            Method::GET,
            uri.strip_prefix("/scim/v2/").unwrap(),
            "corp",
            serde_json::json!({}),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
        let body = response_json(response).await;
        assert_eq!(body["scimType"], "invalidCount", "{uri}");
    }
    // Invalid or expired cursors report invalidCursor.
    let bad_cursor = format!("/scim/v2/Users?realm=corp&filter={filter}&cursor=invalid&count=1");
    let response = realm_request(
        &app,
        Method::GET,
        bad_cursor.strip_prefix("/scim/v2/").unwrap(),
        "corp",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(response_json(response).await["scimType"], "invalidCursor");
    // An explicitly empty cursor starts cursor pagination.
    let empty_first = get_json(
        &app,
        &format!("/scim/v2/Users?realm=corp&filter={filter}&cursor=&count=1"),
        Some("corp"),
    )
    .await;
    assert_eq!(empty_first["startIndex"], 1);
    assert_eq!(empty_first["itemsPerPage"], 1);
    assert_eq!(empty_first["nextCursor"], first["nextCursor"]);
    let empty_count = get_json(
        &app,
        &format!("/scim/v2/Users?realm=corp&filter={filter}&cursor=&count=0"),
        Some("corp"),
    )
    .await;
    assert_eq!(empty_count["totalResults"], 2);
    assert_eq!(empty_count["itemsPerPage"], 0);
    assert_eq!(empty_count["Resources"], serde_json::json!([]));
    assert!(empty_count.get("nextCursor").is_none());
    let too_many = realm_request(
        &app,
        Method::GET,
        &format!("Users?realm=corp&filter={filter}&cursor=&count=201"),
        "corp",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(too_many.status(), StatusCode::BAD_REQUEST);
    assert_eq!(response_json(too_many).await["scimType"], "invalidCount");

    let mut statuses = Vec::new();
    for (resource, realm, filter) in [
        ("Groups", "corp", filter),
        ("Users", "other", filter),
        ("Users", "corp", "externalId%20eq%20%22alice%22"),
    ] {
        let response = realm_request(
            &app,
            Method::GET,
            &format!("{resource}?realm=corp&filter={filter}&cursor={cursor}&startIndex=2&count=1"),
            realm,
            serde_json::json!({}),
        )
        .await;
        statuses.push(response.status());
    }
    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    assert_eq!(
        statuses,
        [StatusCode::BAD_REQUEST; 3],
        "cursor replay must fail across collection, resolved realm (even with equal keys), and filter"
    );
}

#[tokio::test]
pub(super) async fn scim_over_cap_index_count_is_capped_with_followable_cursor() {
    use serde_json::json;

    let (app, repo, path) = setup_with_store().await;
    for index in 0..201 {
        let id = format!("page-{index:03}");
        let mut user = scim_user(&id, "corp");
        user.user_name = format!("User-{index:03}");
        repo.create_scim_user(&user).await.unwrap();
        let mut group = scim_group(&id, "corp");
        group.display_name = format!("Group-{index:03}");
        repo.create_scim_group(&group).await.unwrap();
    }

    for resource in ["Users", "Groups"] {
        // An over-cap index request returns a capped first page and a
        // continuation carrying the original requested count, so a client
        // that repeats its query can read the remainder without guessing a
        // page size.
        let first = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&count=201"),
            None,
        )
        .await;
        assert_eq!(first["totalResults"], 201, "{resource}");
        assert_eq!(first["itemsPerPage"], 200, "{resource}");
        assert_eq!(
            first["Resources"].as_array().unwrap().len(),
            200,
            "{resource}"
        );
        let cursor = first["nextCursor"]
            .as_str()
            .expect("over-cap index page must offer a cursor");
        let second = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&cursor={cursor}&count=201"),
            None,
        )
        .await;
        assert_eq!(second["startIndex"], 201, "{resource}");
        assert_eq!(second["itemsPerPage"], 1, "{resource}");
        assert_eq!(second["Resources"][0]["id"], "page-200", "{resource}");
        assert!(second.get("nextCursor").is_none(), "{resource}");

        // RFC 9865 §4: a continuation must repeat the initial count.
        for suffix in ["", "&count=200", "&count=0"] {
            let uri = format!("/scim/v2/{resource}?realm=corp&cursor={cursor}{suffix}");
            let response = realm_request(
                &app,
                Method::GET,
                uri.strip_prefix("/scim/v2/").unwrap(),
                "corp",
                serde_json::json!({}),
            )
            .await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
            assert_eq!(
                response_json(response).await["scimType"],
                "invalidCount",
                "{uri}"
            );
        }
        // An explicitly empty cursor is cursor mode, where an over-cap
        // count remains invalid.
        let empty = realm_request(
            &app,
            Method::GET,
            &format!("{resource}?realm=corp&cursor=&count=201"),
            "corp",
            serde_json::json!({}),
        )
        .await;
        assert_eq!(empty.status(), StatusCode::BAD_REQUEST, "{resource}");
        assert_eq!(
            response_json(empty).await["scimType"],
            "invalidCount",
            "{resource}"
        );

        // Search uses the same bounded cursor contract.
        let search = format!("{resource}/.search?realm=corp");
        let first_search = post_search(
            &app,
            &search,
            json!({"schemas": [SEARCH_SCHEMA], "count": 201}).to_string(),
        )
        .await;
        assert_eq!(first_search.status(), StatusCode::OK, "{resource}");
        let first_search = response_json(first_search).await;
        assert_eq!(first_search["totalResults"], 201, "{resource}");
        assert_eq!(first_search["itemsPerPage"], 200, "{resource}");
        let search_cursor = first_search["nextCursor"]
            .as_str()
            .expect("over-cap search page must offer a cursor");
        let second_search = post_search(
            &app,
            &search,
            json!({
                "schemas": [SEARCH_SCHEMA],
                "count": 201,
                "cursor": search_cursor,
            })
            .to_string(),
        )
        .await;
        assert_eq!(second_search.status(), StatusCode::OK, "{resource}");
        let second_search = response_json(second_search).await;
        assert_eq!(second_search["startIndex"], 201, "{resource}");
        assert_eq!(second_search["itemsPerPage"], 1, "{resource}");
        assert_eq!(
            second_search["Resources"][0]["id"], "page-200",
            "{resource}"
        );
        let cursor_over_cap = post_search(
            &app,
            &search,
            json!({"schemas": [SEARCH_SCHEMA], "count": 201, "cursor": ""}).to_string(),
        )
        .await;
        assert_eq!(
            cursor_over_cap.status(),
            StatusCode::BAD_REQUEST,
            "{resource}"
        );
        assert_eq!(
            response_json(cursor_over_cap).await["scimType"],
            "invalidCount",
            "{resource}"
        );
    }

    // A large requested count is capped but its continuation still works
    // with the same count.
    let first = get_json(&app, "/scim/v2/Users?realm=corp&count=1000", None).await;
    assert_eq!(first["itemsPerPage"], 200);
    let cursor = first["nextCursor"]
        .as_str()
        .expect("a large capped page must offer a cursor");
    let second = get_json(
        &app,
        &format!("/scim/v2/Users?realm=corp&cursor={cursor}&count=1000"),
        None,
    )
    .await;
    assert_eq!(second["startIndex"], 201);
    assert_eq!(second["itemsPerPage"], 1);
    assert_eq!(second["Resources"][0]["id"], "page-200");

    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
pub(super) async fn scim_search_body_cursor_follows_rfc9865() {
    use serde_json::json;
    let (app, repo, path) = setup_with_store().await;
    for resource in ["Users", "Groups"] {
        for name in ["cursor-a", "cursor-b", "cursor-c"] {
            let resource_body = if resource == "Users" {
                json!({"userName": name})
            } else {
                json!({"displayName": name})
            };
            let response = realm_request(&app, Method::POST, resource, "corp", resource_body).await;
            assert_eq!(response.status(), StatusCode::CREATED, "{resource}: {name}");
        }
        let search = format!("{resource}/.search");
        let first_body = json!({"schemas": [SEARCH_SCHEMA], "count": 1});
        let first = response_json(post_search(&app, &search, first_body.to_string()).await).await;
        assert_eq!(first["totalResults"], 3, "{resource}");
        let cursor = first["nextCursor"].as_str().expect("cursor").to_string();

        // Body cursor continues the list when the effective count matches.
        let continued_body = json!({"schemas": [SEARCH_SCHEMA], "count": 1, "cursor": cursor});
        let continued = post_search(&app, &search, continued_body.to_string()).await;
        assert_eq!(continued.status(), StatusCode::OK, "{resource}");
        let continued = response_json(continued).await;
        assert_eq!(continued["startIndex"], 2, "{resource}");

        // URL cursor keeps working, and equal body+URL cursors are accepted.
        let via_url = post_search(
            &app,
            &format!("{search}?cursor={cursor}"),
            first_body.to_string(),
        )
        .await;
        assert_eq!(via_url.status(), StatusCode::OK, "{resource}");
        assert_eq!(response_json(via_url).await, continued, "{resource}");
        let both = post_search(
            &app,
            &format!("{search}?cursor={cursor}"),
            continued_body.to_string(),
        )
        .await;
        assert_eq!(both.status(), StatusCode::OK, "{resource}");

        // Differing body and URL cursors are rejected.
        let mismatched = post_search(
            &app,
            &format!("{search}?cursor={cursor}"),
            json!({"schemas": [SEARCH_SCHEMA], "count": 1, "cursor": "invalid"}).to_string(),
        )
        .await;
        assert_eq!(mismatched.status(), StatusCode::BAD_REQUEST, "{resource}");

        // Count mismatch and out-of-range counts are rejected for POST.
        for body in [
            json!({"schemas": [SEARCH_SCHEMA], "cursor": cursor}),
            json!({"schemas": [SEARCH_SCHEMA], "count": 0, "cursor": cursor}),
            json!({"schemas": [SEARCH_SCHEMA], "count": 201, "cursor": cursor}),
        ] {
            let rejected = post_search(&app, &search, body.to_string()).await;
            assert_eq!(
                rejected.status(),
                StatusCode::BAD_REQUEST,
                "{resource}: {body}"
            );
        }

        // An explicitly empty body cursor starts cursor pagination.
        let empty_body = json!({"schemas": [SEARCH_SCHEMA], "count": 1, "cursor": ""});
        let empty = post_search(&app, &search, empty_body.to_string()).await;
        assert_eq!(empty.status(), StatusCode::OK, "{resource}");
        let empty = response_json(empty).await;
        assert_eq!(empty["startIndex"], 1);
        assert_eq!(empty["nextCursor"], first["nextCursor"]);
    }

    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
pub(super) async fn scim_index_pagination_wire_names_page_users_and_groups() {
    let app = setup().await;
    for (resource, payload) in [
        ("Users", r#"{"realm":"corp","userName":"a@example.com"}"#),
        ("Users", r#"{"realm":"corp","userName":"b@example.com"}"#),
        ("Groups", r#"{"realm":"corp","displayName":"first"}"#),
        ("Groups", r#"{"realm":"corp","displayName":"second"}"#),
    ] {
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("/scim/v2/{resource}"))
            .header("Content-Type", "application/json")
            .body(Body::from(payload))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    for resource in ["Users", "Groups"] {
        let first = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&startIndex=1&count=1"),
            None,
        )
        .await;
        let second = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&startIndex=2&count=1"),
            None,
        )
        .await;
        assert_eq!(first["startIndex"], 1);
        assert_eq!(second["startIndex"], 2);
        assert_ne!(
            first["Resources"], second["Resources"],
            "{resource} page two must differ from page one"
        );

        for start_index in ["0", "-2", "-18446744073709551616"] {
            let page = get_json(
                &app,
                &format!("/scim/v2/{resource}?realm=corp&startIndex={start_index}&count=1"),
                None,
            )
            .await;
            assert_eq!(page, first, "{resource}: startIndex={start_index}");
        }
        let empty = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&startIndex=2&count=-1"),
            None,
        )
        .await;
        assert_eq!(empty["startIndex"], 2);
        assert_eq!(empty["totalResults"], 2);
        assert_eq!(empty["itemsPerPage"], 0);
        assert_eq!(empty["Resources"], serde_json::json!([]));
        assert!(empty.get("nextCursor").is_none());

        // A cursor still takes precedence over the index.
        let cursor = first["nextCursor"].as_str().unwrap().to_string();
        let paged = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&startIndex=1&count=1&cursor={cursor}"),
            None,
        )
        .await;
        assert_eq!(paged["startIndex"], 2);
        assert_eq!(paged["Resources"], second["Resources"]);

        for malformed in [
            "startIndex=invalid",
            "count=-1.5",
            "count=-",
            "startIndex[]=2",
            "start_index[]=2",
            "count[]=1",
            "cursor[]=invalid",
        ] {
            assert_eq!(
                get_status(&app, &format!("/scim/v2/{resource}?realm=corp&{malformed}")).await,
                StatusCode::BAD_REQUEST,
                "{resource}: {malformed}"
            );
        }

        let unrelated = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&count=1&trace=kept"),
            None,
        )
        .await;
        assert_eq!(unrelated["itemsPerPage"], 1);
        let legacy = get_json(
            &app,
            &format!("/scim/v2/{resource}?realm=corp&start_index=2&count=1"),
            None,
        )
        .await;
        assert_eq!(legacy["startIndex"], 2);

        // An extreme index is safe and echoed back without a continuation.
        let extreme = get_json(
            &app,
            &format!(
                "/scim/v2/{resource}?realm=corp&startIndex={}&count=200",
                usize::MAX
            ),
            None,
        )
        .await;
        assert_eq!(extreme["startIndex"], serde_json::json!(usize::MAX));
        assert_eq!(extreme["itemsPerPage"], 0);
        assert!(extreme.get("nextCursor").is_none());
    }
}
