use super::support::*;

#[tokio::test]
async fn scim_users_support_external_id_filter_and_pagination() {
    let app = setup().await;
    for i in 0..3 {
        let create_request = Request::builder()
            .method(Method::POST)
            .uri("/scim/v2/Users")
            .header("Content-Type", "application/json")
            .body(Body::from(format!(
                r#"{{"realm":"corp","externalId":"hr-{i}","userName":"user{i}@example.com","active":{},"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{{"department":"{}","employeeNumber":"E{i}"}}}}"#,
                if i == 2 { "false" } else { "true" },
                if i == 1 { "Engineering" } else { "Operations" }
            )))
            .unwrap();
        let create_response = app.clone().oneshot(create_request).await.unwrap();
        assert_eq!(create_response.status(), StatusCode::CREATED);
    }

    let filter_request = Request::builder()
        .method(Method::GET)
        .uri("/scim/v2/Users?realm=corp&filter=externalId%20eq%20%22hr-1%22")
        .body(Body::empty())
        .unwrap();
    let filter_response = app.clone().oneshot(filter_request).await.unwrap();
    assert_eq!(filter_response.status(), StatusCode::OK);
    let filtered = response_json(filter_response).await;
    assert_eq!(filtered["totalResults"], 1);
    assert_eq!(filtered["Resources"][0]["externalId"], "hr-1");

    let user_name_request = Request::builder()
        .method(Method::GET)
        .uri("/scim/v2/Users?realm=corp&filter=USERName%20EQ%20%22user0%40example.com%22")
        .body(Body::empty())
        .unwrap();
    let user_name_response = app.clone().oneshot(user_name_request).await.unwrap();
    assert_eq!(user_name_response.status(), StatusCode::OK);
    let user_name_filtered = response_json(user_name_response).await;
    assert_eq!(user_name_filtered["totalResults"], 1);
    assert_eq!(
        user_name_filtered["Resources"][0]["userName"],
        "user0@example.com"
    );

    let active_request = Request::builder()
        .method(Method::GET)
        .uri("/scim/v2/Users?realm=corp&filter=active%20eq%20false")
        .body(Body::empty())
        .unwrap();
    let active_response = app.clone().oneshot(active_request).await.unwrap();
    assert_eq!(active_response.status(), StatusCode::OK);
    let active_filtered = response_json(active_response).await;
    assert_eq!(active_filtered["totalResults"], 1);
    assert_eq!(active_filtered["Resources"][0]["active"], false);
    assert_eq!(active_filtered["Resources"][0]["externalId"], "hr-2");

    let wrong_type_request = Request::builder()
        .method(Method::GET)
        .uri("/scim/v2/Users?realm=corp&filter=ACTIVE%20EQ%20%22false%22")
        .body(Body::empty())
        .unwrap();
    let wrong_type_response = app.clone().oneshot(wrong_type_request).await.unwrap();
    assert_eq!(wrong_type_response.status(), StatusCode::OK);
    assert_eq!(response_json(wrong_type_response).await["totalResults"], 0);

    let enterprise_request = Request::builder()
        .method(Method::GET)
        .uri("/scim/v2/Users?realm=corp&filter=URN%3AIETF%3APARAMS%3ASCIM%3ASCHEMAS%3AEXTENSION%3AENTERPRISE%3A2.0%3AUSER%3ADEPARTMENT%20EQ%20%22Engineering%22")
        .body(Body::empty())
        .unwrap();
    let enterprise_response = app.clone().oneshot(enterprise_request).await.unwrap();
    assert_eq!(enterprise_response.status(), StatusCode::OK);
    let enterprise_filtered = response_json(enterprise_response).await;
    assert_eq!(enterprise_filtered["totalResults"], 1);
    assert_eq!(enterprise_filtered["Resources"][0]["externalId"], "hr-1");

    let short_enterprise_request = Request::builder()
        .method(Method::GET)
        .uri("/scim/v2/Users?realm=corp&filter=enterprise.department%20eq%20%22Operations%22")
        .body(Body::empty())
        .unwrap();
    let short_enterprise_response = app.clone().oneshot(short_enterprise_request).await.unwrap();
    assert_eq!(short_enterprise_response.status(), StatusCode::OK);
    let short_enterprise_filtered = response_json(short_enterprise_response).await;
    assert_eq!(short_enterprise_filtered["totalResults"], 2);

    let page_request = Request::builder()
        .method(Method::GET)
        .uri("/scim/v2/Users?realm=corp&startIndex=2&count=1")
        .body(Body::empty())
        .unwrap();
    let page_response = app.clone().oneshot(page_request).await.unwrap();
    assert_eq!(page_response.status(), StatusCode::OK);
    let page = response_json(page_response).await;
    assert_eq!(page["totalResults"], 3);
    assert_eq!(page["startIndex"], 2);
    assert_eq!(page["itemsPerPage"], 1);
    assert_eq!(page["Resources"].as_array().unwrap().len(), 1);

    let unsupported_request = Request::builder()
        .method(Method::GET)
        .uri("/scim/v2/Users?realm=corp&filter=title%20eq%20%22Manager%22")
        .body(Body::empty())
        .unwrap();
    let unsupported_response = app.oneshot(unsupported_request).await.unwrap();
    assert_eq!(unsupported_response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn scim_pagination_cursor_is_bound_to_collection_resolved_realm_and_filter() {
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
async fn scim_over_cap_index_count_is_capped_with_followable_cursor() {
    use qid_core::models::{ScimGroup, ScimUser};
    use serde_json::json;

    let (app, repo, path) = setup_with_store().await;
    for index in 0..201 {
        let id = format!("page-{index:03}");
        repo.create_scim_user(&ScimUser {
            id: id.clone(),
            realm_id: "corp".into(),
            user_name: format!("User-{index:03}"),
            external_id: None,
            name_json: json!({}),
            emails_json: json!([]),
            enterprise_json: json!({}),
            custom_attributes: Default::default(),
            directory_provider_id: None,
            deprovisioned_at: None,
            active: true,
        })
        .await
        .unwrap();
        repo.create_scim_group(&ScimGroup {
            id,
            realm_id: "corp".into(),
            display_name: format!("Group-{index:03}"),
            external_id: None,
            members_json: json!([]),
        })
        .await
        .unwrap();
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
async fn scim_search_body_cursor_follows_rfc9865() {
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
async fn scim_pagination_extreme_start_index_is_safe_for_users_and_groups() {
    let app = setup().await;
    for resource in ["Users", "Groups"] {
        let uri = format!(
            "/scim/v2/{resource}?realm=corp&startIndex={}&count=200",
            usize::MAX
        );
        let page = get_json(&app, &uri, None).await;
        assert_eq!(page["startIndex"], serde_json::json!(usize::MAX));
        assert_eq!(page["itemsPerPage"], 0);
        assert!(page.get("nextCursor").is_none());
    }
}

#[tokio::test]
async fn scim_start_index_wire_name_pages_users_and_groups() {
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
            let response = app
                .clone()
                .oneshot(
                    Request::get(format!("/scim/v2/{resource}?realm=corp&{malformed}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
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
    }
}

#[tokio::test]
async fn scim_user_sort_routes_on_file() {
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
}

#[tokio::test]
async fn scim_user_sort_routes_on_sqlite() {
    let db = SqliteTestDb::setup().await;
    let app = test_app(db.repo.clone());
    assert_user_sort_routes(&app, db.repo.as_ref()).await;
    drop(app);
    db.cleanup().await;
}

#[tokio::test]
async fn scim_user_email_filters_on_file() {
    let (app, repo, path) = setup_with_store().await;
    assert_user_email_filters(&app, repo.as_ref()).await;
    drop(app);
    drop(repo);

    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    let app = test_app(repo);
    let page = get_json(&app, &list_filter_uri("Users", EMAIL_FILTER, ""), None).await;
    assert_sorted_page(&page, 2, 1, &["a", "b"]);
    drop(app);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_user_email_filters_on_sqlite() {
    let db = SqliteTestDb::setup().await;
    let app = test_app(db.repo.clone());
    assert_user_email_filters(&app, db.repo.as_ref()).await;
    drop(app);
    db.cleanup().await;
}

#[tokio::test]
async fn scim_group_member_filters_on_file() {
    let (app, repo, path) = setup_with_store().await;
    assert_group_member_filters(&app, repo.as_ref()).await;
    drop(app);
    drop(repo);

    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    let app = test_app(repo);
    let page = group_filter_page(&app, r#"members.value eq "MASSE CAFE\u0301""#, "").await;
    assert_sorted_page(&page, 2, 1, &["a", "b"]);
    drop(app);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_group_member_filters_on_sqlite() {
    let db = SqliteTestDb::setup().await;
    let app = test_app(db.repo.clone());
    assert_group_member_filters(&app, db.repo.as_ref()).await;
    drop(app);
    db.cleanup().await;
}

#[tokio::test]
async fn scim_group_sort_routes_on_file() {
    let (app, repo, path) = setup_with_store().await;
    assert_group_sort_routes(&app, repo.as_ref()).await;
    drop(app);
    drop(repo);

    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    let app = test_app(repo);
    let page = get_json(&app, "/scim/v2/Groups?realm=corp&sortBy=externalId", None).await;
    assert_sorted_page(&page, 6, 1, &["c", "b", "d", "a", "f", "h"]);
    drop(app);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_group_sort_routes_on_sqlite() {
    let db = SqliteTestDb::setup().await;
    let app = test_app(db.repo.clone());
    assert_group_sort_routes(&app, db.repo.as_ref()).await;
    drop(app);
    db.cleanup().await;
}

#[tokio::test]
async fn scim_group_sort_rejects_invalid_requests() {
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
        let response = app
            .clone()
            .oneshot(
                Request::get(format!("/scim/v2/Groups?realm=corp&{parameters}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{parameters}");
    }
    for sort_by in [
        format!("{CORE_USER_SCHEMA}:userName"),
        format!("{CORE_USER_SCHEMA}:id"),
    ] {
        let get = app
            .clone()
            .oneshot(
                Request::get(format!("/scim/v2/Groups?realm=corp&sortBy={sort_by}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get.status(), StatusCode::BAD_REQUEST, "{sort_by}");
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

#[tokio::test]
async fn scim_filtered_pages_on_file() {
    let (_, repo, path) = setup_with_store().await;
    assert_filtered_pages(qid_storage::AnyRepository::File((*repo).clone())).await;
    drop(repo);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_filtered_pages_on_sqlite() {
    let fixture = SqliteTestDb::setup().await;
    assert_filtered_pages(qid_storage::AnyRepository::Sql((*fixture.repo).clone())).await;
    fixture.cleanup().await;
}

#[tokio::test]
async fn scim_custom_filters_on_file() {
    let (app, repo, path) = setup_with_store().await;
    drop(app);
    assert_custom_filters(repo).await;
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_custom_filters_on_sqlite() {
    let fixture = SqliteTestDb::setup().await;
    assert_custom_filters(fixture.repo.clone()).await;
    fixture.cleanup().await;
}

async fn assert_search_pages(app: &Router, resource: &str, filter: &str) {
    use serde_json::json;

    let path = format!("{resource}/.search");
    let unfiltered = json!({"schemas": [SEARCH_SCHEMA.replacen("urn:ietf:", "UrN:IeTf:", 1)]});
    let mut filtered = json!({"schemas": [SEARCH_SCHEMA], "filter": filter, "count": 1});
    let unfiltered_page = post_search(app, &path, unfiltered.to_string()).await;
    assert_eq!(unfiltered_page.status(), StatusCode::OK);
    assert_eq!(
        response_json(unfiltered_page).await,
        get_json(app, &format!("/scim/v2/{resource}"), None).await
    );

    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("filter", filter)
        .append_pair("count", "1")
        .finish();
    let list_uri = format!("/scim/v2/{resource}?{query}");
    let first = post_search(app, &path, filtered.to_string()).await;
    assert_eq!(first.status(), StatusCode::OK);
    let first = response_json(first).await;
    assert_eq!(first, get_json(app, &list_uri, None).await);
    let cursor = first["nextCursor"].as_str().unwrap();
    let next_page = format!("{path}?realm=corp&cursor={cursor}");
    let second = get_json(app, &format!("{list_uri}&startIndex=2"), None).await;
    filtered["startIndex"] = json!(2);
    let indexed = post_search(app, &path, filtered.to_string()).await;
    assert_eq!(indexed.status(), StatusCode::OK);
    assert_eq!(response_json(indexed).await, second);
    for start_index in [0, -2, -18446744073709551616_i128] {
        filtered["startIndex"] = json!(start_index);
        let page = post_search(app, &path, filtered.to_string()).await;
        assert_eq!(page.status(), StatusCode::OK);
        assert_eq!(
            response_json(page).await,
            first,
            "{resource}: startIndex={start_index}"
        );
    }
    filtered["startIndex"] = json!(2);
    filtered["count"] = json!(-1);
    let empty = post_search(app, &path, filtered.to_string()).await;
    assert_eq!(empty.status(), StatusCode::OK);
    let empty = response_json(empty).await;
    assert_eq!(empty["startIndex"], 2);
    assert_eq!(empty["totalResults"], 2);
    assert_eq!(empty["itemsPerPage"], 0);
    assert_eq!(empty["Resources"], json!([]));
    assert!(empty.get("nextCursor").is_none());

    // The cursor takes precedence over startIndex, but the effective count
    // must equal the encoded count (RFC 9865 §4).
    filtered["startIndex"] = json!(1);
    filtered["count"] = json!(1);
    let continued = post_search(app, &next_page, filtered.to_string()).await;
    assert_eq!(continued.status(), StatusCode::OK);
    assert_eq!(response_json(continued).await, second);
    filtered["count"] = json!(0);
    let mismatched = post_search(app, &next_page, filtered.to_string()).await;
    assert_eq!(
        mismatched.status(),
        StatusCode::BAD_REQUEST,
        "{resource}: count mismatch"
    );
    filtered["count"] = json!(1);

    let other_collection = if resource == "Users" {
        "Groups"
    } else {
        "Users"
    };
    for (path, body) in [
        (next_page, &unfiltered),
        (format!("{path}?realm=other&cursor={cursor}"), &filtered),
        (
            format!("{other_collection}/.search?cursor={cursor}"),
            &filtered,
        ),
    ] {
        let rejected = post_search(app, &path, body.to_string()).await;
        assert_eq!(rejected.status(), StatusCode::BAD_REQUEST, "{path}");
    }
    let foreign = format!("{path}?realm=other");
    filtered["count"] = json!(1);
    let by_query = post_search(app, &foreign, filtered.to_string()).await;
    assert_eq!(by_query.status(), StatusCode::OK);
    let by_query = response_json(by_query).await;
    assert_eq!(by_query["totalResults"], 1);
    assert_eq!(by_query["Resources"][0]["id"], "b");
    let by_context = realm_request(app, Method::POST, &foreign, "corp", filtered).await;
    assert_eq!(by_context.status(), StatusCode::OK);
    assert_eq!(response_json(by_context).await, first);

    let mut invalid = vec![
        "{".into(),
        json!([[SEARCH_SCHEMA], filter, 1, 1]).to_string(),
        "{}".into(),
        json!({"schemas": "wrong"}).to_string(),
        json!({"schemas": [SEARCH_SCHEMA.replace("SearchRequest", "searchRequest")]}).to_string(),
        json!({"schemas": [SEARCH_SCHEMA, "urn:example:extra"]}).to_string(),
        format!(r#"{{"schemas":["{SEARCH_SCHEMA}"],"count":1,"count":2}}"#),
    ];
    for (field, value) in [
        ("realm", json!("corp")),
        ("cursor", json!(cursor)),
        ("attributes", json!("id")),
        ("excludedAttributes", json!("id")),
        ("attributes", json!([1])),
        ("excludedAttributes", json!([null])),
        ("start_index", json!(2)),
        ("startIndex", json!("2")),
        ("count", json!(-1.0)),
        ("count", json!(null)),
        ("count", json!({})),
        ("filter", json!(null)),
        (
            "filter",
            json!(format!("{filter}{}", " ".repeat(2049 - filter.len()))),
        ),
    ] {
        let mut body = unfiltered.clone();
        body[field] = value;
        invalid.push(body.to_string());
    }
    for body in invalid {
        let rejected = post_search(app, &path, body.clone()).await;
        assert_eq!(
            rejected.status(),
            StatusCode::BAD_REQUEST,
            "{resource}: {body}"
        );
    }
    for parameter in ["sortBy=id", "attributes=id", "filter=userName%20pr"] {
        let rejected =
            post_search(app, &format!("{path}?{parameter}"), unfiltered.to_string()).await;
        assert_eq!(
            rejected.status(),
            StatusCode::BAD_REQUEST,
            "{resource}: {parameter}"
        );
    }
}

const EMAIL_FILTER: &str = r#"emails.value eq "MaßeCafé@example.test""#;

async fn assert_invalid_list_filter(app: &Router, resource: &str, filter: &str) {
    let get = app
        .clone()
        .oneshot(
            Request::get(list_filter_uri(resource, filter, ""))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let search = post_search(
        app,
        &format!("{resource}/.search?realm=corp"),
        serde_json::json!({"schemas":[SEARCH_SCHEMA], "filter":filter}).to_string(),
    )
    .await;
    assert_filter_error(get).await;
    assert_filter_error(search).await;
}

async fn assert_user_email_filters(app: &Router, repo: &impl Repository) {
    use qid_core::models::ScimUser;
    use serde_json::json;

    for realm in ["corp", "other"] {
        repo.create_realm(
            &"tenant".into(),
            &realm.into(),
            &format!("https://{realm}.example.com"),
            None,
        )
        .await
        .unwrap();
    }
    for (id, realm, name, emails_json) in [
        (
            "a",
            "corp",
            "Zulu",
            json!([{"value":"alias@example.test", "primary":true}, {"value":"MaßeCafé@example.test"}, {"value":"MASSECAFÉ@EXAMPLE.TEST"}]),
        ),
        (
            "b",
            "corp",
            "Alpha",
            json!([{"value":"massecafe\u{301}@example.test"}]),
        ),
        (
            "c",
            "corp",
            "Empty",
            json!([{}, {"value":null}, {"value":42}, {"value":""}]),
        ),
        (
            "d",
            "corp",
            "Distinct",
            json!([{"type":"work"}, {"value":"MaßeCafe@example.test"}, {"value":"%_\0Tail"}]),
        ),
        (
            "e",
            "other",
            "Foreign",
            json!([{"value":"MaßeCafé@example.test"}]),
        ),
    ] {
        repo.create_scim_user(&ScimUser {
            id: id.into(),
            realm_id: realm.into(),
            user_name: name.into(),
            emails_json,
            active: id != "b",
            external_id: None,
            name_json: json!({}),
            enterprise_json: json!({}),
            custom_attributes: Default::default(),
            directory_provider_id: None,
            deprovisioned_at: None,
        })
        .await
        .unwrap();
    }
    let uri = list_filter_uri(
        "Users",
        EMAIL_FILTER,
        "&sortBy=id&sortOrder=descending&count=1",
    );
    assert_sorted_page(&get_json(app, &uri, None).await, 2, 1, &["b"]);
    for (filter, ids) in [
        (EMAIL_FILTER, &["a", "b"][..]),
        (
            r#"URN:IETF:params:scim:schemas:CORE:2.0:USER:Emails.VALUE eq "MaßeCafé@example.test" and URN:IETF:params:scim:schemas:CORE:2.0:USER:ACTIVE eq true"#,
            &["a"][..],
        ),
        (
            r#"Emails.VALUE EQ "MASSECAFE\u0301@EXAMPLE.TEST""#,
            &["a", "b"][..],
        ),
        (r#"emails.value eq "alias@example.test""#, &["a"][..]),
        (r#"emails.value eq """#, &["c"][..]),
        ("Emails.VALUE PR", &["a", "b", "d"][..]),
        (r#"emails.value co """#, &["a", "b", "d"][..]),
        (r#"emails.value sw "MASSECAFE\u0301""#, &["a", "b"][..]),
        (r#"emails.value ew "CAFÉ@example.test""#, &["a", "b"][..]),
        (r#"emails.value co "%_\u0000t""#, &["d"][..]),
        (
            r#"emails.value co "%_" and not (emails.value sw "alias")"#,
            &["d"][..],
        ),
        ("emails.value co true", &[][..]),
        (r#"emails.value eq "Café@example.test""#, &[][..]),
        ("emails.value eq true", &[][..]),
        (
            r#"(emails.value eq "MaßeCafé@example.test" and not (active eq true)) or not (emails.value eq "MaßeCafé@example.test" or emails.value eq "MaßeCafe@example.test")"#,
            &["b", "c"][..],
        ),
    ] {
        let get = get_json(app, &list_filter_uri("Users", filter, ""), None).await;
        assert_sorted_page(&get, ids.len(), 1, ids);
        let search = post_search(
            app,
            "Users/.search?realm=corp",
            json!({"schemas":[SEARCH_SCHEMA], "filter":filter}).to_string(),
        )
        .await;
        assert_eq!(search.status(), StatusCode::OK);
        assert_eq!(response_json(search).await, get, "{filter}");
    }
    let filter = r#"emails.value co "SSECafé""#;
    let uri = list_filter_uri(
        "Users",
        filter,
        "&sortBy=userName&startIndex=2&count=1&attributes=id",
    );
    let get = get_json(app, &uri, None).await;
    assert_sorted_page(&get, 2, 2, &["a"]);
    let search = post_search(app, "Users/.search?realm=corp", json!({
        "schemas":[SEARCH_SCHEMA], "filter":filter, "sortBy":"userName", "startIndex":2, "count":1, "attributes":["id"],
    }).to_string()).await;
    assert_eq!(search.status(), StatusCode::OK);
    assert_eq!(response_json(search).await, get);
    for filter in [
        "URN:IETF:params:scim:schemas:CORE:2.0:GROUP:externalId pr",
        "URN:IETF:params:scim:schemas:CORE:2.0:USER:enterprise.department pr",
        "URN:IETF:params:scim:schemas:CORE:2.0:USER:URN:IETF:params:scim:schemas:CORE:2.0:USER:userName pr",
        "URN:IETF:params:scim:schemas:CORE:2.0:USER:emails.value.extra pr",
        "URN:IETF:params:scim:schemas:CORE:2.0:USER pr",
        "emails.value pr true",
        r#"emails.value ne "a""#,
        "emails.value co unquoted",
        r#"emails.value sw "unterminated"#,
        r#"emails[type eq "work"].value ew "a""#,
    ] {
        assert_invalid_list_filter(app, "Users", filter).await;
    }

    for bulk in [false, true] {
        let mut id = String::new();
        let mut previous = None;
        for (method, status, value) in [
            (Method::POST, StatusCode::CREATED, Some("new@example.test")),
            (
                Method::PUT,
                StatusCode::OK,
                Some("replacement@example.test"),
            ),
            (Method::PATCH, StatusCode::OK, Some("patched@example.test")),
            (
                Method::DELETE,
                StatusCode::NO_CONTENT,
                Some("patched@example.test"),
            ),
            (Method::DELETE, StatusCode::NO_CONTENT, None),
        ] {
            let mut path = if id.is_empty() {
                "Users".into()
            } else {
                format!("Users/{id}")
            };
            if method == Method::DELETE && value.is_some() {
                path.push_str("?hard_delete=false");
            }
            if method == Method::DELETE && value.is_none() {
                path.push_str("?hard_delete=true");
            }
            let mut data = match method {
                Method::PATCH => json!({"schemas":[PATCH_OP_SCHEMA], "Operations":[
                    {"op":"replace", "path":r#"emails[value eq "replacement@example.test"].value"#, "value":value}
                ]}),
                Method::DELETE => json!(null),
                _ => json!({"realm":"corp", "userName":"Mutation", "emails":[{"value":value}]}),
            };
            if bulk && method == Method::POST {
                // Route this POST through Bulk's transactional reference cohort.
                data[ENTERPRISE_ALIAS] = json!({"manager":{"value":"bulkId:self"}});
            }
            if let Some(created) =
                filter_test_mutation(app, bulk, &method, &path, data, status).await
            {
                id = created;
            }
            let matched = [id.as_str()];
            for (email, ids) in previous
                .filter(|email| Some(*email) != value)
                .map(|email| (email, &[][..]))
                .into_iter()
                .chain(value.map(|email| (email, &matched[..])))
            {
                let filter = format!("emails.value eq {email:?}");
                let page = get_json(app, &list_filter_uri("Users", &filter, ""), None).await;
                assert_sorted_page(&page, ids.len(), 1, ids);
                if method == Method::DELETE && value.is_some() {
                    assert_eq!(page["Resources"][0]["active"], false);
                }
            }
            previous = value;
        }
    }
}

fn list_filter_uri(resource: &str, filter: &str, query: &str) -> String {
    let filter: String = url::form_urlencoded::byte_serialize(filter.as_bytes()).collect();
    format!("/scim/v2/{resource}?realm=corp&filter={filter}{query}")
}

async fn group_filter_page(app: &Router, filter: &str, query: &str) -> serde_json::Value {
    get_json(app, &list_filter_uri("Groups", filter, query), None).await
}

async fn assert_group_member_filters(app: &Router, repo: &impl Repository) {
    use qid_core::models::ScimGroup;
    use serde_json::json;

    for realm in ["corp", "other"] {
        repo.create_realm(
            &"tenant".into(),
            &realm.into(),
            &format!("https://{realm}.example.com"),
            None,
        )
        .await
        .unwrap();
    }
    for (id, realm, name, members_json) in [
        (
            "a",
            "corp",
            "Zulu",
            json!([{"value":"Maße Café"}, {"value":"MASSE CAFÉ", "type":"User"}]),
        ),
        ("b", "corp", "Alpha", json!([{"value":"masse cafe\u{301}"}])),
        ("c", "corp", "Empty", json!([])),
        (
            "d",
            "corp",
            "Distinct",
            json!([{"value":"Maße Cafe"}, {"value":"%_\0tail"}]),
        ),
        ("f", "corp", "Blank", json!([{"value":""}])),
        ("e", "other", "Foreign", json!([{"value":"Maße Café"}])),
    ] {
        repo.create_scim_group(&ScimGroup {
            id: id.into(),
            realm_id: realm.into(),
            display_name: name.into(),
            external_id: None,
            members_json,
        })
        .await
        .unwrap();
    }

    let uri = list_filter_uri(
        "Groups",
        r#"members.value eq "Maße Café""#,
        "&sortBy=id&sortOrder=descending&count=1",
    );
    assert_sorted_page(&get_json(app, &uri, None).await, 2, 1, &["b"]);
    for (filter, ids) in [
        (
            r#"URN:IETF:params:scim:schemas:CORE:2.0:GROUP:Members.VALUE pr and URN:IETF:params:scim:schemas:CORE:2.0:GROUP:DISPLAYname eq "Alpha""#,
            &["b"][..],
        ),
        (r#"members.value eq "Maße Café""#, &["a", "b"][..]),
        (r#"MEMBERS.Value EQ "MASSE CAFE\u0301""#, &["a", "b"][..]),
        (r#"members.value eq """#, &["f"][..]),
        ("MEMBERS.Value PR", &["a", "b", "d"][..]),
        ("not (members.value pr)", &["c", "f"][..]),
        (r#"members.value co """#, &["a", "b", "d"][..]),
        (r#"members.value co "%_\u0000T""#, &["d"][..]),
        (r#"members.value sw "MASSE CAFE\u0301""#, &["a", "b"][..]),
        (r#"members.value ew "CAFÉ""#, &["a", "b"][..]),
        (
            r#"members.value pr and not (members.value co "SSE Café")"#,
            &["d"][..],
        ),
        ("members.value co true", &[][..]),
        (r#"members.value eq "Café""#, &[][..]),
        (r#"members.value eq true"#, &[][..]),
        (
            r#"(members.value eq "Maße Café" and not (displayName eq "Zulu")) or not (members.value eq "Maße Café" or members.value eq "")"#,
            &["b", "c", "d"][..],
        ),
    ] {
        let get = group_filter_page(app, filter, "").await;
        assert_sorted_page(&get, ids.len(), 1, ids);
        let search = post_search(
            app,
            "Groups/.search?realm=corp",
            json!({"schemas":[SEARCH_SCHEMA], "filter":filter}).to_string(),
        )
        .await;
        assert_eq!(search.status(), StatusCode::OK);
        assert_eq!(response_json(search).await, get, "{filter}");
    }
    let filter = r#"members.value co "SSE Café""#;
    let get = group_filter_page(
        app,
        filter,
        "&sortBy=displayName&startIndex=2&count=1&attributes=id",
    )
    .await;
    assert_sorted_page(&get, 2, 2, &["a"]);
    let search = post_search(app, "Groups/.search?realm=corp", json!({
        "schemas":[SEARCH_SCHEMA], "filter":filter, "sortBy":"displayName", "startIndex":2, "count":1, "attributes":["id"],
    }).to_string()).await;
    assert_eq!(search.status(), StatusCode::OK);
    assert_eq!(response_json(search).await, get);
    for filter in [
        r#"members.value ne "Maße Café""#,
        "URN:IETF:params:scim:schemas:CORE:2.0:USER:externalId pr",
        "URN:IETF:params:scim:schemas:CORE:2.0:GROUP:unknown pr",
        "members.value pr true",
        "members.value co unquoted",
        "members.type pr",
        r#"members[value eq "Café"]"#,
    ] {
        assert_invalid_list_filter(app, "Groups", filter).await;
    }

    for bulk in [false, true] {
        let mut id = String::new();
        let mut previous = String::new();
        for (method, status, value) in [
            (
                Method::POST,
                StatusCode::CREATED,
                if bulk { "bulkId:self" } else { "new" },
            ),
            (Method::PUT, StatusCode::OK, "replacement"),
            (Method::PATCH, StatusCode::OK, "patched"),
            (Method::DELETE, StatusCode::NO_CONTENT, ""),
        ] {
            let path = if id.is_empty() {
                "Groups".into()
            } else {
                format!("Groups/{id}")
            };
            let members = json!([{"value":value}]);
            let data = match method {
                Method::PATCH => {
                    json!({"schemas":[PATCH_OP_SCHEMA], "Operations":[{"op":"replace", "path":"members", "value":members}]})
                }
                Method::DELETE => json!(null),
                _ => json!({"realm":"corp", "displayName":"Mutation", "members":members}),
            };
            if let Some(created) =
                filter_test_mutation(app, bulk, &method, &path, data, status).await
            {
                id = created;
            }
            if !previous.is_empty() {
                let page =
                    group_filter_page(app, &format!("members.value eq {previous:?}"), "").await;
                assert_sorted_page(&page, 0, 1, &[]);
            }
            if method != Method::DELETE {
                let indexed = if value == "bulkId:self" { &id } else { value };
                let page =
                    group_filter_page(app, &format!("members.value eq {indexed:?}"), "").await;
                assert_sorted_page(&page, 1, 1, &[&id]);
                previous = indexed.into();
            }
        }
    }
}

async fn filter_test_mutation(
    app: &Router,
    bulk: bool,
    method: &Method,
    path: &str,
    data: serde_json::Value,
    status: StatusCode,
) -> Option<String> {
    use serde_json::json;
    if bulk {
        let mut op = json!({"method":method.as_str(), "path":format!("/{path}")});
        if method != Method::DELETE {
            op["data"] = data;
        }
        if method == Method::POST {
            op["bulkId"] = json!("self");
        }
        let result = version_test_bulk(app, json!({"Operations":[op]})).await;
        let op = &result["Operations"][0];
        assert_eq!(op["status"], status.as_str(), "{op}");
        (method == Method::POST).then(|| op["response"]["id"].as_str().unwrap().into())
    } else {
        let response = realm_request(app, method.clone(), path, "corp", data).await;
        assert_eq!(response.status(), status, "{method}");
        if method == Method::POST {
            Some(response_json(response).await["id"].as_str().unwrap().into())
        } else {
            None
        }
    }
}

async fn assert_group_sort_routes<R: Repository>(app: &Router, repo: &R) {
    use qid_core::models::ScimGroup;
    use qid_storage::ScimCreate;
    use serde_json::json;

    for realm in ["corp", "other"] {
        repo.create_realm(
            &"tenant".into(),
            &realm.into(),
            &format!("https://{realm}.example.com"),
            None,
        )
        .await
        .unwrap();
    }
    let mut groups = [
        ("a", "Zulu", None, "corp"),
        ("b", "Éclair", Some("strasse"), "corp"),
        ("c", "E\u{301}CLAIR", Some("STRASSE"), "corp"),
        ("d", "alpha", Some("Éclair"), "corp"),
        ("e", "Eclair", Some("Eclair"), "corp"),
        ("f", "Banana", None, "corp"),
        ("g", "alpha", Some("Eclair"), "other"),
        ("h", "Delta", Some(""), "corp"),
    ]
    .map(|(id, name, external_id, realm)| ScimGroup {
        id: id.into(),
        realm_id: realm.into(),
        display_name: name.into(),
        external_id: external_id.map(str::to_owned),
        members_json: json!([]),
    });
    repo.create_scim_group(&groups[0]).await.unwrap();
    let creates: Vec<_> = groups[1..].iter().map(ScimCreate::Group).collect();
    repo.create_scim_batch(&creates).await.unwrap();

    let base = "/scim/v2/Groups?realm=corp";
    let search = "Groups/.search?realm=corp";
    let default = get_json(app, base, None).await;
    let ids = &["a", "b", "c", "d", "e", "f", "h"];
    assert_sorted_page(&default, ids.len(), 1, ids);
    assert_id_sort(app, "Groups", CORE_GROUP_SCHEMA, ids).await;
    for (field, order, ids) in [
        ("DISPLAYname", None, ["d", "f", "h", "e", "b", "c", "a"]),
        (
            "URN:IETF:PARAMS:SCIM:SCHEMAS:CORE:2.0:GROUP:DISPLAYNAME",
            None,
            ["d", "f", "h", "e", "b", "c", "a"],
        ),
        (
            "displayName",
            Some("DeScEnDiNg"),
            ["a", "b", "c", "e", "h", "f", "d"],
        ),
        (
            "EXTERNALid",
            Some("AsCeNdInG"),
            ["h", "e", "c", "b", "d", "a", "f"],
        ),
        (
            "externalId",
            Some("descending"),
            ["a", "f", "d", "b", "c", "e", "h"],
        ),
    ] {
        let mut url = format!("{base}&sortBy={field}");
        let mut body = json!({"schemas": [SEARCH_SCHEMA], "sortBy": field});
        if let Some(order) = order {
            url.push_str(&format!("&sortOrder={order}"));
            body["sortOrder"] = json!(order);
        }
        assert_sorted_page(&get_json(app, &url, None).await, 7, 1, &ids);
        let response = post_search(app, search, body.to_string()).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_sorted_page(&response_json(response).await, 7, 1, &ids);
    }

    let page = get_json(
        app,
        &format!(
            "{base}&sortBy=externalId&filter=externalId%20pr&startIndex=2&count=2&attributes=id"
        ),
        None,
    )
    .await;
    assert_sorted_page(&page, 4, 2, &["c", "b"]);
    assert!(page["Resources"][0].get("externalId").is_none());
    let cursor = page["nextCursor"].as_str().unwrap();
    let mut body = json!({
        "schemas": [SEARCH_SCHEMA], "filter": "externalId pr",
        "sortBy": format!("{}:ExternalID", CORE_GROUP_SCHEMA.to_ascii_uppercase()),
        "sortOrder": "ASCENDING", "attributes": ["id"], "count": 2,
    });
    let next = post_search(app, &format!("{search}&cursor={cursor}"), body.to_string()).await;
    assert_eq!(next.status(), StatusCode::OK);
    let next = response_json(next).await;
    assert_sorted_page(&next, 4, 4, &["d"]);
    assert!(next["Resources"][0].get("externalId").is_none());
    body["sortOrder"] = json!("descending");
    let wrong_order =
        post_search(app, &format!("{search}&cursor={cursor}"), body.to_string()).await;
    assert_eq!(wrong_order.status(), StatusCode::BAD_REQUEST);
    body["sortBy"] = json!("displayName");
    body["sortOrder"] = json!("ascending");
    let wrong_field =
        post_search(app, &format!("{search}&cursor={cursor}"), body.to_string()).await;
    assert_eq!(wrong_field.status(), StatusCode::BAD_REQUEST);

    // Replace both sort values, then delete a row. Neither old key may remain indexed.
    groups[1].display_name = "Aardvark".into();
    groups[1].external_id = Some("alpha".to_owned());
    groups[7].external_id = None;
    repo.update_scim_group(&groups[1]).await.unwrap();
    repo.update_scim_group(&groups[7]).await.unwrap();
    repo.delete_scim_group("e", Some("corp"))
        .await
        .unwrap()
        .unwrap();
    let page = get_json(app, &format!("{base}&sortBy=displayName"), None).await;
    assert_sorted_page(&page, 6, 1, &["b", "d", "f", "h", "c", "a"]);
    let page = get_json(app, &format!("{base}&sortBy=externalId"), None).await;
    assert_sorted_page(&page, 6, 1, &["c", "b", "d", "a", "f", "h"]);
}

async fn assert_id_sort(app: &Router, resource: &str, schema: &str, ids: &[&str]) {
    use serde_json::json;
    let search = format!("{resource}/.search?realm=corp");
    let uri = format!("/scim/v2/{resource}?realm=corp&sortBy=id");
    assert_sorted_page(&get_json(app, &uri, None).await, ids.len(), 1, ids);
    for (query, order, expected) in [
        ("", "ascending", ids.to_vec()),
        (
            "&sortBy=id&sortOrder=descending",
            "descending",
            ids.iter().rev().copied().collect(),
        ),
    ] {
        let page = get_json(
            app,
            &format!("/scim/v2/{resource}?realm=corp&count=2{query}"),
            None,
        )
        .await;
        assert_sorted_page(&page, ids.len(), 1, &expected[..2]);
        let mut body = json!({
            "schemas": [SEARCH_SCHEMA], "sortBy": format!("{schema}:ID"),
            "sortOrder": order, "cursor": page["nextCursor"], "count": 2,
        });
        let next = post_search(app, &search, body.to_string()).await;
        assert_eq!(next.status(), StatusCode::OK);
        assert_sorted_page(&response_json(next).await, ids.len(), 3, &expected[2..4]);
        body["sortOrder"] = json!(if order == "ascending" {
            "descending"
        } else {
            "ascending"
        });
        assert_eq!(
            post_search(app, &search, body.to_string()).await.status(),
            StatusCode::BAD_REQUEST
        );
    }
    let uri = list_filter_uri(
        resource,
        r#"id ne "c""#,
        "&sortBy=id&sortOrder=descending&startIndex=2&count=1",
    );
    assert_sorted_page(
        &get_json(app, &uri, None).await,
        ids.len() - 1,
        2,
        &[ids[ids.len() - 2]],
    );
}

fn assert_sorted_page(page: &serde_json::Value, total: usize, start: usize, ids: &[&str]) {
    assert_eq!(page["totalResults"], total);
    assert_eq!(page["startIndex"], start);
    assert_eq!(page["itemsPerPage"], ids.len());
    let actual: Vec<_> = page["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|resource| resource["id"].as_str().unwrap())
        .collect();
    assert_eq!(actual, ids);
}

async fn assert_user_sort_routes<R: Repository>(app: &Router, repo: &R) {
    use qid_core::models::ScimUser;
    use serde_json::json;

    for realm in ["corp", "other"] {
        repo.create_realm(
            &"tenant".into(),
            &realm.into(),
            &format!("https://{realm}.example.com"),
            None,
        )
        .await
        .unwrap();
    }
    for (id, user_name, external_id, realm_id, active) in [
        ("c", "E\u{301}CLAIR", Some("Éclair"), "corp", true),
        ("a", "Zulu", None, "corp", true),
        ("b", "Éclair", Some("éclair"), "corp", true),
        ("e", "Eclair", Some("E\u{301}clair"), "corp", true),
        ("d", "banana", Some("E\u{301}clair"), "corp", true),
        ("f", "aardvark", Some("Banana"), "corp", false),
        ("g", "aardvark", Some("Aardvark"), "other", true),
        ("i", "STRASSE", Some(""), "corp", true),
        ("h", "Straße", None, "corp", true),
    ] {
        repo.create_scim_user(&ScimUser {
            id: id.into(),
            user_name: user_name.into(),
            realm_id: realm_id.into(),
            active,
            name_json: json!({}),
            emails_json: json!([]),
            enterprise_json: json!({}),
            external_id: external_id.map(str::to_owned),
            custom_attributes: Default::default(),
            directory_provider_id: None,
            deprovisioned_at: None,
        })
        .await
        .unwrap();
    }
    let base = "/scim/v2/Users?realm=corp";
    let default = get_json(app, base, None).await;
    let ids = &["a", "b", "c", "d", "e", "f", "h", "i"];
    assert_sorted_page(&default, ids.len(), 1, ids);
    assert_id_sort(app, "Users", CORE_USER_SCHEMA, ids).await;
    let ascending = get_json(app, &format!("{base}&sortBy=EXTERNALid"), None).await;
    assert_sorted_page(&ascending, 8, 1, &["i", "f", "d", "e", "c", "b", "a", "h"]);
    let search = "Users/.search?realm=corp";
    let descending = post_search(
        app,
        search,
        json!({"schemas": [SEARCH_SCHEMA], "sortBy": "ExternalID", "sortOrder": "DeScEnDiNg"})
            .to_string(),
    )
    .await;
    assert_eq!(descending.status(), StatusCode::OK);
    assert_sorted_page(
        &response_json(descending).await,
        8,
        1,
        &["a", "h", "b", "c", "d", "e", "f", "i"],
    );
    let projected = get_json(
        app,
        &format!(
            "{base}&filter=active%20eq%20true&sortBy=externalId&startIndex=2&count=3&attributes=id"
        ),
        None,
    )
    .await;
    assert_sorted_page(&projected, 7, 2, &["d", "e", "c"]);
    assert!(projected["Resources"][0].get("externalId").is_none());
    let cursor = projected["nextCursor"].as_str().unwrap();
    let projected_search = json!({
        "schemas": [SEARCH_SCHEMA], "filter": "active eq true", "sortBy": "ExternalID",
        "sortOrder": "ASCENDING", "attributes": ["id"], "count": 3,
    });
    let next = post_search(
        app,
        &format!("{search}&cursor={cursor}"),
        projected_search.to_string(),
    )
    .await;
    assert_eq!(next.status(), StatusCode::OK);
    let next = response_json(next).await;
    assert_sorted_page(&next, 7, 5, &["b", "a", "h"]);
    assert!(next["Resources"][0].get("externalId").is_none());

    let unfiltered = get_json(
        app,
        &format!("{base}&sortBy=userName&startIndex=2&count=5"),
        None,
    )
    .await;
    assert_sorted_page(&unfiltered, 8, 2, &["d", "e", "b", "c", "h"]);
    let qualified = get_json(
        app,
        &format!(
            "{base}&sortBy={}:USERNAME&startIndex=2&count=5",
            CORE_USER_SCHEMA.to_ascii_uppercase()
        ),
        None,
    )
    .await;
    assert_sorted_page(&qualified, 8, 2, &["d", "e", "b", "c", "h"]);
    let zero = get_json(app, &format!("{base}&sortBy=userName&count=0"), None).await;
    assert_sorted_page(&zero, 8, 1, &[]);
    assert!(zero.get("nextCursor").is_none());
    let unsorted = get_json(app, &format!("{base}&count=1"), None).await;
    assert_sorted_page(&unsorted, 8, 1, &["a"]);

    let response = post_search(
        app,
        "Users/.search?realm=corp",
        json!({
            "schemas": [SEARCH_SCHEMA], "filter": "active eq true", "sortBy": "userName",
            "sortOrder": "descending", "attributes": ["active"], "startIndex": 2, "count": 6,
        })
        .to_string(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let descending = response_json(response).await;
    assert_sorted_page(&descending, 7, 2, &["h", "i", "b", "c", "e", "d"]);
    assert!(descending["Resources"][0].get("userName").is_none());

    let first = get_json(
        app,
        &format!("{base}&filter=active%20eq%20true&sortBy=userName&count=3"),
        None,
    )
    .await;
    assert_sorted_page(&first, 7, 1, &["d", "e", "b"]);
    let cursor = first["nextCursor"].as_str().unwrap();
    let search_path = format!("Users/.search?realm=corp&cursor={cursor}");
    for (sort_by, sort_order) in [
        (Some("USERNAME"), Some("ASCENDING")),
        (
            Some("urn:ietf:params:scim:schemas:core:2.0:User:USERNAME"),
            Some("ASCENDING"),
        ),
        (Some("userName"), Some("descending")),
        (Some("externalId"), Some("ascending")),
        (None, None),
    ] {
        let mut search = json!({"schemas": [SEARCH_SCHEMA], "filter": "active eq true", "startIndex": 50, "count": 3});
        if let Some(sort_by) = sort_by {
            search["sortBy"] = json!(sort_by);
            search["sortOrder"] = json!(sort_order);
        }
        let response = post_search(app, &search_path, search.to_string()).await;
        if sort_order == Some("ASCENDING") {
            assert_eq!(response.status(), StatusCode::OK);
            let second = response_json(response).await;
            assert_sorted_page(&second, 7, 4, &["c", "h", "i"]);
            let cursor = second["nextCursor"].as_str().unwrap();
            let last = get_json(
                app,
                &format!(
                    "{base}&filter=active%20eq%20true&sortBy=userName&cursor={cursor}&count=3"
                ),
                None,
            )
            .await;
            assert_sorted_page(&last, 7, 7, &["a"]);
            assert!(last.get("nextCursor").is_none());
        } else {
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
    }

    let unsorted_cursor = unsorted["nextCursor"].as_str().unwrap();
    for (path, parameters) in [
        ("Users", "sortOrder=descending"),
        ("Users", "sortBy="),
        ("Users", "sortBy%5B%5D=userName"),
        ("Users", "sortBy=userName&sortOrder="),
        ("Users", "sortBy=userName&sortOrder=desc"),
        ("Users", "sortBy=userName%20"),
        ("Users", "sortBy=userName,active"),
        ("Users", "sortBy=name.givenName"),
        ("Users", "sortBy=userName&sortBy=userName"),
        ("Users", "sortBy%5D=userName"),
        (
            "Users",
            "sortBy=userName&sortOrder=ascending&sortOrder=descending",
        ),
        (
            "Users",
            &format!("sortBy=userName&cursor={unsorted_cursor}"),
        ),
        ("Users", "sortBy.userName=userName"),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::get(format!("/scim/v2/{path}?realm=corp&{parameters}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "{path}: {parameters}"
        );
    }
    for sort_by in [
        format!("{CORE_GROUP_SCHEMA}:displayName"),
        format!("{CORE_GROUP_SCHEMA}:id"),
    ] {
        let get = app
            .clone()
            .oneshot(
                Request::get(format!("/scim/v2/Users?realm=corp&sortBy={sort_by}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get.status(), StatusCode::BAD_REQUEST, "{sort_by}");
        let post = post_search(
            app,
            "Users/.search?realm=corp",
            json!({"schemas": [SEARCH_SCHEMA], "sortBy": sort_by}).to_string(),
        )
        .await;
        assert_eq!(post.status(), StatusCode::BAD_REQUEST, "{sort_by}");
    }
    for (path, sort_fields) in [
        ("Users", r#""sortBy":"displayName""#),
        ("Users", r#""sortBy":"userName","sortBy":"userName""#),
        ("Users", r#""sortBy":["userName"]"#),
        ("Users", r#""sortBy":"userName","sortOrder":null"#),
        ("Users", r#""sortBy":null"#),
        ("Users", r#""sortOrder":"ascending""#),
    ] {
        let response = post_search(
            app,
            &format!("{path}/.search?realm=corp"),
            format!(r#"{{"schemas":["{SEARCH_SCHEMA}"],{sort_fields}}}"#),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "{path}: {sort_fields}"
        );
    }
    let config = get_json(app, "/scim/v2/ServiceProviderConfig", None).await;
    assert_eq!(config["sort"]["supported"], true);
    assert_eq!(
        config["pagination"],
        json!({
            "cursor": true,
            "index": true,
            "defaultPaginationMethod": "index",
            "defaultPageSize": 100,
            "maxPageSize": 200
        })
    );
    assert!(config["pagination"].get("cursorTimeout").is_none());
    assert_eq!(
        config["authenticationSchemes"],
        json!([{
            "type": "oauthbearertoken",
            "name": "OAuth Bearer Token",
            "description": "OAuth 2.0 Bearer Token authentication as defined by RFC 6750.",
            "specUri": "https://www.rfc-editor.org/rfc/rfc6750"
        }])
    );

    let mut renamed = repo.get_scim_user("a").await.unwrap().unwrap();
    renamed.user_name = "Aardvark".into(); // Case-insensitive sort does not change exact uniqueness.
    renamed.external_id = Some("Saffron".into());
    repo.update_scim_user(&renamed).await.unwrap();
    let mut unassigned = repo.get_scim_user("i").await.unwrap().unwrap();
    unassigned.external_id = None;
    repo.update_scim_user(&unassigned).await.unwrap();
    repo.delete_scim_user("d", Some("corp"))
        .await
        .unwrap()
        .unwrap();
    for (field, expected) in [
        ("userName", ["a", "f", "e", "b", "c", "h", "i"]),
        ("externalId", ["f", "e", "a", "c", "b", "h", "i"]),
    ] {
        let page = get_json(app, &format!("{base}&sortBy={field}"), None).await;
        assert_sorted_page(&page, 7, 1, &expected);
    }
}

async fn assert_filtered_pages(repo: qid_storage::AnyRepository) {
    use qid_core::models::{ScimGroup, ScimUser};
    use serde_json::json;

    for realm in ["corp", "other"] {
        repo.create_realm(
            &"tenant".into(),
            &realm.into(),
            &format!("https://{realm}.example.com"),
            None,
        )
        .await
        .unwrap();
    }
    let department = "Research and Development \\\0\u{1} 東京 Café_% '";
    // Out-of-order IDs with local NULL/empty values and foreign matches.
    for (id, realm, external_id, enterprise) in [
        (
            "d",
            "corp",
            Some(""),
            json!({"department": department, "organization": null}),
        ),
        ("a", "corp", Some(""), json!({"department": 42})),
        ("c", "corp", None, json!({"department": {"name": "R&D"}})),
        ("b", "other", Some(""), json!({"department": department})),
        ("e", "corp", Some("Ref"), json!({"department": ""})),
        ("f", "corp", Some("\0"), json!({"department": "\0"})),
        ("g", "other", Some("Foreign"), json!({})),
    ] {
        let external_id = external_id.map(str::to_owned);
        repo.create_scim_user(&ScimUser {
            id: id.into(),
            realm_id: realm.into(),
            external_id: external_id.clone(),
            user_name: format!("User-{id}"),
            name_json: json!({}),
            emails_json: json!([]),
            enterprise_json: enterprise,
            custom_attributes: Default::default(),
            directory_provider_id: None,
            deprovisioned_at: None,
            active: id != "c",
        })
        .await
        .unwrap();
        repo.create_scim_group(&ScimGroup {
            id: id.into(),
            realm_id: realm.into(),
            external_id,
            display_name: if matches!(id, "b" | "d") {
                "東京 and Design".into()
            } else {
                format!("Group-{id}")
            },
            members_json: json!([]),
        })
        .await
        .unwrap();
    }
    let app = test_app(Arc::new(repo));
    for resource in ["Users", "Groups"] {
        let kind = resource.trim_end_matches('s');
        let id_filter = format!(
            r#"urn:ietf:params:scim:schemas:core:2.0:{kind}:ID pr and id ne "A" and not (id co "D") and (id sw "a" or id ew "d" or id eq "b")"#
        );
        assert_search_pages(&app, resource, &id_filter).await;
        for (value, total) in [("a", 1), ("A", 0), ("b", 0), ("", 0)] {
            let uri = format!(
                "/scim/v2/{resource}?filter=id%20eq%20%22{value}%22&sortBy=externalId&sortOrder=descending"
            );
            let page = get_json(&app, &uri, None).await;
            assert_eq!(page["totalResults"], total);
            assert_eq!(page["Resources"].as_array().unwrap().len(), total);
            if total == 1 {
                assert_eq!(page["Resources"][0]["id"], value);
                let past = get_json(&app, &format!("{uri}&startIndex=2"), None).await;
                assert_eq!(past["totalResults"], 1);
                assert_eq!(past["Resources"], json!([]));
            }
        }
        let compound = if resource == "Users" {
            r#"active eq true and externalId eq "" and userName pr"#
        } else {
            r#"displayName pr and externalId eq """#
        };
        let disjunction = if resource == "Users" {
            format!(
                r#"userName eq "User-a" oR enterprise.department eq {} Or active eq "false""#,
                json!(department)
            )
        } else {
            r#"displayName eq "Group-a" oR displayName eq "東京 and Design" OR externalId eq true"#
                .into()
        };
        let grouped = if resource == "Users" {
            r#"userName eq "User-a" or (externalId eq "" and not (active eq "true" or enterprise.organization pr))"#
        } else {
            r#"displayName eq "Group-a" or (externalId eq "" and not (externalId eq true or displayName eq "Group-c"))"#
        };
        assert_search_pages(&app, resource, grouped).await;
        let contains = if resource == "Users" {
            r#"userName co "er-a" or enterprise.department Co "and Development" or externalId co false"#
        } else {
            r#"displayName co "oup-a" or displayName co "東京 and" or externalId co false"#
        };
        let prefix_or_suffix = if resource == "Users" {
            r#"userName EW "-a" or enterprise.department sw "Research and Development" or externalId ew false"#
        } else {
            r#"displayName ew "-a" or displayName SW "東京 and" or externalId sw false"#
        };
        for (filter, first_id, second_id, foreign_id) in [
            (r#"externalId eq """#, "a", "d", "b"),
            ("externalId pr", "e", "f", "g"),
            (&id_filter, "a", "d", "b"),
            (compound, "a", "d", "b"),
            (&disjunction, "a", "d", "b"),
            (grouped, "a", "d", "b"),
            (contains, "a", "d", "b"),
            (prefix_or_suffix, "a", "d", "b"),
            (r#"externalId co """#, "e", "f", "g"),
            (r#"externalId sw """#, "e", "f", "g"),
            (r#"externalId ew """#, "e", "f", "g"),
        ] {
            let query = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("realm", "corp")
                .append_pair("filter", filter)
                .finish();
            let uri = format!("/scim/v2/{resource}?{query}");
            let first = get_json(&app, &format!("{uri}&count=1"), None).await;
            assert_eq!(first["totalResults"], 2);
            assert_eq!(first["itemsPerPage"], 1);
            assert_eq!(first["Resources"][0]["id"], first_id);
            let second = get_json(&app, &format!("{uri}&count=1&startIndex=2"), None).await;
            assert_eq!(second["totalResults"], 2);
            assert_eq!(second["startIndex"], 2);
            assert_eq!(second["Resources"][0]["id"], second_id);
            assert!(second.get("nextCursor").is_none());
            let cursor = first["nextCursor"].as_str().unwrap();
            assert_eq!(
                get_json(&app, &format!("{uri}&cursor={cursor}&count=1"), None).await,
                second
            );
            let mismatched = realm_request(
                &app,
                Method::GET,
                &format!("{resource}?filter=externalId%20eq%20%22Ref%22&cursor={cursor}"),
                "corp",
                json!(null),
            )
            .await;
            assert_eq!(mismatched.status(), StatusCode::BAD_REQUEST);
            for page_query in ["count=0", "startIndex=3&count=1"] {
                let empty = get_json(&app, &format!("{uri}&{page_query}"), None).await;
                assert_eq!(empty["totalResults"], 2);
                assert_eq!(empty["Resources"], json!([]));
                assert!(empty.get("nextCursor").is_none());
            }
            let foreign = get_json(&app, &uri, Some("other")).await;
            assert_eq!(foreign["totalResults"], 1);
            assert_eq!(foreign["Resources"][0]["id"], foreign_id);
        }
    }
    // Nearly the entire filter budget can contain nested Boolean expressions,
    // not just redundant parentheses around one atom.
    let deep = format!(
        "{}displayName pr{}",
        "not (externalId pr and ".repeat(83),
        ")".repeat(83)
    );
    for (resource, filter, expected_ids) in [
        ("Users", "userName pr", &["a", "c", "d", "e", "f"][..]),
        ("Users", "active pr", &["a", "c", "d", "e", "f"]),
        ("Users", "enterprise.department pr", &["d", "f"]),
        ("Users", "enterprise.organization pr", &[]),
        ("Groups", "displayName pr", &["a", "c", "d", "e", "f"]),
        ("Users", r#"userName co "SER""#, &["a", "c", "d", "e", "f"]),
        ("Users", r#"active eq true and userName co "er-d""#, &["d"]),
        ("Users", r#"enterprise.department co "Café_% '""#, &["d"]),
        ("Users", r#"enterprise.department co "café""#, &["d"]),
        ("Users", r#"enterprise.department co "Cafe\u0301""#, &["d"]),
        ("Users", r#"enterprise.department co "%東京""#, &[]),
        ("Users", r#"enterprise.department co "C_af""#, &[]),
        ("Users", r#"enterprise.department co """#, &["d", "f"]),
        ("Users", r#"enterprise.department co "42""#, &[]),
        ("Users", r#"enterprise.organization co """#, &[]),
        (
            "Users",
            r#"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department co "\\\u0000\u0001 東京""#,
            &["d"],
        ),
        ("Users", r#"userName co true"#, &[]),
        (
            "Users",
            r#"userName pr and enterprise.department co false"#,
            &[],
        ),
        ("Groups", r#"displayName co "design""#, &["d"]),
        ("Groups", r#"externalId co "\u0000""#, &["f"]),
        ("Groups", r#"displayName co true and externalId pr"#, &[]),
        (
            "Users",
            r#"userName sw "USER-" and externalId ew "ef""#,
            &["e"],
        ),
        ("Users", r#"userName ew "User-""#, &[]),
        ("Users", r#"enterprise.department sw "search""#, &[]),
        ("Users", r#"enterprise.department ew "Café_% '""#, &["d"]),
        (
            "Users",
            r#"enterprise.department ew "Cafe\u0301_% '""#,
            &["d"],
        ),
        ("Users", r#"enterprise.department ew "CAFÉ_% '""#, &["d"]),
        ("Users", r#"enterprise.department ew "%""#, &[]),
        ("Users", r#"enterprise.department sw """#, &["d", "f"]),
        ("Users", r#"enterprise.department ew "42""#, &[]),
        ("Users", r#"enterprise.organization ew """#, &[]),
        (
            "Users",
            r#"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department sw "Research and Development \\\u0000\u0001 東""#,
            &["d"],
        ),
        (
            "Users",
            r#"enterprise.department ew "\\\u0000\u0001 東京 Café_% '""#,
            &["d"],
        ),
        (
            "Users",
            r#"userName pr and enterprise.department ew false"#,
            &[],
        ),
        ("Groups", r#"displayName sw "Design""#, &[]),
        ("Groups", r#"displayName ew "design""#, &["d"]),
        ("Groups", r#"externalId ew "\u0000""#, &["f"]),
        (
            "Groups",
            r#"displayName sw "Group-" and externalId sw "\u0000""#,
            &["f"],
        ),
        (
            "Users",
            r#"not (externalId eq "Ref" or externalId eq true)"#,
            &["a", "c", "d", "f"],
        ),
        (
            "Groups",
            r#"not (externalId eq "Ref" and displayName pr)"#,
            &["a", "c", "d", "f"],
        ),
        ("Groups", &deep, &["a", "c", "d"]),
    ] {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("realm", "corp")
            .append_pair("filter", filter)
            .finish();
        let list = get_json(&app, &format!("/scim/v2/{resource}?{query}"), None).await;
        assert_eq!(list["totalResults"], expected_ids.len(), "{filter}");
        let ids: Vec<_> = list["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, expected_ids, "{filter}");
    }
    let response = realm_request(
        &app,
        Method::GET,
        "Users?filter=active%20eq%20%22false%22%20and%20userName%20eq",
        "corp",
        json!(null),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    for (resource, filter, expected) in [
        ("Users", r#"userName eq "User-a""#.into(), Some("a")),
        ("Users", "active eq false".into(), Some("c")),
        ("Users", r#"active eq "false" and userName pr"#.into(), None),
        (
            "Users",
            r#"active eq "false" or userName eq true"#.into(),
            None,
        ),
        (
            "Users",
            format!(
                r#"active eq true and {ENTERPRISE_USER_SCHEMA}:department eq {} and externalId eq """#,
                json!(department)
            ),
            Some("d"),
        ),
        (
            "Users",
            format!(
                "enterprise.department eq {}",
                json!(department.split('\0').next().unwrap())
            ),
            None,
        ),
        ("Users", r#"enterprise.department eq "42""#.into(), None),
        (
            "Users",
            format!("enterprise.department eq {}", json!(r#"{"name":"R&D"}"#)),
            None,
        ),
        ("Groups", r#"displayName eq "Group-a""#.into(), Some("a")),
        (
            "Groups",
            r#"displayName eq "東京 and Design" and externalId eq """#.into(),
            Some("d"),
        ),
        (
            "Groups",
            r#"displayName eq "Group-c" and externalId pr"#.into(),
            None,
        ),
        ("Groups", r#"externalId eq "ref""#.into(), None),
        (
            "Groups",
            "externalId eq false or displayName eq true".into(),
            None,
        ),
        (
            "Groups",
            "externalId eq false and displayName pr".into(),
            None,
        ),
    ] {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("realm", "corp")
            .append_pair("filter", &filter)
            .finish();
        let list = get_json(&app, &format!("/scim/v2/{resource}?{query}"), None).await;
        assert_eq!(
            list["totalResults"],
            usize::from(expected.is_some()),
            "{filter}"
        );
        assert_eq!(list["Resources"][0]["id"].as_str(), expected, "{filter}");
    }
    // `ne` reuses the `eq` stored-value semantics: only present non-empty
    // strings that differ match, wrong-typed literals stay false, and
    // `active ne` is the opposite boolean.
    for (resource, filter, expected_ids) in [
        (
            "Users",
            r#"userName ne "USER-A""#.to_string(),
            &["c", "d", "e", "f"][..],
        ),
        ("Users", r#"externalId ne "Ref""#.to_string(), &["f"][..]),
        ("Users", r#"externalId ne """#.to_string(), &["e", "f"][..]),
        ("Users", "active ne true".to_string(), &["c"][..]),
        (
            "Users",
            "active ne false".to_string(),
            &["a", "d", "e", "f"][..],
        ),
        (
            "Users",
            r#"enterprise.department ne "Ops""#.to_string(),
            &["d", "f"][..],
        ),
        (
            "Users",
            format!(
                "enterprise.department ne {}",
                json!(department.to_uppercase())
            ),
            &["f"][..],
        ),
        (
            "Groups",
            r#"displayName ne "GROUP-A""#.to_string(),
            &["c", "d", "e", "f"][..],
        ),
        (
            "Groups",
            r#"displayName ne "東京 and Design""#.to_string(),
            &["a", "c", "e", "f"][..],
        ),
        ("Groups", r#"externalId ne "Ref""#.to_string(), &["f"][..]),
        ("Groups", r#"externalId ne """#.to_string(), &["e", "f"][..]),
    ] {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("realm", "corp")
            .append_pair("filter", &filter)
            .finish();
        let list = get_json(&app, &format!("/scim/v2/{resource}?{query}"), None).await;
        assert_eq!(list["totalResults"], expected_ids.len(), "{filter}");
        let ids: Vec<_> = list["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, expected_ids, "{filter}");
    }
    for (resource, filter, expected) in [
        ("Users", "active ne true".to_string(), Some("c")),
        (
            "Users",
            r#"active ne "false" and userName pr"#.to_string(),
            None,
        ),
        (
            "Users",
            r#"active ne "false" or userName ne true"#.to_string(),
            None,
        ),
        (
            "Users",
            r#"userName ne "Nope" and active ne true"#.to_string(),
            Some("c"),
        ),
        (
            "Users",
            r#"externalId ne "Ref" and active ne false"#.to_string(),
            Some("f"),
        ),
        (
            "Groups",
            r#"displayName ne "Group-a" and externalId ne "Ref""#.to_string(),
            Some("f"),
        ),
        ("Groups", r#"displayName ne true"#.to_string(), None),
        (
            "Groups",
            "externalId ne false and displayName pr".to_string(),
            None,
        ),
        (
            "Groups",
            "externalId ne false or displayName ne true".to_string(),
            None,
        ),
    ] {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("realm", "corp")
            .append_pair("filter", &filter)
            .finish();
        let list = get_json(&app, &format!("/scim/v2/{resource}?{query}"), None).await;
        assert_eq!(
            list["totalResults"],
            usize::from(expected.is_some()),
            "{filter}"
        );
        assert_eq!(list["Resources"][0]["id"].as_str(), expected, "{filter}");
    }
    // Homogeneous `ne` pages like `eq`: counts, order, cursor binding and realm isolation hold.
    {
        let filter = r#"active ne false"#;
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("realm", "corp")
            .append_pair("filter", filter)
            .finish();
        let uri = format!("/scim/v2/Users?{query}");
        let first = get_json(&app, &format!("{uri}&count=1"), None).await;
        assert_eq!(first["totalResults"], 4);
        assert_eq!(first["Resources"][0]["id"], "a");
        let second = get_json(&app, &format!("{uri}&count=1&startIndex=2"), None).await;
        assert_eq!(second["totalResults"], 4);
        assert_eq!(second["Resources"][0]["id"], "d");
        let cursor = first["nextCursor"].as_str().unwrap();
        assert_eq!(
            get_json(&app, &format!("{uri}&cursor={cursor}&count=1"), None).await,
            second
        );
        let mismatched = realm_request(
            &app,
            Method::GET,
            &format!("Users?filter=userName%20ne%20%22User-a%22&cursor={cursor}"),
            "corp",
            json!(null),
        )
        .await;
        assert_eq!(mismatched.status(), StatusCode::BAD_REQUEST);
        let foreign = get_json(&app, &uri, Some("other")).await;
        assert_eq!(foreign["totalResults"], 2);
    }
    for filter in [
        "externalId eq false and (not (unknownAttr pr))",
        "(userName ne \"a\"",
        "not userName ne \"a\"",
        "userName ne \"a\" and",
        "unknownAttr ne \"a\"",
        "active co \"a\"",
        "active sw \"a\"",
        "active ew true",
        "emails[value ne \"work\"]",
    ] {
        for resource in ["Users", "Groups"] {
            let filter = filter.replace(
                "userName",
                if resource == "Users" {
                    "userName"
                } else {
                    "displayName"
                },
            );
            let response = realm_request(
                &app,
                Method::GET,
                &format!(
                    "{resource}?filter={}",
                    url::form_urlencoded::byte_serialize(filter.as_bytes()).collect::<String>()
                ),
                "corp",
                json!(null),
            )
            .await;
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "{resource} {filter}"
            );
        }
    }

    // Preserve spelling and allow case-distinct usernames to coexist on writes.
    let mut created = Vec::new();
    for user_name in ["Maße-Café", "maße-café"] {
        let response = realm_request(
            &app,
            Method::POST,
            "Users",
            "corp",
            json!({
                "schemas": [CORE_USER_SCHEMA], "userName": user_name, "externalId": "Café"
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = response_json(response).await;
        assert_eq!(body["userName"], user_name);
        created.push(body["id"].as_str().unwrap().to_owned());
    }
    let duplicate = realm_request(
        &app,
        Method::POST,
        "Users",
        "corp",
        json!({
            "schemas": [CORE_USER_SCHEMA], "userName": "Maße-Café"
        }),
    )
    .await;
    assert_scim_uniqueness_conflict(duplicate, "SCIM User identifier already exists").await;
    let filter = |resource: &str, expression: &str| {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("realm", "corp")
            .append_pair("filter", expression)
            .finish();
        format!("/scim/v2/{resource}?{query}")
    };
    let duplicate_group = realm_request(
        &app,
        Method::POST,
        "Groups",
        "corp",
        json!({"schemas": [CORE_GROUP_SCHEMA], "displayName": "Group-a"}),
    )
    .await;
    assert_scim_uniqueness_conflict(duplicate_group, "SCIM Group identifier already exists").await;
    let matching_groups =
        get_json(&app, &filter("Groups", r#"displayName eq "Group-a""#), None).await;
    assert_eq!(matching_groups["totalResults"], 1);
    let user_eq = r#"userName eq "MASSE-CAFE\u0301""#;
    let list = get_json(&app, &filter("Users", user_eq), None).await;
    assert_eq!(list["totalResults"], 2);
    assert!(created.iter().all(|id| {
        list["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == id.as_str())
    }));
    let patch = realm_request(
        &app,
        Method::PATCH,
        &format!("Users/{}", created[0]),
        "corp",
        json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "value": {
                "userName": "Renamed", (ENTERPRISE_USER_SCHEMA): {
                    "department": "Straße", "employeeNumber": "EMP", "costCenter": "Café",
                    "organization": "Σ", "division": "Ops"
                }
            }}]
        }),
    )
    .await;
    assert_eq!(patch.status(), StatusCode::OK);
    for (expression, expected) in [
        (user_eq, &created[1]),
        (
            r#"userName eq "RENAMED" and enterprise.department eq "STRASSE" and enterprise.employeeNumber eq "emp" and enterprise.costCenter eq "CAFE\u0301" and enterprise.organization eq "ς" and enterprise.division eq "OPS""#,
            &created[0],
        ),
    ] {
        let list = get_json(&app, &filter("Users", expression), None).await;
        assert_eq!(list["totalResults"], 1, "{expression}");
        assert_eq!(
            list["Resources"][0]["id"],
            expected.as_str(),
            "{expression}"
        );
    }
    for expression in [
        r#"externalId eq "Cafe\u0301""#,
        r#"externalId sw "CAF""#,
        r#"externalId co "CAF""#,
        r#"externalId ew "FÉ""#,
    ] {
        assert_eq!(
            get_json(&app, &filter("Users", expression), None).await["totalResults"],
            0,
            "{expression}"
        );
    }
    let list = get_json(
        &app,
        &filter("Users", r#"externalId ne "CAFÉ" and externalId eq "Café""#),
        None,
    )
    .await;
    assert_eq!(list["totalResults"], 2);

    let patch = realm_request(
        &app,
        Method::PATCH,
        "Groups/d",
        "corp",
        json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "displayName", "value": "Team Café"}]
        }),
    )
    .await;
    assert_eq!(patch.status(), StatusCode::OK);
    let list = get_json(
        &app,
        &filter(
            "Groups",
            r#"displayName eq "TEAM CAFE\u0301" and displayName ne "東京 and DESIGN""#,
        ),
        None,
    )
    .await;
    assert_eq!(list["totalResults"], 1);
    assert_eq!(list["Resources"][0]["id"], "d");
}

async fn assert_custom_filters(repo: Arc<impl Repository>) {
    use qid_core::models::ScimUser;
    use serde_json::{Value, json};

    const SCHEMA: &str = "urn:example:SCIM:2.0:Team'sProfile";
    let mut schema = custom_schema(SCHEMA, "Profile", "StaffCode");
    schema.attributes[0].case_exact = true;
    let mut tags = schema.attributes[0].clone();
    tags.name = "Badges".into();
    tags.multi_valued = true;
    // (type, name, stored value, matching literal, valid nonmatch, invalid literal)
    let primitives = [
        (
            "string",
            "Folded",
            r#""Maße Café ΟΣ\u0000Tail""#,
            r#""MASSE CAFE\u0301 οσ\u0000tail""#,
            r#""MASSE CAFÉ οσ""#,
            "true",
        ),
        ("boolean", "Enabled", "true", "true", "false", r#""true""#),
        (
            "integer",
            "Rank",
            "18446744073709551615",
            "18446744073709551615",
            "18446744073709551614",
            "1.0",
        ),
        (
            "decimal",
            "Amount",
            "9007199254740992.000000000000000001",
            "9007199254740992000000000000000001e-18",
            "9007199254740992.000000000000000002",
            r#""1.0""#,
        ),
        (
            "dateTime",
            "When",
            r#""2026-12-01T00:00:00Z""#,
            r#""2026-12-01T00:00:00Z""#,
            r#""2026-12-01T00:00:00+00:00""#,
            r#""2026-02-30T00:00:00Z""#,
        ),
        (
            "binary",
            "Blob",
            r#""YQ==""#,
            r#""YQ==""#,
            r#""YQ""#,
            r#""?""#,
        ),
        (
            "reference",
            "Link",
            r#""/Users/alice""#,
            r#""/Users/alice""#,
            r#""/users/alice""#,
            r#""/Users/%x""#,
        ),
        (
            "boolean",
            "Disabled",
            "false",
            "false",
            "true",
            r#""false""#,
        ),
    ];
    for (ty, name, ..) in primitives {
        for multi_valued in [false, true] {
            let mut attr = schema.attributes[0].clone();
            attr.name = if multi_valued {
                format!("{name}Many")
            } else {
                name.into()
            };
            attr.r#type = ty.into();
            attr.multi_valued = multi_valued;
            attr.case_exact = false;
            schema.attributes.push(attr);
        }
    }
    for (name, multi_valued) in [("Magnitude", false), ("MagnitudeMany", true)] {
        let mut attr = schema.attributes[0].clone();
        attr.name = name.into();
        attr.r#type = "decimal".into();
        attr.multi_valued = multi_valued;
        schema.attributes.push(attr);
    }
    let mut hidden = schema.attributes[0].clone();
    hidden.name = "Hidden".into();
    hidden.returned = "never".into();
    let mut write_only = schema.attributes[0].clone();
    write_only.name = "WriteOnly".into();
    write_only.mutability = "writeOnly".into();
    write_only.returned.clear();
    schema.attributes.extend([tags, hidden, write_only]);
    let mut config = scim_test_config();
    config.realms[0].protocols.scim.custom_schemas = vec![schema];
    // Single-schema storage preserves the pre-RFC-2141 lowercase key.
    let key = SCHEMA.to_ascii_lowercase();
    let exact = "Ops ' OR '1'='1 \" \\\0tail 東京 Café";
    for realm in ["corp", "other"] {
        repo.create_realm(
            &"tenant".into(),
            &realm.into(),
            &format!("https://{realm}.example.com"),
            None,
        )
        .await
        .unwrap();
    }
    const HUGE_EXPONENT: &str = "99999999999999999999999999999";
    let huge: Value = serde_json::from_str(&format!("1.01e{HUGE_EXPONENT}")).unwrap();
    let negative_huge: Value = serde_json::from_str(&format!("-1.01e{HUGE_EXPONENT}")).unwrap();
    for (id, realm, mut attrs) in [
        (
            "d",
            "corp",
            json!({"staffcode": exact, "badges": [exact, "Witness", "Unique-D"], "hidden": "x", "writeonly": "x"}),
        ),
        (
            "a",
            "corp",
            json!({"staffcode": exact, "badges": ["Witness", exact, exact]}),
        ),
        (
            "b",
            "other",
            json!({"staffcode": exact, "badges": [exact, "Witness"]}),
        ),
        ("c", "corp", json!({"staffcode": [exact], "badges": exact})),
        (
            "e",
            "corp",
            json!({"staffcode": 42, "badges": [42, [exact]]}),
        ),
        (
            "f",
            "corp",
            json!({"staffcode": exact.to_ascii_lowercase(), "badges": [exact.to_ascii_lowercase()]}),
        ),
        ("g", "corp", json!({})),
    ] {
        for (_, name, stored, ..) in primitives {
            let name = name.to_ascii_lowercase();
            let value: Value = serde_json::from_str(stored).unwrap();
            let (scalar, many) = match id {
                "a" | "b" | "d" => (value.clone(), json!([value, value])),
                "c" => (json!([value]), value), // correct type, wrong shape
                "e" => (Value::Null, json!([[value]])), // nested arrays do not match
                _ => continue,
            };
            attrs[format!("{name}many")] = many;
            attrs[name] = scalar;
        }
        match id {
            "a" | "b" | "d" => {
                attrs["magnitude"] = if id == "d" {
                    negative_huge.clone()
                } else {
                    huge.clone()
                };
                attrs["magnitudemany"] = json!([null, negative_huge, [0], huge, "-9e999"]);
            }
            "c" => {
                attrs["magnitude"] = json!([huge]);
                attrs["magnitudemany"] = negative_huge.clone();
            }
            "e" => {
                attrs["magnitude"] = Value::Null;
                attrs["magnitudemany"] = json!([null, "9e999", [huge], true]);
            }
            "f" => attrs["magnitudemany"] = json!([]),
            _ => {}
        }
        if id == "f" {
            attrs["rank"] = json!(0);
            attrs["rankmany"] = json!([null, 0, 1.5]);
            attrs["folded"] = json!("");
            attrs["foldedmany"] = json!(["", "", null]);
            attrs["amountmany"] = json!([]);
        }
        repo.create_scim_user(&ScimUser {
            id: id.into(),
            realm_id: realm.into(),
            user_name: id.into(),
            external_id: None,
            name_json: json!({}),
            emails_json: json!([]),
            enterprise_json: json!({}),
            custom_attributes: serde_json::from_value(json!({(key.as_str()): attrs})).unwrap(),
            directory_provider_id: None,
            deprovisioned_at: None,
            active: true,
        })
        .await
        .unwrap();
    }
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    let state = SharedState::new(config, repo, signer, json!({})).unwrap();
    let app = qid_scim::scim_routes().with_state(Arc::new(state));
    pub async fn request(
        app: &Router,
        realm: &str,
        filter: &str,
        params: &[(&str, &str)],
        expected: StatusCode,
    ) -> Value {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("filter", filter)
            .extend_pairs(params.iter().copied())
            .finish();
        let response = realm_request(
            app,
            Method::GET,
            &format!("Users?{query}"),
            realm,
            Value::Null,
        )
        .await;
        let status = response.status();
        let body = response_json(response).await;
        assert_eq!(status, expected, "{filter}: {body}");
        body
    }
    let scalar = format!(
        "{}:sTaFfCoDe EQ {}",
        SCHEMA.to_ascii_uppercase(),
        json!(exact)
    );
    let multi = format!("{SCHEMA}:Badges eQ {}", json!(exact));
    let search_filter = format!("({scalar}) and {SCHEMA}:Rank ge 18446744073709551615");
    let found = post_search(
        &app,
        "Users/.search",
        json!({"schemas": [SEARCH_SCHEMA], "filter": search_filter}).to_string(),
    )
    .await;
    assert_eq!(found.status(), StatusCode::OK);
    let found = response_json(found).await;
    assert_eq!(found["totalResults"], 2);
    assert_eq!(
        found,
        request(&app, "corp", &search_filter, &[], StatusCode::OK).await
    );

    for filter in [&scalar, &multi] {
        let list = request(&app, "corp", filter, &[("realm", "other")], StatusCode::OK).await;
        assert_eq!(list["totalResults"], 2);
        assert_eq!(list["Resources"][0]["id"], "a");
        assert_eq!(list["Resources"][1]["id"], "d");
        assert_eq!(list["Resources"][0][SCHEMA]["StaffCode"], exact);
    }
    let assert_ids = |list: Value, expected: &[&str], filter: &str| {
        assert_eq!(list["totalResults"], expected.len(), "{filter}");
        assert_eq!(
            list["Resources"]
                .as_array()
                .unwrap()
                .iter()
                .map(|user| user["id"].as_str().unwrap())
                .collect::<Vec<_>>(),
            expected,
            "{filter}"
        );
    };
    for (_, name, _, yes, no, invalid) in primitives {
        for name in [name.to_owned(), format!("{name}Many")] {
            // f has a different integer or an empty string for these fields.
            let extra = name.starts_with("Rank") || name.starts_with("Folded");
            for (comparison, literal, expected) in [
                ("eq", yes, &["a", "d"][..]),
                ("eq", no, &[]),
                ("NE", yes, if extra { &["f"] } else { &[] }),
                ("ne", no, if extra { &["a", "d", "f"] } else { &["a", "d"] }),
            ] {
                let filter = format!("{SCHEMA}:{name} {comparison} {literal}");
                assert_ids(
                    request(&app, "corp", &filter, &[], StatusCode::OK).await,
                    expected,
                    &filter,
                );
            }
            for comparison in ["eq", "ne"] {
                let filter = format!("{SCHEMA}:{name} {comparison} {invalid}");
                request(&app, "corp", &filter, &[], StatusCode::BAD_REQUEST).await;
            }
            let filter = format!("{SCHEMA}:{name} pr");
            assert_ids(
                request(&app, "corp", &filter, &[], StatusCode::OK).await,
                if name.starts_with("Rank") {
                    &["a", "d", "f"]
                } else {
                    &["a", "d"]
                },
                &filter,
            );
        }
    }
    for (term, expected) in [
        (format!("StaffCode ne {}", json!(exact)), &["f"][..]),
        (
            format!("Badges ne {}", json!(exact.to_ascii_lowercase())),
            &["a", "d"],
        ),
        ("RankMany ne 0".into(), &["a", "d"]),
    ] {
        let filter = format!("{SCHEMA}:{term}");
        assert_ids(
            request(&app, "corp", &filter, &[("realm", "other")], StatusCode::OK).await,
            expected,
            &filter,
        );
    }
    let unprojected = request(&app, "corp", "ACTIVE PR", &[], StatusCode::OK).await;
    let projected = request(
        &app,
        "corp",
        "ACTIVE PR",
        &[("excludedAttributes", SCHEMA)],
        StatusCode::OK,
    )
    .await;
    assert_eq!(unprojected["totalResults"], 6);
    assert_eq!(projected["totalResults"], unprojected["totalResults"]);
    assert_eq!(
        projected["Resources"][0]["id"],
        unprojected["Resources"][0]["id"]
    );
    assert_eq!(unprojected["Resources"][0][SCHEMA]["StaffCode"], exact);
    assert!(projected["Resources"][0].get(SCHEMA).is_none());
    let multi = format!(
        "ACTIVE EQ true AnD {SCHEMA}:FoldedMany EQ {} AND {scalar}",
        primitives[0].3
    );
    let presence = format!(
        "ACTIVE PR AND {}:fOlDeD pR and {SCHEMA}:EnabledMany PR and {scalar}",
        SCHEMA.to_ascii_uppercase()
    );
    let disjunction = format!(r#"userName eq "a" or {SCHEMA}:Folded pr or {scalar}"#);
    // Each substring atom must independently match an array element.
    let substring_and = format!(r#"{SCHEMA}:Badges sw "Ops" and {SCHEMA}:Badges ew "Witness""#);
    let substring_or = format!(r#"userName eq "a" or {SCHEMA}:Badges ew "Unique-D""#);
    // Equality and inequality can both hold for a mixed array.
    let mixed = format!(
        "{SCHEMA}:Badges eq {0} and {SCHEMA}:Badges ne {0}",
        json!(exact)
    );
    for filter in [
        &multi,
        &presence,
        &disjunction,
        &substring_and,
        &substring_or,
        &mixed,
    ] {
        let params = [("count", "1"), ("excludedAttributes", SCHEMA)];
        let first = request(&app, "corp", filter, &params, StatusCode::OK).await;
        assert_eq!(first["totalResults"], 2);
        assert_eq!(first["itemsPerPage"], 1);
        assert_eq!(first["Resources"][0]["id"], "a");
        assert!(first["Resources"][0].get(SCHEMA).is_none());
        let cursor = first["nextCursor"].as_str().unwrap();
        let second = request(
            &app,
            "corp",
            filter,
            &[("count", "1"), ("startIndex", "2")],
            StatusCode::OK,
        )
        .await;
        assert_eq!(second["totalResults"], 2);
        assert_eq!(second["Resources"][0]["id"], "d");
        assert!(second.get("nextCursor").is_none());
        assert_eq!(
            request(
                &app,
                "corp",
                filter,
                &[("cursor", cursor), ("count", "1")],
                StatusCode::OK
            )
            .await,
            second
        );
        request(
            &app,
            "corp",
            &scalar,
            &[("cursor", cursor)],
            StatusCode::BAD_REQUEST,
        )
        .await;
        request(
            &app,
            "other",
            filter,
            &[("realm", "corp")],
            StatusCode::BAD_REQUEST,
        )
        .await;
    }

    // A mixed array can satisfy custom `ne` and still fail `not (eq)`.
    // Missing or wrong-shaped values also fail `eq` and therefore survive `not`.
    let negated = format!("not ({multi})");
    assert_ids(
        request(&app, "corp", &negated, &[], StatusCode::OK).await,
        &["c", "e", "f", "g"],
        &negated,
    );

    for (attribute, op, literal, expected) in [
        (
            "StaffCode",
            "cO",
            exact.strip_suffix("tail 東京 Café").unwrap(),
            &["a", "d"][..],
        ),
        ("StaffCode", "sw", "ops", &["f"]),
        ("Badges", "eW", "\0tail 東京 Café", &["a", "d"]),
        ("Badges", "ew", "Cafe\u{301}", &[]),
        ("Badges", "co", r"\u0000tail", &[]),
        ("Badges", "co", "_%", &[]),
        ("Folded", "co", "CAFE\u{301} ΟΣ\0T", &["a", "d"]),
        ("Folded", "ew", "οσ\0tail", &["a", "d"]),
        ("FoldedMany", "sw", "MASSE CAFÉ", &["a", "d"]),
        ("FoldedMany", "co", "", &["a", "d"]),
        ("Folded", "ew", "", &["a", "d"]),
        ("Folded", "sw", "", &["a", "d"]),
    ] {
        let filter = format!("{SCHEMA}:{attribute} {op} {}", json!(literal));
        assert_ids(
            request(&app, "corp", &filter, &[], StatusCode::OK).await,
            expected,
            &filter,
        );
    }
    for (term, expected) in [
        ("RankMany GT 0".into(), &["a", "d"][..]),
        ("Rank GE 18446744073709551615".into(), &["a", "d"]),
        ("Rank LT 18446744073709551615".into(), &["f"]),
        ("RankMany LE -0".into(), &["f"]),
        (format!("Magnitude gt 1e{HUGE_EXPONENT}"), &["a"]),
        (format!("Magnitude gt 1.010e{HUGE_EXPONENT}"), &[]),
        (format!("Magnitude ge 1.010e{HUGE_EXPONENT}"), &["a"]),
        (format!("Magnitude lt -1e{HUGE_EXPONENT}"), &["d"]),
        (format!("Magnitude lt -1.010e{HUGE_EXPONENT}"), &[]),
        (format!("Magnitude le -1.010e{HUGE_EXPONENT}"), &["d"]),
        (
            format!("MagnitudeMany ge 1.010e{HUGE_EXPONENT}"),
            &["a", "d"],
        ),
        (
            format!("MagnitudeMany le -1.010e{HUGE_EXPONENT}"),
            &["a", "d"],
        ),
        (
            format!(r#"Magnitude gt 0 or {SCHEMA}:Magnitude lt 0 or userName eq "a""#),
            &["a", "d"],
        ),
    ] {
        let filter = format!("{SCHEMA}:{term}");
        assert_ids(
            request(&app, "corp", &filter, &[], StatusCode::OK).await,
            expected,
            &filter,
        );
    }
    // No single array element can satisfy both atoms. Each independently
    // selects a witness; the foreign realm's same values must not affect totals.
    let split = format!(
        "{SCHEMA}:MagnitudeMany gt 1e{HUGE_EXPONENT} and {SCHEMA}:MagnitudeMany lt -1e{HUGE_EXPONENT}"
    );
    let first = request(&app, "corp", &split, &[("count", "1")], StatusCode::OK).await;
    assert_eq!(first["totalResults"], 2);
    assert_eq!(first["Resources"][0]["id"], "a");
    let second = request(
        &app,
        "corp",
        &split,
        &[("startIndex", "2"), ("count", "1")],
        StatusCode::OK,
    )
    .await;
    assert_eq!(second["totalResults"], 2);
    assert_eq!(second["Resources"][0]["id"], "d");
    assert!(second.get("nextCursor").is_none());
    let cursor = first["nextCursor"].as_str().unwrap();
    assert_eq!(
        request(
            &app,
            "corp",
            &split,
            &[("cursor", cursor), ("count", "1")],
            StatusCode::OK
        )
        .await,
        second
    );
    request(
        &app,
        "corp",
        &split.replace(" gt ", " ge "),
        &[("cursor", cursor)],
        StatusCode::BAD_REQUEST,
    )
    .await;

    for attr in ["StaffCode", "Badges"] {
        for mismatch in ["42", exact.split('\0').next().unwrap(), "not present"] {
            let filter = format!("{SCHEMA}:{attr} eq {}", json!(mismatch));
            let list = request(&app, "corp", &filter, &[], StatusCode::OK).await;
            assert_eq!(list["totalResults"], 0, "{filter}");
        }
    }
    for filter in [
        format!(r#"{SCHEMA}:Hidden co "x""#),
        format!(r#"active eq false or {SCHEMA}:WriteOnly sw "x""#),
        format!(r#"{SCHEMA}:When ew "Z""#),
        format!(r#"{SCHEMA}:Badges co ["x"]"#),
        format!("{SCHEMA}:Enabled eq [true]"),
        format!("{SCHEMA}:Amount eq 1e"),
        format!("{SCHEMA}:Amount eq null"),
        format!(r#"{SCHEMA}:Hidden eq "x""#),
        format!(r#"{SCHEMA}:WriteOnly eq "x""#),
        format!(r#"{SCHEMA}:Unknown eq "x""#),
        r#"urn:example:unknown:StaffCode eq "x""#.into(),
        r#"StaffCode eq "x""#.into(),
        format!("{SCHEMA}:StaffCode EQ true"),
        format!(r#"{SCHEMA}:StaffCode eq "\q""#),
        format!(r#"{SCHEMA}:Hidden ne "x""#),
        format!("{SCHEMA}:StaffCode pr true"),
        format!("{SCHEMA}:Hidden pr"),
        format!("{SCHEMA}:WriteOnly pr"),
        format!("{SCHEMA}:Unknown pr"),
        "urn:example:unknown:StaffCode pr".into(),
        "StaffCode pr".into(),
        format!("active pr or {SCHEMA}:Hidden pr"),
        format!("({SCHEMA}:StaffCode pr"),
        format!("{SCHEMA}:Badges[value pr]"),
        format!("{SCHEMA}:Badges.value pr"),
        format!(r#"active eq "true" and {SCHEMA}:Hidden pr"#),
        format!(r#"active eq "true" and {SCHEMA}:StaffCode eq true"#),
        format!("active eq true or {SCHEMA}:StaffCode eq true"),
        format!(r#"{SCHEMA}:Badges[value eq "x"]"#),
        format!(r#"{SCHEMA}:Badges.value eq "x""#),
    ] {
        request(&app, "corp", &filter, &[], StatusCode::BAD_REQUEST).await;
    }

    // Exercise JSON ingestion and filter-key replacement through an HTTP write.
    let (_, _, original, _, distinct, _) = primitives[3];
    let updated = realm_request(
        &app,
        Method::PATCH,
        "Users/d",
        "corp",
        json!({"Operations": [
            {"op": "replace", "path": format!("{SCHEMA}:Amount"),
             "value": serde_json::from_str::<Value>(distinct).unwrap()},
            {"op": "remove", "path": format!("{SCHEMA}:WhenMany")},
            {"op": "replace", "path": format!("{SCHEMA}:Folded"), "value": "Neue Maße"},
            {"op": "remove", "path": format!("{SCHEMA}:MagnitudeMany")}
        ]}),
    )
    .await;
    assert_eq!(updated.status(), StatusCode::OK);
    assert_eq!(
        response_json(updated).await[SCHEMA]["Amount"].to_string(),
        distinct
    );
    for (value, id) in [(original, "a"), (distinct, "d")] {
        let filter = format!("{SCHEMA}:Amount eq {value}");
        let list = request(&app, "corp", &filter, &[], StatusCode::OK).await;
        assert_eq!(list["totalResults"], 1, "{filter}");
        assert_eq!(list["Resources"][0]["id"], id, "{filter}");
    }
    for (literal, id) in [("MASSE CAFÉ", "a"), ("NEUE MASSE", "d")] {
        let filter = format!("{SCHEMA}:Folded sw {}", json!(literal));
        assert_ids(
            request(&app, "corp", &filter, &[], StatusCode::OK).await,
            &[id],
            &filter,
        );
    }
    let filter = format!("{SCHEMA}:WhenMany pr");
    let list = request(&app, "corp", &filter, &[], StatusCode::OK).await;
    assert_eq!(list["totalResults"], 1);
    assert_eq!(list["Resources"][0]["id"], "a");
    for op in ["gt", "ne"] {
        let filter = format!("{SCHEMA}:Amount {op} {original}");
        assert_ids(
            request(&app, "corp", &filter, &[], StatusCode::OK).await,
            &["d"],
            &filter,
        );
    }
    assert_ids(
        request(&app, "corp", &split, &[], StatusCode::OK).await,
        &["a"],
        &split,
    );
}
