use super::*;

use super::filter_sort::*;

pub(super) async fn assert_user_sort_routes<R: Repository>(app: &Router, repo: &R) {
    use serde_json::json;

    seed_realms(repo).await;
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
        let mut user = scim_user(id, realm_id);
        user.user_name = user_name.into();
        user.external_id = external_id.map(str::to_owned);
        user.active = active;
        repo.create_scim_user(&user).await.unwrap();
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

    for sort_by in [
        "userName".to_owned(),
        format!("{}:USERNAME", CORE_USER_SCHEMA.to_ascii_uppercase()),
    ] {
        let page = get_json(
            app,
            &format!("{base}&sortBy={sort_by}&startIndex=2&count=5"),
            None,
        )
        .await;
        assert_sorted_page(&page, 8, 2, &["d", "e", "b", "c", "h"]);
    }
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
        assert_eq!(
            get_status(app, &format!("/scim/v2/{path}?realm=corp&{parameters}")).await,
            StatusCode::BAD_REQUEST,
            "{path}: {parameters}"
        );
    }
    for sort_by in [
        format!("{CORE_GROUP_SCHEMA}:displayName"),
        format!("{CORE_GROUP_SCHEMA}:id"),
    ] {
        assert_eq!(
            get_status(app, &format!("/scim/v2/Users?realm=corp&sortBy={sort_by}")).await,
            StatusCode::BAD_REQUEST,
            "{sort_by}"
        );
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
