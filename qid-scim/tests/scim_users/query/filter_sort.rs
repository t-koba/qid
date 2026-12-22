use super::*;

pub(super) async fn assert_search_pages(app: &Router, resource: &str, filter: &str) {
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

pub(super) async fn assert_invalid_list_filter(app: &Router, resource: &str, filter: &str) {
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

pub(super) async fn assert_filter_cases(app: &Router, resource: &str, cases: &[(&str, &[&str])]) {
    for (filter, ids) in cases {
        let get = get_json(app, &list_filter_uri(resource, filter, ""), None).await;
        assert_sorted_page(&get, ids.len(), 1, ids);
        let search = post_search(
            app,
            &format!("{resource}/.search?realm=corp"),
            serde_json::json!({"schemas":[SEARCH_SCHEMA], "filter":filter}).to_string(),
        )
        .await;
        assert_eq!(search.status(), StatusCode::OK);
        assert_eq!(response_json(search).await, get, "{filter}");
    }
}

pub(super) async fn assert_user_email_filters(app: &Router, repo: &impl Repository) {
    use serde_json::json;

    seed_realms(repo).await;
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
        let mut user = scim_user(id, realm);
        user.user_name = name.into();
        user.emails_json = emails_json;
        user.active = id != "b";
        repo.create_scim_user(&user).await.unwrap();
    }
    let uri = list_filter_uri(
        "Users",
        EMAIL_FILTER,
        "&sortBy=id&sortOrder=descending&count=1",
    );
    assert_sorted_page(&get_json(app, &uri, None).await, 2, 1, &["b"]);
    assert_filter_cases(app, "Users", &[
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
    ])
        .await;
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

pub(super) fn list_filter_uri(resource: &str, filter: &str, query: &str) -> String {
    let filter: String = url::form_urlencoded::byte_serialize(filter.as_bytes()).collect();
    format!("/scim/v2/{resource}?realm=corp&filter={filter}{query}")
}

pub(super) async fn group_filter_page(
    app: &Router,
    filter: &str,
    query: &str,
) -> serde_json::Value {
    get_json(app, &list_filter_uri("Groups", filter, query), None).await
}

pub(super) async fn assert_group_member_filters(app: &Router, repo: &impl Repository) {
    use serde_json::json;

    seed_realms(repo).await;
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
        let mut group = scim_group(id, realm);
        group.display_name = name.into();
        group.members_json = members_json;
        repo.create_scim_group(&group).await.unwrap();
    }

    let uri = list_filter_uri(
        "Groups",
        r#"members.value eq "Maße Café""#,
        "&sortBy=id&sortOrder=descending&count=1",
    );
    assert_sorted_page(&get_json(app, &uri, None).await, 2, 1, &["b"]);
    assert_filter_cases(app, "Groups", &[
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
    ])
        .await;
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

pub(super) async fn filter_test_mutation(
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

pub(super) async fn assert_group_sort_routes<R: Repository>(app: &Router, repo: &R) {
    use qid_storage::ScimCreate;
    use serde_json::json;

    seed_realms(repo).await;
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
    .map(|(id, name, external_id, realm)| {
        let mut group = scim_group(id, realm);
        group.display_name = name.into();
        group.external_id = external_id.map(str::to_owned);
        group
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

pub(super) async fn assert_id_sort(app: &Router, resource: &str, schema: &str, ids: &[&str]) {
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

pub(super) fn assert_sorted_page(
    page: &serde_json::Value,
    total: usize,
    start: usize,
    ids: &[&str],
) {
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

pub(super) fn assert_ids(page: serde_json::Value, expected: &[&str], context: &str) {
    assert_eq!(page["totalResults"], expected.len(), "{context}");
    let ids: Vec<_> = page["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, expected, "{context}");
}
