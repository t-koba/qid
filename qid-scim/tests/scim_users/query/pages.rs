use super::*;

use super::filter_sort::*;

pub(super) async fn assert_filtered_pages(repo: qid_storage::AnyRepository) {
    use serde_json::json;

    seed_realms(&repo).await;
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
        let mut user = scim_user(id, realm);
        user.external_id = external_id.clone();
        user.user_name = format!("User-{id}");
        user.enterprise_json = enterprise;
        user.active = id != "c";
        repo.create_scim_user(&user).await.unwrap();
        let mut group = scim_group(id, realm);
        group.external_id = external_id;
        group.display_name = if matches!(id, "b" | "d") {
            "東京 and Design".into()
        } else {
            format!("Group-{id}")
        };
        repo.create_scim_group(&group).await.unwrap();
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
            let uri = list_filter_uri(resource, filter, "");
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
        let list = get_json(&app, &list_filter_uri(resource, filter, ""), None).await;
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
        let list = get_json(&app, &list_filter_uri(resource, &filter, ""), None).await;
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
        (
            "Users",
            r#"active ne "false" and userName pr"#.to_string(),
            &[][..],
        ),
        (
            "Users",
            r#"active ne "false" or userName ne true"#.to_string(),
            &[][..],
        ),
        (
            "Users",
            r#"userName ne "Nope" and active ne true"#.to_string(),
            &["c"][..],
        ),
        (
            "Users",
            r#"externalId ne "Ref" and active ne false"#.to_string(),
            &["f"][..],
        ),
        (
            "Groups",
            r#"displayName ne "Group-a" and externalId ne "Ref""#.to_string(),
            &["f"][..],
        ),
        ("Groups", r#"displayName ne true"#.to_string(), &[][..]),
        (
            "Groups",
            "externalId ne false and displayName pr".to_string(),
            &[][..],
        ),
        (
            "Groups",
            "externalId ne false or displayName ne true".to_string(),
            &[][..],
        ),
    ] {
        let list = get_json(&app, &list_filter_uri(resource, &filter, ""), None).await;
        assert_ids(list, expected_ids, &filter);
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
    let filter = |resource: &str, expression: &str| list_filter_uri(resource, expression, "");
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
