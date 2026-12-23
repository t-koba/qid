use super::super::support::*;

#[tokio::test]
async fn scim_group_projection_selects_and_excludes_members() {
    use serde_json::json;

    let (app, repo, path) = setup_with_store().await;
    let members = json!([{ "value": "user-1", "type": "User" }, { "value": "user-2" }]);
    let response = realm_request(
        &app,
        Method::POST,
        "Groups",
        "corp",
        json!({ "displayName": "engineering", "externalId": "eng", "members": members }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let etag = response.headers()[ETAG].clone();
    let created = response_json(response).await;
    assert_eq!(created["members"], members);
    let group_path = format!("Groups/{}", created["id"].as_str().unwrap());
    let listed = get_json(&app, "/scim/v2/Groups", Some("corp")).await;
    assert_eq!(listed["Resources"], json!([created]));
    let group = get_json(&app, &format!("/scim/v2/{group_path}"), Some("corp")).await;
    assert_eq!(group, created);

    let required = json!({ "id": created["id"], "schemas": [CORE_GROUP_SCHEMA] });
    let with_members = |members| {
        let mut selected = required.clone();
        selected["members"] = members;
        selected
    };
    let values = json!([{ "value": "user-1" }, { "value": "user-2" }]);
    let types = json!([{ "type": "User" }, {}]);
    let mut without_values = created.clone();
    without_values["members"] = types.clone();
    let mut without_members = created.clone();
    without_members.as_object_mut().unwrap().remove("members");
    let qualified_members = format!("{}:MEMBERS", CORE_GROUP_SCHEMA.to_ascii_lowercase());
    let qualified_type = format!("{qualified_members}.Type");
    let qualified_value = format!("{qualified_members}.value").to_ascii_uppercase();
    let bare_schema = "URN:IETF:params:scim:schemas:core:2.0:Group";

    for (attributes, excluded, expected) in [
        (
            Some(format!("{qualified_members},DISPLAYNAME").as_str()),
            None,
            json!({
                "id": created["id"], "schemas": [CORE_GROUP_SCHEMA],
                "members": members, "displayName": "engineering",
            }),
        ),
        (Some("mEmBeRs.VaLuE"), None, with_members(values.clone())),
        (Some(qualified_type.as_str()), None, with_members(types)),
        (
            Some(format!("{qualified_value},Members.TYPE").as_str()),
            None,
            with_members(members),
        ),
        (None, Some("mEmBeRs.VaLuE"), without_values),
        (
            Some(qualified_members.as_str()),
            Some("MEMBERS.Type"),
            with_members(values),
        ),
        (
            Some("mEmBeRs.VaLuE"),
            Some(qualified_value.as_str()),
            with_members(json!([{}, {}])),
        ),
        (None, Some("MEMBERS,ID,SCHEMAS"), without_members),
        (
            Some("mEmBeRs.VaLuE"),
            Some(qualified_members.as_str()),
            required.clone(),
        ),
        (Some(bare_schema), None, created),
        (None, Some(bare_schema), required),
    ] {
        let mut search = json!({ "schemas": [SEARCH_SCHEMA] });
        let query = [("attributes", attributes), ("excludedAttributes", excluded)]
            .into_iter()
            .filter_map(|(field, paths)| {
                let paths = paths?;
                search[field] = json!(paths.split(',').collect::<Vec<_>>());
                // Exercise case-insensitive query parameter names as well.
                Some(format!("{}={paths}", field.to_ascii_uppercase()))
            })
            .collect::<Vec<_>>()
            .join("&");
        let response = realm_request(&app, Method::POST, "Groups/.search", "corp", search).await;
        assert_eq!(response.status(), StatusCode::OK);
        let searched = response_json(response).await;
        if attributes.is_some() && excluded.is_some() {
            // Combined selectors are supported only in the SearchRequest body.
            assert_eq!(searched["Resources"], json!([expected]), "{query}");
            continue;
        }
        let response = realm_request(
            &app,
            Method::GET,
            &format!("{group_path}?{query}"),
            "corp",
            json!(null),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "{query}");
        assert_eq!(response.headers()[ETAG], etag);
        assert_eq!(response_json(response).await, expected, "{query}");

        let listed = get_json(&app, &format!("/scim/v2/Groups?{query}"), Some("corp")).await;
        assert_eq!(listed["totalResults"], 1);
        assert_eq!(listed["Resources"], json!([expected]), "{query}");

        assert_eq!(searched, listed, "{query}");
    }

    drop(app);
    drop(repo);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_group_projection_rejects_unsupported_paths() {
    use serde_json::json;

    let (app, repo, path) = setup_with_store().await;
    // A missing resource still returns 400, not 404, for invalid selectors.
    for route in ["Groups", "Groups/missing"] {
        for query in [
            "attributes=",
            "excludedAttributes",
            "attributes=members,,displayName",
            "attributes=members&ATTRIBUTES=displayName",
            "excludedAttributes=members&excludedAttributes=displayName",
            "attributes%5B%5D=members",
            "excludedAttributes.value=members",
        ] {
            let response = realm_request(
                &app,
                Method::GET,
                &format!("{route}?{query}"),
                "corp",
                json!(null),
            )
            .await;
            assert_scim_bad_request(response, None).await;
        }
    }
    for (field, value) in [
        ("excludedAttributes", "members.display"),
        ("attributes", "members.value.extra"),
        ("attributes", "members."),
        ("excludedAttributes", "userName"),
        ("attributes", "urn:example:Unknown:members"),
        ("excludedAttributes", &format!("{CORE_USER_SCHEMA}:members")),
        ("attributes", "urn:ietf:params:scim:schemas:core:2.0:group"),
        (
            "excludedAttributes",
            "URN:IETF:PARAMS:scim:schemas:core:2.0:Group",
        ),
        ("attributes", &format!("{CORE_GROUP_SCHEMA}:")),
        (
            "excludedAttributes",
            &format!("{CORE_GROUP_SCHEMA}:members..type"),
        ),
    ] {
        for route in ["Groups", "Groups/missing"] {
            let request_path = format!("{route}?{field}={value}");
            let response =
                realm_request(&app, Method::GET, &request_path, "corp", json!(null)).await;
            assert_scim_bad_request(response, None).await;
        }
        let body = json!({ "schemas": [SEARCH_SCHEMA], (field): [value] });
        let response = post_search(&app, "Groups/.search", body.to_string()).await;
        assert_scim_bad_request(response, None).await;
    }
    drop(app);
    drop(repo);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}
