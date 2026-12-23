use super::*;

pub(super) async fn exercise_auxiliary_collection_pagination(app: &Router) {
    use serde_json::json;

    for (path, template) in [
        (
            "/scim/v2/Devices",
            json!({"active": true, "displayName": "Lab device"}),
        ),
        (
            "/scim/v2/EventSubscriptions",
            json!({"callback": "https://events.example.com/hook", "eventTypes": ["user.created"]}),
        ),
    ] {
        // Reverse insertion order and mix realms so neither insertion order
        // nor the offset of a row in the unscoped collection gives the page.
        for (realm, id) in std::iter::once(("other", "000-other".to_owned()))
            .chain((0..201).rev().map(|i| ("corp", format!("{i:03}"))))
        {
            let mut body = template.clone();
            body["id"] = json!(id);
            body["realm"] = json!(realm);
            let response = app
                .clone()
                .oneshot(
                    Request::post(path)
                        .header(CONTENT_TYPE, "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::CREATED, "{path}: {id}");
        }

        for (query, start_index, expected_ids) in [
            ("", 1, 0..100),
            ("?startIndex=2&count=2", 2, 1..3),
            ("?sortBy=ID&count=2", 1, 0..2),
            (
                "?sortBy=id&sortOrder=descending&startIndex=2&count=1",
                2,
                199..200,
            ),
            ("?startIndex=201&count=2", 201, 200..201),
            ("?startIndex=2&count=0", 2, 0..0),
            ("?startIndex=-2&count=1", 1, 0..1),
            ("?startIndex=0&count=-2", 1, 0..0),
            ("?startIndex=202", 202, 0..0),
        ] {
            let uri = format!("{path}{query}");
            let page = get_json(app, &uri, None).await;
            let resources = page["Resources"].as_array().unwrap();
            assert_eq!(
                page,
                json!({
                    "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
                    "totalResults": 201,
                    "startIndex": start_index,
                    "itemsPerPage": expected_ids.len(),
                    "Resources": resources,
                }),
                "{uri}"
            );
            assert_eq!(
                resources
                    .iter()
                    .map(|row| row["id"].as_str().unwrap())
                    .collect::<Vec<_>>(),
                expected_ids.map(|i| format!("{i:03}")).collect::<Vec<_>>(),
                "{uri}"
            );
        }

        let scoped_query = format!("{path}?realm=other&count=1");
        let other = get_json(app, &scoped_query, None).await;
        assert_eq!(other["totalResults"], 1);
        assert_eq!(other["Resources"][0]["id"], "000-other");
        let corp = get_json(app, &scoped_query, Some("corp")).await;
        assert_eq!(corp["totalResults"], 201);
        // Paging keeps the same resource representation, including meta.version
        // and meta.location, as an item GET.
        let item = get_json(app, &format!("{path}/000"), Some("corp")).await;
        assert_eq!(corp["Resources"], json!([item]));

        let hidden_item = app
            .clone()
            .oneshot(
                Request::get(format!("{path}/000-other"))
                    .extension(qid_scim::ScimRequestContext {
                        realm_id: "corp".into(),
                    })
                    .header(IF_NONE_MATCH, "*")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hidden_item.status(), StatusCode::NOT_FOUND);
        assert_eq!(response_json(hidden_item).await["status"], "404");

        for query in [
            "filter=displayName%20eq%20%22Other%20device%22",
            "filter=id+eq+true",
            "filter=id+ne+%22000%22",
            "filter=urn:other:id+eq+%22000%22",
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::get(format!("{path}?{query}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_filter_error(response).await;
        }
        for query in [
            "realm%5B%5D=other",
            "realm.foo=other",
            "realm%5D=other",
            "realm=corp&realm=other",
            "Realm=other",
            "filter=id+eq+%22000%22&filter=id+eq+%22001%22",
            "filter%5B%5D=id+eq+%22000%22",
            "sortBy=externalId",
            "sortBy=id&sortOrder=desc",
            "sortBy=id&sortBy=id",
            "cursor=opaque",
            "start_index=2",
            "startIndex=1.5",
            "count=-2.5",
            "count=1&count=2",
            "count%5B%5D=1",
        ] {
            let uri = format!("{path}?{query}");
            let response = app
                .clone()
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
            let error = response_json(response).await;
            assert_eq!(
                error["schemas"],
                json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
            );
            assert_ne!(error["scimType"], "invalidFilter", "{uri}");
            assert_eq!(error["status"], "400");
        }
    }
}
