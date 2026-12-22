use super::*;

#[tokio::test]
async fn auxiliary_search_shares_collection_scope_and_locations() {
    let dir = std::env::temp_dir().join(format!("qid-scim-search-{}", ulid::Ulid::new()));
    let repo = Arc::new(
        FileRepository::new(dir.join("store.json").to_str().unwrap())
            .await
            .unwrap(),
    );
    repo.migrate().await.unwrap();
    for (id, realm) in [
        (".search", "corp"),
        ("second", "corp"),
        ("foreign", "other"),
    ] {
        repo.upsert_scim_device(&device(id, realm)).await.unwrap();
        repo.upsert_scim_event_subscription(&subscription(id, realm))
            .await
            .unwrap();
    }
    let app = test_app(repo);
    for (collection, field) in [("Devices", "active"), ("EventSubscriptions", "enabled")] {
        let base = format!("/scim/v2/{collection}");
        let url = format!("{base}/.search?realm=other");
        let search = |mut body: Value| {
            body["schemas"] = json!(["urn:ietf:params:scim:api:messages:2.0:SearchRequest"]);
            request(&app, Method::POST, &url, "corp", None, body)
        };
        let (status, _, first) =
            search(json!({"cursor":"", "count":1,"attributes":[field,"meta","META"]})).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        assert_eq!(first["totalResults"], 2);
        let item = format!("{base}/%2Esearch");
        let resource = &first["Resources"][0];
        assert_eq!(resource["meta"]["location"], item);
        assert_eq!(resource[field], true);
        let (status, _, fetched) =
            request(&app, Method::GET, &item, "corp", None, Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(fetched["id"], ".search");
        let cursor = first["nextCursor"].as_str().unwrap();
        let (_, _, next) = request(
            &app,
            Method::GET,
            &format!("{base}?cursor={cursor}&count=1&attributes=META,{field}"),
            "corp",
            None,
            Value::Null,
        )
        .await;
        assert_eq!(next["Resources"][0]["id"], "second", "{next}");
        assert!(next.get("nextCursor").is_none());
        let schema = resource["schemas"][0]
            .as_str()
            .unwrap()
            .to_ascii_uppercase();
        let (_, _, descending) = request(
            &app,
            Method::GET,
            &format!(
                "{base}?sortBy={schema}:Id&sortOrder=Descending&cursor=&count=1&attributes=id"
            ),
            "corp",
            None,
            Value::Null,
        )
        .await;
        assert_eq!(descending["totalResults"], 2, "{descending}");
        assert_eq!(descending["Resources"][0]["id"], "second");
        assert!(descending["Resources"][0].get(field).is_none());
        let mut continuation = json!({"cursor":descending["nextCursor"].as_str().unwrap(), "count":1, "attributes":["id"], "sortBy":"ID", "sortOrder":"descending"});
        let (_, _, last) = search(continuation.clone()).await;
        assert_eq!(last["Resources"][0]["id"], ".search", "{last}");
        continuation["sortOrder"] = json!("ascending");
        assert_eq!(search(continuation).await.2["scimType"], "invalidCursor");
        let (_, _, ascending) = search(json!({"sortBy":format!("{schema}:ID"),"count":1})).await;
        assert_eq!(ascending["Resources"][0]["id"], ".search");
        for invalid in [
            json!({"cursor":cursor,"count":1,"attributes":[field]}),
            json!({"cursor":cursor,"count":1,"attributes":[field,"meta"],"sortBy":"id"}),
            json!({"sortBy":"urn:other:id"}),
            json!({"sortOrder":"ascending"}),
            json!({"unknown":1}),
            json!({"attributes":["unknown"]}),
            json!({"attributes":[field],"excludedAttributes":["meta"]}),
        ] {
            assert_eq!(search(invalid).await.0, StatusCode::BAD_REQUEST);
        }
        let (_, _, filtered) =
            search(json!({"sortBy":"id","sortOrder":"descending","filter":"id eq \"second\"", "excludedAttributes":[field]})).await;
        assert_eq!(filtered["totalResults"], 1);
        assert_eq!(filtered["Resources"][0]["id"], "second");
        assert!(filtered["Resources"][0].get(field).is_none());
        let (status, _, error) = search(json!({"filter":"id pr"})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(error["scimType"], "invalidFilter");
    }
    drop(app);
    std::fs::remove_dir_all(dir).unwrap();
}
