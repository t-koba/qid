use super::*;

#[tokio::test]
async fn scim_resource_locations_match_search_mutation_and_bulk_bodies() {
    use serde_json::json;

    let (_, repo, store) = setup_with_store().await;
    let base = "/provisioning";
    let app = qid_scim::scim_routes_at(base).with_state(scim_test_state(repo.clone()));
    // Exercise both Bulk renderers: an acyclic User and a self-referencing Group.
    let bulk = |operations| {
        Request::post(format!("{base}/Bulk"))
            .header(CONTENT_TYPE, "application/scim+json")
            .body(Body::from(
                json!({"schemas":[BULK_REQUEST_SCHEMA],"Operations":operations}).to_string(),
            ))
            .unwrap()
    };
    let created = app.clone().oneshot(bulk(json!([
        {"method":"POST","path":"/Users","bulkId":"user","data":{"realm":"corp","userName":"original"}},
        {"method":"POST","path":"/Groups","bulkId":"group","data":{"realm":"corp","displayName":"original","members":[{"value":"bulkId:group"}]}}
    ]))).await.unwrap();
    assert_eq!(created.status(), StatusCode::OK);
    assert!(!created.headers().contains_key(CONTENT_LOCATION));
    let created = response_json(created).await;
    for (index, (resource, attribute)) in [("Users", "userName"), ("Groups", "displayName")]
        .into_iter()
        .enumerate()
    {
        let op = &created["Operations"][index];
        assert_eq!(op["status"], "201", "{op}");
        let id = op["response"]["id"].as_str().unwrap();
        let location = format!("{base}/{resource}/{id}");
        let version = op["response"]["meta"]["version"].as_str().unwrap();
        assert_eq!(op["location"], location);
        assert_eq!(op["response"]["meta"]["location"], location);
        let search = app
            .clone()
            .oneshot(
                Request::post(format!("{base}/{resource}/.search?realm=corp"))
                    .header(CONTENT_TYPE, "application/scim+json")
                    .body(Body::from(json!({"schemas":[SEARCH_SCHEMA]}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(search.status(), StatusCode::OK);
        assert_eq!(
            response_json(search).await["Resources"][0]["meta"],
            op["response"]["meta"]
        );

        let patch = json!({"schemas":[PATCH_OP_SCHEMA], "Operations":[{"op":"replace","path":attribute,"value":"updated"}]});
        let patched = app
            .clone()
            .oneshot(
                Request::patch(&location)
                    .header(CONTENT_TYPE, "application/scim+json")
                    .header(IF_MATCH, version)
                    .body(Body::from(patch.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(patched.status(), StatusCode::OK);
        assert_eq!(patched.headers()[CONTENT_LOCATION], location);
        assert!(!patched.headers().contains_key(LOCATION));
        let version = patched.headers()[ETAG].to_str().unwrap().to_owned();
        let patched = response_json(patched).await;
        assert_eq!(patched["meta"]["location"], location);
        assert_eq!(patched["meta"]["version"], version);

        let replaced = app
            .clone()
            .oneshot(bulk(json!([{
                "method":"PUT", "path":format!("/{resource}/{id}"),"version":version,
                "data":{"realm":"corp", (attribute):"replaced"}
            }])))
            .await
            .unwrap();
        assert_eq!(replaced.status(), StatusCode::OK);
        let replaced = response_json(replaced).await;
        let op = &replaced["Operations"][0];
        assert_eq!(op["status"], "200", "{op}");
        assert_eq!(op["location"], location);
        assert_eq!(op["response"]["meta"]["location"], location);
        assert_eq!(
            get_json(&app, &location, None).await["meta"],
            op["response"]["meta"]
        );
    }

    drop((app, repo));
    std::fs::remove_dir_all(store.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_rename_collisions_are_scim_uniqueness_conflicts_on_file_and_sql() {
    let (app, repo, path) = setup_with_store().await;
    assert_scim_rename_conflicts(&app, repo.as_ref()).await;
    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();

    let fixture = SqliteTestDb::setup().await;
    let app = test_app(fixture.repo.clone());
    assert_scim_rename_conflicts(&app, fixture.repo.as_ref()).await;
    drop(app);
    fixture.cleanup().await;
}
