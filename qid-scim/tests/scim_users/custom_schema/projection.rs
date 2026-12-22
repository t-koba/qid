use super::*;

#[tokio::test]
async fn direct_write_projection_only_changes_the_response_body() {
    use serde_json::json;
    let (app, _, dir) = setup_custom_users(search_projection_schema()).await;
    let write =
        async |method, path: String, body| realm_request(&app, method, &path, "corp", body).await;
    for (collection, name, payload) in [
        (
            "Users",
            "userName",
            json!({"userName":"first", "schemas":[CORE_USER_SCHEMA,CUSTOM_URN],
            (CUSTOM_URN):{"label":"stored", "enabled":true, "memo":"saved", "secret":"hidden"}}),
        ),
        ("Groups", "displayName", json!({"displayName":"first"})),
    ] {
        let response = write(Method::POST, format!("{collection}?attributes=id"), payload).await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let location = response.headers()[LOCATION].to_str().unwrap().to_owned();
        let etag = response.headers()[ETAG].clone();
        let created = response_json(response).await;
        assert!(created.get(name).is_none());
        if collection == "Users" {
            assert_eq!(created[CUSTOM_URN], json!({"enabled":true}));
        }
        let path = format!("{collection}/{}", created["id"].as_str().unwrap());
        assert_eq!(location, format!("/scim/v2/{path}"));
        let full = get_json(&app, &location, Some("corp")).await;
        assert_eq!(full[name], "first");
        assert_eq!(full["meta"]["version"], etag.to_str().unwrap());

        let put = json!({(name):"second"});
        let response = write(
            Method::PUT,
            format!("{path}?excludedAttributes={name}"),
            put,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response_json(response).await.get(name).is_none());

        let patch = json!({"Operations":[{"op":"replace","path":name,"value":"third"}]});
        let response = write(
            Method::PATCH,
            format!("{path}?attributes=unknown"),
            patch.clone(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            get_json(&app, &location, Some("corp")).await[name],
            "second"
        );
        let selected = if collection == "Users" {
            CUSTOM_URN
        } else {
            "id"
        };
        let response = write(
            Method::PATCH,
            format!("{path}?attributes={selected}"),
            patch,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let patched = response_json(response).await;
        assert!(patched.get(name).is_none());
        if collection == "Users" {
            assert_eq!(
                patched[CUSTOM_URN],
                json!({"enabled":true, "memo":"saved", "label":"stored"})
            );
        }
        assert_eq!(get_json(&app, &location, Some("corp")).await[name], "third");
    }
    drop(app);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn configured_custom_user_get_projection_works_on_file() {
    let (app, _, dir) = setup_custom_users(search_projection_schema()).await;
    assert_custom_user_get_selection(&app).await;
    drop(app);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn configured_custom_user_get_projection_works_on_sqlite() {
    let (app, fixture) = setup_custom_sql_users(search_projection_schema()).await;
    assert_custom_user_get_selection(&app).await;
    drop(app);
    fixture.cleanup().await;
}

#[tokio::test]
async fn configured_custom_user_search_projection_works_on_sqlite() {
    let (app, fixture) = setup_custom_sql_users(search_projection_schema()).await;
    assert_custom_search_selection(&app).await;
    drop(app);
    fixture.cleanup().await;
}
