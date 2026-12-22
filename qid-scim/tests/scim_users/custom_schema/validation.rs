use super::*;

#[tokio::test]
async fn custom_user_writes_validate_required_and_read_only_attributes() {
    use serde_json::{Value, json};
    const USERS: &str = "/scim/v2/Users";
    let mut schema = custom_schema(CUSTOM_URN, "Custom", "label");
    schema.attributes[0].required = true;
    let mut server = custom_schema(CUSTOM_URN, "Custom", "server")
        .attributes
        .remove(0);
    server.mutability = "readOnly".into();
    schema.attributes.push(server);
    let (app, repo, dir) = setup_custom_users(schema).await;

    let (_, created) = custom_user_request(
        &app,
        Method::POST,
        USERS,
        json!({"userName": "custom", (CUSTOM_URN): {"label": "Ops", "SERVER": 123}}),
        None,
        StatusCode::CREATED,
    )
    .await;
    assert_eq!(created[CUSTOM_URN], json!({"label": "Ops"}));
    let id = created["id"].as_str().unwrap();
    let uri = format!("{USERS}/{id}");
    let mut stored = repo.get_scim_user(id).await.unwrap().unwrap();
    let attrs = stored
        .custom_attributes
        .get_mut(&CUSTOM_URN.to_ascii_lowercase())
        .unwrap();
    assert_eq!(attrs.insert("server".into(), json!("owned")), None);
    repo.update_scim_user(&stored).await.unwrap();

    let (tag, preserved) = custom_user_request(
        &app,
        Method::PUT,
        &uri,
        json!({"userName": "custom"}),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        preserved[CUSTOM_URN],
        json!({"label": "Ops", "server": "owned"})
    );

    let (tag, updated) = custom_user_request(
        &app,
        Method::PUT,
        &uri,
        json!({"userName": "custom", (CUSTOM_URN): {"label": "Platform", "server": "forged"}}),
        tag.as_deref(),
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        updated[CUSTOM_URN],
        json!({"label": "Platform", "server": "owned"})
    );
    let stored = repo.get_scim_user(id).await.unwrap().unwrap();
    assert_eq!(
        stored.custom_attributes[&CUSTOM_URN.to_ascii_lowercase()]["server"],
        "owned"
    );

    for body in [
        json!({"userName": "not-committed", (CUSTOM_URN): {}}),
        json!({"userName": "not-committed", "schemas": [CORE_USER_SCHEMA, CUSTOM_URN]}),
    ] {
        let (_, error) = custom_user_request(
            &app,
            Method::PUT,
            &uri,
            body,
            tag.as_deref(),
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_scim_error_body(&error, Some("missing required SCIM custom attribute"));
    }
    let server_path = format!("{CUSTOM_URN}:server");
    for op in [
        json!({"op": "replace", "path": server_path, "value": "forged"}),
        json!({"op": "remove", "path": server_path}),
        json!({"op": "add", "value": {(CUSTOM_URN): {"server": "forged"}}}),
        json!({"op": "replace", "path": CUSTOM_URN, "value": {"label": "not-committed"}}),
    ] {
        let (_, error) = custom_user_request(
            &app,
            Method::PATCH,
            &uri,
            json!({"Operations": [op]}),
            tag.as_deref(),
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_scim_error_body(&error, Some("SCIM custom attribute is not mutable"));
    }
    assert_eq!(repo.get_scim_user(id).await.unwrap(), Some(stored));
    assert_eq!(
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await,
        (tag, updated)
    );
    drop((app, repo));
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn scim_rejects_unsupported_user_extensions_on_post() {
    let (app, repo, _path) = setup_with_store().await;
    let before = repo.list_scim_users(&"corp".into()).await.unwrap().len();
    for body in [
        format!(
            r#"{{"realm":"corp","userName":"custom@example.com","{CUSTOM_URN}":{{"customAttr":"x"}}}}"#
        ),
        format!(
            r#"{{"realm":"corp","userName":"custom@example.com","schemas":["urn:ietf:params:scim:schemas:core:2.0:User","{CUSTOM_URN}"]}}"#
        ),
    ] {
        let (status, json) = post_user(&app, &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_scim_error_body(&json, Some(UNSUPPORTED_ERROR));
        assert!(
            !json.to_string().contains(CUSTOM_URN),
            "error must not echo values: {json}"
        );
    }
    assert_eq!(
        repo.list_scim_users(&"corp".into()).await.unwrap().len(),
        before,
        "rejected POST must persist nothing"
    );

    let (status, created) = post_user(
        &app,
        r#"{"realm":"corp","userName":"supported@example.com","schemas":["urn:ietf:params:scim:schemas:core:2.0:User","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"Engineering"}}"#,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created[ENTERPRISE_USER_SCHEMA]["department"], "Engineering");
}

#[tokio::test]
async fn scim_rejects_unsupported_user_extensions_on_put() {
    let (app, repo, _path) = setup_with_store().await;
    let (_, created) = post_user(&app, r#"{"realm":"corp","userName":"put@example.com"}"#).await;
    let id = created["id"].as_str().unwrap().to_string();
    let version = created["meta"]["version"].as_str().unwrap().to_string();
    for body in [
        format!(
            r#"{{"realm":"corp","userName":"put@example.com","{CUSTOM_URN}":{{"customAttr":"x"}}}}"#
        ),
        format!(
            r#"{{"realm":"corp","userName":"put@example.com","schemas":["urn:ietf:params:scim:schemas:core:2.0:User","{CUSTOM_URN}"]}}"#
        ),
    ] {
        let request = Request::builder()
            .method(Method::PUT)
            .uri(format!("/scim/v2/Users/{id}"))
            .header("Content-Type", "application/json")
            .header(IF_MATCH, &version)
            .body(Body::from(body))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = response_json(response).await;
        assert_eq!(
            json["schemas"],
            serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );
        assert_eq!(json["status"], "400");
        assert_eq!(json["detail"], UNSUPPORTED_ERROR);
        assert!(!json.to_string().contains(CUSTOM_URN));
    }
    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.user_name, "put@example.com");
    let get = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let get_response = app.clone().oneshot(get).await.unwrap();
    assert_eq!(
        get_response.headers().get(ETAG).unwrap().to_str().unwrap(),
        version,
        "rejected PUT must not change the version"
    );
}

#[tokio::test]
async fn scim_bulk_rejects_unsupported_user_extensions() {
    let (app, repo, _path) = setup_with_store().await;
    let before = repo.list_scim_users(&"corp".into()).await.unwrap().len();
    let bulk = format!(
        r#"{{"schemas":["{BULK_REQUEST_SCHEMA}"],"failOnErrors":0,"Operations":[{{"method":"POST","path":"/Users","bulkId":"bad","data":{{"realm":"corp","userName":"bulk-custom@example.com","{CUSTOM_URN}":{{"customAttr":"x"}}}}}},{{"method":"POST","path":"/Users","bulkId":"good","data":{{"realm":"corp","userName":"bulk-ok@example.com"}}}}]}}"#
    );
    let request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(bulk))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = response_json(response).await;
    assert_eq!(json["Operations"][0]["status"], "400");
    assert_eq!(
        json["Operations"][0]["response"]["detail"],
        format!("bad request: {UNSUPPORTED_ERROR}")
    );
    assert!(!json.to_string().contains(CUSTOM_URN));
    assert_eq!(json["Operations"][1]["status"], "201");
    let users = repo.list_scim_users(&"corp".into()).await.unwrap();
    assert_eq!(users.len(), before + 1);
    assert!(users.iter().any(|u| u.user_name == "bulk-ok@example.com"));
    assert!(
        users
            .iter()
            .all(|u| u.user_name != "bulk-custom@example.com"),
        "rejected Bulk user must persist nothing"
    );
}

#[tokio::test]
async fn scim_patch_rejects_custom_extension_without_partial_mutation() {
    let (app, repo, _path) = setup_with_store().await;
    let (_, created) = post_user(&app, r#"{"realm":"corp","userName":"patch@example.com"}"#).await;
    let id = created["id"].as_str().unwrap().to_string();
    let version = created["meta"]["version"].as_str().unwrap().to_string();

    let custom_path = format!(
        r#"{{"Operations":[{{"op":"replace","path":"userName","value":"changed@example.com"}},{{"op":"replace","path":"{CUSTOM_URN}:customAttr","value":"x"}}]}}"#
    );
    let request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .header(IF_MATCH, &version)
        .body(Body::from(custom_path))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let json = response_json(response).await;
    assert_scim_error_body(&json, Some(UNSUPPORTED_ERROR));
    assert!(!json.to_string().contains(CUSTOM_URN));

    let pathless = format!(
        r#"{{"Operations":[{{"op":"replace","path":"userName","value":"changed@example.com"}},{{"op":"add","value":{{"{CUSTOM_URN}":{{"customAttr":"x"}}}}}}]}}"#
    );
    let request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .header(IF_MATCH, &version)
        .body(Body::from(pathless))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let json = response_json(response).await;
    assert!(!json.to_string().contains(CUSTOM_URN));

    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.user_name, "patch@example.com");
    let get = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let get_response = app.oneshot(get).await.unwrap();
    assert_eq!(
        get_response.headers().get(ETAG).unwrap().to_str().unwrap(),
        version,
        "rejected PATCH must not change the version"
    );
}
