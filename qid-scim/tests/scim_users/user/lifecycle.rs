use super::*;

#[tokio::test]
async fn scim_user_can_be_created_read_patched_and_deleted() {
    let app = setup().await;
    let create_body = r#"{"realm":"corp","externalId":"hr-1","userName":"alice@example.com","name":{"givenName":"Alice"},"emails":[{"value":"alice@example.com"}],"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"Engineering","employeeNumber":"E123"},"active":true}"#;
    let create = |accept: &str| {
        Request::builder()
            .method(Method::POST)
            .uri("/scim/v2/Users")
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, accept)
            .body(Body::from(create_body))
            .unwrap()
    };
    let rejected = send(&app, create("text/html")).await;
    assert_eq!(rejected.status(), StatusCode::NOT_ACCEPTABLE);
    // A rejected write must not reserve the username or external ID.
    let create_response = send(&app, create("application/json")).await;
    assert_eq!(create_response.headers()[CONTENT_TYPE], "application/json");
    let created = response_json(create_response).await;
    let id = created["id"].as_str().unwrap().to_string();
    let uri = format!("/scim/v2/Users/{id}");
    let created_version = created["meta"]["version"].as_str().unwrap().to_string();
    assert!(
        created["schemas"]
            .as_array()
            .unwrap()
            .contains(&Value::String(ENTERPRISE_USER_SCHEMA.to_string()))
    );
    assert_eq!(created[ENTERPRISE_USER_SCHEMA]["department"], "Engineering");

    let (etag, _) = ok_etag(&app, &uri).await;
    assert_eq!(etag, created_version);

    let (_, patched) = custom_user_request(
        &app,
        Method::PATCH,
        &uri,
        json!({"Operations": [
            {"op": "replace", "path": "active", "value": false},
            {"op": "replace", "path": "userName", "value": "alice2@example.com"},
            {"op": "replace", "path": format!("{ENTERPRISE_USER_SCHEMA}:department"), "value": "Platform"}
        ]}),
        Some(&created_version),
        StatusCode::OK,
    )
    .await;
    assert_eq!(patched["userName"], "alice2@example.com");
    assert_eq!(patched["active"], false);
    assert_eq!(patched[ENTERPRISE_USER_SCHEMA]["department"], "Platform");
    assert_eq!(patched[ENTERPRISE_USER_SCHEMA]["employeeNumber"], "E123");
    let patched_version = patched["meta"]["version"].as_str().unwrap().to_string();
    assert_ne!(patched_version, created_version);

    // A stale If-Match is rejected for writes and deletes, and changes nothing.
    let stale_patch = json!({"Operations": [{"op": "replace", "path": "active", "value": true}]});
    custom_user_request(
        &app,
        Method::PATCH,
        &uri,
        stale_patch,
        Some(&created_version),
        StatusCode::PRECONDITION_FAILED,
    )
    .await;
    assert_eq!(
        delete_request(&app, &uri, Some(&created_version))
            .await
            .status(),
        StatusCode::PRECONDITION_FAILED
    );
    custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await;

    // `hard_delete=false` is the qid-specific soft delete: the resource stays
    // readable as inactive. A 204 carries no representation even when the
    // client does not accept JSON.
    let soft_delete = send(
        &app,
        Request::builder()
            .method(Method::DELETE)
            .uri(format!("{uri}?hard_delete=false"))
            .header(IF_MATCH, &patched_version)
            .header(ACCEPT, "text/html")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_no_content(soft_delete).await;
    let (_, soft_deleted) =
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await;
    assert_eq!(soft_deleted["active"], false);
    let soft_deleted_version = soft_deleted["meta"]["version"]
        .as_str()
        .unwrap()
        .to_string();

    for (query, detail) in [
        (
            "hard_delete%5B%5D=true",
            "malformed hard_delete query parameter",
        ),
        (
            "hard_delete.foo=true",
            "malformed hard_delete query parameter",
        ),
        (
            "hard_delete%5D=true",
            "malformed hard_delete query parameter",
        ),
        (
            "hard_delete=maybe",
            "hard_delete query parameter must be true or false",
        ),
        (
            "hard_delete=true&hard_delete=false",
            "hard_delete query parameter must appear once",
        ),
    ] {
        let response =
            delete_request(&app, &format!("{uri}?{query}"), Some(&soft_deleted_version)).await;
        assert_scim_bad_request(response, Some(detail)).await;
    }
    let (_, unchanged) =
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await;
    assert_eq!(unchanged["active"], false);
    assert_eq!(unchanged["meta"]["version"], soft_deleted_version.as_str());

    // A stale conditional hard delete must not remove the soft-deleted row.
    assert_eq!(
        delete_request(
            &app,
            &format!("{uri}?hard_delete=true"),
            Some(&created_version)
        )
        .await
        .status(),
        StatusCode::PRECONDITION_FAILED
    );

    // A plain DELETE hard-deletes by default; unknown query parameters are ignored.
    let response = delete_request(
        &app,
        &format!("{uri}?trace=kept"),
        Some(&soft_deleted_version),
    )
    .await;
    assert_no_content(response).await;

    // Explicit `hard_delete=true` still hard-deletes.
    let second = create_user(
        &app,
        r#"{"realm":"corp","userName":"alice-hard@example.com","active":true}"#,
    )
    .await;
    let second_id = second["id"].as_str().unwrap().to_string();
    let second_version = second["meta"]["version"].as_str().unwrap().to_string();
    let response = delete_request(
        &app,
        &format!("/scim/v2/Users/{second_id}?hard_delete=true&trace=kept"),
        Some(&second_version),
    )
    .await;
    assert_no_content(response).await;

    for gone in [&id, &second_id] {
        assert_scim_not_found_response(
            get_request(&app, &format!("/scim/v2/Users/{gone}")).await,
            gone,
        )
        .await;
    }
}

#[tokio::test]
async fn scim_user_get_rejects_malformed_projection_keys() {
    let app = setup().await;
    let created = create_user(
        &app,
        r#"{"realm":"corp","userName":"projection-query@example.test","emails":[{"value":"private@example.test"}]}"#,
    )
    .await;
    let id = created["id"].as_str().unwrap();
    let item = format!("/scim/v2/Users/{id}");

    for uri in [
        "/scim/v2/Users?realm=corp&excludedAttributes%5B%5D=emails".to_string(),
        format!("{item}?excludedAttributes%5B%5D=emails"),
        "/scim/v2/Users?realm=corp&EXCLUDEDATTRIBUTES%5B%5D=emails".to_string(),
        "/scim/v2/Users?realm=corp&excludedAttributes%5D=emails".to_string(),
        format!("{item}?EXCLUDEDATTRIBUTES%5B%5D=emails"),
        "/scim/v2/Users?realm=corp&attributes=userName&ATTRIBUTES=emails".to_string(),
        format!("{item}?excludedAttributes=emails&EXCLUDEDATTRIBUTES=userName"),
    ] {
        assert_scim_bad_request(get_request(&app, &uri).await, None).await;
    }

    assert_scim_bad_request(
        get_request(&app, &format!("{item}?attributes=notAUserAttribute")).await,
        Some("unsupported SCIM User attribute selection path"),
    )
    .await;

    // Projection parameter names are case-insensitive and unknown query
    // parameters are ignored, on the collection and the item route alike.
    for query in [
        "EXCLUDEDATTRIBUTES=emails&other=ignored",
        "ATTRIBUTES=userName&other=ignored",
    ] {
        let listed = get_json(&app, &format!("/scim/v2/Users?realm=corp&{query}"), None).await;
        assert_eq!(
            listed["Resources"][0]["userName"],
            "projection-query@example.test"
        );
        assert!(listed["Resources"][0].get("emails").is_none());
        let single = get_json(&app, &format!("{item}?{query}"), None).await;
        assert_eq!(single["userName"], "projection-query@example.test");
        assert!(single.get("emails").is_none());
    }
}

#[tokio::test]
async fn scim_user_nested_subattribute_names_are_case_insensitive_and_canonicalized() {
    let app = setup().await;
    let create = realm_request(
        &app,
        Method::POST,
        "Users",
        "corp",
        json!({
            "userName": "case-names@example.test",
            "name": { "GivenName": "Ada", "FAMILYNAME": "Lovelace" },
            "emails": [{ "VALUE": "ada@example.test", "TYPE": "work", "PRIMARY": true }]
        }),
    )
    .await;
    assert_eq!(create.status(), StatusCode::CREATED);
    let created = response_json(create).await;
    assert_eq!(
        created["name"],
        json!({ "givenName": "Ada", "familyName": "Lovelace" })
    );
    assert_eq!(
        created["emails"],
        json!([{ "value": "ada@example.test", "type": "work", "primary": true }])
    );
    let user_path = format!("Users/{}", created["id"].as_str().unwrap());

    let put = realm_request(
        &app,
        Method::PUT,
        &user_path,
        "corp",
        json!({
            "userName": "case-names@example.test",
            "name": { "mIdDlEnAmE": "Byron" },
            "emails": [{ "VaLuE": "put@example.test", "Display": "Work" }]
        }),
    )
    .await;
    assert_eq!(put.status(), StatusCode::OK);
    let replaced = response_json(put).await;
    assert_eq!(replaced["name"], json!({ "middleName": "Byron" }));
    assert_eq!(
        replaced["emails"],
        json!([{ "value": "put@example.test", "display": "Work" }])
    );

    let patch = realm_request(
        &app,
        Method::PATCH,
        &user_path,
        "corp",
        json!({ "Operations": [{
            "op": "replace",
            "value": {
                "name": { "FORMATTED": "Countess" },
                "emails": [{ "vAlUe": "patch@example.test", "PRIMARY": true }]
            }
        }] }),
    )
    .await;
    assert_eq!(patch.status(), StatusCode::OK);
    let patched = response_json(patch).await;
    assert_eq!(
        patched["name"],
        json!({ "middleName": "Byron", "formatted": "Countess" })
    );
    assert_eq!(
        patched["emails"],
        json!([{ "value": "patch@example.test", "primary": true }])
    );

    let bulk = version_test_bulk(
        &app,
        json!({ "Operations": [{
            "method": "PATCH",
            "path": format!("/{user_path}"),
            "version": patched["meta"]["version"],
            "data": { "Operations": [
                { "op": "replace", "path": "name", "value": { "FAMILYNAME": "King" } },
                { "op": "replace", "path": "emails", "value": [{ "VALUE": "bulk@example.test", "DISPLAY": "Office" }] }
            ] }
        }] }),
    )
    .await;
    assert_eq!(bulk["Operations"][0]["status"], "200");
    assert_eq!(
        bulk["Operations"][0]["response"]["name"],
        json!({
            "middleName": "Byron",
            "formatted": "Countess",
            "familyName": "King"
        })
    );
    assert_eq!(
        bulk["Operations"][0]["response"]["emails"],
        json!([{ "value": "bulk@example.test", "display": "Office" }])
    );

    // Two spellings of the same subattribute in one object are a client error,
    // not a silent last-one-wins.
    for body in [
        json!({
            "userName": "duplicate-name-case@example.test",
            "name": { "givenName": "Ada", "GIVENNAME": "Augusta" }
        }),
        json!({
            "userName": "duplicate-email-case@example.test",
            "emails": [{ "value": "one@example.test", "VALUE": "two@example.test" }]
        }),
    ] {
        let duplicate = realm_request(&app, Method::POST, "Users", "corp", body).await;
        assert_eq!(duplicate.status(), StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn scim_lifecycle_mutations_do_not_touch_login_records() {
    let (app, repo, _store_path) = setup_with_store().await;
    // A SCIM-provisioned user and a login identity sharing the same name.
    let created = create_user(&app, r#"{"realm":"corp","userName":"leaver@example.com"}"#).await;
    let scim_id = created["id"].as_str().unwrap().to_string();

    repo.create_user(&User {
        id: "login-user-1".to_string(),
        realm_id: "corp".to_string(),
        email: Some("leaver@example.com".to_string()),
        email_verified: true,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    repo.create_session(&Session {
        id: "session-1".to_string(),
        realm_id: "corp".to_string(),
        user_id: "login-user-1".to_string(),
        auth_time: 1_700_000_000,
        acr: None,
        amr: vec![],
        idle_expires_at: 1_800_000_000,
        absolute_expires_at: 1_800_000_000,
        revoked: false,
        created_at: 1_700_000_000,
        cnf: None,
    })
    .await
    .unwrap();
    repo.create_access_token(&AccessToken {
        jti: "token-1".to_string(),
        family_id: None,
        user_id: "login-user-1".to_string(),
        client_id: "client-1".to_string(),
        client_registration_id: None,
        realm_id: "corp".to_string(),
        scopes: vec!["openid".to_string()],
        audience: vec![],
        resource: vec![],
        authorization_details: None,
        cnf: None,
        auth_time: None,
        acr: None,
        amr: vec![],
        nonce: None,
        sender_constraint: None,
        pairwise_subject: None,
        token_format: Default::default(),
        expires_at: 1_800_000_000,
        revoked: false,
        issued_at: 1_700_000_000,
    })
    .await
    .unwrap();

    // Deactivate via SCIM PATCH, then soft-delete the SCIM user.
    let uri = format!("/scim/v2/Users/{scim_id}");
    custom_user_request(
        &app,
        Method::PATCH,
        &uri,
        json!({"Operations": [{"op": "replace", "path": "active", "value": false}]}),
        None,
        StatusCode::OK,
    )
    .await;
    let response = delete_request(&app, &format!("{uri}?hard_delete=false"), None).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    // The SCIM registry reflects the lifecycle change (explicit
    // `hard_delete=false` is the qid-specific soft delete that deactivates
    // but retains the record) ...
    let scim_user = repo.get_scim_user(&scim_id).await.unwrap().unwrap();
    assert!(!scim_user.active);
    // ... while the login identity, session, and token are untouched:
    // inbound SCIM is an isolated provisioning registry with no login
    // binding, not an implicit session/token revocation authority.
    assert!(repo.get_user_by_id("login-user-1").await.unwrap().is_some());
    assert!(
        !repo
            .get_session("session-1")
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    assert!(
        !repo
            .get_access_token("token-1")
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
}
