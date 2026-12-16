use super::support::*;
use qid_core::models::{AccessToken, Session};

#[tokio::test]
async fn scim_user_can_be_created_read_patched_and_deleted() {
    let app = setup().await;
    let create_request = |accept| {
        Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Users")
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT, accept)
        .body(Body::from(
            r#"{"realm":"corp","externalId":"hr-1","userName":"alice@example.com","name":{"givenName":"Alice"},"emails":[{"value":"alice@example.com"}],"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"Engineering","employeeNumber":"E123"},"active":true}"#,
        ))
        .unwrap()
    };
    let rejected = app
        .clone()
        .oneshot(create_request("text/html"))
        .await
        .unwrap();
    assert_eq!(rejected.status(), StatusCode::NOT_ACCEPTABLE);
    // A rejected write must not reserve the username or external ID.
    let create_response = app
        .clone()
        .oneshot(create_request("application/json"))
        .await
        .unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    assert_eq!(create_response.headers()[CONTENT_TYPE], "application/json");
    let create_etag = create_response.headers()[ETAG].clone();
    let created = response_json(create_response).await;
    let id = created["id"].as_str().unwrap();
    let created_version = created["meta"]["version"].as_str().unwrap().to_string();
    assert_eq!(create_etag, created_version.as_str());
    assert!(
        created["schemas"]
            .as_array()
            .unwrap()
            .contains(&serde_json::Value::String(
                ENTERPRISE_USER_SCHEMA.to_string()
            ))
    );
    assert_eq!(created[ENTERPRISE_USER_SCHEMA]["department"], "Engineering");

    let get_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let get_response = app.clone().oneshot(get_request).await.unwrap();
    assert_eq!(get_response.status(), StatusCode::OK);
    let get_etag = get_response.headers().get(ETAG).unwrap().to_str().unwrap();
    assert_eq!(get_etag, created_version);

    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .header(IF_MATCH, created_version.as_str())
        .body(Body::from(
            r#"{"Operations":[{"op":"replace","path":"active","value":false},{"op":"replace","path":"userName","value":"alice2@example.com"},{"op":"replace","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department","value":"Platform"}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let patched = response_json(patch_response).await;
    assert_eq!(patched["userName"], "alice2@example.com");
    assert_eq!(patched["active"], false);
    assert_eq!(patched[ENTERPRISE_USER_SCHEMA]["department"], "Platform");
    assert_eq!(patched[ENTERPRISE_USER_SCHEMA]["employeeNumber"], "E123");
    let patched_version = patched["meta"]["version"].as_str().unwrap();
    assert_ne!(patched_version, created_version);

    let stale_patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .header(IF_MATCH, created_version.as_str())
        .body(Body::from(
            r#"{"Operations":[{"op":"replace","path":"active","value":true}]}"#,
        ))
        .unwrap();
    let stale_patch_response = app.clone().oneshot(stale_patch_request).await.unwrap();
    assert_eq!(
        stale_patch_response.status(),
        StatusCode::PRECONDITION_FAILED
    );

    // A stale conditional delete must not remove the resource.
    let stale_delete_request = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/scim/v2/Users/{id}"))
        .header(IF_MATCH, created_version.as_str())
        .body(Body::empty())
        .unwrap();
    let stale_delete_response = app.clone().oneshot(stale_delete_request).await.unwrap();
    assert_eq!(
        stale_delete_response.status(),
        StatusCode::PRECONDITION_FAILED
    );

    let still_present_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let still_present_response = app.clone().oneshot(still_present_request).await.unwrap();
    assert_eq!(still_present_response.status(), StatusCode::OK);

    // Explicit `hard_delete=false` keeps the qid-specific soft-deprovision behavior:
    // the resource stays readable as inactive.
    let soft_delete_request = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/scim/v2/Users/{id}?hard_delete=false"))
        .header(IF_MATCH, patched_version)
        .header(ACCEPT, "text/html")
        .body(Body::empty())
        .unwrap();
    let soft_delete_response = app.clone().oneshot(soft_delete_request).await.unwrap();
    assert_eq!(soft_delete_response.status(), StatusCode::NO_CONTENT);
    assert!(!soft_delete_response.headers().contains_key(CONTENT_TYPE));
    assert!(
        soft_delete_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );

    let soft_deleted_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let soft_deleted_response = app.clone().oneshot(soft_deleted_request).await.unwrap();
    assert_eq!(soft_deleted_response.status(), StatusCode::OK);
    let soft_deleted = response_json(soft_deleted_response).await;
    assert_eq!(soft_deleted["active"], false);
    let soft_deleted_version = soft_deleted["meta"]["version"].as_str().unwrap();

    for (malformed_query, detail) in [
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
        let malformed_request = Request::builder()
            .method(Method::DELETE)
            .uri(format!("/scim/v2/Users/{id}?{malformed_query}"))
            .header(IF_MATCH, soft_deleted_version)
            .body(Body::empty())
            .unwrap();
        let malformed_response = app.clone().oneshot(malformed_request).await.unwrap();
        assert_scim_bad_request(malformed_response, Some(detail)).await;
    }

    let unchanged_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let unchanged_response = app.clone().oneshot(unchanged_request).await.unwrap();
    assert_eq!(unchanged_response.status(), StatusCode::OK);
    let unchanged = response_json(unchanged_response).await;
    assert_eq!(unchanged["active"], false);
    assert_eq!(unchanged["meta"]["version"], soft_deleted_version);

    // A stale conditional hard delete must not remove the soft-deleted row.
    // `created_version` is genuinely stale: the later PATCH changed `userName`.
    let stale_hard_delete_request = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/scim/v2/Users/{id}?hard_delete=true"))
        .header(IF_MATCH, created_version.as_str())
        .body(Body::empty())
        .unwrap();
    let stale_hard_delete_response = app
        .clone()
        .oneshot(stale_hard_delete_request)
        .await
        .unwrap();
    assert_eq!(
        stale_hard_delete_response.status(),
        StatusCode::PRECONDITION_FAILED
    );

    // Plain DELETE removes the SCIM resource by default.
    let default_delete_request = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/scim/v2/Users/{id}?trace=kept"))
        .header(IF_MATCH, soft_deleted_version)
        .body(Body::empty())
        .unwrap();
    let default_delete_response = app.clone().oneshot(default_delete_request).await.unwrap();
    assert_eq!(default_delete_response.status(), StatusCode::NO_CONTENT);

    // Explicit `hard_delete=true` still hard-deletes.
    let second_create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Users")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","userName":"alice-hard@example.com","active":true}"#,
        ))
        .unwrap();
    let second_create_response = app.clone().oneshot(second_create_request).await.unwrap();
    assert_eq!(second_create_response.status(), StatusCode::CREATED);
    let second_created = response_json(second_create_response).await;
    let second_id = second_created["id"].as_str().unwrap();
    let second_version = second_created["meta"]["version"].as_str().unwrap();
    let hard_delete_request = Request::builder()
        .method(Method::DELETE)
        .uri(format!(
            "/scim/v2/Users/{second_id}?hard_delete=true&trace=kept"
        ))
        .header(IF_MATCH, second_version)
        .body(Body::empty())
        .unwrap();
    let hard_delete_response = app.clone().oneshot(hard_delete_request).await.unwrap();
    assert_eq!(hard_delete_response.status(), StatusCode::NO_CONTENT);

    let missing_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let missing_response = app.clone().oneshot(missing_request).await.unwrap();
    assert_eq!(missing_response.status(), StatusCode::NOT_FOUND);

    let second_missing_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{second_id}"))
        .body(Body::empty())
        .unwrap();
    let second_missing_response = app.oneshot(second_missing_request).await.unwrap();
    assert_eq!(second_missing_response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn scim_user_get_rejects_malformed_projection_keys() {
    use serde_json::json;

    let app = setup().await;
    let (_, created) = custom_user_request(
        &app,
        Method::POST,
        "/scim/v2/Users",
        json!({
            "realm": "corp",
            "userName": "projection-query@example.test",
            "emails": [{"value": "private@example.test"}]
        }),
        None,
        StatusCode::CREATED,
    )
    .await;
    let id = created["id"].as_str().unwrap();
    let item = format!("/scim/v2/Users/{id}");

    for uri in [
        "/scim/v2/Users?realm=corp&excludedAttributes%5B%5D=emails",
        &format!("{item}?excludedAttributes%5B%5D=emails"),
        "/scim/v2/Users?realm=corp&EXCLUDEDATTRIBUTES%5B%5D=emails",
        "/scim/v2/Users?realm=corp&excludedAttributes%5D=emails",
        &format!("{item}?EXCLUDEDATTRIBUTES%5B%5D=emails"),
        "/scim/v2/Users?realm=corp&attributes=userName&ATTRIBUTES=emails",
        &format!("{item}?excludedAttributes=emails&EXCLUDEDATTRIBUTES=userName"),
    ] {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_scim_bad_request(response, None).await;
    }

    let unsupported = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("{item}?attributes=notAUserAttribute"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_scim_bad_request(
        unsupported,
        Some("unsupported SCIM User attribute selection path"),
    )
    .await;

    let list = get_json(
        &app,
        "/scim/v2/Users?realm=corp&EXCLUDEDATTRIBUTES=emails&other=ignored",
        None,
    )
    .await;
    assert!(list["Resources"][0].get("emails").is_none());
    let item_response = get_json(
        &app,
        &format!("{item}?EXCLUDEDATTRIBUTES=emails&other=ignored"),
        None,
    )
    .await;
    assert!(item_response.get("emails").is_none());

    let selected = get_json(
        &app,
        "/scim/v2/Users?realm=corp&ATTRIBUTES=userName&other=ignored",
        None,
    )
    .await;
    assert_eq!(
        selected["Resources"][0]["userName"],
        "projection-query@example.test"
    );
    assert!(selected["Resources"][0].get("emails").is_none());
    let selected = get_json(
        &app,
        &format!("{item}?ATTRIBUTES=userName&other=ignored"),
        None,
    )
    .await;
    assert_eq!(selected["userName"], "projection-query@example.test");
    assert!(selected.get("emails").is_none());
}

#[tokio::test]
async fn scim_user_nested_subattribute_names_are_case_insensitive_and_canonicalized() {
    use serde_json::json;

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
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Users")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","userName":"leaver@example.com"}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let created = response_json(create_response).await;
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

    // Deactivate via SCIM PATCH, then delete the SCIM user.
    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{scim_id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"Operations":[{"op":"replace","path":"active","value":false}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let delete_request = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/scim/v2/Users/{scim_id}?hard_delete=false"))
        .body(Body::empty())
        .unwrap();
    let delete_response = app.clone().oneshot(delete_request).await.unwrap();
    assert_eq!(delete_response.status(), StatusCode::NO_CONTENT);

    // The SCIM registry reflects the lifecycle change (explicit
    // `hard_delete=false` is the qid-specific soft delete that deactivates
    // but retains the record) ...
    let scim_user = repo.get_scim_user(&scim_id).await.unwrap().unwrap();
    assert!(!scim_user.active);
    // ... while the login identity, session, and token are untouched:
    // inbound SCIM is an isolated provisioning registry with no login
    // binding, not an implicit session/token revocation authority.
    assert!(repo.get_user_by_id("login-user-1").await.unwrap().is_some());
    let session = repo.get_session("session-1").await.unwrap().unwrap();
    assert!(!session.revoked);
    let token = repo.get_access_token("token-1").await.unwrap().unwrap();
    assert!(!token.revoked);
}

#[tokio::test]
async fn scim_owned_external_id_is_immutable_and_reconciles_with_directory_sync() {
    let (app, repo, _store_path) = setup_with_store().await;
    const DN: &str = "uid=alice,ou=people,dc=example,dc=com";
    const OWNER: &str = "provider-a";

    // Create an unowned user, then mark it provider-owned like directory sync would.
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Users")
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"realm":"corp","externalId":"{DN}","userName":"alice@example.com"}}"#,
        )))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let created = response_json(create_response).await;
    let id = created["id"].as_str().unwrap().to_string();
    assert!(created.get("directory_provider_id").is_none());
    assert!(created.get("directoryProviderId").is_none());

    let mut owned = repo.get_scim_user(&id).await.unwrap().unwrap();
    owned.directory_provider_id = Some(OWNER.to_string());
    repo.update_scim_user(&owned).await.unwrap();

    // PUT with a different externalId must fail closed with 409 and change nothing.
    let put_changed = Request::builder()
        .method(Method::PUT)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","externalId":"uid=eve,ou=people,dc=example,dc=com","userName":"alice@example.com"}"#,
        ))
        .unwrap();
    let put_changed_response = app.clone().oneshot(put_changed).await.unwrap();
    assert_eq!(put_changed_response.status(), StatusCode::CONFLICT);
    let put_changed_body = response_json(put_changed_response).await;
    assert!(
        put_changed_body["error"]
            .as_str()
            .unwrap()
            .starts_with("conflict:"),
        "unexpected error body: {put_changed_body}"
    );
    assert!(
        !put_changed_body["error"].as_str().unwrap().contains(OWNER),
        "internal provider ownership must not be disclosed: {put_changed_body}"
    );

    // PATCH replace/add with a different externalId must fail closed.
    for op in ["add", "replace"] {
        let patch_changed = Request::builder()
            .method(Method::PATCH)
            .uri(format!("/scim/v2/Users/{id}"))
            .header("Content-Type", "application/json")
            .body(Body::from(format!(
                r#"{{"Operations":[{{"op":"{op}","path":"externalId","value":"uid=eve,ou=people,dc=example,dc=com"}}]}}"#,
            )))
            .unwrap();
        let patch_response = app.clone().oneshot(patch_changed).await.unwrap();
        assert_eq!(patch_response.status(), StatusCode::CONFLICT, "op {op}");
        let patch_body = response_json(patch_response).await;
        assert!(
            patch_body["error"]
                .as_str()
                .unwrap()
                .starts_with("conflict:"),
            "unexpected error body for {op}: {patch_body}"
        );
        assert!(
            !patch_body["error"].as_str().unwrap().contains(OWNER),
            "internal provider ownership must not be disclosed: {patch_body}"
        );
    }

    // PATCH remove must fail closed.
    let patch_remove = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"Operations":[{"op":"remove","path":"externalId"}]}"#,
        ))
        .unwrap();
    let patch_remove_response = app.clone().oneshot(patch_remove).await.unwrap();
    assert_eq!(patch_remove_response.status(), StatusCode::CONFLICT);
    let patch_remove_body = response_json(patch_remove_response).await;
    assert!(
        patch_remove_body["error"]
            .as_str()
            .unwrap()
            .starts_with("conflict:")
    );
    assert!(
        !patch_remove_body["error"].as_str().unwrap().contains(OWNER),
        "internal provider ownership must not be disclosed: {patch_remove_body}"
    );

    // Rejections must not mutate the stored row.
    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.external_id.as_deref(), Some(DN));
    assert_eq!(stored.directory_provider_id.as_deref(), Some(OWNER));
    assert_eq!(stored.user_name, "alice@example.com");

    // Identical round-trips are allowed and keep the stored DN.
    let put_equal = Request::builder()
        .method(Method::PUT)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"realm":"corp","externalId":"{DN}","userName":"alice@example.com"}}"#,
        )))
        .unwrap();
    let put_equal_response = app.clone().oneshot(put_equal).await.unwrap();
    assert_eq!(put_equal_response.status(), StatusCode::OK);
    let put_equal_body = response_json(put_equal_response).await;
    assert_eq!(put_equal_body["externalId"], DN);
    assert!(put_equal_body.get("directory_provider_id").is_none());
    assert!(put_equal_body.get("directoryProviderId").is_none());

    for op in ["add", "replace"] {
        let patch_equal = Request::builder()
            .method(Method::PATCH)
            .uri(format!("/scim/v2/Users/{id}"))
            .header("Content-Type", "application/json")
            .body(Body::from(format!(
                r#"{{"Operations":[{{"op":"{op}","path":"externalId","value":"{DN}"}}]}}"#,
            )))
            .unwrap();
        let patch_equal_response = app.clone().oneshot(patch_equal).await.unwrap();
        assert_eq!(patch_equal_response.status(), StatusCode::OK, "op {op}");
        let patch_equal_body = response_json(patch_equal_response).await;
        assert_eq!(patch_equal_body["externalId"], DN);
    }

    // PUT with omitted externalId preserves the owned DN and still allows
    // unrelated attribute updates.
    let put_omitted = Request::builder()
        .method(Method::PUT)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","userName":"alice-new@example.com"}"#,
        ))
        .unwrap();
    let put_omitted_response = app.clone().oneshot(put_omitted).await.unwrap();
    assert_eq!(put_omitted_response.status(), StatusCode::OK);
    let put_omitted_body = response_json(put_omitted_response).await;
    assert_eq!(put_omitted_body["externalId"], DN);
    assert_eq!(put_omitted_body["userName"], "alice-new@example.com");
    assert!(put_omitted_body.get("directory_provider_id").is_none());
    assert!(put_omitted_body.get("directoryProviderId").is_none());

    // Restore the original userName so the reconciliation check below sees the
    // owned sync key only.
    let put_restore = Request::builder()
        .method(Method::PUT)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","userName":"alice@example.com"}"#,
        ))
        .unwrap();
    let put_restore_response = app.clone().oneshot(put_restore).await.unwrap();
    assert_eq!(put_restore_response.status(), StatusCode::OK);

    // An owned row with a missing stored external_id must also fail closed:
    // SCIM cannot supply the missing raw DN.
    let missing_create = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Users")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","userName":"nodn@example.com"}"#,
        ))
        .unwrap();
    let missing_response = app.clone().oneshot(missing_create).await.unwrap();
    assert_eq!(missing_response.status(), StatusCode::CREATED);
    let missing_created = response_json(missing_response).await;
    let missing_id = missing_created["id"].as_str().unwrap().to_string();
    let mut missing_owned = repo.get_scim_user(&missing_id).await.unwrap().unwrap();
    missing_owned.directory_provider_id = Some(OWNER.to_string());
    repo.update_scim_user(&missing_owned).await.unwrap();
    let missing_patch = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{missing_id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"Operations":[{{"op":"replace","path":"externalId","value":"{DN}"}}]}}"#,
        )))
        .unwrap();
    let missing_patch_response = app.clone().oneshot(missing_patch).await.unwrap();
    assert_eq!(missing_patch_response.status(), StatusCode::CONFLICT);
    let missing_put = Request::builder()
        .method(Method::PUT)
        .uri(format!("/scim/v2/Users/{missing_id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"realm":"corp","externalId":"{DN}","userName":"nodn@example.com"}}"#,
        )))
        .unwrap();
    let missing_put_response = app.clone().oneshot(missing_put).await.unwrap();
    assert_eq!(missing_put_response.status(), StatusCode::CONFLICT);
    let missing_stored = repo.get_scim_user(&missing_id).await.unwrap().unwrap();
    assert_eq!(missing_stored.external_id, None);
    assert_eq!(missing_stored.directory_provider_id.as_deref(), Some(OWNER));
    repo.delete_scim_user(&missing_id, None).await.unwrap();

    // Provider reconciliation still resolves the same owned row: run the real
    // directory sync after the rejected SCIM mutations and the allowed
    // unchanged/equal round trips.
    let sync_state = scim_test_state(repo.clone());
    let sync_result = qid_directory::sync_ldap_entries(
        &sync_state,
        "corp",
        OWNER,
        &[qid_directory::LdapDirectoryEntry {
            dn: DN.to_string(),
            uid: "alice@example.com".to_string(),
            mail: Some("alice@example.com".to_string()),
            display_name: Some("Alice Example".to_string()),
            department: Some("Platform".to_string()),
            manager_dn: None,
            enabled: true,
        }],
        qid_directory::LdapSyncOptions {
            deactivate_missing: false,
            synced_at: 2_000,
            plan: false,
        },
    )
    .await
    .unwrap();
    assert!(sync_result.created_user_ids.is_empty());
    assert_eq!(sync_result.updated_user_ids, vec![id.clone()]);
    assert!(sync_result.unchanged_user_ids.is_empty());
    let reconciled = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(reconciled.external_id.as_deref(), Some(DN));
    assert_eq!(reconciled.directory_provider_id.as_deref(), Some(OWNER));
    assert_eq!(reconciled.user_name, "alice@example.com");
    let users = repo.list_scim_users(&"corp".into()).await.unwrap();
    let owned_matches: Vec<_> = users
        .iter()
        .filter(|user| user.directory_provider_id.as_deref() == Some(OWNER))
        .filter(|user| user.external_id.as_deref() == Some(DN))
        .collect();
    assert_eq!(owned_matches.len(), 1);
    assert_eq!(owned_matches[0].id, id);
    assert_eq!(users.len(), 1);
}

#[tokio::test]
async fn scim_unowned_external_id_remains_mutable() {
    let (app, repo, _store_path) = setup_with_store().await;
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Users")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","externalId":"hr-1","userName":"bob@example.com"}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let created = response_json(create_response).await;
    let id = created["id"].as_str().unwrap().to_string();

    // Unowned PUT may change externalId (existing merge behavior).
    let put_request = Request::builder()
        .method(Method::PUT)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","externalId":"hr-2","userName":"bob@example.com"}"#,
        ))
        .unwrap();
    let put_response = app.clone().oneshot(put_request).await.unwrap();
    assert_eq!(put_response.status(), StatusCode::OK);
    assert_eq!(response_json(put_response).await["externalId"], "hr-2");

    // Unowned PATCH may change and then clear externalId.
    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"Operations":[{"op":"replace","path":"externalId","value":"hr-3"}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    assert_eq!(response_json(patch_response).await["externalId"], "hr-3");

    let remove_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"Operations":[{"op":"remove","path":"externalId"}]}"#,
        ))
        .unwrap();
    let remove_response = app.clone().oneshot(remove_request).await.unwrap();
    assert_eq!(remove_response.status(), StatusCode::OK);

    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.external_id, None);
    assert_eq!(stored.directory_provider_id, None);
}

#[tokio::test]
async fn scim_enterprise_deprovisioned_at_is_server_owned() {
    let (app, repo, _store_path) = setup_with_store().await;

    // Create with a forged enterprise marker: storage and response must drop it.
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Users")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","externalId":"hr-forge","userName":"forge@example.com","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"Engineering","deprovisioned_at":1050}}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let created = response_json(create_response).await;
    let id = created["id"].as_str().unwrap().to_string();
    assert_eq!(created[ENTERPRISE_USER_SCHEMA]["department"], "Engineering");
    assert!(
        created[ENTERPRISE_USER_SCHEMA]
            .get("deprovisioned_at")
            .is_none()
    );
    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.deprovisioned_at, None);
    assert!(stored.enterprise_json.get("deprovisioned_at").is_none());
    assert_eq!(stored.enterprise_json["department"], "Engineering");

    // Seed a trusted timestamp like directory sync would, with a stale forged
    // enterprise value alongside it.
    let mut trusted = stored;
    trusted.deprovisioned_at = Some(1_050);
    trusted.enterprise_json =
        serde_json::json!({"department": "Engineering", "deprovisioned_at": 9_999});
    repo.update_scim_user(&trusted).await.unwrap();

    let get_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let get_response = app.clone().oneshot(get_request).await.unwrap();
    assert_eq!(get_response.status(), StatusCode::OK);
    let fetched = response_json(get_response).await;
    assert_eq!(fetched[ENTERPRISE_USER_SCHEMA]["department"], "Engineering");
    assert_eq!(fetched[ENTERPRISE_USER_SCHEMA]["deprovisioned_at"], 1_050);
    let version_before = fetched["meta"]["version"].as_str().unwrap().to_string();

    // PUT with a different forged marker must preserve the trusted timestamp
    // while still applying unrelated enterprise attributes.
    let put_request = Request::builder()
        .method(Method::PUT)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","externalId":"hr-forge","userName":"forge@example.com","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"Platform","deprovisioned_at":9999}}"#,
        ))
        .unwrap();
    let put_response = app.clone().oneshot(put_request).await.unwrap();
    assert_eq!(put_response.status(), StatusCode::OK);
    let put_body = response_json(put_response).await;
    assert_eq!(put_body[ENTERPRISE_USER_SCHEMA]["department"], "Platform");
    assert_eq!(put_body[ENTERPRISE_USER_SCHEMA]["deprovisioned_at"], 1_050);
    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.deprovisioned_at, Some(1_050));
    assert!(stored.enterprise_json.get("deprovisioned_at").is_none());
    assert_eq!(stored.enterprise_json["department"], "Platform");

    // PATCH replace of the timestamp must not change the authority.
    let patch_forge = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            "{{\"Operations\":[{{\"op\":\"replace\",\"path\":\"{ENTERPRISE_USER_SCHEMA}:deprovisioned_at\",\"value\":7777}},{{\"op\":\"replace\",\"path\":\"{ENTERPRISE_USER_SCHEMA}:department\",\"value\":\"Research\"}}]}}"
        )))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_forge).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let patched = response_json(patch_response).await;
    assert_eq!(patched[ENTERPRISE_USER_SCHEMA]["department"], "Research");
    assert_eq!(patched[ENTERPRISE_USER_SCHEMA]["deprovisioned_at"], 1_050);
    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.deprovisioned_at, Some(1_050));
    assert!(stored.enterprise_json.get("deprovisioned_at").is_none());

    // PATCH remove of the timestamp must not clear the authority.
    let patch_remove = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            "{{\"Operations\":[{{\"op\":\"remove\",\"path\":\"{ENTERPRISE_USER_SCHEMA}:deprovisioned_at\"}}]}}"
        )))
        .unwrap();
    let patch_remove_response = app.clone().oneshot(patch_remove).await.unwrap();
    assert_eq!(patch_remove_response.status(), StatusCode::OK);
    let removed = response_json(patch_remove_response).await;
    assert_eq!(removed[ENTERPRISE_USER_SCHEMA]["deprovisioned_at"], 1_050);
    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.deprovisioned_at, Some(1_050));

    // PUT without an enterprise body preserves the timestamp.
    let put_omit = Request::builder()
        .method(Method::PUT)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .header(IF_MATCH, version_before.as_str())
        .body(Body::from(
            r#"{"realm":"corp","externalId":"hr-forge","userName":"forge2@example.com"}"#,
        ))
        .unwrap();
    // Version changed since creation, so a stale If-Match must fail; retry
    // without it to prove the merge path still preserves the timestamp.
    let stale = app.clone().oneshot(put_omit).await.unwrap();
    assert_eq!(stale.status(), StatusCode::PRECONDITION_FAILED);
    let put_retry = Request::builder()
        .method(Method::PUT)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","externalId":"hr-forge","userName":"forge2@example.com"}"#,
        ))
        .unwrap();
    let put_retry_response = app.clone().oneshot(put_retry).await.unwrap();
    assert_eq!(put_retry_response.status(), StatusCode::OK);
    let retried = response_json(put_retry_response).await;
    assert_eq!(retried[ENTERPRISE_USER_SCHEMA]["deprovisioned_at"], 1_050);
    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.deprovisioned_at, Some(1_050));
}

#[tokio::test]
async fn scim_enterprise_manager_discovery_describes_subattributes() {
    let app = setup().await;
    let schema =
        version_test_get(&app, &format!("/scim/v2/Schemas/{ENTERPRISE_USER_SCHEMA}")).await;
    let manager = schema["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|attr| attr["name"] == "manager")
        .unwrap();
    assert_eq!(manager["type"], "complex");
    assert_eq!(manager["required"], false);
    assert_eq!(manager["multiValued"], false);
    assert_eq!(manager["mutability"], "readWrite");
    let subs = manager["subAttributes"].as_array().unwrap();
    assert_eq!(subs.len(), 3);
    for (name, ty, mutability) in [
        ("value", "string", "readWrite"),
        ("$ref", "reference", "readWrite"),
        ("displayName", "string", "readOnly"),
    ] {
        let sub = subs.iter().find(|sub| sub["name"] == name).unwrap();
        assert_eq!(sub["type"], ty);
        assert_eq!(sub["mutability"], mutability);
        assert_eq!(sub["required"], false);
        assert_eq!(sub["multiValued"], false);
        assert_eq!(sub["returned"], "default");
        assert_eq!(sub["uniqueness"], "none");
        if name == "$ref" {
            assert_eq!(sub["referenceTypes"], serde_json::json!(["User"]));
        } else {
            assert_eq!(sub["caseExact"], name == "value");
        }
    }
}

#[tokio::test]
async fn scim_enterprise_manager_post_and_put_validate_writable_fields_and_ignore_display_name() {
    use serde_json::{Value, json};

    let (app, repo, path) = setup_with_store().await;
    let (_, created) = custom_user_request(
        &app,
        Method::POST,
        "/scim/v2/Users",
        json!({"realm": "corp", "userName": "report",
               (ENTERPRISE_ALIAS): {"MANAGER": {"VALUE": "m1", "$REF": "/Users/m1", "DISPLAYNAME": 7}}}),
        None,
        StatusCode::CREATED,
    )
    .await;
    let id = created["id"].as_str().unwrap();
    let uri = format!("/scim/v2/Users/{id}");
    let mut stored = repo.get_scim_user(id).await.unwrap().unwrap();
    assert_eq!(
        stored.enterprise_json,
        json!({"manager": {"value": "m1", "$ref": "/Users/m1"}})
    );
    assert_eq!(created[ENTERPRISE_USER_SCHEMA], stored.enterprise_json);

    for extension in [
        json!({"manager": []}),
        json!({"manager": {"value": 7}}),
        json!({"manager": {"$ref": "not a URI"}}),
        json!({"manager": {"unknown": "x"}}),
        json!({"manager": {"Value": "x", "value": "y"}}),
        json!({"MANAGER": {}, "manager": {}}),
    ] {
        let data =
            json!({"realm": "corp", "userName": "invalid", (ENTERPRISE_USER_SCHEMA): extension});
        for (method, target) in [
            (Method::POST, "/scim/v2/Users"),
            (Method::PUT, uri.as_str()),
        ] {
            custom_user_request(
                &app,
                method,
                target,
                data.clone(),
                None,
                StatusCode::BAD_REQUEST,
            )
            .await;
        }
    }
    assert_eq!(
        repo.list_scim_users(&"corp".into()).await.unwrap(),
        vec![stored.clone()]
    );

    stored.enterprise_json["manager.displayName"] = json!("Trusted");
    repo.update_scim_user(&stored).await.unwrap();
    let (tag, _) =
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await;
    let (_, put) = custom_user_request(
        &app, Method::PUT, &uri,
        json!({"realm": "corp", "userName": "report",
               (ENTERPRISE_USER_SCHEMA): {"department": "Engineering", "Manager": {"value": "m2", "DisplayName": "Forged"}}}),
        tag.as_deref(), StatusCode::OK,
    ).await;
    let expected =
        json!({"department": "Engineering", "manager": {"value": "m2", "displayName": "Trusted"}});
    assert_eq!(put[ENTERPRISE_USER_SCHEMA], expected);
    assert_eq!(
        repo.get_scim_user(id)
            .await
            .unwrap()
            .unwrap()
            .enterprise_json,
        expected
    );
    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_enterprise_manager_legacy_projection_and_patch_preserve_data_and_versions() {
    use serde_json::{Value, json};

    let (app, repo, path) = setup_with_store().await;
    let (_, created) = post_user(&app, r#"{"realm":"corp","userName":"legacy-report"}"#).await;
    let id = created["id"].as_str().unwrap();
    let uri = format!("/scim/v2/Users/{id}");
    let mut stored = repo.get_scim_user(id).await.unwrap().unwrap();
    stored.deprovisioned_at = Some(1050);
    stored.enterprise_json = json!({
        "department": "Research", "deprovisioned_at": 9999,
        "Manager": {"Value": "m1", "DisplayName": "Trusted", "externalId": "hr-1"},
        "manager.value": "obsolete", "MANAGER.$REF": "/Users/m1", "manager.displayName": "obsolete"
    });
    repo.update_scim_user(&stored).await.unwrap();
    let (tag, projected) =
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await;
    let mut expected = json!({"department": "Research", "manager": {
        "value": "m1", "$ref": "/Users/m1", "displayName": "Trusted", "externalId": "hr-1"
    }});
    let projected_extension = |value: &Value| {
        let mut value = value.clone();
        value["deprovisioned_at"] = json!(1050);
        value
    };
    assert_eq!(
        projected[ENTERPRISE_USER_SCHEMA],
        projected_extension(&expected)
    );
    assert_eq!(repo.get_scim_user(id).await.unwrap().unwrap(), stored);

    let qualified = ENTERPRISE_USER_SCHEMA.to_ascii_uppercase();
    let (same_tag, normalized) = custom_user_request(
        &app, Method::PATCH, &uri,
        json!({"Operations": [{"op": "replace", "path": format!("{qualified}:MaNaGeR.VaLuE"), "value": "m1"}]}),
        tag.as_deref(), StatusCode::OK,
    ).await;
    assert_eq!((same_tag, normalized), (tag.clone(), projected));
    assert_eq!(
        repo.get_scim_user(id)
            .await
            .unwrap()
            .unwrap()
            .enterprise_json,
        expected
    );

    let (next_tag, patched) = custom_user_request(
        &app,
        Method::PATCH,
        &uri,
        json!({"Operations": [
            {"op": "add", "path": "EnTeRpRiSe.MaNaGeR", "value": {"Value": "m2"}},
            {"op": "remove", "path": format!("{qualified}:MANAGER.$REF")}
        ]}),
        tag.as_deref(),
        StatusCode::OK,
    )
    .await;
    expected["manager"]["value"] = json!("m2");
    expected["manager"].as_object_mut().unwrap().remove("$ref");
    assert_ne!(next_tag, tag);
    assert_eq!(
        patched[ENTERPRISE_USER_SCHEMA],
        projected_extension(&expected)
    );

    for read_only in [
        json!({"op": "add", "path": format!("{qualified}:MANAGER.DISPLAYNAME"), "value": "forged"}),
        json!({"op": "remove", "path": "enterprise.manager.displayName"}),
        json!({"op": "replace", "path": "enterprise.manager", "value": {"DISPLAYNAME": "forged"}}),
        json!({"op": "replace", "value": {(ENTERPRISE_ALIAS): {"manager": {"displayName": "forged"}}}}),
        json!({"op": "remove", "path": "enterprise.manager"}),
        json!({"op": "remove", "path": ENTERPRISE_USER_SCHEMA}),
    ] {
        let (_, error) = custom_user_request(
            &app, Method::PATCH, &uri,
            json!({"Operations": [{"op": "replace", "path": "enterprise.manager.value", "value": "rolled back"}, read_only]}),
            next_tag.as_deref(), StatusCode::BAD_REQUEST,
        ).await;
        assert_eq!(error["scimType"], "mutability");
    }
    assert_eq!(
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await,
        (next_tag, patched)
    );
    let stored = repo.get_scim_user(id).await.unwrap().unwrap();
    assert_eq!(stored.enterprise_json, expected);
    assert_eq!(stored.deprovisioned_at, Some(1050));
    assert_eq!(stored.realm_id, "corp");
    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn scim_user_patch_add_merges_complex_attributes() {
    let app = setup().await;
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Users")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","userName":"merge@example.com","name":{"givenName":"Ada","familyName":"Lovelace"},"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"Eng","employeeNumber":"E1"}}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let created = response_json(create_response).await;
    let id = created["id"].as_str().unwrap().to_string();

    // Direct `add` on `name` merges: overlapping keys replace, the rest survive.
    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"Operations":[{"op":"add","path":"name","value":{"givenName":"Grace","middleName":"M"}}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let patched = response_json(patch_response).await;
    assert_eq!(patched["name"]["givenName"], "Grace");
    assert_eq!(patched["name"]["middleName"], "M");
    assert_eq!(patched["name"]["familyName"], "Lovelace");

    // Direct `add` on the short enterprise alias merges as well.
    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"Operations":[{"op":"add","path":"enterprise","value":{"department":"Platform","costCenter":"RND"}}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let patched = response_json(patch_response).await;
    assert_eq!(patched[ENTERPRISE_USER_SCHEMA]["department"], "Platform");
    assert_eq!(patched[ENTERPRISE_USER_SCHEMA]["costCenter"], "RND");
    assert_eq!(patched[ENTERPRISE_USER_SCHEMA]["employeeNumber"], "E1");

    // The full enterprise URN alias merges through the same path.
    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"Operations":[{{"op":"add","path":"{ENTERPRISE_USER_SCHEMA}","value":{{"organization":"Example"}}}}]}}"#
        )))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let patched = response_json(patch_response).await;
    assert_eq!(patched[ENTERPRISE_USER_SCHEMA]["organization"], "Example");
    assert_eq!(patched[ENTERPRISE_USER_SCHEMA]["department"], "Platform");
    assert_eq!(patched[ENTERPRISE_USER_SCHEMA]["employeeNumber"], "E1");
    assert_eq!(patched["name"]["familyName"], "Lovelace");

    // Bulk PATCH shares the helper: a `name` subattribute the schema does not
    // advertise is rejected instead of merged, and the record is unchanged.
    let bulk_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"schemas":["{BULK_REQUEST_SCHEMA}"],"Operations":[{{"method":"PATCH","path":"/Users/{id}","data":{{"Operations":[{{"op":"add","path":"name","value":{{"nickName":"G"}}}}]}}}}]}}"#
        )))
        .unwrap();
    let bulk_response = app.clone().oneshot(bulk_request).await.unwrap();
    assert_eq!(bulk_response.status(), StatusCode::OK);
    let bulk = response_json(bulk_response).await;
    assert_eq!(bulk["Operations"][0]["status"], "400");

    let get_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let get_response = app.clone().oneshot(get_request).await.unwrap();
    assert_eq!(get_response.status(), StatusCode::OK);
    let fetched = response_json(get_response).await;
    assert_eq!(fetched["name"]["familyName"], "Lovelace");
    assert!(fetched["name"].get("nickName").is_none());

    let bulk_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"schemas":["{BULK_REQUEST_SCHEMA}"],"Operations":[{{"method":"PATCH","path":"/Users/{id}","data":{{"Operations":[{{"op":"add","path":"{ENTERPRISE_USER_SCHEMA}","value":{{"division":"Research"}}}}]}}}}]}}"#
        )))
        .unwrap();
    let bulk_response = app.clone().oneshot(bulk_request).await.unwrap();
    assert_eq!(bulk_response.status(), StatusCode::OK);
    let bulk = response_json(bulk_response).await;
    assert_eq!(bulk["Operations"][0]["status"], "200");
    assert_eq!(
        bulk["Operations"][0]["response"][ENTERPRISE_USER_SCHEMA]["division"],
        "Research"
    );
    assert_eq!(
        bulk["Operations"][0]["response"][ENTERPRISE_USER_SCHEMA]["employeeNumber"],
        "E1"
    );

    // Whole-complex `replace` updates supplied subattributes and preserves omissions.
    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"Operations":[{"op":"replace","path":"name","value":{"givenName":"Solo"}}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let patched = response_json(patch_response).await;
    assert_eq!(
        patched["name"],
        serde_json::json!({
            "givenName": "Solo",
            "middleName": "M",
            "familyName": "Lovelace"
        })
    );

    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"Operations":[{{"op":"replace","path":"{ENTERPRISE_USER_SCHEMA}","value":{{"department":"Solo"}}}}]}}"#
        )))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let patched = response_json(patch_response).await;
    assert_eq!(
        patched[ENTERPRISE_USER_SCHEMA],
        serde_json::json!({
            "department": "Solo",
            "costCenter": "RND",
            "employeeNumber": "E1",
            "organization": "Example",
            "division": "Research"
        })
    );

    // Malformed `add` values fail closed and keep stored fields.
    let before_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let before_response = app.clone().oneshot(before_request).await.unwrap();
    assert_eq!(before_response.status(), StatusCode::OK);
    let before = response_json(before_response).await;
    let before_version = before["meta"]["version"].as_str().unwrap().to_string();

    for body in [
        r#"{"Operations":[{"op":"add","path":"name","value":"oops"}]}"#.to_string(),
        format!(
            r#"{{"Operations":[{{"op":"add","path":"{ENTERPRISE_USER_SCHEMA}","value":["oops"]}}]}}"#
        ),
        r#"{"Operations":[{"op":"add","path":"enterprise"}]}"#.to_string(),
    ] {
        let patch_request = Request::builder()
            .method(Method::PATCH)
            .uri(format!("/scim/v2/Users/{id}"))
            .header("Content-Type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let patch_response = app.clone().oneshot(patch_request).await.unwrap();
        assert_scim_bad_request(patch_response, None).await;
    }

    let after_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let after_response = app.oneshot(after_request).await.unwrap();
    assert_eq!(after_response.status(), StatusCode::OK);
    let after = response_json(after_response).await;
    assert_eq!(after["name"], before["name"]);
    assert_eq!(
        after[ENTERPRISE_USER_SCHEMA],
        before[ENTERPRISE_USER_SCHEMA]
    );
    assert_eq!(after["meta"]["version"], before_version);
}

#[tokio::test]
async fn scim_user_create_and_put_keep_only_last_primary_email() {
    let app = setup().await;
    let assert_last_primary = |user: &serde_json::Value| {
        let flags = user["emails"]
            .as_array()
            .unwrap()
            .iter()
            .map(|email| email["primary"].as_bool().unwrap_or(false))
            .collect::<Vec<_>>();
        assert_eq!(flags, vec![false, true]);
    };

    let (status, created) = post_user(
        &app,
        r#"{"realm":"corp","userName":"primary@example.test","emails":[{"value":"first@example.test","primary":true},{"value":"last@example.test","primary":true}]}"#,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_last_primary(&created);
    let id = created["id"].as_str().unwrap();
    let version = created["meta"]["version"].as_str().unwrap();

    assert_last_primary(&get_user_resource(&app, id).await);

    let put = Request::builder()
        .method(Method::PUT)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .header(IF_MATCH, version)
        .body(Body::from(
            r#"{"realm":"corp","userName":"primary@example.test","emails":[{"value":"put-first@example.test","primary":true},{"value":"put-last@example.test","primary":true}]}"#,
        ))
        .unwrap();
    let response = app.clone().oneshot(put).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let replaced = response_json(response).await;
    assert_last_primary(&replaced);
    let persisted = get_user_resource(&app, id).await;
    assert_eq!(persisted["emails"][0]["value"], "put-first@example.test");
    assert_eq!(persisted["emails"][1]["value"], "put-last@example.test");
    assert_last_primary(&persisted);

    let preserved_version = replaced["meta"]["version"].as_str().unwrap();
    let put = Request::builder()
        .method(Method::PUT)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .header(IF_MATCH, preserved_version)
        .body(Body::from(
            r#"{"realm":"corp","userName":"primary@example.test"}"#,
        ))
        .unwrap();
    let response = app.clone().oneshot(put).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let preserved = response_json(response).await;
    assert_eq!(preserved["emails"][0]["value"], "put-first@example.test");
    assert_eq!(preserved["emails"][1]["value"], "put-last@example.test");
    assert_last_primary(&preserved);
    let persisted = get_user_resource(&app, id).await;
    assert_eq!(persisted["emails"][0]["value"], "put-first@example.test");
    assert_eq!(persisted["emails"][1]["value"], "put-last@example.test");
    assert_last_primary(&persisted);

    let bulk_post = serde_json::json!({
        "schemas": [BULK_REQUEST_SCHEMA],
        "Operations": [{
            "method": "POST",
            "path": "/Users",
            "bulkId": "primary-create",
            "data": {
                "realm": "corp",
                "userName": "bulk-primary@example.test",
                "emails": [
                    {"value": "bulk-first@example.test", "primary": true},
                    {"value": "bulk-last@example.test", "primary": true}
                ]
            }
        }]
    });
    let request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(bulk_post.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let result = response_json(response).await;
    assert_eq!(result["Operations"][0]["status"], "201");
    let bulk_created = &result["Operations"][0]["response"];
    assert_last_primary(bulk_created);
    let bulk_id = bulk_created["id"].as_str().unwrap();
    let bulk_version = bulk_created["meta"]["version"].as_str().unwrap();
    assert_last_primary(&get_user_resource(&app, bulk_id).await);

    let bulk_put = serde_json::json!({
        "schemas": [BULK_REQUEST_SCHEMA],
        "Operations": [{
            "method": "PUT",
            "path": format!("/Users/{bulk_id}"),
            "version": bulk_version,
            "data": {
                "realm": "corp",
                "userName": "bulk-primary@example.test",
                "emails": [
                    {"value": "bulk-put-first@example.test", "primary": true},
                    {"value": "bulk-put-last@example.test", "primary": true}
                ]
            }
        }]
    });
    let request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(bulk_put.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let result = response_json(response).await;
    assert_eq!(result["Operations"][0]["status"], "200");
    assert_last_primary(&result["Operations"][0]["response"]);
    assert_last_primary(&get_user_resource(&app, bulk_id).await);
}

#[tokio::test]
async fn scim_user_patch_add_appends_emails_and_keeps_one_primary() {
    let app = setup().await;
    let create_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Users")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"realm":"corp","userName":"append@example.com","emails":[{"value":"a@example.com","primary":true}]}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let created = response_json(create_response).await;
    let id = created["id"].as_str().unwrap().to_string();

    fn email_values(user: &serde_json::Value) -> Vec<&str> {
        user["emails"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["value"].as_str().unwrap())
            .collect()
    }

    // Direct `add` appends without dropping the stored entry.
    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"Operations":[{"op":"add","path":"emails","value":[{"value":"b@example.com"}]}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let patched = response_json(patch_response).await;
    assert_eq!(
        email_values(&patched),
        vec!["a@example.com", "b@example.com"]
    );
    assert_eq!(patched["emails"][0]["primary"], true);

    // A new primary demotes every previously stored email.
    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"Operations":[{"op":"add","value":{"active":false,"emails":[{"value":"b-primary@example.com","primary":true}]}}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let patched = response_json(patch_response).await;
    assert_eq!(patched["active"], false);
    assert_eq!(patched["emails"][0]["primary"], false);
    assert_eq!(patched["emails"][1]["primary"], false);
    assert_eq!(patched["emails"][2]["primary"], true);

    // Bulk PATCH shares the helper and the newest primary demotes all others.
    let bulk_request = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Bulk")
        .header("Content-Type", "application/json")
        .body(Body::from(format!(
            r#"{{"schemas":["{BULK_REQUEST_SCHEMA}"],"Operations":[{{"method":"PATCH","path":"/Users/{id}","data":{{"Operations":[{{"op":"add","path":"emails","value":[{{"value":"c@example.com","primary":true}}]}}]}}}}]}}"#
        )))
        .unwrap();
    let bulk_response = app.clone().oneshot(bulk_request).await.unwrap();
    assert_eq!(bulk_response.status(), StatusCode::OK);
    let bulk = response_json(bulk_response).await;
    assert_eq!(bulk["Operations"][0]["status"], "200");
    let bulk_user = &bulk["Operations"][0]["response"];
    assert_eq!(
        email_values(bulk_user),
        vec![
            "a@example.com",
            "b@example.com",
            "b-primary@example.com",
            "c@example.com"
        ]
    );
    assert_eq!(bulk_user["emails"][0]["primary"], false);
    assert_eq!(bulk_user["emails"][1]["primary"], false);
    assert_eq!(bulk_user["emails"][2]["primary"], false);
    assert_eq!(bulk_user["emails"][3]["primary"], true);

    // Explicit `replace` stays whole-array replacement; the last supplied
    // primary wins when one operation marks more than one email as primary.
    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"Operations":[{"op":"replace","path":"emails","value":[{"value":"first@example.com","primary":true},{"value":"solo@example.com","primary":true}]}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let patched = response_json(patch_response).await;
    assert_eq!(patched["emails"][0]["primary"], false);
    assert_eq!(patched["emails"][1]["primary"], true);

    // Malformed `add` values fail closed and keep stored entries.
    let before_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let before_response = app.clone().oneshot(before_request).await.unwrap();
    assert_eq!(before_response.status(), StatusCode::OK);
    let before = response_json(before_response).await;
    let before_version = before["meta"]["version"].as_str().unwrap().to_string();

    for body in [
        r#"{"Operations":[{"op":"add","path":"emails"}]}"#.to_string(),
        r#"{"Operations":[{"op":"add","path":"emails","value":"oops"}]}"#.to_string(),
        r#"{"Operations":[{"op":"add","path":"emails","value":{"value":"oops"}}]}"#.to_string(),
    ] {
        let patch_request = Request::builder()
            .method(Method::PATCH)
            .uri(format!("/scim/v2/Users/{id}"))
            .header("Content-Type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let patch_response = app.clone().oneshot(patch_request).await.unwrap();
        assert_eq!(patch_response.status(), StatusCode::BAD_REQUEST);
    }

    let after_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let after_response = app.clone().oneshot(after_request).await.unwrap();
    assert_eq!(after_response.status(), StatusCode::OK);
    let after = response_json(after_response).await;
    assert_eq!(after["emails"], before["emails"]);
    assert_eq!(after["meta"]["version"], before_version);

    // A malformed `replace` is a client error too, and the record is unchanged.
    let patch_request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/scim/v2/Users/{id}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"Operations":[{"op":"replace","path":"emails","value":{"value":"stored"}}]}"#,
        ))
        .unwrap();
    let patch_response = app.clone().oneshot(patch_request).await.unwrap();
    assert_eq!(patch_response.status(), StatusCode::BAD_REQUEST);

    let after_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let after_response = app.clone().oneshot(after_request).await.unwrap();
    assert_eq!(after_response.status(), StatusCode::OK);
    let after = response_json(after_response).await;
    assert_eq!(after["emails"], before["emails"]);
    assert_eq!(after["meta"]["version"], before_version);
}

#[tokio::test]
async fn scim_enterprise_scoped_projection_selects_attributes() {
    use serde_json::{Value, json};

    let (app, repo, path) = setup_with_store().await;
    let (_, created) = post_user(
        &app,
        r#"{"realm":"corp","userName":"scoped-projection@example.com","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"employeeNumber":"E1","costCenter":"C1","organization":"Org","division":"Div","department":"Eng","manager":{"value":"manager-1","$ref":"/scim/v2/Users/manager-1"}}}"#,
    )
    .await;
    assert!(created["id"].is_string());
    let id = created["id"].as_str().unwrap().to_owned();
    let uri = format!("/scim/v2/Users/{id}");

    // Seed a readOnly displayName and an authoritative deprovision timestamp.
    let mut stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    stored.deprovisioned_at = Some(1_050);
    stored.enterprise_json["manager"]["displayName"] = json!("Boss");
    stored.enterprise_json["deprovisioned_at"] = json!(9_999);
    repo.update_scim_user(&stored).await.unwrap();

    let (full_etag, full) =
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await;
    let full_etag = full_etag.expect("full user ETag");
    assert_eq!(
        full[ENTERPRISE_USER_SCHEMA]["deprovisioned_at"],
        json!(1_050)
    );
    assert_eq!(
        full[ENTERPRISE_USER_SCHEMA]["manager"]["displayName"],
        json!("Boss")
    );

    // Scoped inclusion keeps only the selected enterprise attribute.
    let qualified = format!("{ENTERPRISE_USER_SCHEMA}:employeeNumber");
    let (etag, selected) = custom_user_request(
        &app,
        Method::GET,
        &format!("{uri}?attributes={qualified}"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(etag.as_deref(), Some(full_etag.as_str()));
    assert_eq!(selected["id"], full["id"]);
    assert_eq!(
        selected[ENTERPRISE_USER_SCHEMA],
        json!({"employeeNumber": "E1"})
    );
    assert_eq!(
        selected["schemas"],
        json!([CORE_USER_SCHEMA, ENTERPRISE_USER_SCHEMA])
    );
    assert!(selected.get("userName").is_none());
    assert!(
        selected[ENTERPRISE_USER_SCHEMA]
            .get("deprovisioned_at")
            .is_none()
    );

    // Manager subattributes are case-insensitive across the schema prefix.
    let mixed = format!(
        "{}:MaNaGeR.VaLuE",
        ENTERPRISE_USER_SCHEMA.to_ascii_uppercase()
    );
    let (etag, manager_value) = custom_user_request(
        &app,
        Method::GET,
        &format!("{uri}?attributes={mixed}"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(etag.as_deref(), Some(full_etag.as_str()));
    assert_eq!(
        manager_value[ENTERPRISE_USER_SCHEMA],
        json!({"manager": {"value": "manager-1"}})
    );

    // Whole-manager selection keeps every advertised subattribute.
    let whole_manager = format!("{ENTERPRISE_USER_SCHEMA}:manager");
    let (_, manager_all) = custom_user_request(
        &app,
        Method::GET,
        &format!("{uri}?attributes={whole_manager}"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        manager_all[ENTERPRISE_USER_SCHEMA]["manager"],
        json!({
            "value": "manager-1",
            "$ref": "/scim/v2/Users/manager-1",
            "displayName": "Boss",
        })
    );

    // Whole-extension selection still returns every enterprise value.
    let (_, whole) = custom_user_request(
        &app,
        Method::GET,
        &format!("{uri}?attributes={ENTERPRISE_ALIAS}"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(whole[ENTERPRISE_USER_SCHEMA], full[ENTERPRISE_USER_SCHEMA]);

    // Scoped exclusion removes only the named attribute or subattribute.
    let excluded_attr = format!("{ENTERPRISE_USER_SCHEMA}:employeeNumber");
    let (etag, excluded) = custom_user_request(
        &app,
        Method::GET,
        &format!("{uri}?excludedAttributes={excluded_attr}"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(etag.as_deref(), Some(full_etag.as_str()));
    assert!(
        excluded[ENTERPRISE_USER_SCHEMA]
            .get("employeeNumber")
            .is_none()
    );
    assert_eq!(excluded[ENTERPRISE_USER_SCHEMA]["department"], json!("Eng"));
    assert_eq!(
        excluded[ENTERPRISE_USER_SCHEMA]["manager"]["value"],
        json!("manager-1")
    );

    let excluded_ref = format!("{ENTERPRISE_USER_SCHEMA}:manager.$ref");
    let (_, excluded_sub) = custom_user_request(
        &app,
        Method::GET,
        &format!("{uri}?excludedAttributes={excluded_ref}"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        excluded_sub[ENTERPRISE_USER_SCHEMA]["manager"],
        json!({"value": "manager-1", "displayName": "Boss"})
    );

    let (_, without_enterprise) = custom_user_request(
        &app,
        Method::GET,
        &format!("{uri}?excludedAttributes={ENTERPRISE_ALIAS}"),
        Value::Null,
        None,
        StatusCode::OK,
    )
    .await;
    assert!(without_enterprise.get(ENTERPRISE_USER_SCHEMA).is_none());
    assert_eq!(without_enterprise["schemas"], json!([CORE_USER_SCHEMA]));

    // The collection path projects the same scoped enterprise value.
    let listed = get_json(
        &app,
        &format!("/scim/v2/Users?attributes={qualified}"),
        Some("corp"),
    )
    .await;
    assert_eq!(listed["totalResults"], 1);
    assert_eq!(
        listed["Resources"][0][ENTERPRISE_USER_SCHEMA],
        selected[ENTERPRISE_USER_SCHEMA]
    );

    let listed_excluded = get_json(
        &app,
        &format!("/scim/v2/Users?excludedAttributes={excluded_ref}"),
        Some("corp"),
    )
    .await;
    assert_eq!(
        listed_excluded["Resources"][0][ENTERPRISE_USER_SCHEMA],
        excluded_sub[ENTERPRISE_USER_SCHEMA]
    );

    // The SearchRequest path shares the same scoped projection.
    let (_, searched) = custom_user_request(
        &app,
        Method::POST,
        "/scim/v2/Users/.search",
        json!({
            "schemas": [SEARCH_SCHEMA],
            "filter": r#"userName eq "scoped-projection@example.com""#,
            "attributes": [qualified.clone()],
        }),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        searched["Resources"][0][ENTERPRISE_USER_SCHEMA],
        selected[ENTERPRISE_USER_SCHEMA]
    );

    let (_, searched_excluded) = custom_user_request(
        &app,
        Method::POST,
        "/scim/v2/Users/.search",
        json!({
            "schemas": [SEARCH_SCHEMA],
            "filter": r#"userName eq "scoped-projection@example.com""#,
            "excludedAttributes": [excluded_ref.clone()],
        }),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        searched_excluded["Resources"][0][ENTERPRISE_USER_SCHEMA],
        excluded_sub[ENTERPRISE_USER_SCHEMA]
    );

    // Unsupported enterprise paths stay 400 on every projection path.
    // A non-ASCII byte at the parser's prefix boundary must not panic.
    let unicode_prefix = format!(
        "{}%C3%A9:employeeNumber",
        "a".repeat(ENTERPRISE_USER_SCHEMA.len() - 1)
    );
    for bad in [
        unicode_prefix,
        format!("{ENTERPRISE_USER_SCHEMA}:deprovisioned_at"),
        format!("{ENTERPRISE_USER_SCHEMA}:unknown"),
        format!("{ENTERPRISE_USER_SCHEMA}:manager.extra"),
        format!("{ENTERPRISE_USER_SCHEMA}:department.extra"),
        format!("{ENTERPRISE_USER_SCHEMA}:"),
        format!("{ENTERPRISE_USER_SCHEMA}:manager.value.extra"),
    ] {
        custom_user_request(
            &app,
            Method::GET,
            &format!("{uri}?attributes={bad}"),
            Value::Null,
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
        custom_user_request(
            &app,
            Method::GET,
            &format!("/scim/v2/Users?excludedAttributes={bad}"),
            Value::Null,
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
        custom_user_request(
            &app,
            Method::POST,
            "/scim/v2/Users/.search",
            json!({
                "schemas": [SEARCH_SCHEMA],
                "filter": r#"userName eq "scoped-projection@example.com""#,
                "attributes": [bad],
            }),
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
    }

    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

async fn get_user_resource(app: &Router, id: &str) -> serde_json::Value {
    let request = Request::builder()
        .method(Method::GET)
        .uri(format!("/scim/v2/Users/{id}"))
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response_json(response).await
}
