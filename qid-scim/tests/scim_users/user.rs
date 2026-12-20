use super::support::*;
use qid_core::models::{AccessToken, Session};
use serde_json::{Value, json};

async fn send(app: &Router, request: Request<Body>) -> axum::response::Response {
    app.clone().oneshot(request).await.unwrap()
}

async fn get_request(app: &Router, uri: &str) -> axum::response::Response {
    send(
        app,
        Request::builder().uri(uri).body(Body::empty()).unwrap(),
    )
    .await
}

async fn delete_request(
    app: &Router,
    uri: &str,
    version: Option<&str>,
) -> axum::response::Response {
    let mut request = Request::builder().method(Method::DELETE).uri(uri);
    if let Some(version) = version {
        request = request.header(IF_MATCH, version);
    }
    send(app, request.body(Body::empty()).unwrap()).await
}

async fn create_user(app: &Router, body: &str) -> Value {
    let (status, created) = post_user(app, body).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    created
}

async fn get_user_resource(app: &Router, id: &str) -> Value {
    let response = get_request(app, &format!("/scim/v2/Users/{id}")).await;
    assert_eq!(response.status(), StatusCode::OK);
    response_json(response).await
}

async fn assert_no_content(response: axum::response::Response) {
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(!response.headers().contains_key(CONTENT_TYPE));
    assert!(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );
}

async fn ok_etag(app: &Router, uri: &str) -> (String, Value) {
    let (etag, value) =
        custom_user_request(app, Method::GET, uri, Value::Null, None, StatusCode::OK).await;
    (etag.expect("ETag on successful SCIM response"), value)
}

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

fn json_request(method: Method, uri: &str, body: &str, version: Option<&str>) -> Request<Body> {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header(CONTENT_TYPE, "application/json");
    if let Some(version) = version {
        request = request.header(IF_MATCH, version);
    }
    request.body(Body::from(body.to_owned())).unwrap()
}

async fn assert_owned_conflict(app: &Router, uri: &str, method: Method, body: &str, owner: &str) {
    let response = send(app, json_request(method, uri, body, None)).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body = response_json(response).await;
    let error = body["error"].as_str().unwrap();
    assert!(
        error.starts_with("conflict:"),
        "unexpected error body: {body}"
    );
    assert!(
        !error.contains(owner),
        "internal provider ownership must not be disclosed: {body}"
    );
}

#[tokio::test]
async fn scim_owned_external_id_is_immutable_and_reconciles_with_directory_sync() {
    let (app, repo, _store_path) = setup_with_store().await;
    const DN: &str = "uid=alice,ou=people,dc=example,dc=com";
    const OTHER_DN: &str = "uid=eve,ou=people,dc=example,dc=com";
    const OWNER: &str = "provider-a";

    // Create an unowned user, then mark it provider-owned like directory sync would.
    let created = create_user(
        &app,
        &format!(r#"{{"realm":"corp","externalId":"{DN}","userName":"alice@example.com"}}"#),
    )
    .await;
    let id = created["id"].as_str().unwrap().to_string();
    let uri = format!("/scim/v2/Users/{id}");
    assert!(created.get("directory_provider_id").is_none());
    assert!(created.get("directoryProviderId").is_none());

    let mut owned = repo.get_scim_user(&id).await.unwrap().unwrap();
    owned.directory_provider_id = Some(OWNER.to_string());
    repo.update_scim_user(&owned).await.unwrap();

    // Every SCIM write that would change or clear an owned externalId fails
    // closed with a conflict that does not disclose the owner.
    let mut attempts = vec![(
        Method::PUT,
        format!(r#"{{"realm":"corp","externalId":"{OTHER_DN}","userName":"alice@example.com"}}"#),
    )];
    for op in ["add", "replace"] {
        attempts.push((
            Method::PATCH,
            format!(
                r#"{{"Operations":[{{"op":"{op}","path":"externalId","value":"{OTHER_DN}"}}]}}"#
            ),
        ));
    }
    attempts.push((
        Method::PATCH,
        r#"{"Operations":[{"op":"remove","path":"externalId"}]}"#.to_string(),
    ));
    for (method, body) in attempts {
        assert_owned_conflict(&app, &uri, method, &body, OWNER).await;
    }

    // Rejections must not mutate the stored row.
    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.external_id.as_deref(), Some(DN));
    assert_eq!(stored.directory_provider_id.as_deref(), Some(OWNER));
    assert_eq!(stored.user_name, "alice@example.com");

    // Identical round-trips are allowed and keep the stored DN.
    let (_, put_equal) = custom_user_request(
        &app,
        Method::PUT,
        &uri,
        json!({"realm": "corp", "externalId": DN, "userName": "alice@example.com"}),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(put_equal["externalId"], DN);
    assert!(put_equal.get("directory_provider_id").is_none());
    assert!(put_equal.get("directoryProviderId").is_none());
    for op in ["add", "replace"] {
        let (_, patch_equal) = custom_user_request(
            &app,
            Method::PATCH,
            &uri,
            json!({"Operations": [{"op": op, "path": "externalId", "value": DN}]}),
            None,
            StatusCode::OK,
        )
        .await;
        assert_eq!(patch_equal["externalId"], DN);
    }

    // PUT with omitted externalId preserves the owned DN and still allows
    // unrelated attribute updates.
    let (_, put_omitted) = custom_user_request(
        &app,
        Method::PUT,
        &uri,
        json!({"realm": "corp", "userName": "alice-new@example.com"}),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(put_omitted["externalId"], DN);
    assert_eq!(put_omitted["userName"], "alice-new@example.com");
    assert!(put_omitted.get("directory_provider_id").is_none());
    assert!(put_omitted.get("directoryProviderId").is_none());

    // Restore the original userName so the reconciliation check below sees the
    // owned sync key only.
    custom_user_request(
        &app,
        Method::PUT,
        &uri,
        json!({"realm": "corp", "userName": "alice@example.com"}),
        None,
        StatusCode::OK,
    )
    .await;

    // An owned row with a missing stored external_id must also fail closed:
    // SCIM cannot supply the missing raw DN.
    let missing = create_user(&app, r#"{"realm":"corp","userName":"nodn@example.com"}"#).await;
    let missing_id = missing["id"].as_str().unwrap().to_string();
    let missing_uri = format!("/scim/v2/Users/{missing_id}");
    let mut missing_owned = repo.get_scim_user(&missing_id).await.unwrap().unwrap();
    missing_owned.directory_provider_id = Some(OWNER.to_string());
    repo.update_scim_user(&missing_owned).await.unwrap();
    for (method, body) in [
        (
            Method::PATCH,
            format!(r#"{{"Operations":[{{"op":"replace","path":"externalId","value":"{DN}"}}]}}"#),
        ),
        (
            Method::PUT,
            format!(r#"{{"realm":"corp","externalId":"{DN}","userName":"nodn@example.com"}}"#),
        ),
    ] {
        let response = send(&app, json_request(method, &missing_uri, &body, None)).await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }
    let missing_stored = repo.get_scim_user(&missing_id).await.unwrap().unwrap();
    assert_eq!(missing_stored.external_id, None);
    assert_eq!(missing_stored.directory_provider_id.as_deref(), Some(OWNER));
    repo.delete_scim_user(&missing_id, None).await.unwrap();

    // Provider reconciliation still resolves the same owned row after the
    // rejected SCIM mutations and the allowed unchanged/equal round trips.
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
    let created = create_user(
        &app,
        r#"{"realm":"corp","externalId":"hr-1","userName":"bob@example.com"}"#,
    )
    .await;
    let id = created["id"].as_str().unwrap().to_string();
    let uri = format!("/scim/v2/Users/{id}");

    // Without a provider owner, externalId stays writable: PUT may change it
    // and PATCH may change and clear it.
    let (_, put) = custom_user_request(
        &app,
        Method::PUT,
        &uri,
        json!({"realm": "corp", "externalId": "hr-2", "userName": "bob@example.com"}),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(put["externalId"], "hr-2");
    let (_, patched) = custom_user_request(
        &app,
        Method::PATCH,
        &uri,
        json!({"Operations": [{"op": "replace", "path": "externalId", "value": "hr-3"}]}),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(patched["externalId"], "hr-3");
    custom_user_request(
        &app,
        Method::PATCH,
        &uri,
        json!({"Operations": [{"op": "remove", "path": "externalId"}]}),
        None,
        StatusCode::OK,
    )
    .await;

    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.external_id, None);
    assert_eq!(stored.directory_provider_id, None);
}

#[tokio::test]
async fn scim_enterprise_deprovisioned_at_is_server_owned() {
    let (app, repo, _store_path) = setup_with_store().await;

    // Create with a forged enterprise marker: storage and response must drop it.
    let created = create_user(
        &app,
        &format!(
            r#"{{"realm":"corp","externalId":"hr-forge","userName":"forge@example.com","{ENTERPRISE_USER_SCHEMA}":{{"department":"Engineering","deprovisioned_at":1050}}}}"#
        ),
    )
    .await;
    let id = created["id"].as_str().unwrap().to_string();
    let uri = format!("/scim/v2/Users/{id}");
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
    trusted.enterprise_json = json!({"department": "Engineering", "deprovisioned_at": 9_999});
    repo.update_scim_user(&trusted).await.unwrap();

    let (_, fetched) =
        custom_user_request(&app, Method::GET, &uri, Value::Null, None, StatusCode::OK).await;
    assert_eq!(fetched[ENTERPRISE_USER_SCHEMA]["department"], "Engineering");
    assert_eq!(fetched[ENTERPRISE_USER_SCHEMA]["deprovisioned_at"], 1_050);

    // PUT with a different forged marker preserves the trusted timestamp
    // while still applying unrelated enterprise attributes.
    let (_, put) = custom_user_request(
        &app,
        Method::PUT,
        &uri,
        json!({"realm": "corp", "externalId": "hr-forge", "userName": "forge@example.com",
               (ENTERPRISE_USER_SCHEMA): {"department": "Platform", "deprovisioned_at": 9999}}),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(put[ENTERPRISE_USER_SCHEMA]["department"], "Platform");
    assert_eq!(put[ENTERPRISE_USER_SCHEMA]["deprovisioned_at"], 1_050);
    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.deprovisioned_at, Some(1_050));
    assert!(stored.enterprise_json.get("deprovisioned_at").is_none());
    assert_eq!(stored.enterprise_json["department"], "Platform");

    // PATCH replace of the timestamp must not change the authority, and the
    // rest of the operation still applies.
    let (_, patched) = custom_user_request(
        &app,
        Method::PATCH,
        &uri,
        json!({"Operations": [
            {"op": "replace", "path": format!("{ENTERPRISE_USER_SCHEMA}:deprovisioned_at"), "value": 7777},
            {"op": "replace", "path": format!("{ENTERPRISE_USER_SCHEMA}:department"), "value": "Research"}
        ]}),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(patched[ENTERPRISE_USER_SCHEMA]["department"], "Research");
    assert_eq!(patched[ENTERPRISE_USER_SCHEMA]["deprovisioned_at"], 1_050);
    let stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    assert_eq!(stored.deprovisioned_at, Some(1_050));
    assert!(stored.enterprise_json.get("deprovisioned_at").is_none());

    // PATCH remove of the timestamp must not clear the authority.
    let (_, removed) = custom_user_request(
        &app,
        Method::PATCH,
        &uri,
        json!({"Operations": [{"op": "remove", "path": format!("{ENTERPRISE_USER_SCHEMA}:deprovisioned_at")}]}),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(removed[ENTERPRISE_USER_SCHEMA]["deprovisioned_at"], 1_050);
    assert_eq!(
        repo.get_scim_user(&id)
            .await
            .unwrap()
            .unwrap()
            .deprovisioned_at,
        Some(1_050)
    );

    // PUT without an enterprise body preserves the timestamp.
    let (_, omitted) = custom_user_request(
        &app,
        Method::PUT,
        &uri,
        json!({"realm": "corp", "externalId": "hr-forge", "userName": "forge2@example.com"}),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(omitted[ENTERPRISE_USER_SCHEMA]["deprovisioned_at"], 1_050);
    assert_eq!(
        repo.get_scim_user(&id)
            .await
            .unwrap()
            .unwrap()
            .deprovisioned_at,
        Some(1_050)
    );
}

async fn ok(app: &Router, method: Method, uri: &str, body: Value, version: Option<&str>) -> Value {
    custom_user_request(app, method, uri, body, version, StatusCode::OK)
        .await
        .1
}

async fn bad(app: &Router, method: Method, uri: &str, body: Value) -> Value {
    custom_user_request(app, method, uri, body, None, StatusCode::BAD_REQUEST)
        .await
        .1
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
            assert_eq!(sub["referenceTypes"], json!(["User"]));
        } else {
            assert_eq!(sub["caseExact"], name == "value");
        }
    }
}

#[tokio::test]
async fn scim_enterprise_manager_post_and_put_validate_writable_fields_and_ignore_display_name() {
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

    // Invalid manager shapes are rejected on both write routes, and the
    // readOnly displayName supplied by the client is ignored.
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
            bad(&app, method, target, data.clone()).await;
        }
    }
    assert_eq!(
        repo.list_scim_users(&"corp".into()).await.unwrap(),
        vec![stored.clone()]
    );

    stored.enterprise_json["manager.displayName"] = json!("Trusted");
    repo.update_scim_user(&stored).await.unwrap();
    let (tag, _) = ok_etag(&app, &uri).await;
    let put = ok(
        &app,
        Method::PUT,
        &uri,
        json!({"realm": "corp", "userName": "report",
               (ENTERPRISE_USER_SCHEMA): {"department": "Engineering", "Manager": {"value": "m2", "DisplayName": "Forged"}}}),
        Some(tag.as_str()),
    )
    .await;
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
    let (app, repo, path) = setup_with_store().await;
    let created = create_user(&app, r#"{"realm":"corp","userName":"legacy-report"}"#).await;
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

    // Legacy stored spellings project canonically and a normalizing no-op
    // PATCH keeps both the resource and its version.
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

    // Read-only manager fields are rejected with a mutability error and the
    // whole PATCH is rolled back.
    for read_only in [
        json!({"op": "add", "path": format!("{qualified}:MANAGER.DISPLAYNAME"), "value": "forged"}),
        json!({"op": "remove", "path": "enterprise.manager.displayName"}),
        json!({"op": "replace", "path": "enterprise.manager", "value": {"DISPLAYNAME": "forged"}}),
        json!({"op": "replace", "value": {(ENTERPRISE_ALIAS): {"manager": {"displayName": "forged"}}}}),
        json!({"op": "remove", "path": "enterprise.manager"}),
        json!({"op": "remove", "path": ENTERPRISE_USER_SCHEMA}),
    ] {
        let error = bad(
            &app,
            Method::PATCH,
            &uri,
            json!({"Operations": [
                {"op": "replace", "path": "enterprise.manager.value", "value": "rolled back"},
                read_only
            ]}),
        )
        .await;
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
    let created = create_user(
        &app,
        r#"{"realm":"corp","userName":"merge@example.com","name":{"givenName":"Ada","familyName":"Lovelace"},"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"Eng","employeeNumber":"E1"}}"#,
    )
    .await;
    let id = created["id"].as_str().unwrap().to_string();
    let uri = format!("/scim/v2/Users/{id}");

    // `add` on a complex attribute merges: overlapping keys replace, the rest survive.
    let patched = ok(
        &app,
        Method::PATCH,
        &uri,
        json!({"Operations": [{"op": "add", "path": "name", "value": {"givenName": "Grace", "middleName": "M"}}]}),
        None,
    )
    .await;
    assert_eq!(
        patched["name"],
        json!({"givenName": "Grace", "middleName": "M", "familyName": "Lovelace"})
    );

    // The short alias and the full URN both merge into the enterprise extension.
    let patched = ok(
        &app,
        Method::PATCH,
        &uri,
        json!({"Operations": [{"op": "add", "path": "enterprise", "value": {"department": "Platform", "costCenter": "RND"}}]}),
        None,
    )
    .await;
    assert_eq!(
        patched[ENTERPRISE_USER_SCHEMA],
        json!({"department": "Platform", "costCenter": "RND", "employeeNumber": "E1"})
    );
    let patched = ok(
        &app,
        Method::PATCH,
        &uri,
        json!({"Operations": [{"op": "add", "path": ENTERPRISE_USER_SCHEMA, "value": {"organization": "Example"}}]}),
        None,
    )
    .await;
    assert_eq!(
        patched[ENTERPRISE_USER_SCHEMA],
        json!({"department": "Platform", "costCenter": "RND", "employeeNumber": "E1", "organization": "Example"})
    );
    assert_eq!(
        patched["name"],
        json!({"givenName": "Grace", "middleName": "M", "familyName": "Lovelace"})
    );

    // Bulk PATCH shares the same merge helper.
    let bulk = version_test_bulk(
        &app,
        json!({"Operations": [{
            "method": "PATCH",
            "path": format!("/Users/{id}"),
            "data": {"Operations": [{"op": "add", "path": ENTERPRISE_USER_SCHEMA, "value": {"division": "Research"}}]}
        }]}),
    )
    .await;
    assert_eq!(bulk["Operations"][0]["status"], "200");
    assert_eq!(
        bulk["Operations"][0]["response"][ENTERPRISE_USER_SCHEMA],
        json!({"department": "Platform", "costCenter": "RND", "employeeNumber": "E1", "organization": "Example", "division": "Research"})
    );
}

#[tokio::test]
async fn scim_user_emails_keep_only_the_last_primary() {
    let app = setup().await;
    fn email_values(user: &Value) -> Vec<&str> {
        user["emails"]
            .as_array()
            .unwrap()
            .iter()
            .map(|email| email["value"].as_str().unwrap())
            .collect()
    }
    fn primary_flags(user: &Value) -> Vec<bool> {
        user["emails"]
            .as_array()
            .unwrap()
            .iter()
            .map(|email| email["primary"].as_bool().unwrap_or(false))
            .collect()
    }
    let assert_last_primary = |user: &Value| assert_eq!(primary_flags(user), vec![false, true]);

    // Create and full replace, direct and through Bulk, keep only the last primary.
    let created = create_user(
        &app,
        r#"{"realm":"corp","userName":"primary@example.test","emails":[{"value":"first@example.test","primary":true},{"value":"last@example.test","primary":true}]}"#,
    )
    .await;
    assert_last_primary(&created);
    let id = created["id"].as_str().unwrap().to_string();
    let uri = format!("/scim/v2/Users/{id}");
    assert_last_primary(&get_user_resource(&app, &id).await);

    let replaced = ok(
        &app,
        Method::PUT,
        &uri,
        json!({"realm": "corp", "userName": "primary@example.test",
               "emails": [{"value": "put-first@example.test", "primary": true}, {"value": "put-last@example.test", "primary": true}]}),
        created["meta"]["version"].as_str(),
    )
    .await;
    assert_last_primary(&replaced);
    let persisted = get_user_resource(&app, &id).await;
    assert_eq!(
        email_values(&persisted),
        vec!["put-first@example.test", "put-last@example.test"]
    );
    assert_last_primary(&persisted);

    // A PUT that omits emails preserves the stored array.
    let preserved = ok(
        &app,
        Method::PUT,
        &uri,
        json!({"realm": "corp", "userName": "primary@example.test"}),
        replaced["meta"]["version"].as_str(),
    )
    .await;
    assert_eq!(
        email_values(&preserved),
        vec!["put-first@example.test", "put-last@example.test"]
    );
    assert_last_primary(&preserved);
    let persisted = get_user_resource(&app, &id).await;
    assert_eq!(
        email_values(&persisted),
        vec!["put-first@example.test", "put-last@example.test"]
    );
    assert_last_primary(&persisted);

    let bulk = version_test_bulk(
        &app,
        json!({"Operations": [{
            "method": "POST",
            "path": "/Users",
            "bulkId": "primary-create",
            "data": {"realm": "corp", "userName": "bulk-primary@example.test",
                     "emails": [{"value": "bulk-first@example.test", "primary": true}, {"value": "bulk-last@example.test", "primary": true}]}
        }]}),
    )
    .await;
    assert_eq!(bulk["Operations"][0]["status"], "201");
    let bulk_created = &bulk["Operations"][0]["response"];
    assert_last_primary(bulk_created);
    let bulk_id = bulk_created["id"].as_str().unwrap().to_string();
    let bulk_version = bulk_created["meta"]["version"]
        .as_str()
        .unwrap()
        .to_string();
    assert_last_primary(&get_user_resource(&app, &bulk_id).await);

    let bulk = version_test_bulk(
        &app,
        json!({"Operations": [{
            "method": "PUT",
            "path": format!("/Users/{bulk_id}"),
            "version": bulk_version,
            "data": {"realm": "corp", "userName": "bulk-primary@example.test",
                     "emails": [{"value": "bulk-put-first@example.test", "primary": true}, {"value": "bulk-put-last@example.test", "primary": true}]}
        }]}),
    )
    .await;
    assert_eq!(bulk["Operations"][0]["status"], "200");
    assert_last_primary(&bulk["Operations"][0]["response"]);
    assert_last_primary(&get_user_resource(&app, &bulk_id).await);

    // PATCH `add` appends and the newest primary demotes every stored email.
    let appended = create_user(
        &app,
        r#"{"realm":"corp","userName":"append@example.com","emails":[{"value":"a@example.com","primary":true}]}"#,
    )
    .await;
    let append_id = appended["id"].as_str().unwrap().to_string();
    let append_uri = format!("/scim/v2/Users/{append_id}");
    let patched = ok(
        &app,
        Method::PATCH,
        &append_uri,
        json!({"Operations": [{"op": "add", "path": "emails", "value": [{"value": "b@example.com"}]}]}),
        None,
    )
    .await;
    assert_eq!(
        email_values(&patched),
        vec!["a@example.com", "b@example.com"]
    );
    assert_eq!(primary_flags(&patched), vec![true, false]);
    let patched = ok(
        &app,
        Method::PATCH,
        &append_uri,
        json!({"Operations": [{"op": "add", "value": {"active": false, "emails": [{"value": "b-primary@example.com", "primary": true}]}}]}),
        None,
    )
    .await;
    assert_eq!(patched["active"], false);
    assert_eq!(primary_flags(&patched), vec![false, false, true]);

    // Bulk PATCH shares the helper.
    let bulk = version_test_bulk(
        &app,
        json!({"Operations": [{
            "method": "PATCH",
            "path": format!("/Users/{append_id}"),
            "data": {"Operations": [{"op": "add", "path": "emails", "value": [{"value": "c@example.com", "primary": true}]}]}
        }]}),
    )
    .await;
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
    assert_eq!(primary_flags(bulk_user), vec![false, false, false, true]);

    // Explicit `replace` stays whole-array replacement; the last supplied
    // primary wins when one operation marks more than one email as primary.
    let replaced = ok(
        &app,
        Method::PATCH,
        &append_uri,
        json!({"Operations": [{"op": "replace", "path": "emails", "value": [{"value": "first@example.com", "primary": true}, {"value": "solo@example.com", "primary": true}]}]}),
        None,
    )
    .await;
    assert_eq!(primary_flags(&replaced), vec![false, true]);

    // Malformed `add` and `replace` values fail closed and leave the record
    // and its version unchanged.
    let before = get_user_resource(&app, &append_id).await;
    for operation in [
        json!({"op": "add", "path": "emails"}),
        json!({"op": "add", "path": "emails", "value": "oops"}),
        json!({"op": "add", "path": "emails", "value": {"value": "oops"}}),
        json!({"op": "replace", "path": "emails", "value": {"value": "stored"}}),
    ] {
        bad(
            &app,
            Method::PATCH,
            &append_uri,
            json!({"Operations": [operation]}),
        )
        .await;
    }
    let after = get_user_resource(&app, &append_id).await;
    assert_eq!(after["emails"], before["emails"]);
    assert_eq!(after["meta"]["version"], before["meta"]["version"]);
}

#[tokio::test]
async fn scim_enterprise_scoped_projection_selects_attributes() {
    let (app, repo, path) = setup_with_store().await;
    let created = create_user(
        &app,
        r#"{"realm":"corp","userName":"scoped-projection@example.com","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"employeeNumber":"E1","costCenter":"C1","organization":"Org","division":"Div","department":"Eng","manager":{"value":"manager-1","$ref":"/scim/v2/Users/manager-1"}}}"#,
    )
    .await;
    let id = created["id"].as_str().unwrap().to_owned();
    let uri = format!("/scim/v2/Users/{id}");

    // Seed a readOnly displayName and an authoritative deprovision timestamp.
    let mut stored = repo.get_scim_user(&id).await.unwrap().unwrap();
    stored.deprovisioned_at = Some(1_050);
    stored.enterprise_json["manager"]["displayName"] = json!("Boss");
    stored.enterprise_json["deprovisioned_at"] = json!(9_999);
    repo.update_scim_user(&stored).await.unwrap();

    let (full_etag, full) = ok_etag(&app, &uri).await;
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
    let (etag, selected) = ok_etag(&app, &format!("{uri}?attributes={qualified}")).await;
    assert_eq!(etag, full_etag);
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
    let (etag, manager_value) = ok_etag(&app, &format!("{uri}?attributes={mixed}")).await;
    assert_eq!(etag, full_etag);
    assert_eq!(
        manager_value[ENTERPRISE_USER_SCHEMA],
        json!({"manager": {"value": "manager-1"}})
    );

    // Whole-manager selection keeps every advertised subattribute.
    let whole_manager = format!("{ENTERPRISE_USER_SCHEMA}:manager");
    let manager_all = ok(
        &app,
        Method::GET,
        &format!("{uri}?attributes={whole_manager}"),
        Value::Null,
        None,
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
    let whole = ok(
        &app,
        Method::GET,
        &format!("{uri}?attributes={ENTERPRISE_ALIAS}"),
        Value::Null,
        None,
    )
    .await;
    assert_eq!(whole[ENTERPRISE_USER_SCHEMA], full[ENTERPRISE_USER_SCHEMA]);

    // Scoped exclusion removes only the named attribute or subattribute.
    let excluded_attr = format!("{ENTERPRISE_USER_SCHEMA}:employeeNumber");
    let (etag, excluded) =
        ok_etag(&app, &format!("{uri}?excludedAttributes={excluded_attr}")).await;
    assert_eq!(etag, full_etag);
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
    let excluded_sub = ok(
        &app,
        Method::GET,
        &format!("{uri}?excludedAttributes={excluded_ref}"),
        Value::Null,
        None,
    )
    .await;
    assert_eq!(
        excluded_sub[ENTERPRISE_USER_SCHEMA]["manager"],
        json!({"value": "manager-1", "displayName": "Boss"})
    );

    let without_enterprise = ok(
        &app,
        Method::GET,
        &format!("{uri}?excludedAttributes={ENTERPRISE_ALIAS}"),
        Value::Null,
        None,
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
    let searched = ok(
        &app,
        Method::POST,
        "/scim/v2/Users/.search",
        json!({
            "schemas": [SEARCH_SCHEMA],
            "filter": r#"userName eq "scoped-projection@example.com""#,
            "attributes": [qualified],
        }),
        None,
    )
    .await;
    assert_eq!(
        searched["Resources"][0][ENTERPRISE_USER_SCHEMA],
        selected[ENTERPRISE_USER_SCHEMA]
    );
    let searched_excluded = ok(
        &app,
        Method::POST,
        "/scim/v2/Users/.search",
        json!({
            "schemas": [SEARCH_SCHEMA],
            "filter": r#"userName eq "scoped-projection@example.com""#,
            "excludedAttributes": [excluded_ref],
        }),
        None,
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
    for bad_path in [
        unicode_prefix,
        format!("{ENTERPRISE_USER_SCHEMA}:deprovisioned_at"),
        format!("{ENTERPRISE_USER_SCHEMA}:unknown"),
        format!("{ENTERPRISE_USER_SCHEMA}:manager.extra"),
        format!("{ENTERPRISE_USER_SCHEMA}:department.extra"),
        format!("{ENTERPRISE_USER_SCHEMA}:"),
        format!("{ENTERPRISE_USER_SCHEMA}:manager.value.extra"),
    ] {
        bad(
            &app,
            Method::GET,
            &format!("{uri}?attributes={bad_path}"),
            Value::Null,
        )
        .await;
        bad(
            &app,
            Method::GET,
            &format!("/scim/v2/Users?excludedAttributes={bad_path}"),
            Value::Null,
        )
        .await;
        bad(
            &app,
            Method::POST,
            "/scim/v2/Users/.search",
            json!({
                "schemas": [SEARCH_SCHEMA],
                "filter": r#"userName eq "scoped-projection@example.com""#,
                "attributes": [bad_path],
            }),
        )
        .await;
    }

    drop((app, repo));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}
