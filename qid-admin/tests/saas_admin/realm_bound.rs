use super::*;

#[tokio::test]
async fn a_json_array_body_is_rejected_without_side_effects() {
    let (app, state, db) = setup().await;
    for (uri, body) in [
        (
            "/admin/api/v1/realm-1/users",
            r#"["chosen-id","user@example.com"]"#,
        ),
        ("/admin/api/v1/realm-1/service-accounts", r#"["chosen-id"]"#),
    ] {
        let response = app
            .clone()
            .oneshot(json_request(Method::POST, uri, body))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
        let response_body = response_json(response).await;
        assert!(
            response_body["error"]
                .as_str()
                .unwrap_or_default()
                .contains("must be a JSON object"),
            "{uri}: unexpected body: {response_body}"
        );
    }
    let users = state
        .repo
        .list_users(&RealmId::from("realm-1"))
        .await
        .expect("the users of the realm are listed");
    assert!(users.is_empty(), "no user may be created: {users:?}");
    db.close().await;
}

#[tokio::test]
async fn directory_mutations_are_bound_to_the_path_realm() {
    let (app, state, db) = setup().await;
    seed_saas_realm_client(&state).await;
    state
        .repo
        .create_realm(
            &"tenant-saas".into(),
            &"realm-other".into(),
            "https://other.example.com",
            None,
        )
        .await
        .unwrap();
    seed_elevated_admin(
        &state,
        "admin-directory",
        "tenant-saas",
        "directory@example.com",
        "directory.admin",
        "directory-session",
        "realm-saas",
    )
    .await;
    state
        .repo
        .create_user(&User {
            id: "directory-user".into(),
            realm_id: "realm-other".into(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    let request = |method: Method, realm: &str, id: &str| {
        let is_update = method == Method::PUT;
        let builder = Request::builder()
            .method(method)
            .uri(format!("/admin/api/v1/{realm}/users/{id}"))
            .header("x-qid-admin-reason", "test")
            .header("x-qid-admin-actor", "directory@example.com")
            .header("x-qid-admin-session-id", "directory-session");
        if is_update {
            builder
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"email":"updated@example.com","display_name":"Updated","email_verified":true}"#,
                ))
                .unwrap()
        } else {
            builder.body(Body::empty()).unwrap()
        }
    };

    for (case, method, id, expected_error) in [
        (
            "delete in a foreign realm",
            Method::DELETE,
            "directory-user",
            None,
        ),
        ("delete a missing user", Method::DELETE, "missing", None),
        (
            "update in a foreign realm",
            Method::PUT,
            "directory-user",
            Some(serde_json::json!({"error":"user not found"})),
        ),
        (
            "update a missing user",
            Method::PUT,
            "missing",
            Some(serde_json::json!({"error":"user not found"})),
        ),
    ] {
        let response = app
            .clone()
            .oneshot(request(method, "realm-saas", id))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{case}");
        if let Some(expected) = expected_error {
            assert_eq!(response_json(response).await, expected, "{case}");
        }
    }
    let unchanged = state
        .repo
        .get_user_by_id("directory-user")
        .await
        .unwrap()
        .expect("a rejected mutation must not delete the user");
    assert_eq!(unchanged.email, None);
    assert_eq!(unchanged.display_name, None);
    assert!(!unchanged.email_verified);
    assert!(
        !state
            .repo
            .list_audit_events(None, 100)
            .await
            .unwrap()
            .iter()
            .any(|event| event.action == "user.update"),
        "a rejected update must not be audited"
    );

    let updated = app
        .clone()
        .oneshot(request(Method::PUT, "realm-other", "directory-user"))
        .await
        .unwrap();
    assert_eq!(updated.status(), StatusCode::OK);
    assert_eq!(
        response_json(updated).await,
        serde_json::json!({"id":"directory-user", "realm_id":"realm-other", "email":"updated@example.com", "display_name":"Updated", "email_verified":true})
    );
    let stored = state
        .repo
        .get_user_by_id("directory-user")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.email.as_deref(), Some("updated@example.com"));
    assert_eq!(stored.display_name.as_deref(), Some("Updated"));
    assert!(stored.email_verified);
    let audit = state.repo.list_audit_events(None, 100).await.unwrap();
    let event = audit
        .iter()
        .find(|event| event.action == "user.update")
        .expect("a successful update must be audited");
    assert_eq!(event.realm_id.as_deref(), Some("realm-other"));
    assert_eq!(event.target_type, "user");
    assert_eq!(event.target_id, "directory-user");
    assert_eq!(event.actor, "directory@example.com");
    for changed in [
        "email_changed",
        "display_name_changed",
        "email_verified_changed",
    ] {
        assert_eq!(event.metadata_json["operation"][changed], true, "{changed}");
    }

    let mut edit = request(Method::PUT, "realm-other", "directory-user");
    *edit.body_mut() = Body::from(r#"{"email":"changed@example.com"}"#);
    let response = app.clone().oneshot(edit).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;
    assert_eq!(body["email_verified"], false);
    assert_eq!(body["display_name"], "Updated");
    let audit = state.repo.list_audit_events(None, 100).await.unwrap();
    assert!(audit.iter().any(|e| e.action == "user.update"
        && e.metadata_json["operation"]["display_name_changed"] == false
        && e.metadata_json["operation"]["email_verified_changed"] == true));

    assert_eq!(
        app.clone()
            .oneshot(request(Method::DELETE, "realm-other", "directory-user"))
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
    assert!(
        state
            .repo
            .get_user_by_id("directory-user")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        app.oneshot(request(Method::DELETE, "realm-other", "directory-user"))
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    db.close().await;
}

#[tokio::test]
async fn service_account_delete_is_bound_to_the_path_realm_and_audits_success() {
    let (app, state, db) = setup().await;
    seed_saas_realm_client(&state).await;
    state
        .repo
        .create_realm(
            &TenantId::from("tenant-saas"),
            &RealmId::from("realm-other"),
            "https://other.example.com",
            None,
        )
        .await
        .unwrap();
    let now = qid_core::util::now_seconds();
    seed_elevated_admin(
        &state,
        "admin-service-account",
        "tenant-saas",
        "service-account-admin@example.com",
        "app.admin",
        "service-account-session",
        "realm-saas",
    )
    .await;
    let foreign = ServiceAccount {
        id: "foreign-service-account".into(),
        client_id: "foreign-client".into(),
        realm_id: "realm-other".into(),
        description: None,
        created_at: now,
    };
    let local = ServiceAccount {
        id: "local-service-account".into(),
        client_id: "local-client".into(),
        realm_id: "realm-saas".into(),
        description: None,
        created_at: now,
    };
    state.repo.create_service_account(&foreign).await.unwrap();
    state.repo.create_service_account(&local).await.unwrap();
    let request = |realm: &str, id: &str| {
        Request::builder()
            .method(Method::DELETE)
            .uri(format!("/admin/api/v1/{realm}/service-accounts/{id}"))
            .header("x-qid-admin-reason", "test")
            .header("x-qid-admin-actor", "service-account-admin@example.com")
            .header("x-qid-admin-session-id", "service-account-session")
            .body(Body::empty())
            .unwrap()
    };

    let foreign_response = app
        .clone()
        .oneshot(request("realm-saas", &foreign.id))
        .await
        .unwrap();
    assert_eq!(foreign_response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        response_json(foreign_response).await,
        serde_json::json!({"error":"service account foreign-service-account not found"})
    );
    let missing_response = app
        .clone()
        .oneshot(request("realm-saas", "missing-service-account"))
        .await
        .unwrap();
    assert_eq!(missing_response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        response_json(missing_response).await,
        serde_json::json!({"error":"service account missing-service-account not found"})
    );
    assert!(
        state
            .repo
            .get_service_account_by_client_id(&foreign.realm_id, &foreign.client_id)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        !state
            .repo
            .list_audit_events(None, 100)
            .await
            .unwrap()
            .iter()
            .any(|event| event.action == "admin.service_account_delete")
    );

    let success = app
        .clone()
        .oneshot(request("realm-saas", &local.id))
        .await
        .unwrap();
    assert_eq!(success.status(), StatusCode::NO_CONTENT);
    assert!(
        state
            .repo
            .get_service_account_by_client_id(&local.realm_id, &local.client_id)
            .await
            .unwrap()
            .is_none()
    );
    let audit = state.repo.list_audit_events(None, 100).await.unwrap();
    let event = audit
        .iter()
        .find(|event| event.action == "admin.service_account_delete")
        .expect("successful deletion must be audited");
    assert_eq!(event.realm_id.as_deref(), Some("realm-saas"));
    assert_eq!(event.target_type, "service_account");
    assert_eq!(event.target_id, local.id);
    db.close().await;
}

#[tokio::test]
async fn admin_routes_reject_invalid_source_sessions() {
    let (app, state, db) = setup_with_admins(&[
        "security-admin@example.com",
        "breakglass@example.com",
        "approver@example.com",
    ])
    .await;
    let baseline = state
        .repo
        .get_admin_elevation("admin-session-1")
        .await
        .unwrap()
        .unwrap();
    let source = state
        .repo
        .get_session(baseline.source_session_id.as_deref().unwrap())
        .await
        .unwrap()
        .unwrap();
    let uri = "/admin/api/v1/tenants/tenant-saas/custom-domains";
    let response = app
        .clone()
        .oneshot(json_request(Method::GET, uri, ""))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    for case in [
        "unbound", "empty", "missing", "foreign", "revoked", "idle", "absolute",
    ] {
        let mut elevation = baseline.clone();
        elevation.id = format!("elevation-{case}");
        let mut invalid = source.clone();
        invalid.id = format!("source-{case}");
        match case {
            "unbound" => elevation.source_session_id = None,
            "empty" => elevation.source_session_id = Some(String::new()),
            "missing" => elevation.source_session_id = Some("not-stored".into()),
            _ => {
                match case {
                    "foreign" => invalid.user_id = "approver@example.com".into(),
                    "revoked" => invalid.revoked = true,
                    "idle" => invalid.idle_expires_at = 0,
                    "absolute" => invalid.absolute_expires_at = 0,
                    _ => unreachable!(),
                }
                state.repo.create_session(&invalid).await.unwrap();
                elevation.source_session_id = Some(invalid.id);
            }
        }
        state.repo.store_admin_elevation(&elevation).await.unwrap();
        let mut request = json_request(Method::GET, uri, "");
        request
            .headers_mut()
            .insert("x-qid-admin-session-id", elevation.id.parse().unwrap());
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{case}");
    }
    state
        .repo
        .revoke_session(&source.id, Some(&source.realm_id))
        .await
        .unwrap();
    let response = app
        .oneshot(json_request(Method::GET, uri, ""))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    db.close().await;
}

#[tokio::test]
async fn admin_client_creation_validates_before_persisting() {
    let (app, state, db) = setup().await;
    seed_saas_realm_client(&state).await;
    let mut admin = state
        .repo
        .get_admin("tenant-saas", "admin@example.com")
        .await
        .unwrap()
        .unwrap();
    admin.roles.push("app.admin".to_string());
    state.repo.upsert_admin(&admin).await.unwrap();
    let realm = RealmId::from("realm-saas");

    let cases = [
        (
            "redirect URIs",
            r#"{
                "client_id":"reserved-query-client",
                "client_type":"confidential",
                "client_secret":"secret",
                "redirect_uris":[
                    "https://app.example.com/cb",
                    "https://app.example.com/cb?state=attacker"
                ],
                "grant_types":["authorization_code"]
            }"#,
            Some("https://app.example.com/cb?state=attacker"),
            "reserved-query-client",
            r#"{
                "client_id":"tenant-query-client",
                "client_type":"confidential",
                "client_secret":"secret",
                "redirect_uris":["https://app.example.com/cb?tenant=acme"],
                "grant_types":["authorization_code"]
            }"#,
            "tenant-query-client",
            serde_json::json!(["https://app.example.com/cb?tenant=acme"]),
            serde_json::json!(["authorization_code"]),
        ),
        (
            "grant types",
            r#"{
                "client_id":"typo-grant-client",
                "client_type":"confidential",
                "client_secret":"secret",
                "redirect_uris":["https://app.example.com/callback"],
                "grant_types":["authorization_codee"]
            }"#,
            None,
            "typo-grant-client",
            r#"{
                "client_id":"jwt-bearer-client",
                "client_type":"confidential",
                "client_secret":"secret",
                "redirect_uris":[],
                "grant_types":["urn:ietf:params:oauth:grant-type:jwt-bearer"]
            }"#,
            "jwt-bearer-client",
            serde_json::json!([]),
            serde_json::json!(["urn:ietf:params:oauth:grant-type:jwt-bearer"]),
        ),
    ];

    for (
        label,
        invalid_body,
        error_fragment,
        invalid_id,
        valid_body,
        valid_id,
        expected_redirect_uris,
        expected_grant_types,
    ) in cases
    {
        let response = app
            .clone()
            .oneshot(json_request(
                Method::POST,
                "/admin/api/v1/realm-saas/clients",
                invalid_body,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{label}");
        if let Some(fragment) = error_fragment {
            let body = response_json(response).await;
            let message = body["error"]
                .as_str()
                .expect("no error message in response");
            assert!(message.contains(fragment), "{label}: {message}");
        }
        assert!(
            state
                .repo
                .get_client_by_client_id(&realm, invalid_id)
                .await
                .unwrap()
                .is_none(),
            "{label}: invalid client was persisted"
        );

        let response = app
            .clone()
            .oneshot(json_request(
                Method::POST,
                "/admin/api/v1/realm-saas/clients",
                valid_body,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED, "{label}");
        let persisted = state
            .repo
            .get_client_by_client_id(&realm, valid_id)
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("{label}: valid client was not persisted"));
        assert_eq!(
            serde_json::json!(persisted.redirect_uris),
            expected_redirect_uris,
            "{label}"
        );
        assert_eq!(
            serde_json::json!(persisted.grant_types),
            expected_grant_types,
            "{label}"
        );
    }
    db.close().await;
}
