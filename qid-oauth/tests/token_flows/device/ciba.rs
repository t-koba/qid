use super::*;

#[tokio::test]
async fn ciba_approval_context_returns_bound_target_without_approving() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.ciba.enabled = true;
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://bound", &["read", "openid"], "unused")];
    let (app, token_path, state) = setup_with_config(config).await;
    state
        .repo
        .create_user(&verified_user("context-user", "context-user@example.com"))
        .await
        .unwrap();
    state
        .repo
        .create_user(&verified_user("context-other", "context-other@example.com"))
        .await
        .unwrap();
    let response = post_form(
        app.clone(),
        &state.paths.backchannel_authentication,
        "client_id=ciba-client&client_secret=secret&login_hint=context-user%40example.com&scope=read%20openid&resource=https://api.example.com/bound",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let auth_req_id = json_body(response).await["auth_req_id"]
        .as_str()
        .unwrap()
        .to_string();
    let session = create_session(&state, "context-user", (15, 1), &[]).await;
    let cookie = format!(
        "{}={}",
        state.config.realms[0].sessions.browser.cookie_name, session.id
    );
    let other_session = create_session(&state, "context-other", (15, 1), &[]).await;
    let other_cookie = format!(
        "{}={}",
        state.config.realms[0].sessions.browser.cookie_name, other_session.id
    );
    let context_path = format!(
        "{}/approve?auth_req_id={auth_req_id}",
        state.paths.backchannel_authentication
    );
    let context_request = Request::builder()
        .method(Method::GET)
        .uri(&context_path)
        .header(axum::http::header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let context_response = app.clone().oneshot(context_request).await.unwrap();
    assert_eq!(context_response.status(), StatusCode::OK);
    let context = json_body(context_response).await;
    assert_eq!(context["client_id"], "ciba-client");
    assert_eq!(context["scopes"], serde_json::json!(["read", "openid"]));
    assert_eq!(
        context["resource"],
        serde_json::json!(["https://api.example.com/bound"])
    );
    assert_eq!(context["audience"], serde_json::json!(["api://bound"]));
    // No session cookie fails closed, and another user learns nothing.
    let anonymous = Request::builder()
        .method(Method::GET)
        .uri(&context_path)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(anonymous).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let wrong_user = Request::builder()
        .method(Method::GET)
        .uri(&context_path)
        .header(axum::http::header::COOKIE, &other_cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(wrong_user).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let unknown = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "{}/approve?auth_req_id=ciba_unknown",
            state.paths.backchannel_authentication
        ))
        .header(axum::http::header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(unknown).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
    // The read-only context fetch approved and consumed nothing.
    let stored = state
        .repo
        .get_backchannel_authentication_grant(&util::sha256_base64url(&auth_req_id))
        .await
        .unwrap()
        .expect("context read must not remove the grant");
    assert!(stored.approved_at.is_none());
    assert!(!stored.consumed);
    // The existing approval path still completes the same grant.
    assert_eq!(
        approve(
            app.clone(),
            &state.paths.backchannel_authentication,
            &state.config.realms[0].sessions.browser.cookie_name,
            &session.id,
            serde_json::json!({"auth_req_id": auth_req_id, "user_id": "context-user"}),
        )
        .await
        .status(),
        StatusCode::OK
    );
    // After token redemption consumes the grant, the context is gone too.
    let redeemed = post_form(
        app.clone(),
        &token_path,
        format!(
            "grant_type=urn:openid:params:grant-type:ciba&client_id=ciba-client&client_secret=secret&auth_req_id={auth_req_id}"
        ),
    )
    .await;
    assert_eq!(redeemed.status(), StatusCode::OK);
    let consumed = Request::builder()
        .method(Method::GET)
        .uri(&context_path)
        .header(axum::http::header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(consumed).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
    // An expired grant is likewise invisible to the context reader.
    let expired_id = "ciba_expired_context";
    state
        .repo
        .store_backchannel_authentication_grant(&qid_core::models::BackchannelAuthenticationGrant {
            client_registration_id: Some("client-ciba-client".into()),
            auth_req_id_hash: util::sha256_base64url(expired_id),
            client_id: "ciba-client".to_string(),
            realm_id: "test".to_string(),
            login_hint: "context-user@example.com".to_string(),
            binding_message: None,
            scopes: vec!["read".to_string()],
            resource: vec!["https://api.example.com/bound".to_string()],
            audience: vec!["api://bound".to_string()],
            user_id: Some("context-user".to_string()),
            expires_at: util::now_seconds().saturating_sub(1),
            approved_at: None,
            denied_at: None,
            consumed: false,
            last_poll_at: None,
            poll_interval_seconds: 5,
            client_notification_token: None,
            created_at: util::now_seconds().saturating_sub(700),
        })
        .await
        .unwrap();
    let expired = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "{}/approve?auth_req_id={expired_id}",
            state.paths.backchannel_authentication
        ))
        .header(axum::http::header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(expired).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
    // Approval refuses it as well and records nothing.
    assert_eq!(
        approve(
            app.clone(),
            &state.paths.backchannel_authentication,
            &state.config.realms[0].sessions.browser.cookie_name,
            &session.id,
            serde_json::json!({ "auth_req_id": expired_id, "user_id": "context-user" }),
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    let unapproved = state
        .repo
        .get_backchannel_authentication_grant(&util::sha256_base64url(expired_id))
        .await
        .unwrap()
        .expect("expired grant must stay stored");
    assert!(unapproved.approved_at.is_none());
}

#[tokio::test]
async fn ciba_approval_context_returns_stored_binding_message() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.ciba.enabled = true;
    let (app, _, state) = setup_with_config(config).await;
    state
        .repo
        .create_user(&verified_user("binding-user", "binding-user@example.com"))
        .await
        .unwrap();
    let session = create_session(&state, "binding-user", (15, 1), &[]).await;
    let cookie = format!(
        "{}={}",
        state.config.realms[0].sessions.browser.cookie_name, session.id
    );
    let binding_message = "Approve payment of 42 EUR to Example Shop";
    for (message, expected) in [(Some(binding_message), Some(binding_message)), (None, None)] {
        let form = match message {
            Some(message) => format!(
                "client_id=ciba-client&client_secret=secret&login_hint=binding-user%40example.com&scope=openid&binding_message={}",
                urlencoding::encode(message)
            ),
            None => "client_id=ciba-client&client_secret=secret&login_hint=binding-user%40example.com&scope=openid".to_string(),
        };
        let response = post_form(app.clone(), &state.paths.backchannel_authentication, form).await;
        assert_eq!(response.status(), StatusCode::OK);
        let auth_req_id = json_body(response).await["auth_req_id"]
            .as_str()
            .unwrap()
            .to_string();
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!(
                "{}/approve?auth_req_id={auth_req_id}",
                state.paths.backchannel_authentication
            ))
            .header(axum::http::header::COOKIE, &cookie)
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let context = json_body(response).await;
        assert_eq!(context["binding_message"].as_str(), expected);
    }
}
