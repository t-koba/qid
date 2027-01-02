use super::super::common::*;

#[tokio::test]
async fn revocation_requires_client_auth_and_preserves_other_client_tokens() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://default", &[], "introspection-client")];
    let (app, token_path, state) = setup_with_config(config).await;

    let token_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault",
        ))
        .unwrap();
    let token_response = app.clone().oneshot(token_request).await.unwrap();
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_json = json_body(token_response).await;
    let access_token = token_json["access_token"].as_str().unwrap();

    let unauthenticated_request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.revoke)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "token={}",
            urlencoding::encode(access_token)
        )))
        .unwrap();
    let unauthenticated_response = app.clone().oneshot(unauthenticated_request).await.unwrap();
    assert_eq!(unauthenticated_response.status(), StatusCode::UNAUTHORIZED);

    let wrong_client_request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.revoke)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "token={}&client_id=introspection-client&client_secret=secret",
            urlencoding::encode(access_token)
        )))
        .unwrap();
    let wrong_client_response = app.clone().oneshot(wrong_client_request).await.unwrap();
    assert_eq!(wrong_client_response.status(), StatusCode::OK);

    let introspect_request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.introspect)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "token={}&client_id=introspection-client&client_secret=secret",
            urlencoding::encode(access_token)
        )))
        .unwrap();
    let introspect_response = app.oneshot(introspect_request).await.unwrap();
    assert_eq!(introspect_response.status(), StatusCode::OK);
    let introspection = json_body(introspect_response).await;
    assert_eq!(introspection["active"], true);
    assert_eq!(introspection["client_id"], "service-client");
}

#[tokio::test]
async fn revocation_rejects_when_disabled() {
    let (app, token_path, state) = setup_with_oauth(|oauth| oauth.revocation.enabled = false).await;

    let token_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api",
        ))
        .unwrap();
    let token_response = app.clone().oneshot(token_request).await.unwrap();
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_json = json_body(token_response).await;
    let access_token = token_json["access_token"].as_str().unwrap();

    let revoke_request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.revoke)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "token={}&client_id=service-client&client_secret=secret",
            urlencoding::encode(access_token)
        )))
        .unwrap();
    let revoke_response = app.oneshot(revoke_request).await.unwrap();
    assert_eq!(revoke_response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn revocation_can_revoke_refresh_token_family() {
    let (app, token_path, state) = setup().await;
    let user = User {
        display_name: Some("Revocation User".to_string()),
        ..verified_user("revocation-user", "revocation@example.com")
    };
    state.repo.create_user(&user).await.unwrap();

    let code = "refresh-revoke-code-123";
    let code_verifier = "d1c2b3a4e5f60718293a4b5c6d7e8f9012345678abc";
    let auth_code = AuthorizationCode {
        client_registration_id: Some("client-test-client".into()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: util::sha256_base64url(code),
        client_id: "test-client".to_string(),
        user_id: "revocation-user".to_string(),
        realm_id: "test".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: Some("state-refresh-revoke".to_string()),
        nonce: None,
        auth_time: Some(1234),
        acr: None,
        amr: vec!["pwd".to_string()],
        code_challenge: Some(util::sha256_base64url(code_verifier)),
        code_challenge_method: Some("S256".to_string()),
        scopes: vec!["openid".to_string()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: util::now_seconds() + 300,
        used: false,
        redemption: None,
        created_at: util::now_seconds(),
        session_id: None,
        dpop_jkt: None,
    };
    state
        .repo
        .create_authorization_code(&auth_code)
        .await
        .unwrap();

    let token_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=authorization_code&code={}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&client_id=test-client&code_verifier={}",
            urlencoding::encode(code),
            urlencoding::encode(code_verifier)
        )))
        .unwrap();
    let token_response = app.clone().oneshot(token_request).await.unwrap();
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_json = json_body(token_response).await;
    let refresh_token = token_json["refresh_token"].as_str().unwrap();

    let revoke_request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.revoke)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "token={}&token_type_hint=refresh_token&client_id=test-client",
            urlencoding::encode(refresh_token)
        )))
        .unwrap();
    let revoke_response = app.clone().oneshot(revoke_request).await.unwrap();
    assert_eq!(revoke_response.status(), StatusCode::OK);

    let refresh_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=refresh_token&client_id=test-client&refresh_token={}",
            urlencoding::encode(refresh_token)
        )))
        .unwrap();
    let refresh_response = app.oneshot(refresh_request).await.unwrap();
    assert_eq!(refresh_response.status(), StatusCode::BAD_REQUEST);
}
