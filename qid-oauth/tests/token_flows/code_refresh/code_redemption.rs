use super::super::common::*;

#[tokio::test]
async fn pkce_code_redeems_without_redirect_uri_and_wrong_one_still_fails() {
    // OAuth 2.1 draft redemption omits redirect_uri and relies on the
    // PKCE verifier; a supplied value must still match exactly.
    let (app, token_path, state) = setup_with_oauth(|oauth| {
        oauth
            .oauth2_1_code_redemption_client_ids
            .push("test-client".to_string());
    })
    .await;
    let code = "omit-redirect-code-1";
    let verifier = "e1f2a3b4c5d60718293a4b5c6d7e8f9012345678abc";
    create_user_with_code(
        &state,
        "omit-redirect-user",
        code,
        verifier,
        vec!["read".to_string()],
        Some(1234),
        None,
        vec!["pwd".to_string()],
        Vec::new(),
    )
    .await;
    let redeem = |extra: &str| {
        Request::builder()
            .method(Method::POST)
            .uri(&token_path)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=authorization_code&code={}&client_id=test-client&code_verifier={}{}",
                urlencoding::encode(code),
                urlencoding::encode(verifier),
                extra,
            )))
            .unwrap()
    };
    // Wrong supplied redirect_uri: rejected, and the code is not spent.
    let response = app
        .clone()
        .oneshot(redeem(
            "&redirect_uri=https%3A%2F%2Fapp.example.com%2Fwrong",
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert_eq!(body["error"], "invalid_grant");
    // Omitted redirect_uri with the PKCE verifier: redeemed.
    let response = app.clone().oneshot(redeem("")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn ordinary_pkce_client_still_requires_redirect_uri() {
    let (app, token_path, state) = setup_with_oauth(|_oauth| {}).await;
    let code = "ordinary-pkce-redirect-code";
    let verifier = "e1f2a3b4c5d60718293a4b5c6d7e8f9012345678abc";
    create_user_with_code(
        &state,
        "ordinary-pkce-redirect-user",
        code,
        verifier,
        vec!["read".to_string()],
        Some(1234),
        None,
        vec!["pwd".to_string()],
        Vec::new(),
    )
    .await;
    let redeem = |include_redirect: bool| {
        let redirect = if include_redirect {
            "&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback"
        } else {
            ""
        };
        Request::builder()
            .method(Method::POST)
            .uri(&token_path)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=authorization_code&code={}&client_id=test-client&code_verifier={}{}",
                urlencoding::encode(code),
                urlencoding::encode(verifier),
                redirect,
            )))
            .unwrap()
    };
    let response = app.clone().oneshot(redeem(false)).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(response).await["error"], "invalid_grant");
    let response = app.clone().oneshot(redeem(true)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn non_pkce_code_without_redirect_uri_still_rejected() {
    // A confidential client may redeem a code without PKCE, but it must
    // still send the exact redirect_uri used by the authorization request.
    let (app, token_path, state) = setup_with_oauth(|_oauth| {}).await;
    let mut client = base_test_client(
        "nonpkce-client",
        ClientType::Confidential,
        "client_secret_post",
        vec!["authorization_code".to_string()],
    );
    client.client_secret_hash = Some(util::client_secret_hash("secret"));
    client.redirect_uris = vec!["https://app.example.com/callback".to_string()];
    state.repo.create_client(&client).await.unwrap();
    state
        .repo
        .create_user(&User {
            display_name: Some("omit-nonpkce-user".to_string()),
            ..verified_user("omit-nonpkce-user", "omit-nonpkce-user@example.com")
        })
        .await
        .unwrap();
    let code = "omit-nonpkce-code-1";
    state
        .repo
        .create_authorization_code(&AuthorizationCode {
            client_registration_id: Some("client-nonpkce-client".into()),
            id_token_verified_claims: None,
            userinfo_verified_claims: None,
            code_hash: util::sha256_base64url(code),
            client_id: "nonpkce-client".to_string(),
            user_id: "omit-nonpkce-user".to_string(),
            realm_id: "test".to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            state: None,
            nonce: None,
            auth_time: Some(1234),
            acr: None,
            amr: vec!["pwd".to_string()],
            code_challenge: None,
            code_challenge_method: None,
            scopes: vec!["read".to_string()],
            resource: Vec::new(),
            authorization_details: None,
            expires_at: util::now_seconds() + 300,
            used: false,
            redemption: None,
            created_at: util::now_seconds(),
            session_id: None,
            dpop_jkt: None,
        })
        .await
        .unwrap();
    let redeem = |extra: &str| {
        Request::builder()
            .method(Method::POST)
            .uri(&token_path)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=authorization_code&code={}&client_id=nonpkce-client&client_secret=secret{}",
                urlencoding::encode(code),
                extra,
            )))
            .unwrap()
    };
    let response = app.clone().oneshot(redeem("")).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert_eq!(body["error"], "invalid_grant");
    let response = app
        .clone()
        .oneshot(redeem(
            "&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback",
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn authorization_code_grant_succeeds() {
    let (app, token_path, state) = setup_with_oauth(|oauth| {
        oauth.resource_servers = vec![unrestricted_server(
            "api://code-flow",
            &["https://api.example.com"],
        )]
    })
    .await;

    // Prepare: create a user and an authorization code in the repository.
    let user = User {
        display_name: Some("Test User".to_string()),
        ..verified_user("test-user", "user@example.com")
    };
    state.repo.create_user(&user).await.unwrap();

    let code = "test-auth-code-123";
    let code_hash = util::sha256_base64url(code);
    let code_verifier = "e9b6c8a7d5f4e3c2b1a0d9f8e7c6b5a4d3f2e1c0abc";
    let code_challenge = util::sha256_base64url(code_verifier);

    let auth_code = AuthorizationCode {
        client_registration_id: Some("client-test-client".into()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash,
        client_id: "test-client".to_string(),
        user_id: "test-user".to_string(),
        realm_id: "test".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: Some("state-auth-code".to_string()),
        nonce: Some("nonce-auth-code".to_string()),
        auth_time: Some(1234),
        acr: Some("urn:qid:acr:password".to_string()),
        amr: vec!["pwd".to_string()],
        code_challenge: Some(code_challenge),
        code_challenge_method: Some("S256".to_string()),
        scopes: vec!["openid".to_string(), "profile".to_string()],
        resource: vec!["https://api.example.com".to_string()],
        authorization_details: Some(serde_json::json!([
            {
                "type": "payment_initiation",
                "actions": ["read", "confirm"],
                "locations": ["https://api.example.com/payments"]
            }
        ])),
        expires_at: util::now_seconds() + 3600,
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

    // Exchange code for tokens.
    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri=https://app.example.com/callback&code_verifier={}",
        code, code_verifier
    );
    let response = post_form(app.clone(), &token_path, body).await;
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let access_token = json["access_token"].as_str().unwrap();
    let access_claims = decode_claims(&state, access_token);
    assert_eq!(
        access_claims.extra["resource"],
        serde_json::json!(["https://api.example.com"])
    );
    assert_eq!(
        access_claims.extra["authorization_details"],
        serde_json::json!([
            {
                "type": "payment_initiation",
                "actions": ["read", "confirm"],
                "locations": ["https://api.example.com/payments"]
            }
        ])
    );
    assert_eq!(access_claims.extra["auth_time"], serde_json::json!(1234));
    assert_eq!(
        access_claims.extra["acr"],
        serde_json::json!("urn:qid:acr:password")
    );
    assert_eq!(access_claims.extra["amr"], serde_json::json!(["pwd"]));
    assert_eq!(
        access_claims.extra["nonce"],
        serde_json::json!("nonce-auth-code")
    );
    let id_token = json["id_token"].as_str().unwrap();
    let id_claims = state.signer.decode_signature_only(id_token).unwrap().claims;
    assert_eq!(
        id_claims.extra["nonce"],
        serde_json::json!("nonce-auth-code")
    );
    assert_eq!(id_claims.extra["auth_time"], serde_json::json!(1234));

    let refresh_token = json["refresh_token"].as_str().unwrap();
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
    assert_eq!(refresh_response.status(), StatusCode::OK);
    let refresh_json = json_body(refresh_response).await;
    let refreshed_access = refresh_json["access_token"].as_str().unwrap();
    let refreshed_claims = decode_claims(&state, refreshed_access);
    assert_eq!(
        refreshed_claims.extra["resource"],
        serde_json::json!(["https://api.example.com"])
    );
    assert_eq!(
        refreshed_claims.extra["authorization_details"],
        serde_json::json!([
            {
                "type": "payment_initiation",
                "actions": ["read", "confirm"],
                "locations": ["https://api.example.com/payments"]
            }
        ])
    );
}

#[tokio::test]
async fn authorization_code_grant_wrong_verifier_fails() {
    let (app, token_path, state) = setup().await;

    let user = verified_user("test-user-2", "user2@example.com");
    state.repo.create_user(&user).await.unwrap();

    let code = "test-auth-code-wrong-vf";
    let code_hash = util::sha256_base64url(code);
    let correct_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let code_challenge = util::sha256_base64url(correct_verifier);

    let auth_code = AuthorizationCode {
        client_registration_id: Some("client-test-client".into()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: code_hash.clone(),
        client_id: "test-client".to_string(),
        user_id: "test-user-2".to_string(),
        realm_id: "test".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: None,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        code_challenge: Some(code_challenge),
        code_challenge_method: Some("S256".to_string()),
        scopes: vec!["openid".to_string()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: util::now_seconds() + 3600,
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

    // A wrong but RFC-conforming verifier is refused and spends the code.
    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri=https://app.example.com/callback&code_verifier={}",
        code,
        "A".repeat(43)
    );
    let response = post_form(app.clone(), &token_path, body).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let stored = state
        .repo
        .get_authorization_code(&code_hash)
        .await
        .unwrap()
        .unwrap();
    assert!(stored.used, "failed verifier must spend the code");
    let replay = format!(
        "grant_type=authorization_code&code={}&redirect_uri=https://app.example.com/callback&code_verifier={correct_verifier}",
        code
    );
    let response = post_form(app, &token_path, replay).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn authorization_code_used_twice_fails() {
    let (app, token_path, state) = setup().await;

    let user = verified_user("test-user-replay", "replay@example.com");
    state.repo.create_user(&user).await.unwrap();

    let code = "replay-code";
    let code_hash = util::sha256_base64url(code);
    let verifier = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0abc";
    let challenge = util::sha256_base64url(verifier);

    let auth_code = AuthorizationCode {
        client_registration_id: Some("client-test-client".into()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: code_hash.clone(),
        client_id: "test-client".to_string(),
        user_id: "test-user-replay".to_string(),
        realm_id: "test".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: None,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        code_challenge: Some(challenge),
        code_challenge_method: Some("S256".to_string()),
        scopes: vec!["openid".to_string()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: util::now_seconds() + 3600,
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

    // First use - should succeed
    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri=https://app.example.com/callback&code_verifier={}",
        code, verifier
    );
    let resp1 = post_form(app.clone(), &token_path, body.clone()).await;
    assert_eq!(resp1.status(), StatusCode::OK);

    // Second use with same code - should fail
    let resp2 = post_form(app, &token_path, body).await;
    assert_eq!(resp2.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn authorization_code_expired_fails() {
    let (app, token_path, state) = setup().await;

    let user = verified_user("user-expired", "expired@example.com");
    state.repo.create_user(&user).await.unwrap();

    let code = "expired-code";
    let code_hash = util::sha256_base64url(code);
    let verifier = "x1y2z3w4v5u6t7s8r9q0p1o2i3u4y5t6r7e8w9q0abc";
    let challenge = util::sha256_base64url(verifier);

    let auth_code = AuthorizationCode {
        client_registration_id: Some("client-test-client".into()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash,
        client_id: "test-client".to_string(),
        user_id: "user-expired".to_string(),
        realm_id: "test".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: None,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        code_challenge: Some(challenge),
        code_challenge_method: Some("S256".to_string()),
        scopes: vec!["openid".to_string()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: util::now_seconds() - 10,
        used: false,
        redemption: None,
        created_at: util::now_seconds() - 3600,
        session_id: None,
        dpop_jkt: None,
    };
    state
        .repo
        .create_authorization_code(&auth_code)
        .await
        .unwrap();

    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri=https://app.example.com/callback&code_verifier={}",
        code, verifier
    );
    let response = post_form(app, &token_path, body).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}
