use super::super::common::*;

#[tokio::test]
async fn duplicate_authorization_headers_are_rejected_at_introspection() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers = vec![test_server(
        "api://default",
        &[],
        "introspection-basic-client",
    )];
    let (app, token_path, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&client_credentials_client(
            "introspection-basic-client",
            "client_secret_basic",
        ))
        .await
        .unwrap();
    let token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault",
    )
    .await;
    let body = format!("token={}", urlencoding::encode(&token));
    let credentials =
        base64::engine::general_purpose::STANDARD.encode("introspection-basic-client:secret");

    let single = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.introspect)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Authorization", format!("Basic {credentials}"))
        .body(Body::from(body.clone()))
        .unwrap();
    let single_response = app.clone().oneshot(single).await.unwrap();
    assert_eq!(single_response.status(), StatusCode::OK);
    assert_eq!(json_body(single_response).await["active"], true);

    let duplicate = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.introspect)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Authorization", format!("Basic {credentials}"))
        .header("Authorization", "Bearer second-credential")
        .body(Body::from(body))
        .unwrap();
    let duplicate_response = app.oneshot(duplicate).await.unwrap();
    assert_eq!(duplicate_response.status(), StatusCode::UNAUTHORIZED);
    let json = json_body(duplicate_response).await;
    assert_eq!(
        json["error"],
        "unauthorized: ambiguous Authorization header"
    );
    assert!(json.get("active").is_none());
}

#[tokio::test]
async fn opaque_client_credentials_token_introspects_and_revokes() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.tokens.access_token_format = TokenFormat::Opaque;
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://default", &[], "introspection-client")];
    let (app, token_path, state) = setup_with_config(config).await;

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=opaque-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault",
        ))
        .unwrap();

    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let access_token = json["access_token"].as_str().unwrap();
    assert!(access_token.starts_with("oat_oat_"));
    assert!(
        state.signer.decode_signature_only(access_token).is_err(),
        "opaque access token must not be a JWT"
    );

    let introspect_body = format!(
        "token={}&client_id=introspection-client&client_secret=secret",
        urlencoding::encode(access_token)
    );
    let introspect_response = post_form(
        app.clone(),
        &state.paths.introspect,
        introspect_body.clone(),
    )
    .await;
    assert_eq!(introspect_response.status(), StatusCode::OK);
    let introspection = json_body(introspect_response).await;
    assert_eq!(introspection["active"], true);
    assert_eq!(introspection["client_id"], "opaque-client");
    assert_eq!(introspection["scope"], "api");

    let revoke_body = format!(
        "token={}&client_id=opaque-client&client_secret=secret",
        urlencoding::encode(access_token)
    );
    let revoke_response = post_form(app.clone(), &state.paths.revoke, revoke_body).await;
    assert_eq!(revoke_response.status(), StatusCode::OK);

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
    assert_eq!(introspection["active"], false);
}

#[tokio::test]
async fn jwt_introspection_response_requires_config_flag() {
    let (app, token_path, state) = setup().await;

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=introspection-client&client_secret=secret&scope=api",
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let access_token = json["access_token"].as_str().unwrap();

    let request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.introspect)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "token={}&client_id=introspection-client&client_secret=secret&response_format=jwt",
            urlencoding::encode(access_token)
        )))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn jwt_introspection_response_returns_signed_response_when_enabled() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.introspection.jwt_response = true;
    config.realms[0].protocols.oauth.resource_servers = vec![test_server(
        "api://default",
        &[],
        "introspection-jwt-client",
    )];
    let (app, token_path, state) = setup_with_config(config).await;

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=introspection-jwt-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault",
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let access_token = json["access_token"].as_str().unwrap();

    let request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.introspect)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "token={}&client_id=introspection-jwt-client&client_secret=secret&response_format=jwt",
            urlencoding::encode(access_token)
        )))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    assert_eq!(json["active"], true);
    let token_introspection = json["token_introspection"].as_str().unwrap();
    let claims = decode_claims(&state, token_introspection);
    assert_eq!(claims.extra["active"], true);
    assert_eq!(claims.extra["client_id"], "introspection-jwt-client");
    assert_eq!(claims.extra["scope"], "api");
}

#[tokio::test]
async fn introspection_enforces_resource_server_policy() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.introspection.jwt_response = true;
    config.realms[0].protocols.oauth.resource_servers = vec![
        test_server("api://profile", &["api"], "introspection-client"),
        test_server("api://payments", &["payments"], "introspection-client"),
    ];
    let (app, token_path, state) = setup_with_config(config).await;

    let token_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fprofile",
        ))
        .unwrap();
    let token_response = app.clone().oneshot(token_request).await.unwrap();
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_json = json_body(token_response).await;
    let access_token = token_json["access_token"].as_str().unwrap();

    let unauthenticated_body = format!("token={}", urlencoding::encode(access_token));
    let unauthenticated_response =
        post_form(app.clone(), &state.paths.introspect, unauthenticated_body).await;
    assert_eq!(unauthenticated_response.status(), StatusCode::UNAUTHORIZED);

    let allowed_body = format!(
        "token={}&client_id=introspection-client&client_secret=secret&resource=https%3A%2F%2Fapi.example.com%2Fprofile&response_format=jwt",
        urlencoding::encode(access_token)
    );
    let allowed_response = post_form(app.clone(), &state.paths.introspect, allowed_body).await;
    assert_eq!(allowed_response.status(), StatusCode::OK);
    let introspection = json_body(allowed_response).await;
    assert_eq!(introspection["active"], true);
    assert_eq!(introspection["client_id"], "service-client");
    assert_eq!(introspection["scope"], "api");
    assert_eq!(introspection["aud"], serde_json::json!(["api://profile"]));
    assert_eq!(
        introspection["resource"],
        serde_json::json!(["https://api.example.com/profile"])
    );
    let token_introspection = introspection["token_introspection"].as_str().unwrap();
    let claims = decode_claims(&state, token_introspection);
    assert_eq!(claims.aud_primary(), Some("introspection-client"));
    assert_eq!(claims.extra["client_id"], "service-client");
    assert_eq!(
        claims.extra["resource"],
        serde_json::json!(["https://api.example.com/profile"])
    );

    let wrong_resource_body = format!(
        "token={}&client_id=introspection-client&client_secret=secret&resource=https%3A%2F%2Fapi.example.com%2Fpayments",
        urlencoding::encode(access_token)
    );
    let wrong_resource_response =
        post_form(app, &state.paths.introspect, wrong_resource_body).await;
    assert_eq!(wrong_resource_response.status(), StatusCode::OK);
    let wrong_resource = json_body(wrong_resource_response).await;
    assert_eq!(wrong_resource["active"], false);
    assert!(wrong_resource.get("client_id").is_none());
}

#[tokio::test]
async fn introspection_unauthenticated_client_ids_do_not_consume_rate_limit() {
    const CALLER: &str = "introspection-rl-authenticated-caller";
    let (app, introspect_path, token) = setup_introspection_rate_limit_test(CALLER).await;

    // Attacker-chosen ids never reach the limiter: each request fails client
    // authentication, and no process-global key is allocated for any of them.
    for attempt in 0..61 {
        let body =
            format!("token={token}&client_id=unauthenticated-rl-{attempt}&client_secret=wrong");
        let response = post_form(app.clone(), &introspect_path, body).await;
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "attempt {attempt}"
        );
    }

    // Repeating a real client's id without its secret must not spend that
    // client's budget either.
    for attempt in 0..61 {
        let body = format!("token={token}&client_id={CALLER}&client_secret=wrong");
        let response = post_form(app.clone(), &introspect_path, body).await;
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "attempt {attempt}"
        );
    }

    let body = format!("token={token}&client_id={CALLER}&client_secret=secret");
    let response = post_form(app, &introspect_path, body).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["active"], true);
}

#[tokio::test]
async fn introspection_rate_limit_caps_authenticated_caller() {
    // A caller identity no other test uses: the limiter is process-wide.
    const CALLER: &str = "introspection-rl-capped-caller";
    let (app, introspect_path, token) = setup_introspection_rate_limit_test(CALLER).await;
    let body = format!("token={token}&client_id={CALLER}&client_secret=secret");

    for call in 1..=60 {
        let response = post_form(app.clone(), &introspect_path, body.clone()).await;
        assert_eq!(response.status(), StatusCode::OK, "call {call}");
        assert_eq!(json_body(response).await["active"], true, "call {call}");
    }
    let response = post_form(app, &introspect_path, body).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
}

/// Build an introspection caller with a dedicated limiter identity plus a token.
async fn setup_introspection_rate_limit_test(caller: &str) -> (Router, String, String) {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://default", &[], caller)];
    let (app, token_path, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&client_credentials_client(caller, "client_secret_post"))
        .await
        .unwrap();
    let access_token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault",
    )
    .await;
    (
        app,
        state.paths.introspect.clone(),
        urlencoding::encode(&access_token).to_string(),
    )
}

#[tokio::test]
async fn introspection_fails_closed_without_resource_servers() {
    let (app, token_path, state) = setup().await;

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
    let access_token = token_json["access_token"].as_str().unwrap().to_string();

    for body in [
        format!("token={}", urlencoding::encode(&access_token)),
        "token=invalid-token-value".to_string(),
    ] {
        let request = Request::builder()
            .method(Method::POST)
            .uri(&state.paths.introspect)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    let authenticated_body = format!(
        "token={}&client_id=service-client&client_secret=secret",
        urlencoding::encode(&access_token)
    );
    let authenticated_response =
        post_form(app.clone(), &state.paths.introspect, authenticated_body).await;
    assert_eq!(authenticated_response.status(), StatusCode::UNAUTHORIZED);

    let invalid_authenticated_request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.introspect)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "token=invalid-token-value&client_id=service-client&client_secret=secret",
        ))
        .unwrap();
    let invalid_authenticated_response = app.oneshot(invalid_authenticated_request).await.unwrap();
    assert_eq!(invalid_authenticated_response.status(), StatusCode::OK);
    let introspection = json_body(invalid_authenticated_response).await;
    assert_eq!(introspection["active"], false);
}

#[tokio::test]
async fn introspection_rejects_unauthenticated_invalid_token_with_resource_servers() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://default", &[], "introspection-client")];
    let (app, _, state) = setup_with_config(config).await;

    let response = post_form(app, &state.paths.introspect, "token=invalid-token-value").await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}
