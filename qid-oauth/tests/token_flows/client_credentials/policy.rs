use super::super::common::*;

#[tokio::test]
async fn client_credentials_rejects_unregistered_audience_without_resource_servers() {
    let (app, token_path, _) = setup().await;
    let status = post_token_status(
        app,
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&audience=api%3A%2F%2Funregistered".to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn client_credentials_rejects_scope_outside_any_target_ceiling() {
    // RFC 8707 section 2.2: each target's scope list is its own ceiling, so
    // adding a permissive target must not widen a restrictive one.
    let (app, token_path, _) = setup_with_oauth(|oauth| {
        oauth.resource_servers = vec![
            OAuthResourceServerConfig {
                audience: "api://reader".to_string(),
                resources: Vec::new(),
                scopes: vec!["read".to_string()],
                introspection_client_ids: Vec::new(),
                token_exchange_requester_client_ids: Vec::new(),
                require_sender_constraint: false,
                high_risk: false,
            },
            OAuthResourceServerConfig {
                audience: "api://admin".to_string(),
                resources: Vec::new(),
                scopes: vec!["admin".to_string()],
                introspection_client_ids: Vec::new(),
                token_exchange_requester_client_ids: Vec::new(),
                require_sender_constraint: false,
                high_risk: false,
            },
        ]
    })
    .await;
    let status = post_token_status(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=admin&audience=api%3A%2F%2Freader".to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let status = post_token_status(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=admin&audience=api%3A%2F%2Freader%20api%3A%2F%2Fadmin".to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let status = post_token_status(
        app,
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=admin&audience=api%3A%2F%2Fadmin".to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn client_credentials_enforces_registered_resource_server_policy() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    let mut payments = test_server("api://payments", &["payments"], "introspection-client");
    payments.high_risk = true;
    config.realms[0].protocols.oauth.resource_servers = vec![
        test_server("api://profile", &["api"], "introspection-client"),
        payments,
    ];
    let (app, token_path, state) = setup_with_config(config).await;

    let profile_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fprofile",
        ))
        .unwrap();
    let profile_response = app.clone().oneshot(profile_request).await.unwrap();
    assert_eq!(profile_response.status(), StatusCode::OK);
    let json = json_body(profile_response).await;
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(claims.aud_primary(), Some("api://profile"));
    assert_eq!(
        claims.extra["resource"],
        serde_json::json!(["https://api.example.com/profile"])
    );

    let unknown_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Funknown",
        ))
        .unwrap();
    let unknown_response = app.clone().oneshot(unknown_request).await.unwrap();
    assert_eq!(unknown_response.status(), StatusCode::UNAUTHORIZED);

    let invalid_scope_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=payments&resource=https%3A%2F%2Fapi.example.com%2Fprofile",
        ))
        .unwrap();
    let invalid_scope_response = app.clone().oneshot(invalid_scope_request).await.unwrap();
    assert_eq!(invalid_scope_response.status(), StatusCode::BAD_REQUEST);

    let high_risk_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=payments&audience=api%3A%2F%2Fpayments",
        ))
        .unwrap();
    let high_risk_response = app.clone().oneshot(high_risk_request).await.unwrap();
    assert_eq!(high_risk_response.status(), StatusCode::UNAUTHORIZED);

    let dpop_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", build_dpop_proof("resource-policy-dpop"))
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=payments&audience=api%3A%2F%2Fpayments",
        ))
        .unwrap();
    let dpop_response = app.oneshot(dpop_request).await.unwrap();
    let dpop_status = dpop_response.status();
    let bytes = dpop_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(
        dpop_status,
        StatusCode::OK,
        "DPoP resource policy response body: {}",
        String::from_utf8_lossy(&bytes)
    );
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(claims.aud_primary(), Some("api://payments"));
    assert!(claims.extra["cnf"]["jkt"].is_string());
}

#[tokio::test]
async fn multi_audience_issuance_names_every_resource_server() {
    let (app, token_path, state) = setup_with_oauth(|oauth| {
        oauth.resource_servers = vec![
            test_server("api://profile", &[], "introspection-client"),
            test_server("api://payments", &[], "introspection-client"),
        ]
    })
    .await;

    let token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&audience=api%3A%2F%2Fprofile%20api%3A%2F%2Fpayments",
    )
    .await;

    // The signed JWT names both audiences in array form — previously only
    // the first was signed, leaving the second RS unable to validate it.
    let claims = decode_claims(&state, &token);
    assert_eq!(claims.audiences(), ["api://payments", "api://profile"]);
    // Either named resource server validates the token locally.
    for audience in ["api://profile", "api://payments"] {
        assert!(state.signer.decode_with_aud(&token, audience).is_ok());
    }
    assert!(state.signer.decode_with_aud(&token, "api://other").is_err());

    // Introspection serves the stored audience set per resource server: the
    // caller disambiguates a multi-target token via `audience`, and the
    // response is filtered to that server.
    for audience in ["api://profile", "api://payments"] {
        let introspection = post_introspect(
            app.clone(),
            &state.paths.introspect,
            format!(
                "token={}&client_id=introspection-client&client_secret=secret&audience={}",
                urlencoding::encode(&token),
                urlencoding::encode(audience)
            ),
        )
        .await;
        assert_eq!(introspection["active"], true);
        assert_eq!(introspection["aud"], serde_json::json!([audience]));
    }
    // Without disambiguation a multi-target token stays inactive rather
    // than leaking another server's view.
    let ambiguous = post_introspect(
        app,
        &state.paths.introspect,
        format!(
            "token={}&client_id=introspection-client&client_secret=secret",
            urlencoding::encode(&token)
        ),
    )
    .await;
    assert_eq!(ambiguous["active"], serde_json::Value::Bool(false));
}
