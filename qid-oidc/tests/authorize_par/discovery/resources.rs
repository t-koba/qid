use super::super::*;

#[tokio::test]
async fn discovery_metadata_advertises_configured_protected_resources() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    config.realms[0].protocols.oauth.mtls.enabled = true;
    config.realms[0].protocols.oauth.resource_servers = vec![
        OAuthResourceServerConfig {
            audience: "api://payments".to_string(),
            resources: vec!["https://api.example.com/payments".to_string()],
            scopes: vec!["payments".to_string()],
            introspection_client_ids: Vec::new(),
            token_exchange_requester_client_ids: Vec::new(),
            require_sender_constraint: true,
            high_risk: true,
        },
        OAuthResourceServerConfig {
            audience: "api://profile".to_string(),
            resources: vec!["https://api.example.com/profile".to_string()],
            scopes: vec!["profile".to_string()],
            introspection_client_ids: Vec::new(),
            token_exchange_requester_client_ids: Vec::new(),
            require_sender_constraint: false,
            high_risk: false,
        },
    ];
    let (app, state) = setup_with_config(config).await;

    let metadata = get_json(
        app.clone(),
        &state.paths.well_known_oauth_authorization_server,
        None,
    )
    .await;
    let protected_resources = metadata["protected_resources"].as_array().unwrap();
    assert!(protected_resources.contains(&serde_json::json!("api://payments")));
    assert!(protected_resources.contains(&serde_json::json!("https://api.example.com/payments")));

    let metadata = get_json(
        app.clone(),
        format!(
            "{}?resource={}",
            state.paths.well_known_oauth_protected_resource,
            urlencoding::encode("https://api.example.com/payments")
        ),
        None,
    )
    .await;
    assert_eq!(metadata["resource"], "https://api.example.com/payments");
    assert_eq!(metadata["audience"], "api://payments");
    assert_eq!(
        metadata["scopes_supported"],
        serde_json::json!(["payments"])
    );
    assert_eq!(metadata["sender_constrained_access_tokens"], true);
    assert_eq!(
        metadata["dpop_signing_alg_values_supported"],
        serde_json::json!(["ES256", "EdDSA", "RS256"])
    );
    assert_eq!(metadata["mtls_endpoint_aliases_supported"], true);

    let metadata = get_json(
        app.clone(),
        format!(
            "{}?audience={}",
            state.paths.well_known_oauth_protected_resource,
            urlencoding::encode("api://profile")
        ),
        None,
    )
    .await;
    assert_eq!(metadata["resource"], "https://api.example.com/profile");
    assert_eq!(metadata["sender_constrained_access_tokens"], false);

    let missing_response =
        get_uri(app, &state.paths.well_known_oauth_protected_resource, None).await;
    assert_eq!(missing_response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn path_issuer_single_realm_requires_scoped_discovery_metadata() {
    let mut config = test_helpers::test_config();
    config.realms[0].issuer = "https://id.example.com/realms/test".to_string();
    let (app, _state) = setup_with_config(config).await;

    let global_oidc_response =
        get_uri(app.clone(), "/.well-known/openid-configuration", None).await;
    assert_eq!(global_oidc_response.status(), StatusCode::BAD_REQUEST);

    let global_oauth_response =
        get_uri(app.clone(), "/.well-known/oauth-authorization-server", None).await;
    assert_eq!(global_oauth_response.status(), StatusCode::BAD_REQUEST);

    let metadata = get_json(
        app.clone(),
        "/realms/test/.well-known/openid-configuration",
        None,
    )
    .await;
    assert_eq!(metadata["issuer"], "https://id.example.com/realms/test");

    let metadata = get_json(
        app,
        "/.well-known/oauth-authorization-server/realms/test",
        None,
    )
    .await;
    assert_eq!(metadata["issuer"], "https://id.example.com/realms/test");
}

#[tokio::test]
async fn realm_scoped_discovery_metadata_supports_multi_realm() {
    let mut config = test_helpers::test_config();
    config.realms[0].issuer = "https://id.example.com/realms/test".to_string();
    let mut realm_b = config.realms[0].clone();
    realm_b.id = "realm-b".to_string();
    realm_b.issuer = "https://id.example.com/realms/realm-b".to_string();
    realm_b.protocols.oidc.session_management = true;
    realm_b.sessions.browser.cookie_name = "__Host-qid-realm-b".to_string();
    config.realms.push(realm_b);
    let (app, _state) = setup_with_config(config).await;

    let global_response = get_uri(app.clone(), "/.well-known/openid-configuration", None).await;
    assert_eq!(global_response.status(), StatusCode::BAD_REQUEST);

    let metadata = get_json(
        app.clone(),
        "/realms/realm-b/.well-known/openid-configuration",
        None,
    )
    .await;
    assert_eq!(metadata["issuer"], "https://id.example.com/realms/realm-b");
    assert_eq!(
        metadata["check_session_iframe"],
        "https://id.example.com/realms/realm-b/session/check"
    );

    let oauth_metadata = get_json(
        app.clone(),
        "/.well-known/oauth-authorization-server/realms/realm-b",
        None,
    )
    .await;
    assert_eq!(
        oauth_metadata["issuer"],
        "https://id.example.com/realms/realm-b"
    );

    let iframe_response = get_uri(app, "/realms/realm-b/session/check", None).await;
    assert_eq!(iframe_response.status(), StatusCode::OK);
    let iframe = iframe_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let iframe = String::from_utf8(iframe.to_vec()).unwrap();
    assert!(iframe.contains(r#"readCookie("__Host-qid-realm-b")"#));
}
