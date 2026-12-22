use super::super::*;

#[tokio::test]
async fn protected_resource_path_inserted_and_401_pointer() {
    let mut config = test_helpers::test_config();
    let userinfo_url = format!(
        "{}{}",
        "https://id.example.com",
        qid_core::config::ServerPaths::default().userinfo
    );
    config.realms[0].protocols.oauth.resource_servers = vec![
        OAuthResourceServerConfig {
            audience: "api://mcp".to_string(),
            resources: vec!["https://id.example.com/mcp".to_string()],
            scopes: vec!["mcp".to_string()],
            introspection_client_ids: Vec::new(),
            token_exchange_requester_client_ids: Vec::new(),
            require_sender_constraint: false,
            high_risk: false,
        },
        OAuthResourceServerConfig {
            audience: "api://userinfo".to_string(),
            resources: vec![userinfo_url.clone()],
            scopes: vec!["openid".to_string()],
            introspection_client_ids: Vec::new(),
            token_exchange_requester_client_ids: Vec::new(),
            require_sender_constraint: false,
            high_risk: false,
        },
    ];
    let (app, state) = setup_with_config(config).await;
    assert_eq!(state.paths.userinfo, "/oidc/userinfo");

    // Exact RFC 9728 §3.1 derivation resolves.
    let response = get_uri(
        app.clone(),
        format!("{}/mcp", state.paths.well_known_oauth_protected_resource),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let metadata = json_body(response).await;
    assert_eq!(metadata["resource"], "https://id.example.com/mcp");
    assert_eq!(metadata["audience"], "api://mcp");

    // Query identifiers on the path-inserted URL are ignored: exact wins.
    let metadata = get_json(
        app.clone(),
        format!(
            "{}/mcp?resource={}",
            state.paths.well_known_oauth_protected_resource,
            urlencoding::encode(&userinfo_url)
        ),
        None,
    )
    .await;
    assert_eq!(metadata["resource"], "https://id.example.com/mcp");

    // Bare trailing-segment fallback is gone: `/userinfo` does not select
    // `/oidc/userinfo`, and the full inserted path does.
    let trailing_response = get_uri(
        app.clone(),
        format!(
            "{}/userinfo",
            state.paths.well_known_oauth_protected_resource
        ),
        None,
    )
    .await;
    assert_eq!(trailing_response.status(), StatusCode::BAD_REQUEST);

    let metadata = get_json(
        app.clone(),
        format!(
            "{}/oidc/userinfo",
            state.paths.well_known_oauth_protected_resource
        ),
        None,
    )
    .await;
    assert_eq!(metadata["resource"], userinfo_url);

    // Bare base without an identifier is ambiguous with two servers.
    let bare_response = get_uri(
        app.clone(),
        &state.paths.well_known_oauth_protected_resource,
        None,
    )
    .await;
    assert_eq!(bare_response.status(), StatusCode::BAD_REQUEST);

    let unknown_response = get_uri(
        app.clone(),
        format!(
            "{}/unknown-resource",
            state.paths.well_known_oauth_protected_resource
        ),
        None,
    )
    .await;
    assert_eq!(unknown_response.status(), StatusCode::BAD_REQUEST);

    // The 401 pointer identifies the userinfo resource and resolves.
    let userinfo_response = get_uri(app.clone(), &state.paths.userinfo, None).await;
    assert_eq!(userinfo_response.status(), StatusCode::UNAUTHORIZED);
    let challenge = userinfo_response
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let expected_pointer = format!(
        "{}{}?resource={}",
        state.plan.public_base_url.trim_end_matches('/'),
        state.paths.well_known_oauth_protected_resource,
        urlencoding::encode(&userinfo_url)
    );
    assert!(
        challenge.contains(&format!("resource_metadata=\"{expected_pointer}\"")),
        "unexpected challenge: {challenge}"
    );
    let metadata = get_json(app, &expected_pointer, None).await;
    assert_eq!(metadata["resource"], userinfo_url);
}

#[tokio::test]
async fn rs_to_as_discovery_authorize_chain_binds_audience_and_iss() {
    // End-to-end RS-to-AS fixture (RFC 9728 section 5 pointer, section 3
    // metadata, RFC 8707 resource authorize, RFC 9207 iss): unauthenticated
    // UserInfo 401 pointer, protected-resource metadata at that pointer,
    // authorize with resource carrying iss, and a resource-bound token aud.
    // In-process app/router calls only, no network or DNS.
    let userinfo_url = format!(
        "{}{}",
        "https://id.example.com",
        qid_core::config::ServerPaths::default().userinfo
    );
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers = vec![OAuthResourceServerConfig {
        audience: "api://userinfo".to_string(),
        resources: vec![userinfo_url.clone()],
        scopes: vec!["openid".to_string()],
        introspection_client_ids: Vec::new(),
        token_exchange_requester_client_ids: Vec::new(),
        require_sender_constraint: false,
        high_risk: false,
    }];
    let (app, state) = setup_with_config(config).await;

    // Discovery issuer anchors the iss checks below.
    let discovery = get_json(
        app.clone(),
        &state.paths.well_known_oauth_authorization_server,
        None,
    )
    .await;
    assert_eq!(
        discovery["authorization_response_iss_parameter_supported"],
        true
    );
    let issuer = discovery["issuer"].as_str().unwrap().to_string();
    assert_eq!(issuer, state.realm("test").unwrap().issuer);

    // 1. Unauthenticated UserInfo: 401 plus the section 5 pointer, no claims.
    let userinfo_response = get_uri(app.clone(), &state.paths.userinfo, None).await;
    assert_eq!(userinfo_response.status(), StatusCode::UNAUTHORIZED);
    let challenge = userinfo_response
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let expected_pointer = format!(
        "{}{}?resource={}",
        state.plan.public_base_url.trim_end_matches('/'),
        state.paths.well_known_oauth_protected_resource,
        urlencoding::encode(&userinfo_url)
    );
    assert!(
        challenge.contains(&format!("resource_metadata=\"{expected_pointer}\"")),
        "unexpected challenge: {challenge}"
    );
    let body = json_body(userinfo_response).await;
    assert_eq!(body["error"], "invalid_token");
    for claim in ["sub", "email", "name"] {
        assert!(
            body.get(claim).is_none(),
            "401 must carry no user claims: {body}"
        );
    }

    // 2. Metadata at the exact pointer identifier; mismatch fails closed.
    let metadata = get_json(app.clone(), &expected_pointer, None).await;
    assert_eq!(metadata["resource"], userinfo_url);
    assert_eq!(metadata["audience"], "api://userinfo");
    assert!(
        metadata["authorization_servers"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!(issuer))
    );
    let jwks_uri = metadata["jwks_uri"].as_str().unwrap();
    assert!(!jwks_uri.is_empty(), "{metadata}");
    assert_eq!(
        metadata["bearer_methods_supported"],
        serde_json::json!(["header"])
    );
    assert_eq!(metadata["scopes_supported"], serde_json::json!(["openid"]));
    let mismatch = get_uri(
        app.clone(),
        format!(
            "{}?resource={}",
            state.paths.well_known_oauth_protected_resource,
            urlencoding::encode("https://api.example.com/unknown")
        ),
        None,
    )
    .await;
    assert_eq!(mismatch.status(), StatusCode::BAD_REQUEST);

    // 3. Authorize with resource=<identifier>: success carries iss == issuer.
    create_browser_session(&state, "sid-rs-to-as").await;
    let query = format!(
        "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&state=rs-state&nonce=rs-nonce&resource={}&code_challenge={}&code_challenge_method=S256",
        state.paths.authorize,
        urlencoding::encode("https://app.example.com/callback"),
        urlencoding::encode(&userinfo_url),
        util::sha256_base64url(PKCE_VERIFIER)
    );
    let response = get_uri(app.clone(), query, Some("__Host-qid=sid-rs-to-as")).await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&response);
    assert!(
        location.starts_with("https://app.example.com/callback?"),
        "{location}"
    );
    let code = extract_query_param(&location, "code").expect("redirect should include code");
    assert_eq!(
        extract_query_param(&location, "iss").as_deref(),
        Some(issuer.as_str()),
        "{location}"
    );
    assert_eq!(
        extract_query_param(&location, "state").as_deref(),
        Some("rs-state"),
        "{location}"
    );

    // 4. Redeem: the access token aud is bound to the requested resource.
    let token_body = format!(
        "grant_type=authorization_code&client_id=par-client&code={}&redirect_uri={}&code_verifier={PKCE_VERIFIER}&resource={}",
        urlencoding::encode(&code),
        urlencoding::encode("https://app.example.com/callback"),
        urlencoding::encode(&userinfo_url)
    );
    let token_response = post_form(app.clone(), &state.paths.token, &token_body).await;
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_json = json_body(token_response).await;
    assert_eq!(token_json["scope"], "openid");
    let access = qid_oauth::endpoints::decode_access_token(
        &state,
        token_json["access_token"].as_str().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(access.client_id, "par-client");
    assert_eq!(access.user_id, "par-user");
    assert_eq!(access.aud, ["api://userinfo"]);
    assert_eq!(access.resource, [userinfo_url]);
}
