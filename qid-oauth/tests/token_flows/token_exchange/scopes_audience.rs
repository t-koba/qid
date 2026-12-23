use super::super::common::*;

#[tokio::test]
async fn token_exchange_uses_subject_scopes_as_ceiling_and_default() {
    let (app, token_path, state) = setup().await;
    let subject_token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=exchange-client&client_secret=secret&scope=read%20write",
    )
    .await;

    let json = post_token_json(
        app.clone(),
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&scope=read",
            urlencoding::encode(&subject_token)
        ),
    )
    .await;
    assert_eq!(json["scope"], "read");
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(claims.sub.as_deref(), Some("service:exchange-client"));
    assert_eq!(claims.extra["client_id"], "exchange-client");

    // An omitted scope inherits the subject token's scopes instead of the
    // realm default.
    let json = post_token_json(
        app,
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}",
            urlencoding::encode(&subject_token)
        ),
    )
    .await;
    assert_eq!(json["scope"], "read write");
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(claims.extra["scope"], "read write");
}

#[tokio::test]
async fn token_exchange_rejects_scope_outside_subject_token_scopes() {
    let (app, token_path, _) = setup().await;
    let subject_token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=exchange-client&client_secret=secret&scope=read",
    )
    .await;

    let response = post_form(
        app,
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&scope=read%20admin",
            urlencoding::encode(&subject_token)
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert_eq!(body["error"], "invalid_scope", "{body}");
    assert!(body.get("access_token").is_none());
}

#[tokio::test]
async fn token_exchange_accepts_subject_targeted_to_registered_resource_server() {
    let mut config = test_helpers::test_config();
    // Cross-client exchange requires an explicit requester grant on the
    // subject token's resource server, not just audience registration.
    let mut target = test_server(
        "api://exchange-target",
        &["read", "write"],
        "introspection-client",
    );
    target.token_exchange_requester_client_ids = vec!["exchange-client".to_string()];
    config.realms[0].protocols.oauth.resource_servers = vec![target];
    let (app, token_path, state) = setup_with_config(config).await;

    let subject_token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=read%20write&resource=https%3A%2F%2Fapi.example.com%2Fexchange-target",
    )
    .await;
    let subject_claims = decode_claims(&state, &subject_token);
    assert_eq!(subject_claims.aud_primary(), Some("api://exchange-target"));
    assert_eq!(subject_claims.extra["client_id"], "service-client");

    let json = post_token_json(
        app,
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&audience=api://exchange-target&scope=read",
            urlencoding::encode(&subject_token)
        ),
    )
    .await;
    assert_eq!(json["scope"], "read");
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(claims.sub.as_deref(), Some("service:service-client"));
    assert_eq!(claims.aud_primary(), Some("api://exchange-target"));
    assert_eq!(claims.extra["client_id"], "exchange-client");
}

#[tokio::test]
async fn token_exchange_cannot_widen_audience_on_a_second_hop() {
    let mut config = test_helpers::test_config();
    let mut first_server = test_server("api://exchange-target", &["read"], "introspection-client");
    first_server.token_exchange_requester_client_ids = vec!["exchange-client".to_string()];
    // The second audience is registered and usable by exchange-client, but it
    // does not allow cross-client exchange of another client's token.
    let second_server = test_server("api://second-target", &["read"], "introspection-client");
    config.realms[0].protocols.oauth.resource_servers = vec![first_server, second_server];
    let (app, token_path, state) = setup_with_config(config).await;

    let subject_token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=read&resource=https%3A%2F%2Fapi.example.com%2Fexchange-target",
    )
    .await;
    let subject_claims = decode_claims(&state, &subject_token);
    assert_eq!(subject_claims.aud_primary(), Some("api://exchange-target"));
    assert_eq!(subject_claims.extra["client_id"], "service-client");

    let first_hop = post_form(
        app.clone(),
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&audience=api://exchange-target&scope=read",
            urlencoding::encode(&subject_token)
        ),
    )
    .await;
    assert_eq!(first_hop.status(), StatusCode::OK);
    let delegated = json_body(first_hop).await["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let delegated_claims = decode_claims(&state, &delegated);
    assert_eq!(
        delegated_claims.sub.as_deref(),
        Some("service:service-client")
    );
    assert_eq!(
        delegated_claims.aud_primary(),
        Some("api://exchange-target")
    );
    // The delegated token is now owned by the requester, so the second hop
    // takes the self-exchange branch. It must still inherit the first token's
    // audience as its ceiling.
    assert_eq!(delegated_claims.extra["client_id"], "exchange-client");

    // Prove the second hop really targets a usable audience: exchange-client
    // can obtain a fresh token for it directly.
    assert_eq!(
        post_token_status(
            app.clone(),
            &token_path,
            "grant_type=client_credentials&client_id=exchange-client&client_secret=secret&scope=read&resource=https%3A%2F%2Fapi.example.com%2Fsecond-target".to_string(),
        )
        .await,
        StatusCode::OK
    );

    let second_hop = post_form(
        app,
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&audience=api://second-target&scope=read",
            urlencoding::encode(&delegated)
        ),
    )
    .await;
    assert_eq!(second_hop.status(), StatusCode::BAD_REQUEST);
    let body = json_body(second_hop).await;
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("requested audience is not authorized"),
        "{body}"
    );
    assert!(body.get("access_token").is_none());
}

#[tokio::test]
async fn token_exchange_bounds_multi_audience_subject_to_requester_authorized_audience() {
    let mut config = test_helpers::test_config();
    let mut authorized = test_server("api://exchange-target", &["read"], "introspection-client");
    authorized.token_exchange_requester_client_ids = vec!["exchange-client".to_string()];
    // The second audience is registered but does not authorize this requester.
    let unauthorized = test_server("api://second-target", &["read"], "introspection-client");
    config.realms[0].protocols.oauth.resource_servers = vec![authorized, unauthorized];
    let (app, token_path, state) = setup_with_config(config).await;

    // Mint one subject token that explicitly names both audiences.
    let subject_token = mint_access_token(
        app.clone(),
        &token_path,
        &format!(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=read&audience={}",
            urlencoding::encode("api://exchange-target api://second-target")
        ),
    )
    .await;
    let subject_claims = decode_claims(&state, &subject_token);
    assert_eq!(subject_claims.extra["client_id"], "service-client");
    assert_eq!(
        subject_claims.audiences(),
        ["api://exchange-target", "api://second-target"]
    );

    let exchange_body = |audience: &str| {
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&audience={}&scope=read",
            urlencoding::encode(&subject_token),
            urlencoding::encode(audience)
        )
    };

    let json = post_token_json(
        app.clone(),
        &token_path,
        exchange_body("api://exchange-target"),
    )
    .await;
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(claims.sub.as_deref(), Some("service:service-client"));
    assert_eq!(claims.aud_primary(), Some("api://exchange-target"));
    assert_eq!(claims.extra["client_id"], "exchange-client");

    // The same subject token cannot reach the audience whose resource server
    // does not authorize exchange-client, despite the broad subject `aud`.
    let response = post_form(app, &token_path, exchange_body("api://second-target")).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("requested audience is not authorized"),
        "{body}"
    );
    assert!(body.get("access_token").is_none());
}

#[tokio::test]
async fn token_exchange_requires_explicit_requester_grant_for_cross_client_subject() {
    let mut config = test_helpers::test_config();
    let mut target = test_server(
        "api://exchange-target",
        &["read", "write"],
        "introspection-client",
    );
    target.token_exchange_requester_client_ids = vec!["exchange-client".to_string()];
    config.realms[0].protocols.oauth.resource_servers = vec![target];
    let (app, token_path, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&token_exchange_client("unauthorized-exchange-client"))
        .await
        .unwrap();

    let subject_token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=read%20write&resource=https%3A%2F%2Fapi.example.com%2Fexchange-target",
    )
    .await;
    let subject_claims = decode_claims(&state, &subject_token);
    assert_eq!(subject_claims.aud_primary(), Some("api://exchange-target"));

    // The same subject token and audience: a client with the token-exchange
    // grant but no requester allowlist entry cannot use it.
    let response = post_form(
        app.clone(),
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=unauthorized-exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&audience=api://exchange-target&scope=read",
            urlencoding::encode(&subject_token)
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("authorizing this requester"),
        "{body}"
    );

    // The explicitly granted requester succeeds with the same input.
    let json = post_token_json(
        app,
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&audience=api://exchange-target&scope=read",
            urlencoding::encode(&subject_token)
        ),
    )
    .await;
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(claims.sub.as_deref(), Some("service:service-client"));
    assert_eq!(claims.aud_primary(), Some("api://exchange-target"));
}

#[tokio::test]
async fn token_exchange_rejects_audience_broadening_by_authorized_requester() {
    let mut config = test_helpers::test_config();
    let mut target = test_server("api://exchange-target", &["read"], "introspection-client");
    let mut other = test_server(
        "api://unauthorized-target",
        &["read"],
        "introspection-client",
    );
    for server in [&mut target, &mut other] {
        server.token_exchange_requester_client_ids = vec!["exchange-client".to_string()];
    }
    config.realms[0].protocols.oauth.resource_servers = vec![target, other];
    let (app, token_path, _) = setup_with_config(config).await;

    let subject_token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=read&resource=https%3A%2F%2Fapi.example.com%2Fexchange-target",
    )
    .await;

    // Requesting an audience not carried by the subject token fails even
    // though this requester is allowlisted for both resource servers.
    let response = post_form(
        app.clone(),
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&audience=api%3A%2F%2Funauthorized-target&scope=read",
            urlencoding::encode(&subject_token)
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("requested audience is not authorized"),
        "{body}"
    );

    // A resource indicator resolves to the extra audience after audience
    // resolution, so it must not widen the grant either.
    let response = post_form(
        app,
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&resource=https%3A%2F%2Fapi.example.com%2Funauthorized-target&scope=read",
            urlencoding::encode(&subject_token)
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("requested audience is not authorized"),
        "{body}"
    );
}
