use super::super::*;

#[tokio::test]
async fn authorize_success_appends_query_to_registered_redirect_with_query() {
    let (app, state) = setup().await;
    let registered = "https://app.example.com/callback?tenant=acme";
    register_query_bearing_redirect_uri(&state, registered).await;
    create_browser_session(&state, "sid-query-success").await;

    let response = get_uri(
        app,
        format!(
            "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&state=query-state&nonce=query-nonce&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            urlencoding::encode(registered),
            util::sha256_base64url(PKCE_VERIFIER)
        ),
        Some("__Host-qid=sid-query-success"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&response);
    assert!(
        location.starts_with(&format!("{registered}&")),
        "{location}"
    );
    assert_eq!(location.matches('?').count(), 1, "{location}");
    assert_eq!(
        extract_query_param(&location, "tenant").as_deref(),
        Some("acme")
    );
    let code = extract_query_param(&location, "code").expect("code is a query parameter");
    assert!(code.starts_with("ac_"), "{code}");
    assert_eq!(
        extract_query_param(&location, "iss").as_deref(),
        Some(state.realm("test").unwrap().issuer.as_str())
    );
    assert_eq!(
        extract_query_param(&location, "state").as_deref(),
        Some("query-state")
    );
}

#[tokio::test]
async fn authorize_error_appends_query_to_registered_redirect_with_query() {
    let (app, state) = setup().await;
    let registered = "https://app.example.com/callback?tenant=acme";
    register_query_bearing_redirect_uri(&state, registered).await;

    // No browser session is available and `prompt=none` forbids showing a
    // login page, so the validated redirect receives an ordinary error.
    let response = get_uri(
        app,
        format!(
            "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&state=query-error-state&nonce=query-nonce&prompt=none&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            urlencoding::encode(registered),
            util::sha256_base64url(PKCE_VERIFIER)
        ),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&response);
    assert!(
        location.starts_with(&format!("{registered}&")),
        "{location}"
    );
    assert_eq!(location.matches('?').count(), 1, "{location}");
    assert_eq!(
        extract_query_param(&location, "error").as_deref(),
        Some("login_required")
    );
    assert!(
        extract_query_param(&location, "error_description")
            .unwrap()
            .starts_with("current authentication is required")
    );
    assert_eq!(
        extract_query_param(&location, "iss").as_deref(),
        Some(state.realm("test").unwrap().issuer.as_str())
    );
    assert_eq!(
        extract_query_param(&location, "state").as_deref(),
        Some("query-error-state")
    );
}

#[tokio::test]
async fn authorize_rejects_reserved_query_name_in_registered_redirect() {
    let (app, state) = setup().await;
    let registered = "https://app.example.com/callback?state=attacker";
    // Storage/import can predate shared validation; the authorize path must
    // re-check the exact registered URI before appending its own parameters.
    register_query_bearing_redirect_uri(&state, registered).await;
    create_browser_session(&state, "sid-reserved-query").await;

    let response = get_uri(
        app,
        format!(
            "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&state=legit&nonce=reserved-nonce&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            urlencoding::encode(registered),
            util::sha256_base64url(PKCE_VERIFIER)
        ),
        Some("__Host-qid=sid-reserved-query"),
    )
    .await;
    assert_ne!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert!(response.headers().get("location").is_none());
    let body = json_body(response).await;
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|error| error.contains("not allowed")),
        "{body}"
    );
}

#[tokio::test]
async fn public_native_client_can_redeem_code_from_ephemeral_loopback_port() {
    let (app, state) = setup().await;
    let registered = "http://127.0.0.1:3000/callback?tenant=acme";
    let requested = "http://127.0.0.1:51004/callback?tenant=acme";
    register_query_bearing_redirect_uri(&state, registered).await;
    create_browser_session(&state, "sid-loopback-port").await;

    let response = get_uri(
        app.clone(),
        format!(
            "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&state=loopback-state&nonce=loopback-nonce&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            urlencoding::encode(requested),
            util::sha256_base64url(PKCE_VERIFIER)
        ),
        Some("__Host-qid=sid-loopback-port"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&response);
    assert!(location.starts_with(&format!("{requested}&")), "{location}");
    let code = extract_query_param(&location, "code").expect("authorization code");

    let redeem = |redirect_uri: &str| {
        format!(
            "grant_type=authorization_code&client_id=par-client&code={}&redirect_uri={}&code_verifier={}",
            urlencoding::encode(&code),
            urlencoding::encode(redirect_uri),
            urlencoding::encode(PKCE_VERIFIER)
        )
    };
    let wrong_port = post_form(
        app.clone(),
        state.paths.token.clone(),
        &redeem("http://127.0.0.1:51005/callback?tenant=acme"),
    )
    .await;
    assert_eq!(wrong_port.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(wrong_port).await["error"], "invalid_grant");

    let redeemed = post_form(app, state.paths.token.clone(), &redeem(requested)).await;
    assert_eq!(redeemed.status(), StatusCode::OK);
    assert!(json_body(redeemed).await["access_token"].is_string());
}
