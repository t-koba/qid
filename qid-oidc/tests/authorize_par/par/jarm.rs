use super::*;

#[tokio::test]
async fn authorize_can_return_signed_jarm_response() {
    let (app, state) = setup().await;
    let mut extra = HashMap::new();
    extra.insert("client_id".to_string(), serde_json::json!("par-client"));
    extra.insert("response_type".to_string(), serde_json::json!("code"));
    extra.insert(
        "redirect_uri".to_string(),
        serde_json::json!("https://app.example.com/callback"),
    );
    extra.insert("scope".to_string(), serde_json::json!("openid profile"));
    extra.insert("state".to_string(), serde_json::json!("state-from-jarm"));
    extra.insert("response_mode".to_string(), serde_json::json!("jwt"));
    extra.insert(
        "code_challenge".to_string(),
        serde_json::json!(util::sha256_base64url(PKCE_VERIFIER)),
    );
    extra.insert(
        "code_challenge_method".to_string(),
        serde_json::json!("S256"),
    );
    let request_object =
        signed_request_object(&state, "jarm-request-test", "jarm-request-test-key", extra).await;

    let post_response = post_form(
        app.clone(),
        format!(
            "{}?request={}",
            state.paths.authorize,
            urlencoding::encode(&request_object)
        ),
        LOGIN_FORM,
    )
    .await;
    assert_eq!(post_response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&post_response);
    let response = extract_query_param(&location, "response").expect("JARM response is required");
    let response_claims = state
        .signer
        .decode_signature_only(&response)
        .unwrap()
        .claims;
    assert_jarm_issuer_only_in_jwt(
        &location,
        &response_claims,
        &state.realm("test").unwrap().issuer,
    );
    assert_eq!(response_claims.aud, Some(Audience::single("par-client")));
    assert_eq!(response_claims.extra["state"], "state-from-jarm");
    let code = response_claims.extra["code"].as_str().unwrap();
    assert!(code.starts_with("ac_"));

    redeem_code(app, state.paths.token.clone(), code, PKCE_VERIFIER).await;
}

#[tokio::test]
async fn authorize_jarm_error_keeps_issuer_in_signed_response() {
    let mut config = test_helpers::test_config();
    config.realms[0].authentication.passkeys.enabled = true;
    config.realms[0].authentication.passwordless_only = true;
    let (app, state) = setup_with_config(config).await;

    // Valid credentials, but this realm refuses password authentication.
    let response = post_form(
        app,
        authorize_query(&state, "&response_mode=jwt"),
        LOGIN_FORM,
    )
    .await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&response);
    let response_jwt =
        extract_query_param(&location, "response").expect("JARM response is required");
    let claims = state
        .signer
        .decode_signature_only(&response_jwt)
        .unwrap()
        .claims;
    assert_jarm_issuer_only_in_jwt(&location, &claims, &state.realm("test").unwrap().issuer);
    assert_eq!(claims.extra["error"], "access_denied");
    assert_eq!(
        claims.extra["error_description"],
        "password authentication is disabled for this realm"
    );
}
