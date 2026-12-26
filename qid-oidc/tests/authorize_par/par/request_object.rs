use super::*;

#[tokio::test]
async fn authorize_accepts_signed_request_object() {
    let (app, state) = setup().await;
    let mut extra = HashMap::new();
    extra.insert("client_id".to_string(), serde_json::json!("par-client"));
    extra.insert("response_type".to_string(), serde_json::json!("code"));
    extra.insert(
        "redirect_uri".to_string(),
        serde_json::json!("https://app.example.com/callback"),
    );
    extra.insert("scope".to_string(), serde_json::json!("openid profile"));
    extra.insert("state".to_string(), serde_json::json!("state-from-jar"));
    extra.insert(
        "code_challenge".to_string(),
        serde_json::json!(util::sha256_base64url(PKCE_VERIFIER)),
    );
    extra.insert(
        "code_challenge_method".to_string(),
        serde_json::json!("S256"),
    );
    extra.insert(
        "authorization_details".to_string(),
        serde_json::json!([{
            "type": "account_information",
            "actions": ["read"],
            "locations": ["https://api.example.com/accounts"]
        }]),
    );
    let request_object = signed_request_object(&state, "jar-test", "jar-test-key", extra).await;

    let augmented = format!(
        "{}?request={}&max_age=900",
        state.paths.authorize,
        urlencoding::encode(&request_object)
    );
    assert_eq!(
        get_uri(app.clone(), augmented, None).await.status(),
        StatusCode::BAD_REQUEST
    );
    let get_response = get_uri(
        app.clone(),
        format!(
            "{}?request={}",
            state.paths.authorize,
            urlencoding::encode(&request_object)
        ),
        None,
    )
    .await;
    assert_eq!(get_response.status(), StatusCode::OK);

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
    assert!(location.contains("state=state-from-jar"));
    let code = extract_query_param(&location, "code").expect("redirect should include code");

    let token_json = redeem_code(app, state.paths.token.clone(), &code, PKCE_VERIFIER).await;
    let access_token = token_json["access_token"].as_str().unwrap();
    let claims = state
        .signer
        .decode_signature_only(access_token)
        .unwrap()
        .claims;
    assert_eq!(
        claims.extra["authorization_details"],
        serde_json::json!([{
            "type": "account_information",
            "actions": ["read"],
            "locations": ["https://api.example.com/accounts"]
        }])
    );
}
