use super::*;

#[tokio::test]
async fn signed_request_object_dpop_jkt_binds_authorization_code() {
    let (app, state) = setup_with_dpop().await;
    let jkt = dpop_bound_jkt();
    let mut extra = HashMap::new();
    extra.insert("client_id".to_string(), serde_json::json!("par-client"));
    extra.insert("response_type".to_string(), serde_json::json!("code"));
    extra.insert(
        "redirect_uri".to_string(),
        serde_json::json!("https://app.example.com/callback"),
    );
    extra.insert("scope".to_string(), serde_json::json!("openid"));
    extra.insert(
        "code_challenge".to_string(),
        serde_json::json!(util::sha256_base64url(PKCE_VERIFIER)),
    );
    extra.insert(
        "code_challenge_method".to_string(),
        serde_json::json!("S256"),
    );
    extra.insert("dpop_jkt".to_string(), serde_json::json!(jkt));
    let request_object = signed_request_object(&state, "dpop-jar-jkt", "dpop-jar-key", extra).await;
    let authorize_url = format!(
        "{}?request={}",
        state.paths.authorize,
        urlencoding::encode(&request_object)
    );
    let code = login_and_extract_code(app.clone(), authorize_url).await;
    let stored = state
        .repo
        .get_authorization_code(&util::sha256_base64url(&code))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.dpop_jkt.as_deref(), Some(jkt.as_str()));
    let response = redeem_with_dpop(
        app,
        &state.paths.token,
        &code,
        PKCE_VERIFIER,
        Some(token_dpop_proof("dpop-jar-redeem", None)),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["token_type"], "DPoP");
}

#[tokio::test]
async fn signed_request_object_rejects_non_string_dpop_jkt() {
    let (app, state) = setup_with_dpop().await;
    let mut extra = HashMap::new();
    extra.insert("client_id".to_string(), serde_json::json!("par-client"));
    extra.insert("response_type".to_string(), serde_json::json!("code"));
    extra.insert(
        "redirect_uri".to_string(),
        serde_json::json!("https://app.example.com/callback"),
    );
    extra.insert("dpop_jkt".to_string(), serde_json::json!(32));
    let request_object = signed_request_object(
        &state,
        "dpop-jar-invalid-jkt",
        "dpop-jar-invalid-key",
        extra,
    )
    .await;
    let response = get_uri(
        app,
        format!(
            "{}?request={}",
            state.paths.authorize,
            urlencoding::encode(&request_object)
        ),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}
