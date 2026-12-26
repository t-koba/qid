use super::*;

#[tokio::test]
async fn authorize_consumes_par_request_uri_once_after_successful_login() {
    let (app, state) = setup().await;
    let request_uri = "urn:ietf:params:oauth:request_uri:test-par";
    store_par_request(
        &state,
        request_uri,
        serde_json::json!({
            "client_id": "par-client",
            "response_type": "code",
            "redirect_uri": "https://app.example.com/callback",
            "scope": "openid profile",
            "state": "state-from-par",
            "code_challenge": util::sha256_base64url(PKCE_VERIFIER),
            "code_challenge_method": "S256",
            "authorization_details": [
                {
                    "type": "payment_initiation",
                    "actions": ["initiate"],
                    "locations": ["https://payments.example.com"]
                }
            ]
        }),
    )
    .await;

    // An unsigned addition cannot change the request or spend the reference.
    let augmented = format!("{}&nonce=extra", par_authorize_url(&state, request_uri));
    assert_eq!(
        post_form(app.clone(), augmented, LOGIN_FORM).await.status(),
        StatusCode::BAD_REQUEST
    );
    let challenge = get_json(app.clone(), par_authorize_url(&state, request_uri), None).await;
    assert_eq!(challenge["client_id"], "par-client");
    assert_eq!(challenge["state"], "state-from-par");

    let post_response = post_form(
        app.clone(),
        par_authorize_url(&state, request_uri),
        LOGIN_FORM,
    )
    .await;
    assert_eq!(post_response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&post_response);
    assert!(location.starts_with("https://app.example.com/callback?code=ac_"));
    assert!(location.contains("state=state-from-par"));
    let code = extract_query_param(&location, "code").expect("redirect should include code");

    let token_json =
        redeem_code(app.clone(), state.paths.token.clone(), &code, PKCE_VERIFIER).await;
    let access_token = token_json["access_token"].as_str().unwrap();
    let claims = state
        .signer
        .decode_signature_only(access_token)
        .unwrap()
        .claims;
    assert_eq!(
        claims.extra["authorization_details"],
        serde_json::json!([
            {
                "type": "payment_initiation",
                "actions": ["initiate"],
                "locations": ["https://payments.example.com"]
            }
        ])
    );

    let replay_response = get_uri(app, par_authorize_url(&state, request_uri), None).await;
    assert_eq!(replay_response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn reregistered_client_cannot_consume_deleted_par_request() {
    let (app, state) = setup().await;
    let request_uri = "urn:ietf:params:oauth:request_uri:reuse-par";
    store_par_request(
        &state,
        request_uri,
        serde_json::json!({
            "client_id": "par-client",
            "response_type": "code",
            "redirect_uri": "https://app.example.com/callback",
            "scope": "openid profile",
            "state": "state-from-par",
            "code_challenge": util::sha256_base64url(PKCE_VERIFIER),
            "code_challenge_method": "S256",
        }),
    )
    .await;

    // Control: the creating registration resolves its own pushed request.
    let challenge = get_json(app.clone(), par_authorize_url(&state, request_uri), None).await;
    assert_eq!(challenge["client_id"], "par-client");

    // Deletion ends the pushed request; recreating the public id under a
    // new registration must not revive it.
    state
        .repo
        .delete_client(
            &qid_core::tenant::RealmId("test".to_string()),
            "par-client-id",
        )
        .await
        .unwrap();
    state
        .repo
        .create_client(&Client {
            id: "par-client-id-2".to_string(),
            ..test_client()
        })
        .await
        .unwrap();
    // The deletion sweep already marks the pushed request used; the
    // registration check is the second layer. Either way the endpoint
    // refuses it as an invalid PAR, without consuming anything new.
    let refused = get_uri(app, par_authorize_url(&state, request_uri), None).await;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
}
