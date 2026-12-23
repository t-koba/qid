use super::*;

#[tokio::test]
async fn par_pushed_dpop_jkt_binds_the_issued_code() {
    let (app, state) = setup_with_dpop().await;
    let jkt = dpop_bound_jkt();
    let request_uri = "urn:ietf:params:oauth:request_uri:dpop-par-jkt";
    store_par_request(
        &state,
        request_uri,
        serde_json::json!({
            "client_id": "par-client",
            "response_type": "code",
            "redirect_uri": "https://app.example.com/callback",
            "scope": "openid",
            "state": "par-dpop",
            "code_challenge": util::sha256_base64url(PKCE_VERIFIER),
            "code_challenge_method": "S256",
            "dpop_jkt": jkt,
        }),
    )
    .await;
    let authorize_url = par_authorize_url(&state, request_uri);
    let code = login_and_extract_code(app.clone(), authorize_url).await;
    let stored = state
        .repo
        .get_authorization_code(&util::sha256_base64url(&code))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.dpop_jkt.as_deref(), Some(jkt.as_str()));
    // Matching proof redeems; replay of the same request_uri stays rejected.
    let response = redeem_with_dpop(
        app.clone(),
        &state.paths.token,
        &code,
        PKCE_VERIFIER,
        Some(token_dpop_proof("dpop-par-redeem", None)),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["token_type"], "DPoP");
    let replay = get_uri(app, par_authorize_url(&state, request_uri), None).await;
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn authorize_with_request_uri_rejects_conflicting_dpop_jkt() {
    let (app, state) = setup_with_dpop().await;
    let jkt = dpop_bound_jkt();
    let other =
        qid_crypto::jwk::jwk_thumbprint(&generate_es256("dpop-other").unwrap().public_jwk).unwrap();
    assert_ne!(jkt, other);
    let request_uri = "urn:ietf:params:oauth:request_uri:dpop-conflict";
    store_par_request(
        &state,
        request_uri,
        serde_json::json!({
            "client_id": "par-client",
            "response_type": "code",
            "redirect_uri": "https://app.example.com/callback",
            "scope": "openid",
            "code_challenge": util::sha256_base64url(PKCE_VERIFIER),
            "code_challenge_method": "S256",
            "dpop_jkt": jkt,
        }),
    )
    .await;
    let conflicting = format!(
        "{}?request_uri={}&client_id=par-client&dpop_jkt={}",
        state.paths.authorize,
        urlencoding::encode(request_uri),
        urlencoding::encode(&other),
    );
    let challenge = get_uri(app.clone(), conflicting.clone(), None).await;
    assert_eq!(challenge.status(), StatusCode::BAD_REQUEST);
    let post_response = post_form(app, conflicting, LOGIN_FORM).await;
    assert_eq!(post_response.status(), StatusCode::BAD_REQUEST);
}
