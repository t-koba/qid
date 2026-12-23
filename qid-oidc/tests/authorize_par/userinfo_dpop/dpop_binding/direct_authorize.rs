use super::*;

#[tokio::test]
async fn direct_authorize_binds_dpop_jkt_and_requires_matching_redemption_proof() {
    let (app, state) = setup_with_dpop().await;
    let jkt = dpop_bound_jkt();

    // Bound code records the thumbprint.
    let code = login_and_extract_code(app.clone(), direct_authorize_query(&state, &jkt)).await;
    let stored = state
        .repo
        .get_authorization_code(&util::sha256_base64url(&code))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.dpop_jkt.as_deref(), Some(jkt.as_str()));

    // Missing proof spends the code and stays generic invalid_grant.
    let response =
        redeem_with_dpop(app.clone(), &state.paths.token, &code, PKCE_VERIFIER, None).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert_eq!(body["error"], "invalid_grant");
    // The spent code cannot be retried even with the right key.
    let response = redeem_with_dpop(
        app.clone(),
        &state.paths.token,
        &code,
        PKCE_VERIFIER,
        Some(token_dpop_proof("dpop-retry-after-missing", None)),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(response).await["error"], "invalid_grant");

    // Wrong key spends its own code.
    let wrong_key = generate_es256("dpop-wrong-key").unwrap();
    let wrong_code =
        login_and_extract_code(app.clone(), direct_authorize_query(&state, &jkt)).await;
    let response = redeem_with_dpop(
        app.clone(),
        &state.paths.token,
        &wrong_code,
        PKCE_VERIFIER,
        Some(token_dpop_proof(
            "dpop-wrong-key-proof",
            Some((wrong_key.private_pem, wrong_key.public_jwk)),
        )),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(response).await["error"], "invalid_grant");

    // Matching key redeems and binds cnf.jkt on the issued tokens.
    let good_code = login_and_extract_code(app.clone(), direct_authorize_query(&state, &jkt)).await;
    let response = redeem_with_dpop(
        app.clone(),
        &state.paths.token,
        &good_code,
        PKCE_VERIFIER,
        Some(token_dpop_proof("dpop-matching-proof", None)),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["token_type"], "DPoP");
    let claims = state
        .signer
        .decode_signature_only(body["access_token"].as_str().unwrap())
        .unwrap()
        .claims;
    assert_eq!(claims.extra["cnf"]["jkt"], jkt);
}

#[tokio::test]
async fn direct_authorize_rejects_dpop_jkt_when_dpop_is_disabled() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = false;
    let (app, state) = setup_with_config(config).await;
    let query = direct_authorize_query(&state, &dpop_bound_jkt());
    let response = get_uri(app, query, None).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn direct_authorize_rejects_invalid_dpop_jkt() {
    let (app, state) = setup_with_dpop().await;
    let query = direct_authorize_query(&state, "not-a-thumbprint");
    let challenge = get_uri(app.clone(), query.clone(), None).await;
    assert_eq!(challenge.status(), StatusCode::BAD_REQUEST);
    let post_response = post_form(app, query, LOGIN_FORM).await;
    assert_eq!(post_response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn unbound_code_stays_redeemable_without_dpop() {
    // No dpop_jkt on the request means no binding: the existing bearer
    // behavior is preserved and no proof is required.
    let (app, state) = setup_with_dpop().await;
    let query = format!(
        "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&state=s&code_challenge={}&code_challenge_method=S256",
        state.paths.authorize,
        urlencoding::encode("https://app.example.com/callback"),
        util::sha256_base64url(PKCE_VERIFIER),
    );
    let code = login_and_extract_code(app.clone(), query).await;
    let stored = state
        .repo
        .get_authorization_code(&util::sha256_base64url(&code))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.dpop_jkt, None);
    let body = redeem_code(app, state.paths.token.clone(), &code, PKCE_VERIFIER).await;
    assert!(body["access_token"].is_string());
    assert_eq!(body["token_type"], "Bearer");
}
