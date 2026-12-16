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
async fn the_pushed_authorization_request_requirement_is_scoped_to_the_client_realm() {
    let (app, state) = setup_with_a_par_realm().await;

    // The client's own realm does not require a pushed request, so the
    // client is served: the requirement of another realm does not reach
    // it.
    let response = get_uri(app.clone(), authorize_query(&state, ""), None).await;
    assert_login_challenge(response).await;

    // The client's own realm requires one, so the client is refused
    // without it.
    let response = get_uri(app.clone(), strict_authorize_query(&state), None).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|message| message.contains("pushed authorization request is required")),
        "{body}"
    );
}

#[tokio::test]
async fn a_pushed_authorization_request_satisfies_the_realm_requirement() {
    let (app, state) = setup_with_a_par_realm().await;
    let request_uri = "urn:ietf:params:oauth:request_uri:strict-par";
    state
        .repo
        .store_par_request(&ParRequest {
            client_registration_id: Some("strict-client-id".into()),
            request_uri: request_uri.to_string(),
            client_id: "strict-client".to_string(),
            realm_id: "strict".to_string(),
            params_json: serde_json::json!({
                "client_id": "strict-client",
                "response_type": "code",
                "redirect_uri": "https://strict.example.com/callback",
                "scope": "openid",
                "state": "state-strict",
                "code_challenge": util::sha256_base64url(PKCE_VERIFIER),
                "code_challenge_method": "S256"
            }),
            expires_at: util::now_seconds() + 60,
            used: false,
            created_at: util::now_seconds(),
        })
        .await
        .unwrap();

    let challenge = get_json(app.clone(), par_authorize_url(&state, request_uri), None).await;
    assert_eq!(challenge["client_id"], "strict-client");
}

#[tokio::test]
async fn an_authorization_request_without_a_client_is_refused_for_the_missing_parameter() {
    let (app, state) = setup().await;

    // A request that names no client names no realm, so it is refused for
    // the missing parameter rather than for an unknown client.
    let response = get_uri(
        app,
        format!(
            "{}?response_type=code&redirect_uri={}",
            state.paths.authorize,
            urlencoding::encode("https://app.example.com/callback")
        ),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|message| message.contains("client_id required")),
        "{body}"
    );
}

#[tokio::test]
async fn a_client_id_registered_in_two_realms_is_refused() {
    let (app, state) = setup_with_a_duplicate_client_id().await;

    // The client id names a client of two realms, so the request names no
    // single client and is refused.
    let response = get_uri(app, authorize_query(&state, ""), None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn authorize_rejects_invalid_authorization_details_from_par() {
    let (app, state) = setup().await;
    let request_uri = "urn:ietf:params:oauth:request_uri:invalid-rar";
    store_par_request(
        &state,
        request_uri,
        serde_json::json!({
            "client_id": "par-client",
            "response_type": "code",
            "redirect_uri": "https://app.example.com/callback",
            "scope": "openid profile",
            "state": "state-invalid-rar",
            "code_challenge": util::sha256_base64url(PKCE_VERIFIER),
            "code_challenge_method": "S256",
            "authorization_details": [
                {
                    "actions": ["initiate"],
                    "locations": ["https://payments.example.com"]
                }
            ]
        }),
    )
    .await;

    let response = get_uri(app, par_authorize_url(&state, request_uri), None).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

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

#[tokio::test]
async fn a_client_flagged_for_par_is_refused_without_a_pushed_request() {
    let (app, state) = setup_with_a_per_client_par_flag().await;

    let response = get_uri(
        app,
        named_authorize_query(
            &state,
            "par-flagged-client",
            "https://flagged.example.com/callback",
        ),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|message| message.contains("pushed authorization request is required")),
        "{body}"
    );
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|message| message.contains("for this client")),
        "the per-client refusal names the client, not the realm: {body}"
    );
}

#[tokio::test]
async fn a_pushed_request_satisfies_the_per_client_par_flag() {
    let (app, state) = setup_with_a_per_client_par_flag().await;
    let request_uri = "urn:ietf:params:oauth:request_uri:flagged-par";
    state
        .repo
        .store_par_request(&ParRequest {
            client_registration_id: Some("par-flagged-id".into()),
            request_uri: request_uri.to_string(),
            client_id: "par-flagged-client".to_string(),
            realm_id: "test".to_string(),
            params_json: serde_json::json!({
                "client_id": "par-flagged-client",
                "response_type": "code",
                "redirect_uri": "https://flagged.example.com/callback",
                "scope": "openid",
                "state": "state-flagged",
                "code_challenge": util::sha256_base64url(PKCE_VERIFIER),
                "code_challenge_method": "S256"
            }),
            expires_at: util::now_seconds() + 60,
            used: false,
            created_at: util::now_seconds(),
        })
        .await
        .unwrap();

    let challenge = get_json(app, par_authorize_url(&state, request_uri), None).await;
    assert_eq!(challenge["client_id"], "par-flagged-client");
}

#[tokio::test]
async fn the_per_client_par_flag_leaves_an_unmarked_client_alone() {
    let (app, state) = setup_with_a_per_client_par_flag().await;

    // The same realm serves the unmarked client with no pushed request:
    // the flag binds one client, never its neighbors.
    let response = get_uri(
        app,
        named_authorize_query(
            &state,
            "par-plain-client",
            "https://plain.example.com/callback",
        ),
        None,
    )
    .await;
    assert_login_challenge(response).await;
}

#[tokio::test]
async fn the_realm_wide_par_requirement_still_binds_unmarked_clients() {
    let (app, state) = setup_with_a_par_realm().await;

    // The realm's own requirement keeps its wording and reaches a client
    // whose RFC 9126 metadata is false, so restoring the per-client flag
    // does not narrow the existing realm-wide behavior.
    let response = get_uri(app, strict_authorize_query(&state), None).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|message| message.contains("for this realm")),
        "the realm-wide refusal names the realm: {body}"
    );
}

#[tokio::test]
async fn authorize_rejects_malformed_s256_challenge_before_code_issue() {
    let (app, state) = setup().await;
    let response = get_uri(
        app,
        format!(
            "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&code_challenge=short&code_challenge_method=S256",
            state.paths.authorize,
            urlencoding::encode("https://app.example.com/callback")
        ),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn par_rejects_malformed_s256_challenge_before_code_issue() {
    let (app, state) = setup().await;
    let request_uri = "urn:ietf:params:oauth:request_uri:bad-pkce-challenge";
    store_par_request(
        &state,
        request_uri,
        serde_json::json!({
            "client_id": "par-client",
            "response_type": "code",
            "redirect_uri": "https://app.example.com/callback",
            "scope": "openid",
            "code_challenge": "short",
            "code_challenge_method": "S256",
        }),
    )
    .await;
    let response = get_uri(app, par_authorize_url(&state, request_uri), None).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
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
