use super::*;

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
