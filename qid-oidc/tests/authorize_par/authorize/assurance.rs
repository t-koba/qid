use super::super::*;

#[tokio::test]
async fn authorize_par_preserves_assurance_requirements() {
    let (app, state) = setup().await;
    create_browser_session(&state, "sid-par-acr").await;
    let base_params = |extra: (&str, serde_json::Value)| {
        let mut params = serde_json::json!({
            "client_id": "par-client",
            "response_type": "code",
            "redirect_uri": "https://app.example.com/callback",
            "code_challenge": util::sha256_base64url(PKCE_VERIFIER),
            "code_challenge_method": "S256",
        });
        params[extra.0] = extra.1;
        params
    };

    // Essential claims carried only by PAR still gate session reuse.
    let claims_uri = "urn:ietf:params:oauth:request_uri:acr-claims";
    let claims_params = base_params((
        "claims",
        serde_json::json!(
            "{\"id_token\":{\"acr\":{\"essential\":true,\"values\":[\"urn:qid:acr:password\"]}}}"
        ),
    ));
    store_par_request(&state, claims_uri, claims_params).await;
    let challenged = get_par_request(
        app.clone(),
        &state,
        claims_uri,
        Some("__Host-qid=sid-par-acr"),
    )
    .await;
    assert_login_challenge(challenged).await;

    // A PAR-only max_age is honored against the reused session.
    let age_uri = "urn:ietf:params:oauth:request_uri:acr-max-age";
    let age_params = base_params(("max_age", serde_json::json!(1)));
    store_par_request(&state, age_uri, age_params).await;
    let stale = get_par_request(app, &state, age_uri, Some("__Host-qid=sid-par-acr")).await;
    assert_login_challenge(stale).await;
}

#[tokio::test]
async fn authorize_applies_registered_default_max_age_when_request_omits_it() {
    let (app, state) = setup().await;
    let mut client = state
        .repo
        .get_client_by_client_id(&qid_core::tenant::RealmId("test".to_string()), "par-client")
        .await
        .unwrap()
        .unwrap();
    client.default_max_age = Some(30);
    state.repo.update_client(&client).await.unwrap();
    create_browser_session(&state, "sid-default-age").await;

    // A stale session must be challenged even though the request omits max_age:
    // the client's registered default supplies it.
    let no_max_age = get_uri(
        app.clone(),
        authorize_query(&state, ""),
        Some("__Host-qid=sid-default-age"),
    )
    .await;
    assert_login_challenge(no_max_age).await;

    // An explicit max_age still overrides the registered default.
    let overridden = get_uri(
        app.clone(),
        authorize_query(&state, "&max_age=3600"),
        Some("__Host-qid=sid-default-age"),
    )
    .await;
    assert_code_issued(&overridden);
}

#[tokio::test]
async fn authorize_signed_request_preserves_essential_acr() {
    let (app, state) = setup().await;
    create_browser_session(&state, "sid-jar-acr").await;
    let extra: HashMap<String, serde_json::Value> = [
        ("client_id", serde_json::json!("par-client")),
        ("response_type", serde_json::json!("code")),
        (
            "redirect_uri",
            serde_json::json!("https://app.example.com/callback"),
        ),
        (
            "code_challenge",
            serde_json::json!(util::sha256_base64url(PKCE_VERIFIER)),
        ),
        ("code_challenge_method", serde_json::json!("S256")),
        (
            "claims",
            serde_json::json!({
                "id_token": {"acr": {"essential": true, "values": ["urn:qid:acr:password"]}}
            }),
        ),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_string(), value))
    .collect();
    let request_object = signed_request_object(&state, "acr-jar-test", "acr-jar-key", extra).await;
    let challenged = get_uri(
        app,
        format!(
            "{}?request={}",
            state.paths.authorize,
            urlencoding::encode(&request_object)
        ),
        Some("__Host-qid=sid-jar-acr"),
    )
    .await;
    assert_login_challenge(challenged).await;
}
