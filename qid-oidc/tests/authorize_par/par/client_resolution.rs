use super::*;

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
