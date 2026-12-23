use super::super::common::*;

#[tokio::test]
async fn token_exchange_with_actor_token_emits_actor_claim() {
    let mut config = test_helpers::test_config();
    let mut delegated = test_server("api://delegated", &[], "introspection-client");
    // The subject token belongs to service-client; exchange-client needs an
    // explicit grant for this audience.
    delegated.token_exchange_requester_client_ids = vec!["exchange-client".to_string()];
    config.realms[0].protocols.oauth.resource_servers = vec![delegated];
    let (app, token_path, state) = setup_with_config(config).await;

    let subject_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api%20delegated&resource=https%3A%2F%2Fapi.example.com%2Fdelegated",
        ))
        .unwrap();
    let subject_response = app.clone().oneshot(subject_request).await.unwrap();
    assert_eq!(subject_response.status(), StatusCode::OK);
    let subject_json = json_body(subject_response).await;
    let subject_token = subject_json["access_token"].as_str().unwrap();

    let actor_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=introspection-client&client_secret=secret&scope=actor&resource=https%3A%2F%2Fapi.example.com%2Fdelegated",
        ))
        .unwrap();
    let actor_response = app.clone().oneshot(actor_request).await.unwrap();
    assert_eq!(actor_response.status(), StatusCode::OK);
    let actor_json = json_body(actor_response).await;
    let actor_token = actor_json["access_token"].as_str().unwrap();

    let exchange_body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&actor_token_type=urn:ietf:params:oauth:token-type:access_token&actor_token={}&audience=api://delegated&scope=delegated",
        urlencoding::encode(subject_token),
        urlencoding::encode(actor_token)
    );
    let exchange_response = post_form(app.clone(), &token_path, exchange_body).await;
    assert_eq!(exchange_response.status(), StatusCode::OK);
    let exchange_json = json_body(exchange_response).await;
    assert_eq!(
        exchange_json["issued_token_type"],
        "urn:ietf:params:oauth:token-type:access_token"
    );
    let exchanged_token = exchange_json["access_token"].as_str().unwrap();
    let claims = decode_claims(&state, exchanged_token);
    assert_eq!(claims.sub.as_deref(), Some("service:service-client"));
    assert_eq!(claims.extra["act"]["sub"], "service:introspection-client");
    assert_eq!(claims.extra["act"]["client_id"], "introspection-client");
    assert_eq!(claims.extra["act"]["scope"], "actor");

    let introspection = post_introspect(
        app,
        &state.paths.introspect,
        format!(
            "token={}&client_id=introspection-client&client_secret=secret",
            urlencoding::encode(exchanged_token)
        ),
    )
    .await;
    assert_eq!(introspection["act"]["sub"], "service:introspection-client");
    assert_eq!(introspection["act"]["client_id"], "introspection-client");
    assert_eq!(introspection["act"]["scope"], "actor");
}
