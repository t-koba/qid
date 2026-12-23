use super::super::*;

#[tokio::test]
async fn jwt_oauth_subjects_are_issuer_scoped_and_stable_across_grants() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers = vec![
        test_server("api://jwt-bearer", &["jwt-bearer"], "introspection-client"),
        test_server(
            "api://jwt-exchange",
            &["jwt-exchange"],
            "introspection-client",
        ),
    ];
    let (app, token_path, state, db) = setup_with_config(config).await;
    let key_a = generate_es256("jwt-subject-a").unwrap();
    let key_b = generate_es256("jwt-subject-b").unwrap();
    for (client_id, key) in [
        ("jwt-subject-a", &key_a.public_jwk),
        ("jwt-subject-b", &key_b.public_jwk),
    ] {
        state
            .repo
            .create_client(&jwt_identity_client(client_id, key))
            .await
            .unwrap();
    }
    let audience = format!("https://id.example.com{token_path}");
    let issuer_audience = "https://id.example.com";
    let subject = "same-external-subject";
    let assertion_a_bearer = build_jwt_subject_assertion(
        "jwt-subject-a",
        subject,
        issuer_audience,
        "jwt-subject-a-bearer",
        &key_a.private_pem,
        &key_a.public_jwk,
    );
    let assertion_a_exchange = build_jwt_subject_assertion(
        "jwt-subject-a",
        subject,
        &audience,
        "jwt-subject-a-exchange",
        &key_a.private_pem,
        &key_a.public_jwk,
    );
    let assertion_b_bearer = build_jwt_subject_assertion(
        "jwt-subject-b",
        subject,
        &audience,
        "jwt-subject-b-bearer",
        &key_b.private_pem,
        &key_b.public_jwk,
    );
    let assertion_b_exchange = build_jwt_subject_assertion(
        "jwt-subject-b",
        subject,
        &audience,
        "jwt-subject-b-exchange",
        &key_b.private_pem,
        &key_b.public_jwk,
    );
    let a_bearer = jwt_oauth_subject(
        app.clone(),
        &token_path,
        &state,
        "jwt-subject-a",
        &assertion_a_bearer,
        false,
    )
    .await;
    let a_exchange = jwt_oauth_subject(
        app.clone(),
        &token_path,
        &state,
        "jwt-subject-a",
        &assertion_a_exchange,
        true,
    )
    .await;
    let b_bearer = jwt_oauth_subject(
        app.clone(),
        &token_path,
        &state,
        "jwt-subject-b",
        &assertion_b_bearer,
        false,
    )
    .await;
    let b_exchange = jwt_oauth_subject(
        app.clone(),
        &token_path,
        &state,
        "jwt-subject-b",
        &assertion_b_exchange,
        true,
    )
    .await;

    assert!(a_bearer.starts_with("jwt:v1:"));
    assert_ne!(a_bearer, subject);
    assert_eq!(a_bearer, a_exchange);
    assert_eq!(b_bearer, b_exchange);
    assert_ne!(a_bearer, b_bearer);

    let issuer_only_exchange = build_jwt_subject_assertion(
        "jwt-subject-a",
        subject,
        issuer_audience,
        "jwt-subject-a-exchange-issuer-only",
        &key_a.private_pem,
        &key_a.public_jwk,
    );
    let body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=jwt-subject-a&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:jwt&subject_token={}&audience=api://jwt-exchange&scope=jwt-exchange",
        urlencoding::encode(&issuer_only_exchange)
    );
    let response = post_form(app, &token_path, body).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(response).await["error"], "invalid_grant");
    db.close().await;
}
