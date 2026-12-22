use super::*;

#[tokio::test]
async fn token_responses_disable_caching() {
    let (app, token_path, _, db) = setup().await;
    for (case, form, expected_status) in [
        (
            "success",
            "grant_type=client_credentials&client_id=service-client&client_secret=secret",
            StatusCode::OK,
        ),
        (
            "error",
            "grant_type=client_credentials&client_id=service-client&client_secret=wrong",
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let response = post_form(app.clone(), &token_path, form).await;
        assert_eq!(response.status(), expected_status, "{case}");
        assert_no_store_headers(&response);
        if expected_status == StatusCode::UNAUTHORIZED {
            assert!(
                !response.headers().contains_key("www-authenticate"),
                "with no Authorization header there is no client scheme to challenge"
            );
        }
    }

    db.close().await;
}

#[tokio::test]
async fn token_basic_credentials_require_encoded_form_separators() {
    // Base64 of `encoded%2Bclient%26%3Did:p%40ss%3A+w%2Brd%25%26%3D`.
    const FORM_ENCODED_BASIC_CREDENTIALS: &str =
        "ZW5jb2RlZCUyQmNsaWVudCUyNiUzRGlkOnAlNDBzcyUzQSt3JTJCcmQlMjUlMjYlM0Q=";
    let (app, token_path, state, db) = setup().await;
    let mut client = client_credentials_client("encoded+client&=id", "client_secret_basic");
    client.client_secret_hash = Some(util::client_secret_hash("p@ss: w+rd%&="));
    state.repo.create_client(&client).await.unwrap();

    let response = post_form_with_authorization(
        app.clone(),
        &token_path,
        "grant_type=client_credentials",
        Some(&format!("Basic {FORM_ENCODED_BASIC_CREDENTIALS}")),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_no_store_headers(&response);
    let body = json_body(response).await;
    assert!(
        body["access_token"]
            .as_str()
            .is_some_and(|token| !token.is_empty())
    );

    // Each header leaves exactly one separator unescaped in the same credentials.
    for (case, credentials) in [
        (
            "raw = in client ID",
            "ZW5jb2RlZCUyQmNsaWVudCUyNj1pZDpwJTQwc3MlM0ErdyUyQnJkJTI1JTI2JTNE",
        ),
        (
            "raw = in client secret",
            "ZW5jb2RlZCUyQmNsaWVudCUyNiUzRGlkOnAlNDBzcyUzQSt3JTJCcmQlMjUlMjY9",
        ),
        (
            "raw & in client ID",
            "ZW5jb2RlZCUyQmNsaWVudCYlM0RpZDpwJTQwc3MlM0ErdyUyQnJkJTI1JTI2JTNE",
        ),
        (
            "raw & in client secret",
            "ZW5jb2RlZCUyQmNsaWVudCUyNiUzRGlkOnAlNDBzcyUzQSt3JTJCcmQlMjUmJTNE",
        ),
    ] {
        let response = post_form_with_authorization(
            app.clone(),
            &token_path,
            "grant_type=client_credentials&client_id=encoded%2Bclient%26%3Did",
            Some(&format!("Basic {credentials}")),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{case}");
        assert_eq!(
            json_body(response).await["error"],
            "invalid_client",
            "{case}"
        );
    }

    db.close().await;
}

#[tokio::test]
async fn token_basic_auth_failures_use_invalid_client_and_scheme_challenge() {
    let (app, token_path, _, db) = setup().await;
    for (case, credentials) in [
        ("wrong secret", WRONG_BASIC_CREDENTIALS),
        ("unknown client", UNKNOWN_BASIC_CREDENTIALS),
    ] {
        let response = post_form_with_authorization(
            app.clone(),
            &token_path,
            "grant_type=client_credentials",
            Some(&format!("Basic {credentials}")),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{case}");
        assert_no_store_headers(&response);
        let challenge = response.headers()["www-authenticate"].to_str().unwrap();
        assert!(challenge.starts_with("Basic"), "{case}: {challenge}");
        assert!(!challenge.to_ascii_lowercase().contains("bearer"), "{case}");
        assert!(!challenge.contains("invalid_token"), "{case}");
        let body = json_body(response).await;
        assert_eq!(body["error"], "invalid_client", "{case}");
        assert_eq!(
            body["error_description"], "Client authentication failed.",
            "{case}"
        );
        assert!(body.get("access_token").is_none(), "{case}");
    }

    db.close().await;
}

#[tokio::test]
async fn token_wrong_form_secret_keeps_scheme_from_authorization_header() {
    let (app, token_path, _, db) = setup().await;
    let response = post_form_with_authorization(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=wrong",
        Some("Bearer opaque-value"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_no_store_headers(&response);
    let challenge = response.headers()["www-authenticate"].to_str().unwrap();
    assert!(challenge.starts_with("Bearer realm=\"qid\""), "{challenge}");
    assert!(!challenge.contains("invalid_token"));
    let body = json_body(response).await;
    assert_eq!(body["error"], "invalid_client");
    assert_eq!(body["error_description"], "Client authentication failed.");

    // A scheme outside the RFC 7230 token alphabet must never be reflected.
    let malformed = post_form_with_authorization(
        app,
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=wrong",
        Some("Bad@Scheme opaque-value"),
    )
    .await;
    assert_eq!(malformed.status(), StatusCode::UNAUTHORIZED);
    assert!(!malformed.headers().contains_key("www-authenticate"));

    db.close().await;
}

#[tokio::test]
async fn token_ambiguous_client_authentication_is_invalid_request() {
    let (app, token_path, _, db) = setup().await;
    let requests = [
        Request::builder()
            .method(Method::POST)
            .uri(&token_path)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Authorization", format!("Basic {VALID_BASIC_CREDENTIALS}"))
            .body(Body::from(
                "grant_type=client_credentials&client_secret=secret",
            ))
            .unwrap(),
        Request::builder()
            .method(Method::POST)
            .uri(&token_path)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Authorization", format!("Basic {WRONG_BASIC_CREDENTIALS}"))
            .header("Authorization", format!("Basic {VALID_BASIC_CREDENTIALS}"))
            .body(Body::from("grant_type=client_credentials"))
            .unwrap(),
    ];
    for request in requests {
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_no_store_headers(&response);
        let body = json_body(response).await;
        assert_eq!(body["error"], "invalid_request");
        assert!(
            body["error_description"]
                .as_str()
                .is_some_and(|text| !text.is_empty())
        );
        assert!(body.get("access_token").is_none());
    }

    db.close().await;
}

#[tokio::test]
async fn token_unusable_grant_uses_rfc_error_code() {
    let (app, token_path, _, db) = setup().await;
    for (case, form, expected_error) in [
        (
            "unsupported",
            "grant_type=not-a-grant&client_id=service-client&client_secret=secret",
            "unsupported_grant_type",
        ),
        (
            "disallowed",
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=service-client&client_secret=secret",
            "unauthorized_client",
        ),
    ] {
        let response = post_form(app.clone(), &token_path, form).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{case}");
        assert_no_store_headers(&response);
        let body = json_body(response).await;
        assert_eq!(body["error"], expected_error, "{case}");
        assert!(
            body["error_description"]
                .as_str()
                .is_some_and(|text| !text.is_empty()),
            "{case}"
        );
        assert!(body.get("access_token").is_none(), "{case}");
    }

    db.close().await;
}

#[tokio::test]
async fn token_missing_required_parameters_are_invalid_request() {
    let (app, token_path, _, db) = setup_with_invalid_grant_client().await;
    for (case, form) in [
        (
            "grant type",
            "client_id=service-client&client_secret=secret",
        ),
        (
            "client id",
            "grant_type=client_credentials&client_secret=secret",
        ),
        (
            "authorization code",
            "grant_type=authorization_code&client_id=invalid-grant-client&client_secret=secret&redirect_uri=https%3A%2F%2Fclient.example%2Fcb",
        ),
        (
            "refresh token",
            "grant_type=refresh_token&client_id=invalid-grant-client&client_secret=secret",
        ),
        (
            "subject token",
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token",
        ),
    ] {
        let response = post_form(app.clone(), &token_path, form).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{case}");
        assert_no_store_headers(&response);
        let body = json_body(response).await;
        assert_eq!(body["error"], "invalid_request", "{case}");
        assert!(
            body["error_description"]
                .as_str()
                .is_some_and(|text| !text.is_empty()),
            "{case}"
        );
        assert!(body.get("access_token").is_none(), "{case}");
    }

    db.close().await;
}

#[tokio::test]
async fn token_invalid_authorization_code_uses_invalid_grant() {
    let (app, token_path, _, db) = setup_with_invalid_grant_client().await;
    let response = post_form(
        app,
        &token_path,
        "grant_type=authorization_code&client_id=invalid-grant-client&client_secret=secret&code=unknown&redirect_uri=https%3A%2F%2Fclient.example%2Fcb&code_verifier=verifier",
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_no_store_headers(&response);
    let body = json_body(response).await;
    assert_eq!(body["error"], "invalid_grant");
    assert!(
        body["error_description"]
            .as_str()
            .is_some_and(|text| !text.is_empty())
    );
    assert!(body.get("access_token").is_none());

    db.close().await;
}

#[tokio::test]
async fn token_invalid_refresh_tokens_use_invalid_grant() {
    let (app, token_path, state, db) = setup_with_invalid_grant_client().await;
    let tokens = [
        refresh_token_with_unknown_family(&state, "invalid-grant-client"),
        "not-a-refresh-token".to_string(),
        refresh_token_with_claims(&state, "invalid-grant-client", |claims| {
            claims.aud = None;
        }),
        refresh_token_with_claims(&state, "invalid-grant-client", |claims| {
            claims.jti = None;
        }),
        refresh_token_with_claims(&state, "invalid-grant-client", |claims| {
            claims.extra.clear();
        }),
    ];
    for token in tokens {
        let refresh_token = urlencoding::encode(&token);
        let response = post_form(
            app.clone(),
            &token_path,
            format!(
                "grant_type=refresh_token&client_id=invalid-grant-client&client_secret=secret&refresh_token={refresh_token}"
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_no_store_headers(&response);
        let body = json_body(response).await;
        assert_eq!(body["error"], "invalid_grant", "token: {token}");
        assert!(
            body["error_description"]
                .as_str()
                .is_some_and(|text| !text.is_empty())
        );
        assert!(body.get("access_token").is_none());
    }

    db.close().await;
}

#[tokio::test]
async fn token_invalid_jwt_bearer_assertion_uses_invalid_grant() {
    let (app, token_path, state, db) = setup().await;
    let key = generate_es256("jwt-bearer-error").unwrap();
    state
        .repo
        .create_client(&jwt_identity_client(
            "jwt-bearer-error-client",
            &key.public_jwk,
        ))
        .await
        .unwrap();
    let wrong_audience = build_jwt_subject_assertion(
        "jwt-bearer-error-client",
        "user-1",
        "https://wrong.example/token",
        "jwt-bearer-error-jti",
        &key.private_pem,
        &key.public_jwk,
    );
    for assertion in ["not-a-jwt".to_string(), wrong_audience] {
        let assertion = urlencoding::encode(&assertion);
        let response = post_form(
            app.clone(),
            &token_path,
            format!(
                "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&client_id=jwt-bearer-error-client&client_secret=secret&assertion={assertion}"
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_no_store_headers(&response);
        let body = json_body(response).await;
        assert_eq!(body["error"], "invalid_grant", "assertion: {assertion}");
        assert!(
            body["error_description"]
                .as_str()
                .is_some_and(|text| !text.is_empty())
        );
        let description = body["error_description"].as_str().unwrap_or_default();
        assert!(!description.contains("authorization code"), "{description}");
        assert!(!description.contains("refresh token"), "{description}");
        assert!(body.get("access_token").is_none());
    }

    db.close().await;
}

#[tokio::test]
async fn token_replayed_jwt_bearer_assertion_uses_invalid_grant() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers = vec![test_server(
        "api://jwt-bearer",
        &["jwt-bearer"],
        "introspection-client",
    )];
    let (app, token_path, state, db) = setup_with_config(config).await;
    let key = generate_es256("jwt-bearer-replay").unwrap();
    state
        .repo
        .create_client(&jwt_identity_client(
            "jwt-bearer-replay-client",
            &key.public_jwk,
        ))
        .await
        .unwrap();
    let jti = format!(
        "jwt-bearer-replay-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let assertion_raw = build_jwt_subject_assertion(
        "jwt-bearer-replay-client",
        "replay-user",
        &format!("https://id.example.com{token_path}"),
        &jti,
        &key.private_pem,
        &key.public_jwk,
    );
    let assertion = urlencoding::encode(&assertion_raw);
    let body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&client_id=jwt-bearer-replay-client&client_secret=secret&assertion={assertion}&audience=api://jwt-bearer&scope=jwt-bearer"
    );

    let first = post_form(app.clone(), &token_path, body.clone()).await;
    assert_eq!(first.status(), StatusCode::OK);
    assert_no_store_headers(&first);
    let first_body = json_body(first).await;
    assert!(
        first_body["access_token"]
            .as_str()
            .is_some_and(|token| !token.is_empty())
    );

    let second = post_form(app, &token_path, body).await;
    assert_eq!(second.status(), StatusCode::BAD_REQUEST);
    assert_no_store_headers(&second);
    let second_body = json_body(second).await;
    assert_eq!(second_body["error"], "invalid_grant");
    assert!(second_body.get("access_token").is_none());
    let description = second_body["error_description"]
        .as_str()
        .unwrap_or_default();
    assert!(!description.is_empty());
    assert!(!description.contains("authorization code"), "{description}");
    assert!(!description.contains("refresh token"), "{description}");

    db.close().await;
}

#[tokio::test]
async fn token_invalid_client_keeps_fresh_dpop_nonce_in_nonce_realm() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    config.realms[0].protocols.oauth.dpop.nonce = true;
    let (app, token_path, _, db) = setup_with_config(config).await;
    let body = "grant_type=client_credentials&client_id=service-client&client_secret=secret";

    let first_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header(
            "DPoP",
            dpop_proof("dpop-nonce-client-auth-first", None, &token_path),
        )
        .body(Body::from(body))
        .unwrap();
    let first = app.clone().oneshot(first_request).await.unwrap();
    assert_eq!(first.status(), StatusCode::BAD_REQUEST);
    let nonce = first
        .headers()
        .get("DPoP-Nonce")
        .and_then(|value| value.to_str().ok())
        .expect("nonce realm must challenge a proof without a nonce")
        .to_string();
    assert!(nonce.starts_with("dpop_nonce_"));

    let second_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Authorization", format!("Basic {WRONG_BASIC_CREDENTIALS}"))
        .header(
            "DPoP",
            dpop_proof("dpop-nonce-client-auth-second", Some(&nonce), &token_path),
        )
        .body(Body::from("grant_type=client_credentials"))
        .unwrap();
    let second = app.oneshot(second_request).await.unwrap();
    assert_eq!(second.status(), StatusCode::UNAUTHORIZED);
    assert_no_store_headers(&second);
    assert!(
        second.headers().contains_key("DPoP-Nonce"),
        "categorical client-auth errors must keep the fresh nonce"
    );
    let second_body = json_body(second).await;
    assert_eq!(second_body["error"], "invalid_client");

    db.close().await;
}
