use super::super::common::*;

#[tokio::test]
async fn client_credentials_grant_succeeds() {
    let (app, token_path, state) = setup().await;

    let body =
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api";
    let response = post_form(app, &token_path, body).await;
    assert_eq!(response.status(), StatusCode::OK);

    let json = json_body(response).await;
    assert_eq!(json["token_type"], "Bearer");
    assert!(json["access_token"].as_str().unwrap().len() > 10);
    assert_eq!(json["scope"], "api");
    // No audience requested and none configured: the JWT still names the
    // client itself, matching the stored audience fallback.
    let token = json["access_token"].as_str().unwrap().to_string();
    let claims = decode_claims(&state, &token);
    assert_eq!(claims.aud_primary(), Some("service-client"));
    assert!(
        state
            .signer
            .decode_with_aud(&token, "service-client")
            .is_ok()
    );
}

#[tokio::test]
async fn client_credentials_grant_rejects_wrong_client_secret_post() {
    let (app, token_path, _) = setup().await;

    let body =
        "grant_type=client_credentials&client_id=service-client&client_secret=wrong&scope=api";
    let response = post_form(app, &token_path, body).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn client_credentials_grant_accepts_client_secret_basic() {
    let (app, token_path, _) = setup().await;
    let credentials =
        base64::engine::general_purpose::STANDARD.encode("basic-client:secret".as_bytes());

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Authorization", format!("basic {credentials}"))
        .body(Body::from(
            "grant_type=client_credentials&client_id=basic-client&scope=api",
        ))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn duplicate_authorization_headers_are_rejected_at_token_endpoint() {
    let (app, token_path, _) = setup().await;
    let credentials = base64::engine::general_purpose::STANDARD.encode("basic-client:secret");

    let single = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Authorization", format!("Basic {credentials}"))
        .body(Body::from(
            "grant_type=client_credentials&client_id=basic-client&scope=api",
        ))
        .unwrap();
    let single_response = app.clone().oneshot(single).await.unwrap();
    assert_eq!(single_response.status(), StatusCode::OK);
    assert!(json_body(single_response).await["access_token"].is_string());

    // The body carries valid credentials, but an ambiguous Authorization
    // field must be rejected before any client-auth method is chosen.
    let duplicate = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Authorization", format!("Basic {credentials}"))
        .header("Authorization", "Bearer second-credential")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api",
        ))
        .unwrap();
    let duplicate_response = app.oneshot(duplicate).await.unwrap();
    assert_eq!(duplicate_response.status(), StatusCode::BAD_REQUEST);
    let json = json_body(duplicate_response).await;
    assert_eq!(json["error"], "invalid_request");
    assert!(json.get("access_token").is_none());
}

#[tokio::test]
async fn client_credentials_grant_accepts_private_key_jwt() {
    let (app, token_path, _) = setup_with_oauth(|oauth| oauth.private_key_jwt.enabled = true).await;
    let assertion = build_client_assertion("pkjwt-client", "pkjwt-success-1");
    let body = format!(
        "grant_type=client_credentials&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion={assertion}&scope=api"
    );
    let response = post_form(app, &token_path, body).await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn private_key_jwt_requires_only_the_client_realm_issuer() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.private_key_jwt.enabled = true;
    let mut other = config.realms[0].clone();
    other.id = "other".into();
    other.issuer = "https://other.example.com/realm/".into();
    config.realms.push(other);
    let (app, token_path, state) = setup_with_config(config).await;
    state
        .repo
        .create_realm(
            &"tenant-1".into(),
            &"other".into(),
            "https://other.example.com/realm/",
            None,
        )
        .await
        .unwrap();
    let mut client = private_key_jwt_client("other-pkjwt");
    client.realm_id = "other".into();
    state.repo.create_client(&client).await.unwrap();
    for (i, (client, aud, status)) in [
        (
            "pkjwt-client",
            Some(serde_json::json!("https://id.example.com")),
            StatusCode::OK,
        ),
        (
            "pkjwt-client",
            Some(serde_json::json!(["https://id.example.com"])),
            StatusCode::OK,
        ),
        (
            "pkjwt-client",
            Some(serde_json::json!("https://id.example.com/oauth2/token")),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "pkjwt-client",
            Some(serde_json::json!([
                "https://id.example.com",
                "https://attacker.example"
            ])),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "pkjwt-client",
            Some(serde_json::json!([
                "https://id.example.com",
                "https://id.example.com"
            ])),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "other-pkjwt",
            Some(serde_json::json!("https://id.example.com")),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "other-pkjwt",
            Some(serde_json::json!("https://other.example.com/realm/")),
            StatusCode::OK,
        ),
        (
            "other-pkjwt",
            Some(serde_json::json!("https://other.example.com/realm")),
            StatusCode::UNAUTHORIZED,
        ),
        ("pkjwt-client", None, StatusCode::UNAUTHORIZED),
    ]
    .into_iter()
    .enumerate()
    {
        let assertion = build_audience_assertion(client, &format!("aud-{i}"), aud);
        let body = format!(
            "grant_type=client_credentials&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion={assertion}&scope=api"
        );
        assert_eq!(
            post_form(app.clone(), &token_path, body).await.status(),
            status,
            "case {i}"
        );
    }
}

#[tokio::test]
async fn client_credentials_grant_rejects_tampered_private_key_jwt() {
    let (app, token_path, _) = setup_with_oauth(|oauth| oauth.private_key_jwt.enabled = true).await;
    let assertion = build_client_assertion("pkjwt-client", "pkjwt-tampered-1");
    let (header_and_payload, signature) = assertion
        .rsplit_once('.')
        .expect("client assertion should contain signature");
    let (header, _payload) = header_and_payload
        .split_once('.')
        .expect("client assertion should contain payload");
    let payload = serde_json::json!({
        "iss": "pkjwt-client",
        "sub": "pkjwt-client",
        "aud": "https://id.example.com/oauth2/token",
        "exp": util::now_seconds() + 300,
        "scope": "admin",
    });
    let encoded_payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_string(&payload).unwrap().as_bytes());
    let tampered = format!("{header}.{encoded_payload}.{signature}");
    let body = format!(
        "grant_type=client_credentials&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion={tampered}&scope=api"
    );
    let response = post_form(app, &token_path, body).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn client_credentials_grant_rejects_private_key_jwt_when_disabled() {
    let (app, token_path, _) = setup().await;
    let assertion = build_client_assertion("pkjwt-client", "pkjwt-disabled-1");
    let body = format!(
        "grant_type=client_credentials&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion={assertion}&scope=api"
    );
    let response = post_form(app, &token_path, body).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(json_body(response).await["error"], "invalid_client");
}

#[tokio::test]
async fn client_credentials_grant_rejects_wrong_client_secret_basic() {
    let (app, token_path, _) = setup().await;
    let credentials =
        base64::engine::general_purpose::STANDARD.encode("basic-client:wrong".as_bytes());

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Authorization", format!("Basic {credentials}"))
        .body(Body::from(
            "grant_type=client_credentials&client_id=basic-client&scope=api",
        ))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn client_credentials_grant_rejects_wrong_client_auth_method() {
    let (app, token_path, _) = setup().await;

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&scope=api",
        ))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn public_client_credentials_grant_is_rejected() {
    let (app, token_path, _) = setup().await;

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=test-client&scope=api",
        ))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(response).await["error"], "unauthorized_client");
}

/// Issue a refresh family for a registered resource-server audience so the
/// audience policy can be changed between issuance and refresh.
#[tokio::test]
async fn client_credentials_grant_missing_client_id_fails() {
    let (app, token_path, _) = setup().await;

    let body = "grant_type=client_credentials&scope=api";
    let response = post_form(app, &token_path, body).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn unsupported_grant_type_fails() {
    let (app, token_path, _) = setup().await;

    let body = "grant_type=password&username=test&password=test";
    let response = post_form(app, &token_path, body).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}
