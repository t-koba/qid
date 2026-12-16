use super::common::*;

#[tokio::test]
async fn duplicate_authorization_headers_are_rejected_at_introspection() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers = vec![test_server(
        "api://default",
        &[],
        "introspection-basic-client",
    )];
    let (app, token_path, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&client_credentials_client(
            "introspection-basic-client",
            "client_secret_basic",
        ))
        .await
        .unwrap();
    let token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault",
    )
    .await;
    let body = format!("token={}", urlencoding::encode(&token));
    let credentials =
        base64::engine::general_purpose::STANDARD.encode("introspection-basic-client:secret");

    let single = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.introspect)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Authorization", format!("Basic {credentials}"))
        .body(Body::from(body.clone()))
        .unwrap();
    let single_response = app.clone().oneshot(single).await.unwrap();
    assert_eq!(single_response.status(), StatusCode::OK);
    assert_eq!(json_body(single_response).await["active"], true);

    let duplicate = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.introspect)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Authorization", format!("Basic {credentials}"))
        .header("Authorization", "Bearer second-credential")
        .body(Body::from(body))
        .unwrap();
    let duplicate_response = app.oneshot(duplicate).await.unwrap();
    assert_eq!(duplicate_response.status(), StatusCode::UNAUTHORIZED);
    let json = json_body(duplicate_response).await;
    assert_eq!(
        json["error"],
        "unauthorized: ambiguous Authorization header"
    );
    assert!(json.get("active").is_none());
}

#[tokio::test]
async fn opaque_client_credentials_token_introspects_and_revokes() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.tokens.access_token_format = TokenFormat::Opaque;
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://default", &[], "introspection-client")];
    let (app, token_path, state) = setup_with_config(config).await;

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=opaque-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault",
        ))
        .unwrap();

    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let access_token = json["access_token"].as_str().unwrap();
    assert!(access_token.starts_with("oat_oat_"));
    assert!(
        state.signer.decode_signature_only(access_token).is_err(),
        "opaque access token must not be a JWT"
    );

    let introspect_body = format!(
        "token={}&client_id=introspection-client&client_secret=secret",
        urlencoding::encode(access_token)
    );
    let introspect_response = post_form(
        app.clone(),
        &state.paths.introspect,
        introspect_body.clone(),
    )
    .await;
    assert_eq!(introspect_response.status(), StatusCode::OK);
    let introspection = json_body(introspect_response).await;
    assert_eq!(introspection["active"], true);
    assert_eq!(introspection["client_id"], "opaque-client");
    assert_eq!(introspection["scope"], "api");

    let revoke_body = format!(
        "token={}&client_id=opaque-client&client_secret=secret",
        urlencoding::encode(access_token)
    );
    let revoke_response = post_form(app.clone(), &state.paths.revoke, revoke_body).await;
    assert_eq!(revoke_response.status(), StatusCode::OK);

    let introspect_request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.introspect)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "token={}&client_id=introspection-client&client_secret=secret",
            urlencoding::encode(access_token)
        )))
        .unwrap();
    let introspect_response = app.oneshot(introspect_request).await.unwrap();
    assert_eq!(introspect_response.status(), StatusCode::OK);
    let introspection = json_body(introspect_response).await;
    assert_eq!(introspection["active"], false);
}

#[tokio::test]
async fn revocation_requires_client_auth_and_preserves_other_client_tokens() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://default", &[], "introspection-client")];
    let (app, token_path, state) = setup_with_config(config).await;

    let token_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault",
        ))
        .unwrap();
    let token_response = app.clone().oneshot(token_request).await.unwrap();
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_json = json_body(token_response).await;
    let access_token = token_json["access_token"].as_str().unwrap();

    let unauthenticated_request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.revoke)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "token={}",
            urlencoding::encode(access_token)
        )))
        .unwrap();
    let unauthenticated_response = app.clone().oneshot(unauthenticated_request).await.unwrap();
    assert_eq!(unauthenticated_response.status(), StatusCode::UNAUTHORIZED);

    let wrong_client_request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.revoke)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "token={}&client_id=introspection-client&client_secret=secret",
            urlencoding::encode(access_token)
        )))
        .unwrap();
    let wrong_client_response = app.clone().oneshot(wrong_client_request).await.unwrap();
    assert_eq!(wrong_client_response.status(), StatusCode::OK);

    let introspect_request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.introspect)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "token={}&client_id=introspection-client&client_secret=secret",
            urlencoding::encode(access_token)
        )))
        .unwrap();
    let introspect_response = app.oneshot(introspect_request).await.unwrap();
    assert_eq!(introspect_response.status(), StatusCode::OK);
    let introspection = json_body(introspect_response).await;
    assert_eq!(introspection["active"], true);
    assert_eq!(introspection["client_id"], "service-client");
}

#[tokio::test]
async fn revocation_rejects_when_disabled() {
    let (app, token_path, state) = setup_with_oauth(|oauth| oauth.revocation.enabled = false).await;

    let token_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api",
        ))
        .unwrap();
    let token_response = app.clone().oneshot(token_request).await.unwrap();
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_json = json_body(token_response).await;
    let access_token = token_json["access_token"].as_str().unwrap();

    let revoke_request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.revoke)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "token={}&client_id=service-client&client_secret=secret",
            urlencoding::encode(access_token)
        )))
        .unwrap();
    let revoke_response = app.oneshot(revoke_request).await.unwrap();
    assert_eq!(revoke_response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn revocation_can_revoke_refresh_token_family() {
    let (app, token_path, state) = setup().await;
    let user = User {
        display_name: Some("Revocation User".to_string()),
        ..verified_user("revocation-user", "revocation@example.com")
    };
    state.repo.create_user(&user).await.unwrap();

    let code = "refresh-revoke-code-123";
    let code_verifier = "d1c2b3a4e5f60718293a4b5c6d7e8f9012345678abc";
    let auth_code = AuthorizationCode {
        client_registration_id: Some("client-test-client".into()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: util::sha256_base64url(code),
        client_id: "test-client".to_string(),
        user_id: "revocation-user".to_string(),
        realm_id: "test".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: Some("state-refresh-revoke".to_string()),
        nonce: None,
        auth_time: Some(1234),
        acr: None,
        amr: vec!["pwd".to_string()],
        code_challenge: Some(util::sha256_base64url(code_verifier)),
        code_challenge_method: Some("S256".to_string()),
        scopes: vec!["openid".to_string()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: util::now_seconds() + 300,
        used: false,
        created_at: util::now_seconds(),
        session_id: None,
        dpop_jkt: None,
    };
    state
        .repo
        .create_authorization_code(&auth_code)
        .await
        .unwrap();

    let token_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=authorization_code&code={}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&client_id=test-client&code_verifier={}",
            urlencoding::encode(code),
            urlencoding::encode(code_verifier)
        )))
        .unwrap();
    let token_response = app.clone().oneshot(token_request).await.unwrap();
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_json = json_body(token_response).await;
    let refresh_token = token_json["refresh_token"].as_str().unwrap();

    let revoke_request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.revoke)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "token={}&token_type_hint=refresh_token&client_id=test-client",
            urlencoding::encode(refresh_token)
        )))
        .unwrap();
    let revoke_response = app.clone().oneshot(revoke_request).await.unwrap();
    assert_eq!(revoke_response.status(), StatusCode::OK);

    let refresh_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=refresh_token&client_id=test-client&refresh_token={}",
            urlencoding::encode(refresh_token)
        )))
        .unwrap();
    let refresh_response = app.oneshot(refresh_request).await.unwrap();
    assert_eq!(refresh_response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn jwt_introspection_response_requires_config_flag() {
    let (app, token_path, state) = setup().await;

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=introspection-client&client_secret=secret&scope=api",
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let access_token = json["access_token"].as_str().unwrap();

    let request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.introspect)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "token={}&client_id=introspection-client&client_secret=secret&response_format=jwt",
            urlencoding::encode(access_token)
        )))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn jwt_introspection_response_returns_signed_response_when_enabled() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.introspection.jwt_response = true;
    config.realms[0].protocols.oauth.resource_servers = vec![test_server(
        "api://default",
        &[],
        "introspection-jwt-client",
    )];
    let (app, token_path, state) = setup_with_config(config).await;

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=introspection-jwt-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault",
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let access_token = json["access_token"].as_str().unwrap();

    let request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.introspect)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "token={}&client_id=introspection-jwt-client&client_secret=secret&response_format=jwt",
            urlencoding::encode(access_token)
        )))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    assert_eq!(json["active"], true);
    let token_introspection = json["token_introspection"].as_str().unwrap();
    let claims = decode_claims(&state, token_introspection);
    assert_eq!(claims.extra["active"], true);
    assert_eq!(claims.extra["client_id"], "introspection-jwt-client");
    assert_eq!(claims.extra["scope"], "api");
}

#[tokio::test]
async fn introspection_enforces_resource_server_policy() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.introspection.jwt_response = true;
    config.realms[0].protocols.oauth.resource_servers = vec![
        test_server("api://profile", &["api"], "introspection-client"),
        test_server("api://payments", &["payments"], "introspection-client"),
    ];
    let (app, token_path, state) = setup_with_config(config).await;

    let token_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fprofile",
        ))
        .unwrap();
    let token_response = app.clone().oneshot(token_request).await.unwrap();
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_json = json_body(token_response).await;
    let access_token = token_json["access_token"].as_str().unwrap();

    let unauthenticated_body = format!("token={}", urlencoding::encode(access_token));
    let unauthenticated_response =
        post_form(app.clone(), &state.paths.introspect, unauthenticated_body).await;
    assert_eq!(unauthenticated_response.status(), StatusCode::UNAUTHORIZED);

    let allowed_body = format!(
        "token={}&client_id=introspection-client&client_secret=secret&resource=https%3A%2F%2Fapi.example.com%2Fprofile&response_format=jwt",
        urlencoding::encode(access_token)
    );
    let allowed_response = post_form(app.clone(), &state.paths.introspect, allowed_body).await;
    assert_eq!(allowed_response.status(), StatusCode::OK);
    let introspection = json_body(allowed_response).await;
    assert_eq!(introspection["active"], true);
    assert_eq!(introspection["client_id"], "service-client");
    assert_eq!(introspection["scope"], "api");
    assert_eq!(introspection["aud"], serde_json::json!(["api://profile"]));
    assert_eq!(
        introspection["resource"],
        serde_json::json!(["https://api.example.com/profile"])
    );
    let token_introspection = introspection["token_introspection"].as_str().unwrap();
    let claims = decode_claims(&state, token_introspection);
    assert_eq!(claims.aud_primary(), Some("introspection-client"));
    assert_eq!(claims.extra["client_id"], "service-client");
    assert_eq!(
        claims.extra["resource"],
        serde_json::json!(["https://api.example.com/profile"])
    );

    let wrong_resource_body = format!(
        "token={}&client_id=introspection-client&client_secret=secret&resource=https%3A%2F%2Fapi.example.com%2Fpayments",
        urlencoding::encode(access_token)
    );
    let wrong_resource_response =
        post_form(app, &state.paths.introspect, wrong_resource_body).await;
    assert_eq!(wrong_resource_response.status(), StatusCode::OK);
    let wrong_resource = json_body(wrong_resource_response).await;
    assert_eq!(wrong_resource["active"], false);
    assert!(wrong_resource.get("client_id").is_none());
}

#[tokio::test]
async fn introspection_unauthenticated_client_ids_do_not_consume_rate_limit() {
    const CALLER: &str = "introspection-rl-authenticated-caller";
    let (app, introspect_path, token) = setup_introspection_rate_limit_test(CALLER).await;

    // Attacker-chosen ids never reach the limiter: each request fails client
    // authentication, and no process-global key is allocated for any of them.
    for attempt in 0..61 {
        let body =
            format!("token={token}&client_id=unauthenticated-rl-{attempt}&client_secret=wrong");
        let response = post_form(app.clone(), &introspect_path, body).await;
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "attempt {attempt}"
        );
    }

    // Repeating a real client's id without its secret must not spend that
    // client's budget either.
    for attempt in 0..61 {
        let body = format!("token={token}&client_id={CALLER}&client_secret=wrong");
        let response = post_form(app.clone(), &introspect_path, body).await;
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "attempt {attempt}"
        );
    }

    let body = format!("token={token}&client_id={CALLER}&client_secret=secret");
    let response = post_form(app, &introspect_path, body).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["active"], true);
}

#[tokio::test]
async fn introspection_rate_limit_caps_authenticated_caller() {
    // A caller identity no other test uses: the limiter is process-wide.
    const CALLER: &str = "introspection-rl-capped-caller";
    let (app, introspect_path, token) = setup_introspection_rate_limit_test(CALLER).await;
    let body = format!("token={token}&client_id={CALLER}&client_secret=secret");

    for call in 1..=60 {
        let response = post_form(app.clone(), &introspect_path, body.clone()).await;
        assert_eq!(response.status(), StatusCode::OK, "call {call}");
        assert_eq!(json_body(response).await["active"], true, "call {call}");
    }
    let response = post_form(app, &introspect_path, body).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
}

/// Build an introspection caller with a dedicated limiter identity plus a token.
async fn setup_introspection_rate_limit_test(caller: &str) -> (Router, String, String) {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://default", &[], caller)];
    let (app, token_path, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&client_credentials_client(caller, "client_secret_post"))
        .await
        .unwrap();
    let access_token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault",
    )
    .await;
    (
        app,
        state.paths.introspect.clone(),
        urlencoding::encode(&access_token).to_string(),
    )
}

#[tokio::test]
async fn introspection_fails_closed_without_resource_servers() {
    let (app, token_path, state) = setup().await;

    let token_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api",
        ))
        .unwrap();
    let token_response = app.clone().oneshot(token_request).await.unwrap();
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_json = json_body(token_response).await;
    let access_token = token_json["access_token"].as_str().unwrap().to_string();

    for body in [
        format!("token={}", urlencoding::encode(&access_token)),
        "token=invalid-token-value".to_string(),
    ] {
        let request = Request::builder()
            .method(Method::POST)
            .uri(&state.paths.introspect)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    let authenticated_body = format!(
        "token={}&client_id=service-client&client_secret=secret",
        urlencoding::encode(&access_token)
    );
    let authenticated_response =
        post_form(app.clone(), &state.paths.introspect, authenticated_body).await;
    assert_eq!(authenticated_response.status(), StatusCode::UNAUTHORIZED);

    let invalid_authenticated_request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.introspect)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "token=invalid-token-value&client_id=service-client&client_secret=secret",
        ))
        .unwrap();
    let invalid_authenticated_response = app.oneshot(invalid_authenticated_request).await.unwrap();
    assert_eq!(invalid_authenticated_response.status(), StatusCode::OK);
    let introspection = json_body(invalid_authenticated_response).await;
    assert_eq!(introspection["active"], false);
}

#[tokio::test]
async fn introspection_rejects_unauthenticated_invalid_token_with_resource_servers() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://default", &[], "introspection-client")];
    let (app, _, state) = setup_with_config(config).await;

    let response = post_form(app, &state.paths.introspect, "token=invalid-token-value").await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

const INTROSPECTION_JWT: &str = "application/token-introspection+jwt";

async fn verified_introspection_jwt(
    response: axum::response::Response,
    key: &Jwk,
    issuer: &str,
    audience: &str,
) -> serde_json::Value {
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], INTROSPECTION_JWT);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let compact = std::str::from_utf8(&bytes).unwrap();
    qid_crypto::jwt::verify_jwt_signature_with_jwk(compact, key, "ES256").unwrap();
    let mut parts = compact.split('.');
    let header = qid_core::jwt::decode_jwt_json_part(parts.next().unwrap()).unwrap();
    assert_eq!(header["typ"], "token-introspection+jwt");
    let mut payload = qid_core::jwt::decode_jwt_json_part(parts.next().unwrap()).unwrap();
    assert_eq!(payload["iss"], issuer);
    assert_eq!(payload["aud"], audience);
    assert!(payload["iat"].as_u64().is_some());
    let claims = payload.as_object_mut().unwrap();
    assert!(claims.contains_key("iss"));
    assert!(claims.contains_key("aud"));
    assert!(claims.contains_key("iat"));
    assert!(!claims.contains_key("sub"));
    assert!(!claims.contains_key("exp"));
    claims.remove("token_introspection").unwrap()
}

async fn verify_with_pinned_pyjwt(fixture: serde_json::Value) -> std::process::Output {
    use std::{
        io::Write,
        process::{Command, Stdio},
        time::Duration,
    };

    tokio::task::spawn_blocking(move || {
        let mut child = Command::new("python3")
            .args([
                "-c",
                include_str!("../../../ci/rfc9701-introspection/verify.py"),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start pinned PyJWT resource-server verifier");
        let input = serde_json::to_vec(&fixture).expect("encode verifier fixture");
        child
            .stdin
            .take()
            .expect("verifier stdin")
            .write_all(&input)
            .expect("write verifier fixture");
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                result => {
                    let kill = child.kill();
                    let reap = child.wait_with_output();
                    panic!("PyJWT verifier wait/timeout: {result:?}; kill={kill:?}; reap={reap:?}");
                }
            }
        }
        child.wait_with_output().expect("collect verifier output")
    })
    .await
    .expect("join PyJWT verifier")
}

#[tokio::test]
async fn rfc9701_introspection_signs_only_claims_for_the_selected_resource_server() {
    let mut config = test_helpers::test_config();
    let realm = &mut config.realms[0];
    let issuer = realm.issuer.clone();
    let oauth = &mut realm.protocols.oauth;
    oauth.introspection.jwt_response = true;
    oauth.introspection.signed_response_alg = IntrospectionSigningAlgorithm::Es256;
    let mut bound_server = test_server("api://bound", &[], "introspection-client");
    bound_server.require_sender_constraint = true;
    oauth.resource_servers = vec![
        test_server("api://profile", &["api"], "introspection-jwt-client"),
        test_server("api://payments", &[], "introspection-client"),
        bound_server,
    ];
    oauth.resource_servers[0]
        .introspection_client_ids
        .push("introspection-client".into());
    let key = generate_es256("introspection-test").unwrap();
    let signer = LocalSigner::from_ec_pem(&key.kid, key.private_pem.as_bytes()).unwrap();
    let (app, _, state) = setup_with_signer(config, signer).await;

    let now = util::now_seconds();
    let mut record = AccessToken {
        jti: "introspection-active".into(),
        family_id: None,
        user_id: "service:service-client".into(),
        client_id: "service-client".into(),
        client_registration_id: Some("client-service-client".into()),
        realm_id: "test".into(),
        scopes: vec!["api".into(), "internal".into()],
        audience: vec!["api://profile".into(), "api://bound".into()],
        resource: vec![
            "https://api.example.com/profile".into(),
            "https://api.example.com/bound".into(),
        ],
        authorization_details: None,
        cnf: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        nonce: None,
        sender_constraint: None,
        pairwise_subject: None,
        token_format: TokenFormat::Opaque,
        expires_at: now + 300,
        revoked: false,
        issued_at: now,
    };
    state.repo.create_access_token(&record).await.unwrap();
    record.jti = "introspection-bound-active".into();
    record.cnf = Some(serde_json::json!({ "jkt": "bound-key-thumbprint" }));
    state.repo.create_access_token(&record).await.unwrap();
    record.cnf = None;
    record.jti = "introspection-expired".into();
    record.expires_at = now - 1;
    state.repo.create_access_token(&record).await.unwrap();

    let send = |token: &str, credentials: &str, params: &str| {
        post_form_with_accept(
            app.clone(),
            &state.paths.introspect,
            format!("token={token}&{credentials}{params}"),
            Some("application/json, application/token-introspection+jwt;q=0.5"),
        )
    };
    let single = "client_id=introspection-jwt-client&client_secret=secret";
    let multiple = "client_id=introspection-client&client_secret=secret";
    let active = "oat_introspection-active";
    let invalid = "invalid-token-value";
    let unauthenticated = post_form_with_accept(
        app.clone(),
        &state.paths.introspect,
        format!("token={active}"),
        Some(INTROSPECTION_JWT),
    )
    .await;
    assert_eq!(unauthenticated.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(unauthenticated).await["error"], "invalid_client");
    let profile = "&audience=api://profile&resource=https://api.example.com/profile";
    let payments = "&resource=https://api.example.com/payments";

    for (credentials, params) in [(single, ""), (multiple, profile)] {
        let response = send(active, credentials, params).await;
        let payload =
            verified_introspection_jwt(response, &key.public_jwk, &issuer, "api://profile").await;
        assert_eq!(
            payload,
            serde_json::json!({
                "active": true,
                "sub": "service:service-client",
                "client_id": "service-client",
                "exp": now + 300,
                "scope": "api",
                "aud": ["api://profile"],
                "resource": ["https://api.example.com/profile"],
                "token_format": "opaque",
            })
        );
    }
    for (selection, audience) in [
        (payments, "api://payments"),
        ("&audience=api://bound", "api://bound"),
    ] {
        let response = send(active, multiple, selection).await;
        assert_eq!(
            verified_introspection_jwt(response, &key.public_jwk, &issuer, audience).await,
            serde_json::json!({"active": false}),
        );
    }
    let bound = "&audience=api://bound";
    for format in ["", "&response_format=jwt"] {
        let response = post_form(
            app.clone(),
            &state.paths.introspect,
            format!("token={active}&{multiple}{bound}{format}"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let payload = json_body(response).await;
        assert_eq!(payload["active"], false, "{format}");
        assert!(payload.get("token_introspection").is_none(), "{format}");
    }
    let response = send("oat_introspection-bound-active", multiple, bound).await;
    let payload =
        verified_introspection_jwt(response, &key.public_jwk, &issuer, "api://bound").await;
    assert_eq!(payload["active"], true);
    assert_eq!(payload["cnf"]["jkt"], "bound-key-thumbprint");
    for format in ["", "&response_format=jwt"] {
        let response = post_form(
            app.clone(),
            &state.paths.introspect,
            format!("token=oat_introspection-bound-active&{multiple}{bound}{format}"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let payload = json_body(response).await;
        assert_eq!(payload["active"], true, "{format}");
        assert_eq!(payload["cnf"]["jkt"], "bound-key-thumbprint", "{format}");
    }
    for token in [active, invalid] {
        let response = send(
            token,
            "client_id=introspection-client&client_secret=wrong",
            "",
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(response).await["error"], "invalid_client");
    }
    for (credentials, params) in [
        (multiple, ""),
        (single, payments),
        (
            multiple,
            "&audience=api://profile&resource=https://api.example.com/payments",
        ),
        (single, "&response_format=json"),
        (single, "&response_format=jwt"),
    ] {
        let response = send(active, credentials, params).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{params}");
        assert!(json_body(response).await.get("active").is_none());
    }
    state
        .repo
        .revoke_access_token("introspection-active", "test")
        .await
        .unwrap();
    for token in [invalid, active, "oat_introspection-expired"] {
        let response = send(token, single, "").await;
        assert_eq!(
            verified_introspection_jwt(response, &key.public_jwk, &issuer, "api://profile").await,
            serde_json::json!({"active": false}),
        );
    }
}

#[tokio::test]
#[ignore = "requires the pinned Python PyJWT resource-server verifier installed by CI"]
async fn rfc9701_pinned_pyjwt_resource_server() {
    let mut config = test_helpers::test_config();
    let realm = &mut config.realms[0];
    let issuer = realm.issuer.clone();
    realm.protocols.oauth.introspection.jwt_response = true;
    realm.protocols.oauth.introspection.signed_response_alg = IntrospectionSigningAlgorithm::Es256;
    realm.protocols.oauth.resource_servers = vec![test_server(
        "api://resource",
        &[],
        "introspection-jwt-client",
    )];
    let key = generate_es256("rfc9701-pyjwt-test").unwrap();
    let signer = LocalSigner::from_ec_pem(&key.kid, key.private_pem.as_bytes()).unwrap();
    let public_jwk = serde_json::to_value(&key.public_jwk).unwrap();
    let jwks = serde_json::json!({"keys": [public_jwk.clone()]});
    let (app, _, state) = setup_with_signer_and_jwks(config, signer, jwks).await;
    let public_jwk = state.jwks["keys"][0].clone();
    let now = util::now_seconds();
    let expires_at = now + 300;
    state
        .repo
        .create_access_token(&AccessToken {
            jti: "rfc9701-pyjwt-active".into(),
            family_id: None,
            user_id: "service:service-client".into(),
            client_id: "service-client".into(),
            client_registration_id: Some("client-service-client".into()),
            realm_id: "test".into(),
            scopes: vec!["api".into()],
            audience: vec!["api://resource".into()],
            resource: Vec::new(),
            authorization_details: None,
            cnf: None,
            auth_time: None,
            acr: None,
            amr: Vec::new(),
            nonce: None,
            sender_constraint: None,
            pairwise_subject: None,
            token_format: TokenFormat::Opaque,
            expires_at,
            revoked: false,
            issued_at: now,
        })
        .await
        .unwrap();

    for (token, active) in [("oat_rfc9701-pyjwt-active", true), ("invalid-token", false)] {
        let response = post_form_with_accept(
            app.clone(),
            &state.paths.introspect,
            format!("token={token}&client_id=introspection-jwt-client&client_secret=secret"),
            Some(INTROSPECTION_JWT),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["content-type"], INTROSPECTION_JWT);
        assert_eq!(response.headers()["cache-control"], "no-store");
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let compact = std::str::from_utf8(&bytes).unwrap().to_string();
        let output = verify_with_pinned_pyjwt(serde_json::json!({
            "jwt": compact,
            "jwk": public_jwk.clone(),
            "issuer": issuer.clone(),
            "audience": "api://resource",
            "active": active,
            "subject": "service:service-client",
            "expires_at": expires_at,
        }))
        .await;
        assert!(
            output.status.success(),
            "PyJWT verifier failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    state.repo.as_ref().clone().close().await;
}

struct FailingIntrospectionSigner {
    inner: LocalSigner,
}

impl qid_core::jwt::Signer for FailingIntrospectionSigner {
    fn sign(&self, _claims: &JwtClaims) -> anyhow::Result<String> {
        anyhow::bail!("introspection signing unavailable")
    }
    fn sign_with_typ(&self, _claims: &JwtClaims, _typ: &str) -> anyhow::Result<String> {
        anyhow::bail!("introspection signing unavailable")
    }
    fn decode_signature_only(
        &self,
        token: &str,
    ) -> anyhow::Result<qid_core::jwt::TokenData<JwtClaims>> {
        self.inner.decode_signature_only(token)
    }
    fn decode_with_aud(
        &self,
        token: &str,
        expected_audience: &str,
    ) -> anyhow::Result<qid_core::jwt::TokenData<JwtClaims>> {
        self.inner.decode_with_aud(token, expected_audience)
    }
    fn algorithm(&self) -> &'static str {
        self.inner.algorithm()
    }
}

#[tokio::test]
async fn jwt_introspection_signing_failure_fails_closed_without_disclosure() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.introspection.jwt_response = true;
    config.realms[0].protocols.oauth.resource_servers = vec![test_server(
        "api://default",
        &[],
        "introspection-jwt-client",
    )];
    let key = generate_es256("introspection-failure-test").unwrap();
    let signer = || LocalSigner::from_ec_pem(&key.kid, key.private_pem.as_bytes()).unwrap();
    let (app, token_path, state) = setup_with_signer(config.clone(), signer()).await;
    let token = mint_access_token(app.clone(), &token_path,
        "grant_type=client_credentials&client_id=introspection-jwt-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault",
    ).await;
    let form = format!("token={token}&client_id=introspection-jwt-client&client_secret=secret");

    // An omitted algorithm means RS256, even when a different public signer is present.
    let response =
        post_form_with_accept(app, &state.paths.introspect, &form, Some(INTROSPECTION_JWT)).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        json_body(response).await["error"]
            .as_str()
            .unwrap()
            .contains("algorithm is unavailable")
    );

    // With a matching algorithm, simulate a backend signing failure instead.
    config.realms[0]
        .protocols
        .oauth
        .introspection
        .signed_response_alg = IntrospectionSigningAlgorithm::Es256;
    let failing_state = Arc::new(
        SharedState::new(
            config,
            state.repo.clone(),
            Arc::new(FailingIntrospectionSigner { inner: signer() }),
            serde_json::json!({"keys": []}),
        )
        .unwrap(),
    );
    let failing_app = qid_oauth::routes(
        &failing_state.paths,
        failing_state.config.server.max_dcr_request_bytes,
    )
    .with_state(failing_state.clone());
    for (body, accept, status, error) in [
        (
            form.clone(),
            Some(INTROSPECTION_JWT),
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to sign JWT introspection response",
        ),
        (
            format!("{form}&response_format=jwt"),
            None,
            StatusCode::BAD_REQUEST,
            "crypto_error",
        ),
    ] {
        let response =
            post_form_with_accept(failing_app.clone(), &state.paths.introspect, body, accept).await;
        assert_eq!(response.status(), status);
        let body = json_body(response).await;
        assert!(body["error"].as_str().unwrap().contains(error));
        assert!(
            !body
                .to_string()
                .contains("introspection signing unavailable"),
            "signer diagnostics must not be exposed: {body}"
        );
        assert_eq!(
            body.as_object().unwrap().len(),
            1,
            "must not disclose token metadata: {body}"
        );
    }

    let json_response = post_form(failing_app, &state.paths.introspect, form).await;
    assert_eq!(json_response.status(), StatusCode::OK);
    let json = json_body(json_response).await;
    assert_eq!(json["active"], true);
    assert!(json.get("token_introspection").is_none());
}

#[tokio::test]
async fn challenge_defaults_to_phr_and_reflects_explicit_acr_values() {
    let (app, _token_path, state) = setup().await;
    let challenge_user = User {
        display_name: Some("Challenge User".to_string()),
        ..verified_user("challenge-user", "challenge@example.com")
    };
    state.repo.create_user(&challenge_user).await.unwrap();
    let [password_token, phr_token] = [
        ("challenge-password", "urn:qid:acr:password", vec!["pwd"]),
        ("challenge-phr", "phr", vec!["webauthn"]),
    ]
    .map(|(jti, acr, amr)| {
        let now = util::now_seconds() - 60;
        AccessToken {
            jti: jti.to_string(),
            family_id: None,
            user_id: "challenge-user".to_string(),
            client_id: "test-client".to_string(),
            client_registration_id: Some("client-test-client".into()),
            realm_id: "test".to_string(),
            scopes: Vec::new(),
            audience: Vec::new(),
            resource: Vec::new(),
            authorization_details: None,
            cnf: None,
            auth_time: None,
            acr: Some(acr.to_string()),
            amr: amr.into_iter().map(str::to_string).collect(),
            nonce: None,
            sender_constraint: None,
            pairwise_subject: None,
            token_format: TokenFormat::Jwt,
            expires_at: now + 300,
            revoked: false,
            issued_at: now,
        }
    });
    for token in [&password_token, &phr_token] {
        state.repo.create_access_token(token).await.unwrap();
    }
    // Present formatted JWTs: the challenge must decode the stored JTI.
    let [password_token, phr_token] = [password_token, phr_token].map(|token| {
        let signed = qid_oauth::endpoints::sign_access_token(
            &state,
            "https://id.example.com",
            &token,
            Default::default(),
        )
        .unwrap();
        let claims = state.signer.decode_signature_only(&signed).unwrap().claims;
        assert_eq!(claims.iat, Some(token.issued_at as usize));
        assert_eq!(claims.exp, Some(token.expires_at as usize));
        signed
    });

    let (status, body) = post_json(
        app.clone(),
        "/oauth2/challenge",
        serde_json::json!({ "access_token": password_token }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "insufficient_auth_strength");
    assert_eq!(body["acr_values"], serde_json::json!(["phr"]));
    assert_eq!(
        body["claims"]["id_token"]["acr"]["values"],
        serde_json::json!(["phr"])
    );

    let (status, body) = post_json(
        app.clone(),
        "/oauth2/challenge",
        serde_json::json!({
            "access_token": password_token.clone(),
            "acr_values": ["phr"],
            "max_age": 60
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["acr_values"], serde_json::json!(["phr"]));
    assert_eq!(body["max_age"], 60);

    let (status, body) = post_json(
        app.clone(),
        "/oauth2/challenge",
        serde_json::json!({ "access_token": phr_token.clone() }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["active"], true);
    assert_eq!(body["acr"], "phr");

    let (status, body) = post_json(
        app,
        "/oauth2/challenge",
        serde_json::json!({
            "access_token": phr_token,
            "acr_values": ["urn:qid:acr:password"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        body["acr_values"],
        serde_json::json!(["urn:qid:acr:password"])
    );
}

#[tokio::test]
async fn challenge_max_age_uses_stored_auth_time() {
    let (app, _token_path, state) = setup().await;
    state
        .repo
        .create_user(&User {
            display_name: Some("Challenge Max Age User".to_string()),
            ..verified_user("challenge-max-age-user", "challenge-max-age@example.com")
        })
        .await
        .unwrap();
    let now = util::now_seconds();
    for (jti, auth_time, revoked, expires_at) in [
        ("challenge-fresh", Some(now), false, now + 300),
        (
            "challenge-stale",
            Some(now.saturating_sub(120)),
            false,
            now + 300,
        ),
        ("challenge-missing", None, false, now + 300),
        (
            "challenge-future",
            Some(now.saturating_add(600)),
            false,
            now + 300,
        ),
        ("challenge-expired", Some(now), false, now.saturating_sub(1)),
        ("challenge-revoked", Some(now), true, now + 300),
    ] {
        state
            .repo
            .create_access_token(&AccessToken {
                jti: jti.to_string(),
                family_id: None,
                user_id: "challenge-max-age-user".to_string(),
                client_id: "test-client".to_string(),
                client_registration_id: Some("client-test-client".into()),
                realm_id: "test".to_string(),
                scopes: Vec::new(),
                audience: Vec::new(),
                resource: Vec::new(),
                authorization_details: None,
                cnf: None,
                auth_time,
                acr: Some("urn:qid:acr:password".to_string()),
                amr: vec!["pwd".to_string()],
                nonce: None,
                sender_constraint: None,
                pairwise_subject: None,
                token_format: TokenFormat::Opaque,
                expires_at,
                revoked,
                issued_at: now,
            })
            .await
            .unwrap();
    }

    // Freshness-only requests impose no implicit `phr` requirement: a fresh
    // password-ACR token satisfies a `max_age`-only check.
    let (status, body) = post_json(
        app.clone(),
        "/oauth2/challenge",
        serde_json::json!({ "access_token": qid_oauth::endpoints::encode_opaque_access_token("challenge-fresh"), "max_age": 60 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["active"], true);
    assert_eq!(body["acr"], "urn:qid:acr:password");

    // Stale authentication fails closed with the requested `max_age` echoed
    // and no ACR hint, since none was required.
    let (status, body) = post_json(
        app.clone(),
        "/oauth2/challenge",
        serde_json::json!({ "access_token": qid_oauth::endpoints::encode_opaque_access_token("challenge-stale"), "max_age": 60 }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "insufficient_auth_strength");
    assert_eq!(body["max_age"], 60);
    assert!(
        body.get("acr_values")
            .is_none_or(serde_json::Value::is_null)
    );
    assert!(body.get("claims").is_none_or(serde_json::Value::is_null));

    // Missing `auth_time` fails closed.
    let (status, body) = post_json(
        app.clone(),
        "/oauth2/challenge",
        serde_json::json!({ "access_token": qid_oauth::endpoints::encode_opaque_access_token("challenge-missing"), "max_age": 60 }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "insufficient_auth_strength");
    assert_eq!(body["max_age"], 60);

    // A future `auth_time` fails closed even with a generous `max_age`.
    let (status, body) = post_json(
        app.clone(),
        "/oauth2/challenge",
        serde_json::json!({ "access_token": qid_oauth::endpoints::encode_opaque_access_token("challenge-future"), "max_age": 3600 }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "insufficient_auth_strength");

    // Stored records that are expired or revoked are not active tokens.
    for access_token in [
        qid_oauth::endpoints::encode_opaque_access_token("challenge-expired"),
        qid_oauth::endpoints::encode_opaque_access_token("challenge-revoked"),
    ] {
        let (status, body) = post_json(
            app.clone(),
            "/oauth2/challenge",
            serde_json::json!({ "access_token": access_token }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], "invalid_token");
    }

    // Combined ACR and `max_age`: both must hold.
    let (status, body) = post_json(
        app.clone(),
        "/oauth2/challenge",
        serde_json::json!({
            "access_token": qid_oauth::endpoints::encode_opaque_access_token("challenge-fresh"),
            "acr_values": ["urn:qid:acr:password"],
            "max_age": 60
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["active"], true);

    let (status, body) = post_json(
        app.clone(),
        "/oauth2/challenge",
        serde_json::json!({
            "access_token": qid_oauth::endpoints::encode_opaque_access_token("challenge-stale"),
            "acr_values": ["urn:qid:acr:password"],
            "max_age": 60
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "insufficient_auth_strength");
    assert_eq!(body["max_age"], 60);
    assert_eq!(
        body["acr_values"],
        serde_json::json!(["urn:qid:acr:password"])
    );

    let (status, _) = post_json(
        app,
        "/oauth2/challenge",
        serde_json::json!({
            "access_token": qid_oauth::endpoints::encode_opaque_access_token("challenge-fresh"),
            "acr_values": ["phr"],
            "max_age": 60
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
