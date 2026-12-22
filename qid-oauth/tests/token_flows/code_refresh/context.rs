use super::super::common::*;

#[tokio::test]
async fn refresh_preserves_original_scope_ceiling() {
    // RFC 6749 section 6: omitted scope means the original grant, explicit
    // scope must be a subset, and the replacement refresh token keeps the
    // original ceiling. The realm default must never widen a grant.
    let (app, token_path, state) =
        setup_with_oauth(|oauth| oauth.default_scope = "write".to_string()).await;
    let code = "scope-ceiling-code-1";
    let code_verifier = "e1f2a3b4c5d60718293a4b5c6d7e8f9012345678abc";
    create_user_with_code(
        &state,
        "scope-ceiling-user",
        code,
        code_verifier,
        vec!["read".to_string(), "profile".to_string()],
        Some(1234),
        None,
        vec!["pwd".to_string()],
        Vec::new(),
    )
    .await;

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
    assert_eq!(token_json["scope"], "read profile");
    let refresh_1 = token_json["refresh_token"].as_str().unwrap().to_string();

    // Omitted scope must issue the original grant, not the realm default.
    let refresh_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=refresh_token&client_id=test-client&refresh_token={}",
            urlencoding::encode(&refresh_1)
        )))
        .unwrap();
    let refresh_response = app.clone().oneshot(refresh_request).await.unwrap();
    assert_eq!(refresh_response.status(), StatusCode::OK);
    let refresh_json = json_body(refresh_response).await;
    assert_eq!(refresh_json["scope"], "read profile");
    let access_1 = refresh_json["access_token"].as_str().unwrap().to_string();
    let claims_1 = decode_claims(&state, &access_1);
    assert_eq!(
        claims_1.extra["scope"],
        serde_json::Value::String("read profile".to_string())
    );
    let stored_jti_1 = claims_1.jti.clone().unwrap();
    let stored_1 = state
        .repo
        .get_access_token(&stored_jti_1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored_1.scopes,
        vec!["read".to_string(), "profile".to_string()]
    );
    let refresh_2 = refresh_json["refresh_token"].as_str().unwrap().to_string();

    // Explicit subset narrows this access token but must not shrink the family.
    let narrow_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=refresh_token&client_id=test-client&refresh_token={}&scope=read",
            urlencoding::encode(&refresh_2)
        )))
        .unwrap();
    let narrow_response = app.clone().oneshot(narrow_request).await.unwrap();
    assert_eq!(narrow_response.status(), StatusCode::OK);
    let narrow_json = json_body(narrow_response).await;
    assert_eq!(narrow_json["scope"], "read");
    let refresh_3 = narrow_json["refresh_token"].as_str().unwrap().to_string();

    // Omitted scope after narrowing must return the full original ceiling.
    let full_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=refresh_token&client_id=test-client&refresh_token={}",
            urlencoding::encode(&refresh_3)
        )))
        .unwrap();
    let full_response = app.clone().oneshot(full_request).await.unwrap();
    assert_eq!(full_response.status(), StatusCode::OK);
    let full_json = json_body(full_response).await;
    assert_eq!(full_json["scope"], "read profile");
    let refresh_4 = full_json["refresh_token"].as_str().unwrap().to_string();

    // Requesting a scope outside the original grant must fail without
    // consuming the current refresh token.
    let exceed_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=refresh_token&client_id=test-client&refresh_token={}&scope=write",
            urlencoding::encode(&refresh_4)
        )))
        .unwrap();
    let exceed_response = app.clone().oneshot(exceed_request).await.unwrap();
    assert_eq!(exceed_response.status(), StatusCode::BAD_REQUEST);
    let exceed_json = json_body(exceed_response).await;
    assert_eq!(exceed_json["error"], "invalid_scope", "{exceed_json}");

    let retry_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=refresh_token&client_id=test-client&refresh_token={}",
            urlencoding::encode(&refresh_4)
        )))
        .unwrap();
    let retry_response = app.oneshot(retry_request).await.unwrap();
    assert_eq!(retry_response.status(), StatusCode::OK);
    let retry_json = json_body(retry_response).await;
    assert_eq!(retry_json["scope"], "read profile");
}

#[tokio::test]
async fn refresh_preserves_original_authentication_context() {
    // RFC 9068 section 2.2.1: auth_time/acr/amr are fixed across all access
    // tokens deriving from an authorization response, including refresh.
    // Refresh must not manufacture a recent auth_time or drop assurance.
    let (app, token_path, state) = setup().await;
    let original_auth_time = util::now_seconds() - 3600;
    let code = "auth-context-code-1";
    let code_verifier = "f1e2d3c4b5a69788796a5b4c3d2e1f0012345678abc";
    create_user_with_code(
        &state,
        "auth-context-user",
        code,
        code_verifier,
        vec!["openid".to_string()],
        Some(original_auth_time),
        Some("urn:qid:acr:password".to_string()),
        vec!["pwd".to_string()],
        Vec::new(),
    )
    .await;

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
    let first_access = token_json["access_token"].as_str().unwrap().to_string();
    let first_claims = decode_claims(&state, &first_access);
    assert_eq!(
        first_claims.extra["auth_time"],
        serde_json::json!(original_auth_time)
    );
    assert_eq!(
        first_claims.extra["acr"],
        serde_json::json!("urn:qid:acr:password")
    );
    assert_eq!(first_claims.extra["amr"], serde_json::json!(["pwd"]));
    let first_iat = first_claims.iat.unwrap();
    let refresh_1 = token_json["refresh_token"].as_str().unwrap().to_string();

    let refresh_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=refresh_token&client_id=test-client&refresh_token={}",
            urlencoding::encode(&refresh_1)
        )))
        .unwrap();
    let refresh_response = app.oneshot(refresh_request).await.unwrap();
    assert_eq!(refresh_response.status(), StatusCode::OK);
    let refresh_json = json_body(refresh_response).await;
    let second_access = refresh_json["access_token"].as_str().unwrap().to_string();
    let second_claims = decode_claims(&state, &second_access);
    assert_eq!(
        second_claims.extra["auth_time"],
        serde_json::json!(original_auth_time)
    );
    assert_eq!(
        second_claims.extra["acr"],
        serde_json::json!("urn:qid:acr:password")
    );
    assert_eq!(second_claims.extra["amr"], serde_json::json!(["pwd"]));
    let second_iat = second_claims.iat.unwrap();
    assert!(
        second_iat >= first_iat,
        "refreshed token must advance issuance, got {second_iat} < {first_iat}"
    );
    let stored_jti = second_claims.jti.clone().unwrap();
    let stored = state
        .repo
        .get_access_token(&stored_jti)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.auth_time, Some(original_auth_time));
    assert_eq!(stored.acr.as_deref(), Some("urn:qid:acr:password"));
    assert_eq!(stored.amr, vec!["pwd".to_string()]);
}

#[tokio::test]
async fn refresh_omits_unknown_authentication_context_without_inventing_time() {
    // Legacy/unknown context: omit unavailable claims, never synthesize now.
    let (app, token_path, state) = setup().await;
    let code = "auth-unknown-code-1";
    let code_verifier = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678abc";
    create_user_with_code(
        &state,
        "auth-unknown-user",
        code,
        code_verifier,
        vec!["openid".to_string()],
        None,
        None,
        Vec::new(),
        Vec::new(),
    )
    .await;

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
    let first_access = token_json["access_token"].as_str().unwrap().to_string();
    let first_claims = decode_claims(&state, &first_access);
    assert!(
        !first_claims.extra.contains_key("auth_time"),
        "unknown auth_time must be omitted, got {:?}",
        first_claims.extra.get("auth_time")
    );
    assert!(!first_claims.extra.contains_key("acr"));
    assert!(!first_claims.extra.contains_key("amr"));
    let refresh_1 = token_json["refresh_token"].as_str().unwrap().to_string();

    let refresh_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=refresh_token&client_id=test-client&refresh_token={}",
            urlencoding::encode(&refresh_1)
        )))
        .unwrap();
    let refresh_response = app.oneshot(refresh_request).await.unwrap();
    assert_eq!(refresh_response.status(), StatusCode::OK);
    let refresh_json = json_body(refresh_response).await;
    let second_access = refresh_json["access_token"].as_str().unwrap().to_string();
    let second_claims = decode_claims(&state, &second_access);
    assert!(!second_claims.extra.contains_key("auth_time"));
    assert!(!second_claims.extra.contains_key("acr"));
    assert!(!second_claims.extra.contains_key("amr"));
}

#[tokio::test]
async fn refresh_preserves_authentication_context_for_opaque_tokens() {
    // Opaque counterpart: stored records and introspection carry the original
    // auth_time/acr/amr across refresh with advancing issuance.
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.tokens.access_token_format = TokenFormat::Opaque;
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://default", &[], "introspection-client")];
    let (app, token_path, state) = setup_with_config(config).await;
    let original_auth_time = util::now_seconds() - 3600;
    let code = "auth-opaque-code-1";
    let code_verifier = "b1c2d3e4f5a60718293a4b5c6d7e8f9012345678abc";
    create_user_with_code(
        &state,
        "auth-opaque-user",
        code,
        code_verifier,
        vec!["openid".to_string()],
        Some(original_auth_time),
        Some("urn:qid:acr:password".to_string()),
        vec!["pwd".to_string()],
        vec!["https://api.example.com/default".to_string()],
    )
    .await;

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
    let first_opaque = token_json["access_token"].as_str().unwrap().to_string();
    assert!(first_opaque.starts_with("oat_"));
    let first_jti = qid_oauth::endpoints::decode_opaque_access_token(&first_opaque).unwrap();
    let first_stored = state
        .repo
        .get_access_token(first_jti)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first_stored.auth_time, Some(original_auth_time));
    let refresh_1 = token_json["refresh_token"].as_str().unwrap().to_string();

    let refresh_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=refresh_token&client_id=test-client&refresh_token={}",
            urlencoding::encode(&refresh_1)
        )))
        .unwrap();
    let refresh_response = app.clone().oneshot(refresh_request).await.unwrap();
    assert_eq!(refresh_response.status(), StatusCode::OK);
    let refresh_json = json_body(refresh_response).await;
    let second_opaque = refresh_json["access_token"].as_str().unwrap().to_string();
    assert!(second_opaque.starts_with("oat_"));
    let second_jti = qid_oauth::endpoints::decode_opaque_access_token(&second_opaque).unwrap();
    let second_stored = state
        .repo
        .get_access_token(second_jti)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(second_stored.auth_time, Some(original_auth_time));
    assert_eq!(second_stored.acr.as_deref(), Some("urn:qid:acr:password"));
    assert_eq!(second_stored.amr, vec!["pwd".to_string()]);
    assert!(second_stored.issued_at >= first_stored.issued_at);

    let introspection = post_introspect(
        app,
        &state.paths.introspect,
        format!(
            "token={}&client_id=introspection-client&client_secret=secret",
            urlencoding::encode(&second_opaque)
        ),
    )
    .await;
    assert_eq!(introspection["active"], true);
    assert_eq!(
        introspection["auth_time"],
        serde_json::json!(original_auth_time)
    );
    assert_eq!(introspection["acr"], "urn:qid:acr:password");
    assert_eq!(introspection["amr"], serde_json::json!(["pwd"]));
}

#[tokio::test]
async fn refresh_rejects_cross_client_caller_without_consuming() {
    // RFC 6749 section 6: the authenticated caller must own the family.
    // A confidential refresh token must not redeem via another client's
    // authentication, whether by form, Basic, or unauthenticated public use.
    let (app, token_path, state) = setup().await;
    let code = "cross-client-code-1";
    let code_verifier = "c1d2e3f4a5b60718293a4b5c6d7e8f9012345678abc";
    create_user_with_code(
        &state,
        "cross-client-user",
        code,
        code_verifier,
        vec!["openid".to_string()],
        Some(util::now_seconds() - 60),
        None,
        Vec::new(),
        Vec::new(),
    )
    .await;
    let mut foreign = client_credentials_client("foreign-refresh-client", "client_secret_post");
    foreign.grant_types = vec!["refresh_token".to_string()];
    state.repo.create_client(&foreign).await.unwrap();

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
    let owner_refresh = token_json["refresh_token"].as_str().unwrap().to_string();

    // Grant-authorized foreign caller by form credentials must fail without
    // consuming: the owner retry below would otherwise hit reuse detection.
    let foreign_form = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=refresh_token&client_id=foreign-refresh-client&client_secret=secret&refresh_token={}",
            urlencoding::encode(&owner_refresh)
        )))
        .unwrap();
    let foreign_form_response = app.clone().oneshot(foreign_form).await.unwrap();
    assert_eq!(foreign_form_response.status(), StatusCode::BAD_REQUEST);

    // Basic selection must win over a spoofed form client_id.
    let basic = base64::engine::general_purpose::STANDARD.encode("foreign-refresh-client:secret");
    let foreign_basic = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Authorization", format!("Basic {basic}"))
        .body(Body::from(format!(
            "grant_type=refresh_token&client_id=test-client&refresh_token={}",
            urlencoding::encode(&owner_refresh)
        )))
        .unwrap();
    let foreign_basic_response = app.clone().oneshot(foreign_basic).await.unwrap();
    assert_eq!(foreign_basic_response.status(), StatusCode::UNAUTHORIZED);

    // Owner public caller still succeeds: foreign attempts did not consume.
    let owner_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=refresh_token&client_id=test-client&refresh_token={}",
            urlencoding::encode(&owner_refresh)
        )))
        .unwrap();
    let owner_response = app.oneshot(owner_request).await.unwrap();
    assert_eq!(owner_response.status(), StatusCode::OK);
}
