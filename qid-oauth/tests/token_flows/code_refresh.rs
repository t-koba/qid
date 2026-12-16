use super::common::*;

async fn refresh_audience_fixture() -> (
    Router,
    String,
    Arc<SharedState<SqlRepository>>,
    QidConfig,
    String,
    String,
) {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers = vec![test_server(
        "api://refresh",
        &["api"],
        "introspection-client",
    )];
    let (app, token_path, state) = setup_with_config(config.clone()).await;
    let code = "refresh-audience-code";
    let verifier = "d1e2f3a4b5c60718293a4b5c6d7e8f9012345678abcdef";
    create_user_with_code(
        &state,
        "refresh-audience-user",
        code,
        verifier,
        vec!["api".to_string()],
        None,
        None,
        vec![],
        vec!["https://api.example.com/refresh".to_string()],
    )
    .await;
    let issued = post_token_json(
        app.clone(),
        &token_path,
        format!(
            "grant_type=authorization_code&code={}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&client_id=test-client&code_verifier={}",
            urlencoding::encode(code),
            urlencoding::encode(verifier)
        ),
    )
    .await;
    let refresh_token = issued["refresh_token"].as_str().unwrap().to_string();
    let family_id = decode_claims(&state, &refresh_token).extra["family_id"]
        .as_str()
        .unwrap()
        .to_string();
    let family = state
        .repo
        .get_token_family(&family_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(family.audience, ["api://refresh"]);
    assert_eq!(family.resource, ["https://api.example.com/refresh"]);
    (app, token_path, state, config, refresh_token, family_id)
}

fn refresh_body(refresh_token: &str) -> String {
    format!(
        "grant_type=refresh_token&client_id=test-client&refresh_token={}",
        urlencoding::encode(refresh_token)
    )
}

/// Rebuild the endpoint over the same storage and keys with a changed realm
/// policy, as an operator reload would.
fn app_with_changed_config(config: QidConfig, state: &Arc<SharedState<SqlRepository>>) -> Router {
    let changed = Arc::new(
        SharedState::new(
            config,
            state.repo.clone(),
            state.signer.clone(),
            state.jwks.clone(),
        )
        .unwrap(),
    );
    qid_oauth::routes(&changed.paths, changed.config.server.max_dcr_request_bytes)
        .with_state(changed)
}

#[tokio::test]
async fn refresh_rejects_removed_audience_without_consuming() {
    let (app, token_path, state, config, refresh_token, family_id) =
        refresh_audience_fixture().await;
    let before = state
        .repo
        .get_token_family(&family_id)
        .await
        .unwrap()
        .unwrap()
        .current_refresh_hash;
    let mut changed = config;
    changed.realms[0].protocols.oauth.resource_servers.clear();
    let status = post_token_status(
        app_with_changed_config(changed, &state),
        &token_path,
        refresh_body(&refresh_token),
    )
    .await;
    assert!(status.is_client_error(), "{status:?}");
    let after = state
        .repo
        .get_token_family(&family_id)
        .await
        .unwrap()
        .unwrap()
        .current_refresh_hash;
    assert_eq!(after, before, "a rejected refresh must consume nothing");
    // The same refresh token is still live under the issuance configuration.
    let retry = post_form(app.clone(), &token_path, refresh_body(&refresh_token)).await;
    assert_eq!(retry.status(), StatusCode::OK);
}

#[tokio::test]
async fn refresh_requires_sender_constraint_added_after_issuance() {
    let (app, token_path, state, config, refresh_token, family_id) =
        refresh_audience_fixture().await;
    let before = state
        .repo
        .get_token_family(&family_id)
        .await
        .unwrap()
        .unwrap()
        .current_refresh_hash;
    let mut changed = config;
    changed.realms[0].protocols.oauth.resource_servers[0].require_sender_constraint = true;
    let status = post_token_status(
        app_with_changed_config(changed, &state),
        &token_path,
        refresh_body(&refresh_token),
    )
    .await;
    assert!(status.is_client_error(), "{status:?}");
    assert_eq!(
        state
            .repo
            .get_token_family(&family_id)
            .await
            .unwrap()
            .unwrap()
            .current_refresh_hash,
        before
    );
    let retry = post_form(app.clone(), &token_path, refresh_body(&refresh_token)).await;
    assert_eq!(retry.status(), StatusCode::OK);
}

#[tokio::test]
async fn refresh_keeps_registered_audience_when_config_is_unchanged() {
    let (app, token_path, state, _, refresh_token, family_id) = refresh_audience_fixture().await;
    let before = state
        .repo
        .get_token_family(&family_id)
        .await
        .unwrap()
        .unwrap()
        .current_refresh_hash;
    let response = post_form(app.clone(), &token_path, refresh_body(&refresh_token)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let access = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(access.audiences(), ["api://refresh"]);
    assert_ne!(
        state
            .repo
            .get_token_family(&family_id)
            .await
            .unwrap()
            .unwrap()
            .current_refresh_hash,
        before
    );
}

#[tokio::test]
async fn refresh_keeps_implicit_client_audience_after_unrelated_server_registration() {
    // A family minted without any resource server has no target to re-resolve.
    // Registering an unrelated server later must not invalidate that lineage.
    let config = test_helpers::test_config();
    assert!(config.realms[0].protocols.oauth.resource_servers.is_empty());
    let (app, token_path, state) = setup_with_config(config.clone()).await;
    let code = "implicit-audience-code";
    let verifier = "f1e2d3c4b5a60718293a4b5c6d7e8f9012345678abcdef";
    create_user_with_code(
        &state,
        "implicit-audience-user",
        code,
        verifier,
        vec!["api".to_string()],
        None,
        None,
        vec![],
        Vec::new(),
    )
    .await;
    let issued = post_token_json(
        app.clone(),
        &token_path,
        format!(
            "grant_type=authorization_code&code={}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&client_id=test-client&code_verifier={}",
            urlencoding::encode(code),
            urlencoding::encode(verifier)
        ),
    )
    .await;
    let refresh_token = issued["refresh_token"].as_str().unwrap().to_string();
    let family_id = decode_claims(&state, &refresh_token).extra["family_id"]
        .as_str()
        .unwrap()
        .to_string();
    let family = state
        .repo
        .get_token_family(&family_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(family.audience, ["test-client"]);
    assert!(family.resource.is_empty());

    let mut changed = config;
    changed.realms[0].protocols.oauth.resource_servers = vec![test_server(
        "api://added-later",
        &["api"],
        "introspection-client",
    )];
    let response = post_form(
        app_with_changed_config(changed, &state),
        &token_path,
        refresh_body(&refresh_token),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let access = decode_claims(
        &state,
        json_body(response).await["access_token"].as_str().unwrap(),
    );
    assert_eq!(access.aud_primary(), Some("test-client"));
}

#[tokio::test]
async fn pkce_code_redeems_without_redirect_uri_and_wrong_one_still_fails() {
    // OAuth 2.1 draft redemption omits redirect_uri and relies on the
    // PKCE verifier; a supplied value must still match exactly.
    let (app, token_path, state) = setup_with_oauth(|oauth| {
        oauth
            .oauth2_1_code_redemption_client_ids
            .push("test-client".to_string());
    })
    .await;
    let code = "omit-redirect-code-1";
    let verifier = "e1f2a3b4c5d60718293a4b5c6d7e8f9012345678abc";
    create_user_with_code(
        &state,
        "omit-redirect-user",
        code,
        verifier,
        vec!["read".to_string()],
        Some(1234),
        None,
        vec!["pwd".to_string()],
        Vec::new(),
    )
    .await;
    let redeem = |extra: &str| {
        Request::builder()
            .method(Method::POST)
            .uri(&token_path)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=authorization_code&code={}&client_id=test-client&code_verifier={}{}",
                urlencoding::encode(code),
                urlencoding::encode(verifier),
                extra,
            )))
            .unwrap()
    };
    // Wrong supplied redirect_uri: rejected, and the code is not spent.
    let response = app
        .clone()
        .oneshot(redeem(
            "&redirect_uri=https%3A%2F%2Fapp.example.com%2Fwrong",
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert_eq!(body["error"], "invalid_grant");
    // Omitted redirect_uri with the PKCE verifier: redeemed.
    let response = app.clone().oneshot(redeem("")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn ordinary_pkce_client_still_requires_redirect_uri() {
    let (app, token_path, state) = setup_with_oauth(|_oauth| {}).await;
    let code = "ordinary-pkce-redirect-code";
    let verifier = "e1f2a3b4c5d60718293a4b5c6d7e8f9012345678abc";
    create_user_with_code(
        &state,
        "ordinary-pkce-redirect-user",
        code,
        verifier,
        vec!["read".to_string()],
        Some(1234),
        None,
        vec!["pwd".to_string()],
        Vec::new(),
    )
    .await;
    let redeem = |include_redirect: bool| {
        let redirect = if include_redirect {
            "&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback"
        } else {
            ""
        };
        Request::builder()
            .method(Method::POST)
            .uri(&token_path)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=authorization_code&code={}&client_id=test-client&code_verifier={}{}",
                urlencoding::encode(code),
                urlencoding::encode(verifier),
                redirect,
            )))
            .unwrap()
    };
    let response = app.clone().oneshot(redeem(false)).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(response).await["error"], "invalid_grant");
    let response = app.clone().oneshot(redeem(true)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn non_pkce_code_without_redirect_uri_still_rejected() {
    // RFC 6749 shape kept for codes without a PKCE challenge: omission
    // fails as an invalid code, the exact redirect_uri still redeems.
    let (app, token_path, state) = setup_with_oauth(|_oauth| {}).await;
    state
        .repo
        .create_user(&User {
            display_name: Some("omit-nonpkce-user".to_string()),
            ..verified_user("omit-nonpkce-user", "omit-nonpkce-user@example.com")
        })
        .await
        .unwrap();
    let code = "omit-nonpkce-code-1";
    state
        .repo
        .create_authorization_code(&AuthorizationCode {
            client_registration_id: Some("client-test-client".into()),
            id_token_verified_claims: None,
            userinfo_verified_claims: None,
            code_hash: util::sha256_base64url(code),
            client_id: "test-client".to_string(),
            user_id: "omit-nonpkce-user".to_string(),
            realm_id: "test".to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            state: None,
            nonce: None,
            auth_time: Some(1234),
            acr: None,
            amr: vec!["pwd".to_string()],
            code_challenge: None,
            code_challenge_method: None,
            scopes: vec!["read".to_string()],
            resource: Vec::new(),
            authorization_details: None,
            expires_at: util::now_seconds() + 300,
            used: false,
            created_at: util::now_seconds(),
            session_id: None,
            dpop_jkt: None,
        })
        .await
        .unwrap();
    let redeem = |extra: &str| {
        Request::builder()
            .method(Method::POST)
            .uri(&token_path)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=authorization_code&code={}&client_id=test-client{}",
                urlencoding::encode(code),
                extra,
            )))
            .unwrap()
    };
    let response = app.clone().oneshot(redeem("")).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert_eq!(body["error"], "invalid_grant");
    let response = app
        .clone()
        .oneshot(redeem(
            "&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback",
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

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

#[tokio::test]
async fn authorization_code_grant_succeeds() {
    let (app, token_path, state) = setup_with_oauth(|oauth| {
        oauth.resource_servers = vec![unrestricted_server(
            "api://code-flow",
            &["https://api.example.com"],
        )]
    })
    .await;

    // Prepare: create a user and an authorization code in the repository.
    let user = User {
        display_name: Some("Test User".to_string()),
        ..verified_user("test-user", "user@example.com")
    };
    state.repo.create_user(&user).await.unwrap();

    let code = "test-auth-code-123";
    let code_hash = util::sha256_base64url(code);
    let code_verifier = "e9b6c8a7d5f4e3c2b1a0d9f8e7c6b5a4d3f2e1c0abc";
    let code_challenge = util::sha256_base64url(code_verifier);

    let auth_code = AuthorizationCode {
        client_registration_id: Some("client-test-client".into()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash,
        client_id: "test-client".to_string(),
        user_id: "test-user".to_string(),
        realm_id: "test".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: Some("state-auth-code".to_string()),
        nonce: Some("nonce-auth-code".to_string()),
        auth_time: Some(1234),
        acr: Some("urn:qid:acr:password".to_string()),
        amr: vec!["pwd".to_string()],
        code_challenge: Some(code_challenge),
        code_challenge_method: Some("S256".to_string()),
        scopes: vec!["openid".to_string(), "profile".to_string()],
        resource: vec!["https://api.example.com".to_string()],
        authorization_details: Some(serde_json::json!([
            {
                "type": "payment_initiation",
                "actions": ["read", "confirm"],
                "locations": ["https://api.example.com/payments"]
            }
        ])),
        expires_at: util::now_seconds() + 3600,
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

    // Exchange code for tokens.
    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri=https://app.example.com/callback&code_verifier={}",
        code, code_verifier
    );
    let response = post_form(app.clone(), &token_path, body).await;
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let access_token = json["access_token"].as_str().unwrap();
    let access_claims = decode_claims(&state, access_token);
    assert_eq!(
        access_claims.extra["resource"],
        serde_json::json!(["https://api.example.com"])
    );
    assert_eq!(
        access_claims.extra["authorization_details"],
        serde_json::json!([
            {
                "type": "payment_initiation",
                "actions": ["read", "confirm"],
                "locations": ["https://api.example.com/payments"]
            }
        ])
    );
    assert_eq!(access_claims.extra["auth_time"], serde_json::json!(1234));
    assert_eq!(
        access_claims.extra["acr"],
        serde_json::json!("urn:qid:acr:password")
    );
    assert_eq!(access_claims.extra["amr"], serde_json::json!(["pwd"]));
    assert_eq!(
        access_claims.extra["nonce"],
        serde_json::json!("nonce-auth-code")
    );
    let id_token = json["id_token"].as_str().unwrap();
    let id_claims = state.signer.decode_signature_only(id_token).unwrap().claims;
    assert_eq!(
        id_claims.extra["nonce"],
        serde_json::json!("nonce-auth-code")
    );
    assert_eq!(id_claims.extra["auth_time"], serde_json::json!(1234));

    let refresh_token = json["refresh_token"].as_str().unwrap();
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
    assert_eq!(refresh_response.status(), StatusCode::OK);
    let refresh_json = json_body(refresh_response).await;
    let refreshed_access = refresh_json["access_token"].as_str().unwrap();
    let refreshed_claims = decode_claims(&state, refreshed_access);
    assert_eq!(
        refreshed_claims.extra["resource"],
        serde_json::json!(["https://api.example.com"])
    );
    assert_eq!(
        refreshed_claims.extra["authorization_details"],
        serde_json::json!([
            {
                "type": "payment_initiation",
                "actions": ["read", "confirm"],
                "locations": ["https://api.example.com/payments"]
            }
        ])
    );
}

#[tokio::test]
async fn authorization_code_grant_wrong_verifier_fails() {
    let (app, token_path, state) = setup().await;

    let user = verified_user("test-user-2", "user2@example.com");
    state.repo.create_user(&user).await.unwrap();

    let code = "test-auth-code-wrong-vf";
    let code_hash = util::sha256_base64url(code);
    let correct_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let code_challenge = util::sha256_base64url(correct_verifier);

    let auth_code = AuthorizationCode {
        client_registration_id: Some("client-test-client".into()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: code_hash.clone(),
        client_id: "test-client".to_string(),
        user_id: "test-user-2".to_string(),
        realm_id: "test".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: None,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        code_challenge: Some(code_challenge),
        code_challenge_method: Some("S256".to_string()),
        scopes: vec!["openid".to_string()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: util::now_seconds() + 3600,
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

    // A wrong but RFC-conforming verifier is refused and spends the code.
    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri=https://app.example.com/callback&code_verifier={}",
        code,
        "A".repeat(43)
    );
    let response = post_form(app.clone(), &token_path, body).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let stored = state
        .repo
        .get_authorization_code(&code_hash)
        .await
        .unwrap()
        .unwrap();
    assert!(stored.used, "failed verifier must spend the code");
    let replay = format!(
        "grant_type=authorization_code&code={}&redirect_uri=https://app.example.com/callback&code_verifier={correct_verifier}",
        code
    );
    let response = post_form(app, &token_path, replay).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn authorization_code_used_twice_fails() {
    let (app, token_path, state) = setup().await;

    let user = verified_user("test-user-replay", "replay@example.com");
    state.repo.create_user(&user).await.unwrap();

    let code = "replay-code";
    let code_hash = util::sha256_base64url(code);
    let verifier = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0abc";
    let challenge = util::sha256_base64url(verifier);

    let auth_code = AuthorizationCode {
        client_registration_id: Some("client-test-client".into()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: code_hash.clone(),
        client_id: "test-client".to_string(),
        user_id: "test-user-replay".to_string(),
        realm_id: "test".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: None,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        code_challenge: Some(challenge),
        code_challenge_method: Some("S256".to_string()),
        scopes: vec!["openid".to_string()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: util::now_seconds() + 3600,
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

    // First use - should succeed
    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri=https://app.example.com/callback&code_verifier={}",
        code, verifier
    );
    let resp1 = post_form(app.clone(), &token_path, body.clone()).await;
    assert_eq!(resp1.status(), StatusCode::OK);

    // Second use with same code - should fail
    let resp2 = post_form(app, &token_path, body).await;
    assert_eq!(resp2.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn authorization_code_expired_fails() {
    let (app, token_path, state) = setup().await;

    let user = verified_user("user-expired", "expired@example.com");
    state.repo.create_user(&user).await.unwrap();

    let code = "expired-code";
    let code_hash = util::sha256_base64url(code);
    let verifier = "x1y2z3w4v5u6t7s8r9q0p1o2i3u4y5t6r7e8w9q0abc";
    let challenge = util::sha256_base64url(verifier);

    let auth_code = AuthorizationCode {
        client_registration_id: Some("client-test-client".into()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash,
        client_id: "test-client".to_string(),
        user_id: "user-expired".to_string(),
        realm_id: "test".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: None,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        code_challenge: Some(challenge),
        code_challenge_method: Some("S256".to_string()),
        scopes: vec!["openid".to_string()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: util::now_seconds() - 10,
        used: false,
        created_at: util::now_seconds() - 3600,
        session_id: None,
        dpop_jkt: None,
    };
    state
        .repo
        .create_authorization_code(&auth_code)
        .await
        .unwrap();

    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri=https://app.example.com/callback&code_verifier={}",
        code, verifier
    );
    let response = post_form(app, &token_path, body).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}
