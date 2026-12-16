use super::common::*;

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
async fn client_credentials_rejects_unregistered_audience_without_resource_servers() {
    let (app, token_path, _) = setup().await;
    let status = post_token_status(
        app,
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&audience=api%3A%2F%2Funregistered".to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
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
async fn client_credentials_reuses_client_id_after_service_account_outlives_client() {
    let mut config = test_helpers::test_config();
    let mut realm_b = config.realms[0].clone();
    realm_b.id = "realm-b".to_string();
    realm_b.issuer = "https://id.example.com/realms/realm-b".to_string();
    config.realms.push(realm_b);
    let (app, token_path, state) = setup_with_config(config).await;
    state
        .repo
        .create_realm(
            &"tenant-1".into(),
            &RealmId::from("realm-b"),
            "https://id.example.com/realms/realm-b",
            Some("Realm B"),
        )
        .await
        .unwrap();

    let body =
        "grant_type=client_credentials&client_id=auto-create-test&client_secret=secret&scope=api";
    let first = post_token_json(app.clone(), &token_path, body.to_string()).await;
    assert!(first["access_token"].is_string());
    let service_a = state
        .repo
        .get_service_account_by_client_id("test", "auto-create-test")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(service_a.id, "service:auto-create-test");
    let client_a = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "auto-create-test")
        .await
        .unwrap()
        .unwrap();
    state
        .repo
        .delete_client(&RealmId::from("test"), &client_a.id)
        .await
        .unwrap();
    assert!(
        state
            .repo
            .get_service_account_by_client_id("test", "auto-create-test")
            .await
            .unwrap()
            .is_some()
    );

    let mut client_b = client_credentials_client("auto-create-test", "client_secret_post");
    client_b.id = "client-auto-create-test-realm-b".to_string();
    client_b.realm_id = "realm-b".to_string();
    state.repo.create_client(&client_b).await.unwrap();
    let second = post_token_json(app, &token_path, body.to_string()).await;
    assert!(second["access_token"].is_string());
    let service_b = state
        .repo
        .get_service_account_by_client_id("realm-b", "auto-create-test")
        .await
        .unwrap()
        .unwrap();
    assert_ne!(service_a.id, service_b.id);
}

#[tokio::test]
async fn deleting_client_makes_its_access_token_inactive_at_introspection() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers = vec![test_server(
        "api://default",
        &["api"],
        "introspection-client",
    )];
    let (app, token_path, state) = setup_with_config(config).await;
    let issued = post_token_json(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault"
            .to_string(),
    )
    .await;
    let access_token = issued["access_token"].as_str().unwrap();
    let jti = decode_claims(&state, access_token)
        .jti
        .expect("issued access token must carry a jti");
    let introspect_form = format!(
        "token={}&client_id=introspection-client&client_secret=secret",
        urlencoding::encode(access_token)
    );
    assert_eq!(
        post_introspect(
            app.clone(),
            &state.paths.introspect,
            introspect_form.clone()
        )
        .await["active"],
        true,
        "the live client's access token introspects active"
    );

    let client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "service-client")
        .await
        .unwrap()
        .unwrap();
    state
        .repo
        .delete_client(&RealmId::from("test"), &client.id)
        .await
        .unwrap();
    let stored = state
        .repo
        .get_access_token(&jti)
        .await
        .unwrap()
        .expect("deletion must keep the access token record");
    assert!(
        stored.revoked,
        "deleted client's access token must be revoked"
    );
    assert_eq!(
        post_introspect(app.clone(), &state.paths.introspect, introspect_form).await["active"],
        false,
        "the deleted client's access token introspects inactive"
    );

    // A recreated public id under a new registration issues live tokens while
    // the deleted registration's token stays revoked.
    let mut replacement = client_credentials_client("service-client", "client_secret_post");
    replacement.id = "client-service-client-reregistered".to_string();
    state.repo.create_client(&replacement).await.unwrap();
    let reissued = post_token_json(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault"
            .to_string(),
    )
    .await;
    let reissued_token = reissued["access_token"].as_str().unwrap();
    let reissued_jti = decode_claims(&state, reissued_token)
        .jti
        .expect("reissued access token must carry a jti");
    assert_ne!(reissued_jti, jti);
    let reissued_form = format!(
        "token={}&client_id=introspection-client&client_secret=secret",
        urlencoding::encode(reissued_token)
    );
    assert_eq!(
        post_introspect(app.clone(), &state.paths.introspect, reissued_form).await["active"],
        true,
        "the recreated client's access token introspects active"
    );
    let stored = state
        .repo
        .get_access_token(&reissued_jti)
        .await
        .unwrap()
        .expect("reissued access token record must exist");
    assert_eq!(stored.client_registration_id, Some(replacement.id));
    assert!(!stored.revoked);
    let ended = state
        .repo
        .get_access_token(&jti)
        .await
        .unwrap()
        .expect("deletion must keep the old access token record");
    assert!(
        ended.revoked,
        "the deleted registration's access token must stay revoked"
    );
}

#[tokio::test]
async fn client_credentials_rejects_scope_outside_any_target_ceiling() {
    // RFC 8707 section 2.2: each target's scope list is its own ceiling, so
    // adding a permissive target must not widen a restrictive one.
    let (app, token_path, _) = setup_with_oauth(|oauth| {
        oauth.resource_servers = vec![
            OAuthResourceServerConfig {
                audience: "api://reader".to_string(),
                resources: Vec::new(),
                scopes: vec!["read".to_string()],
                introspection_client_ids: Vec::new(),
                token_exchange_requester_client_ids: Vec::new(),
                require_sender_constraint: false,
                high_risk: false,
            },
            OAuthResourceServerConfig {
                audience: "api://admin".to_string(),
                resources: Vec::new(),
                scopes: vec!["admin".to_string()],
                introspection_client_ids: Vec::new(),
                token_exchange_requester_client_ids: Vec::new(),
                require_sender_constraint: false,
                high_risk: false,
            },
        ]
    })
    .await;
    let status = post_token_status(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=admin&audience=api%3A%2F%2Freader".to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let status = post_token_status(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=admin&audience=api%3A%2F%2Freader%20api%3A%2F%2Fadmin".to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let status = post_token_status(
        app,
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=admin&audience=api%3A%2F%2Fadmin".to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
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
async fn client_credentials_enforces_registered_resource_server_policy() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    let mut payments = test_server("api://payments", &["payments"], "introspection-client");
    payments.high_risk = true;
    config.realms[0].protocols.oauth.resource_servers = vec![
        test_server("api://profile", &["api"], "introspection-client"),
        payments,
    ];
    let (app, token_path, state) = setup_with_config(config).await;

    let profile_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fprofile",
        ))
        .unwrap();
    let profile_response = app.clone().oneshot(profile_request).await.unwrap();
    assert_eq!(profile_response.status(), StatusCode::OK);
    let json = json_body(profile_response).await;
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(claims.aud_primary(), Some("api://profile"));
    assert_eq!(
        claims.extra["resource"],
        serde_json::json!(["https://api.example.com/profile"])
    );

    let unknown_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Funknown",
        ))
        .unwrap();
    let unknown_response = app.clone().oneshot(unknown_request).await.unwrap();
    assert_eq!(unknown_response.status(), StatusCode::UNAUTHORIZED);

    let invalid_scope_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=payments&resource=https%3A%2F%2Fapi.example.com%2Fprofile",
        ))
        .unwrap();
    let invalid_scope_response = app.clone().oneshot(invalid_scope_request).await.unwrap();
    assert_eq!(invalid_scope_response.status(), StatusCode::BAD_REQUEST);

    let high_risk_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=payments&audience=api%3A%2F%2Fpayments",
        ))
        .unwrap();
    let high_risk_response = app.clone().oneshot(high_risk_request).await.unwrap();
    assert_eq!(high_risk_response.status(), StatusCode::UNAUTHORIZED);

    let dpop_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", build_dpop_proof("resource-policy-dpop"))
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=payments&audience=api%3A%2F%2Fpayments",
        ))
        .unwrap();
    let dpop_response = app.oneshot(dpop_request).await.unwrap();
    let dpop_status = dpop_response.status();
    let bytes = dpop_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(
        dpop_status,
        StatusCode::OK,
        "DPoP resource policy response body: {}",
        String::from_utf8_lossy(&bytes)
    );
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(claims.aud_primary(), Some("api://payments"));
    assert!(claims.extra["cnf"]["jkt"].is_string());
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

#[tokio::test]
async fn dpop_client_credentials_binds_access_token_cnf() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://default", &[], "introspection-client")];
    let (app, token_path, state) = setup_with_config(config).await;
    let proof = build_dpop_proof("dpop-proof-token-flow");
    let expected_jkt = qid_oauth::dpop::dpop_jkt_from_proof(&proof).unwrap();

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", proof)
        .body(Body::from(
            "grant_type=client_credentials&client_id=dpop-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault",
        ))
        .unwrap();

    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    assert_eq!(json["token_type"], "DPoP");
    let access_token = json["access_token"].as_str().unwrap();
    let claims = decode_claims(&state, access_token);
    assert_eq!(
        claims.extra["cnf"],
        serde_json::json!({"jkt": expected_jkt})
    );

    let introspection = post_introspect(
        app,
        &state.paths.introspect,
        format!(
            "token={}&client_id=introspection-client&client_secret=secret",
            urlencoding::encode(access_token)
        ),
    )
    .await;
    assert_eq!(
        introspection["cnf"],
        serde_json::json!({"jkt": expected_jkt})
    );
}

#[tokio::test]
async fn dpop_client_credentials_rejects_proof_when_disabled() {
    let (app, token_path, _) = setup().await;
    let proof = build_dpop_proof("dpop-disabled-token-flow");

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", proof)
        .body(Body::from(
            "grant_type=client_credentials&client_id=dpop-client&client_secret=secret&scope=api",
        ))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn dpop_nonce_challenge_requires_nonce_retry() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    config.realms[0].protocols.oauth.dpop.nonce = true;
    let (app, token_path, _) = setup_with_config(config).await;
    let first_proof = build_dpop_proof("dpop-nonce-first");

    let first_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", first_proof)
        .body(Body::from(
            "grant_type=client_credentials&client_id=dpop-client&client_secret=secret&scope=api",
        ))
        .unwrap();

    let first_response = app.clone().oneshot(first_request).await.unwrap();
    assert_eq!(first_response.status(), StatusCode::BAD_REQUEST);
    let nonce = first_response
        .headers()
        .get("DPoP-Nonce")
        .and_then(|value| value.to_str().ok())
        .expect("DPoP nonce challenge header should be present")
        .to_string();
    assert!(nonce.starts_with("dpop_nonce_"));
    let first_json = json_body(first_response).await;
    assert_eq!(first_json["error"], "use_dpop_nonce");
    assert!(first_json["error_description"].is_string());

    // A non-nonce failure in a nonce realm keeps its own error category.
    let wrong_secret_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header(
            "DPoP",
            build_dpop_proof_with_nonce("dpop-nonce-wrong-secret", Some(&nonce)),
        )
        .body(Body::from(
            "grant_type=client_credentials&client_id=dpop-client&client_secret=wrong&scope=api",
        ))
        .unwrap();
    let wrong_secret_response = app.clone().oneshot(wrong_secret_request).await.unwrap();
    assert_eq!(wrong_secret_response.status(), StatusCode::UNAUTHORIZED);
    let wrong_secret_json = json_body(wrong_secret_response).await;
    assert_ne!(wrong_secret_json["error"], "use_dpop_nonce");

    // The wrong-secret attempt consumed the first nonce; take a fresh one.
    let second_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", build_dpop_proof("dpop-nonce-second"))
        .body(Body::from(
            "grant_type=client_credentials&client_id=dpop-client&client_secret=secret&scope=api",
        ))
        .unwrap();
    let second_response = app.clone().oneshot(second_request).await.unwrap();
    assert_eq!(second_response.status(), StatusCode::BAD_REQUEST);
    let nonce = second_response
        .headers()
        .get("DPoP-Nonce")
        .and_then(|value| value.to_str().ok())
        .expect("second DPoP nonce challenge header should be present")
        .to_string();

    let proof = build_dpop_proof_with_nonce("dpop-nonce-retry", Some(&nonce));
    let retry_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", proof.clone())
        .body(Body::from(
            "grant_type=client_credentials&client_id=dpop-client&client_secret=secret&scope=api",
        ))
        .unwrap();
    let retry_response = app.clone().oneshot(retry_request).await.unwrap();
    assert_eq!(retry_response.status(), StatusCode::OK);

    let replay_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", proof)
        .body(Body::from(
            "grant_type=client_credentials&client_id=dpop-client&client_secret=secret&scope=api",
        ))
        .unwrap();
    let replay_response = app.clone().oneshot(replay_request).await.unwrap();
    assert_eq!(replay_response.status(), StatusCode::BAD_REQUEST);
    assert!(
        replay_response.headers().get("DPoP-Nonce").is_some(),
        "nonce replay failure should return a fresh challenge"
    );
    let replay_json = json_body(replay_response).await;
    assert_eq!(replay_json["error"], "use_dpop_nonce");
    assert!(replay_json["error_description"].is_string());

    // First challenge body carries the standard code plus the diagnostic text.
    let unknown_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header(
            "DPoP",
            build_dpop_proof_with_nonce("dpop-nonce-unknown", Some("dpop_nonce_bogus")),
        )
        .body(Body::from(
            "grant_type=client_credentials&client_id=dpop-client&client_secret=secret&scope=api",
        ))
        .unwrap();
    let unknown_response = app.oneshot(unknown_request).await.unwrap();
    assert_eq!(unknown_response.status(), StatusCode::BAD_REQUEST);
    assert!(unknown_response.headers().get("DPoP-Nonce").is_some());
    let unknown_json = json_body(unknown_response).await;
    assert_eq!(unknown_json["error"], "use_dpop_nonce");
    assert!(unknown_json["error_description"].is_string());
}

#[tokio::test]
async fn duplicate_dpop_headers_are_rejected() {
    let (app, token_path, _) = setup_with_oauth(|oauth| oauth.dpop.enabled = true).await;
    let single = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", build_dpop_proof("single-dpop-header-ok"))
        .body(Body::from(
            "grant_type=client_credentials&client_id=dpop-client&client_secret=secret&scope=api",
        ))
        .unwrap();
    let single_response = app.clone().oneshot(single).await.unwrap();
    assert_eq!(single_response.status(), StatusCode::OK);

    let duplicate = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", build_dpop_proof("duplicate-dpop-header-valid"))
        .header("DPoP", "second-proof")
        .body(Body::from(
            "grant_type=client_credentials&client_id=dpop-client&client_secret=secret&scope=api",
        ))
        .unwrap();
    let duplicate_response = app.clone().oneshot(duplicate).await.unwrap();
    assert_eq!(duplicate_response.status(), StatusCode::BAD_REQUEST);
    let json = json_body(duplicate_response).await;
    assert_eq!(
        json["error"],
        "bad request: multiple DPoP headers are not allowed"
    );
    assert!(json.get("access_token").is_none());

    // A nonce realm must not relabel the header error as a nonce challenge.
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    config.realms[0].protocols.oauth.dpop.nonce = true;
    let (nonce_app, nonce_token_path, _) = setup_with_config(config).await;
    let duplicate_in_nonce_realm = Request::builder()
        .method(Method::POST)
        .uri(&nonce_token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header(
            "DPoP",
            build_dpop_proof("duplicate-dpop-header-nonce-realm"),
        )
        .header("DPoP", "second-proof")
        .body(Body::from(
            "grant_type=client_credentials&client_id=dpop-client&client_secret=secret&scope=api",
        ))
        .unwrap();
    let nonce_response = nonce_app.oneshot(duplicate_in_nonce_realm).await.unwrap();
    assert_eq!(nonce_response.status(), StatusCode::BAD_REQUEST);
    let nonce_json = json_body(nonce_response).await;
    assert_ne!(nonce_json["error"], "use_dpop_nonce");
    assert_eq!(
        nonce_json["error"],
        "bad request: multiple DPoP headers are not allowed"
    );
}

#[tokio::test]
async fn mtls_client_credentials_rejects_certificate_headers() {
    let (app, token_path, _) = setup_with_oauth(|oauth| oauth.mtls.enabled = true).await;
    let thumbprint_hex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("X-Client-Cert-Sha256", thumbprint_hex)
        .body(Body::from(
            "grant_type=client_credentials&client_id=mtls-client&scope=api",
        ))
        .unwrap();

    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn mtls_client_credentials_rejects_unregistered_thumbprint() {
    let (app, token_path, _) = setup_with_oauth(|oauth| oauth.mtls.enabled = true).await;
    let wrong_thumbprint_hex = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("X-Client-Cert-Sha256", wrong_thumbprint_hex)
        .body(Body::from(
            "grant_type=client_credentials&client_id=mtls-client&scope=api",
        ))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

async fn assert_mtls_client_credentials_with_pep_metadata(
    client_id: &str,
    duplicate_thumbprint: bool,
) {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.mtls.enabled = true;
    config.realms[0].pep_registrations.enabled = true;
    config.realms[0].pep_registrations.registrations = vec![PepRegistrationConfig {
        name: "egress-main".to_string(),
        audience: Some("qid-pep-adapter".to_string()),
        capabilities: Vec::new(),
        assertion: Default::default(),
        decision: Default::default(),
        auth: Default::default(),
    }];
    let (app, token_path, state) = setup_with_config(config).await;
    let registered_thumbprint = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    let adapter_auth = build_adapter_auth_token(
        &state,
        "egress-main",
        "qid-pep-adapter",
        registered_thumbprint,
    );

    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header(
            "x-qid-pep-adapter-authorization",
            format!("Bearer {adapter_auth}"),
        )
        .header("x-qid-mtls-x5t-s256", registered_thumbprint);
    if duplicate_thumbprint {
        builder = builder.header("x-qid-mtls-x5t-s256", "forged-certificate");
    }
    let request = builder
        .body(Body::from(format!(
            "grant_type=client_credentials&client_id={client_id}&scope=api"
        )))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    if duplicate_thumbprint {
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        return;
    }
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    assert_eq!(json["token_type"], "Bearer");
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(claims.extra["token_type"], "Bearer");
    assert_eq!(claims.extra["cnf"]["x5t#S256"], registered_thumbprint);
    assert!(claims.extra["cnf"]["jkt"].is_null());
}

#[tokio::test]
async fn mtls_client_credentials_accepts_authenticated_pep_metadata() {
    assert_mtls_client_credentials_with_pep_metadata("mtls-client", false).await;
}

#[tokio::test]
async fn self_signed_mtls_client_credentials_accepts_authenticated_pep_metadata() {
    assert_mtls_client_credentials_with_pep_metadata("self-signed-mtls-client", false).await;
}

#[tokio::test]
async fn mtls_client_credentials_rejects_duplicate_thumbprint_headers() {
    assert_mtls_client_credentials_with_pep_metadata("mtls-client", true).await;
}

#[tokio::test]
async fn mtls_bound_token_introspects_without_presented_certificate() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.mtls.enabled = true;
    config.realms[0].protocols.oauth.introspection.jwt_response = true;
    config.realms[0].pep_registrations.enabled = true;
    config.realms[0].pep_registrations.registrations = vec![PepRegistrationConfig {
        name: "egress-main".to_string(),
        audience: Some("qid-pep-adapter".to_string()),
        capabilities: Vec::new(),
        assertion: Default::default(),
        decision: Default::default(),
        auth: Default::default(),
    }];
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://default", &[], "introspection-client")];
    let (app, token_path, state) = setup_with_config(config).await;
    let registered_thumbprint = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    let adapter_auth = build_adapter_auth_token(
        &state,
        "egress-main",
        "qid-pep-adapter",
        registered_thumbprint,
    );

    let token_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header(
            "x-qid-pep-adapter-authorization",
            format!("Bearer {adapter_auth}"),
        )
        .header("x-qid-mtls-x5t-s256", registered_thumbprint)
        .body(Body::from(
            "grant_type=client_credentials&client_id=mtls-client&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault",
        ))
        .unwrap();
    let token_response = app.clone().oneshot(token_request).await.unwrap();
    assert_eq!(token_response.status(), StatusCode::OK);
    let json = json_body(token_response).await;
    let access_token = json["access_token"].as_str().unwrap().to_string();
    assert_eq!(json["token_type"], "Bearer");
    let issued_claims = decode_claims(&state, &access_token);
    assert_eq!(
        issued_claims.extra["cnf"]["x5t#S256"],
        serde_json::Value::String(registered_thumbprint.to_string())
    );

    // RFC 8705 section 3.2: the introspection caller authenticates as a
    // resource server and receives cnf.x5t#S256 as metadata. The inspected
    // token's certificate is not presented on this call; comparison happens
    // at the protected resource.
    let introspection = post_introspect(
        app.clone(),
        &state.paths.introspect,
        format!(
            "token={}&client_id=introspection-client&client_secret=secret",
            urlencoding::encode(&access_token)
        ),
    )
    .await;
    assert_eq!(introspection["active"], true);
    assert_eq!(introspection["client_id"], "mtls-client");
    assert_eq!(
        introspection["cnf"]["x5t#S256"],
        serde_json::Value::String(registered_thumbprint.to_string())
    );

    let jwt_body = format!(
        "token={}&client_id=introspection-client&client_secret=secret&response_format=jwt",
        urlencoding::encode(&access_token)
    );
    let jwt_response = post_form(app, &state.paths.introspect, jwt_body).await;
    assert_eq!(jwt_response.status(), StatusCode::OK);
    let jwt_introspection = json_body(jwt_response).await;
    assert_eq!(jwt_introspection["active"], true);
    assert_eq!(
        jwt_introspection["cnf"]["x5t#S256"],
        serde_json::Value::String(registered_thumbprint.to_string())
    );
    let token_introspection = jwt_introspection["token_introspection"]
        .as_str()
        .expect("JWT introspection response should be present");
    let claims = decode_claims(&state, token_introspection);
    assert_eq!(claims.aud_primary(), Some("introspection-client"));
    assert_eq!(
        claims.extra["cnf"]["x5t#S256"],
        serde_json::Value::String(registered_thumbprint.to_string())
    );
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

#[tokio::test]
async fn multi_audience_issuance_names_every_resource_server() {
    let (app, token_path, state) = setup_with_oauth(|oauth| {
        oauth.resource_servers = vec![
            test_server("api://profile", &[], "introspection-client"),
            test_server("api://payments", &[], "introspection-client"),
        ]
    })
    .await;

    let token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&audience=api%3A%2F%2Fprofile%20api%3A%2F%2Fpayments",
    )
    .await;

    // The signed JWT names both audiences in array form — previously only
    // the first was signed, leaving the second RS unable to validate it.
    let claims = decode_claims(&state, &token);
    assert_eq!(claims.audiences(), ["api://payments", "api://profile"]);
    // Either named resource server validates the token locally.
    for audience in ["api://profile", "api://payments"] {
        assert!(state.signer.decode_with_aud(&token, audience).is_ok());
    }
    assert!(state.signer.decode_with_aud(&token, "api://other").is_err());

    // Introspection serves the stored audience set per resource server: the
    // caller disambiguates a multi-target token via `audience`, and the
    // response is filtered to that server.
    for audience in ["api://profile", "api://payments"] {
        let introspection = post_introspect(
            app.clone(),
            &state.paths.introspect,
            format!(
                "token={}&client_id=introspection-client&client_secret=secret&audience={}",
                urlencoding::encode(&token),
                urlencoding::encode(audience)
            ),
        )
        .await;
        assert_eq!(introspection["active"], true);
        assert_eq!(introspection["aud"], serde_json::json!([audience]));
    }
    // Without disambiguation a multi-target token stays inactive rather
    // than leaking another server's view.
    let ambiguous = post_introspect(
        app,
        &state.paths.introspect,
        format!(
            "token={}&client_id=introspection-client&client_secret=secret",
            urlencoding::encode(&token)
        ),
    )
    .await;
    assert_eq!(ambiguous["active"], serde_json::Value::Bool(false));
}

#[tokio::test]
async fn dual_dpop_and_mtls_cnf_requires_both_proofs() {
    let (_app, _token_path, state) = setup().await;
    let access_token = "dual-dpop-mtls-access-token";
    let jti = format!("dual-dpop-mtls-{}", util::now_seconds());
    let proof = build_dpop_proof_with_ath(&jti, access_token);
    let jkt = qid_oauth::dpop::dpop_jkt_from_proof(&proof).unwrap();
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("DPoP", proof.parse().unwrap());
    let decoded = qid_oauth::endpoints::DecodedAccessToken {
        user_id: "user".to_string(),
        client_id: "test".to_string(),
        realm_id: "test".to_string(),
        exp: util::now_seconds() + 300,
        scope: "read".to_string(),
        family_id: None,
        cnf: Some(serde_json::json!({ "jkt": jkt, "x5t#S256": "expected-thumbprint" })),
        aud: vec![],
        resource: vec![],
        auth_time: None,
        acr: None,
        amr: vec![],
        nonce: None,
        pairwise_subject: None,
        token_format: TokenFormat::Jwt,
        act: None,
    };

    let error = qid_oauth::endpoints::enforce_sender_constrained_access_token(
        &state,
        &headers,
        &Method::POST,
        "https://id.example.com/oauth2/token",
        access_token,
        &decoded,
    )
    .expect_err("a dual-bound token must require both the DPoP proof and the client certificate");
    assert!(matches!(
        error,
        qid_core::error::QidError::Unauthorized { .. }
    ));
    assert!(error.message().contains("mTLS thumbprint"));
}

#[tokio::test]
async fn dpop_only_cnf_still_accepts_valid_proof() {
    let (_app, _token_path, state) = setup().await;
    let access_token = "dpop-only-access-token";
    let jti = format!("dpop-only-{}", util::now_seconds());
    let proof = build_dpop_proof_with_ath(&jti, access_token);
    let jkt = qid_oauth::dpop::dpop_jkt_from_proof(&proof).unwrap();
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("DPoP", proof.parse().unwrap());
    let decoded = qid_oauth::endpoints::DecodedAccessToken {
        user_id: "user".to_string(),
        client_id: "test".to_string(),
        realm_id: "test".to_string(),
        exp: util::now_seconds() + 300,
        scope: "read".to_string(),
        family_id: None,
        cnf: Some(serde_json::json!({ "jkt": jkt })),
        aud: vec![],
        resource: vec![],
        auth_time: None,
        acr: None,
        amr: vec![],
        nonce: None,
        pairwise_subject: None,
        token_format: TokenFormat::Jwt,
        act: None,
    };

    qid_oauth::endpoints::enforce_sender_constrained_access_token(
        &state,
        &headers,
        &Method::POST,
        "https://id.example.com/oauth2/token",
        access_token,
        &decoded,
    )
    .expect("a DPoP-only token must still be accepted with a valid proof");
}
