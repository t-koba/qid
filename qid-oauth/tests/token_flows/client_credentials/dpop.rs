use super::super::common::*;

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
