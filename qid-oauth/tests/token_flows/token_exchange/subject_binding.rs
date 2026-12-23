use super::super::common::*;
use super::*;

#[tokio::test]
async fn token_exchange_rejects_mtls_bound_subject_without_matching_certificate() {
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
    let thumbprint = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    let now = util::now_seconds();
    let (private_pem, jwk) = dpop_private_pem_and_jwk();
    let assertion_for = |jti: &str| {
        let payload = serde_json::json!({
            "iss": "exchange-client",
            "sub": "workload-123",
            "aud": format!("https://id.example.com{token_path}"),
            "exp": now + 300,
            "nbf": now - 1,
            "iat": now,
            "jti": jti,
            "cnf": { "x5t#S256": thumbprint },
        });
        sign_es256_jwt_with_jwk_header(private_pem.as_bytes(), &jwk, "JWT", &payload).unwrap()
    };
    let subject = assertion_for("exchange-mtls-subject-without-cert");
    let matching_subject = assertion_for("exchange-mtls-subject-with-cert");

    let response = post_form(
        app.clone(),
        &token_path,
        exchange_jwt_subject_form(&subject),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let adapter_auth =
        build_adapter_auth_token(&state, "egress-main", "qid-pep-adapter", thumbprint);
    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header(
            "x-qid-pep-adapter-authorization",
            format!("Bearer {adapter_auth}"),
        )
        .header("x-qid-mtls-x5t-s256", thumbprint)
        .body(Body::from(exchange_jwt_subject_form(&matching_subject)))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let json = json_body(response).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["token_type"], "Bearer");
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(
        claims.extra["cnf"],
        serde_json::json!({"x5t#S256": thumbprint})
    );
}

#[tokio::test]
async fn token_exchange_rejects_unknown_subject_cnf_member() {
    let (app, token_path, _) = setup_with_oauth(|oauth| oauth.dpop.enabled = true).await;
    let proof = build_dpop_proof("exchange-unknown-cnf-proof");
    let jkt = qid_oauth::dpop::dpop_jkt_from_proof(&proof).unwrap();
    let now = util::now_seconds();
    let (private_pem, jwk) = dpop_private_pem_and_jwk();
    let payload = serde_json::json!({
        "iss": "exchange-client",
        "sub": "workload-123",
        "aud": format!("https://id.example.com{token_path}"),
        "exp": now + 300,
        "nbf": now - 1,
        "iat": now,
        "jti": "exchange-unknown-cnf-assertion",
        "cnf": { "jkt": jkt, "unexpected": "value" },
    });
    let assertion =
        sign_es256_jwt_with_jwk_header(private_pem.as_bytes(), &jwk, "JWT", &payload).unwrap();
    let subject = assertion;

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", proof)
        .body(Body::from(exchange_jwt_subject_form(&subject)))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn token_exchange_requires_active_access_token_subject() {
    let (app, token_path, state) = setup_with_oauth(|oauth| oauth.dpop.enabled = true).await;

    let subject_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=exchange-client&client_secret=secret&scope=api%20payments",
        ))
        .unwrap();
    let subject_response = app.clone().oneshot(subject_request).await.unwrap();
    assert_eq!(subject_response.status(), StatusCode::OK);
    let subject_json = json_body(subject_response).await;
    let subject_token = subject_json["access_token"].as_str().unwrap();

    let exchange_body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&scope=payments",
        urlencoding::encode(subject_token)
    );
    let exchange_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", build_dpop_proof("token-exchange-dpop-response"))
        .body(Body::from(exchange_body))
        .unwrap();
    let exchange_response = app.oneshot(exchange_request).await.unwrap();
    assert_eq!(exchange_response.status(), StatusCode::OK);
    let exchange_json = json_body(exchange_response).await;
    assert_eq!(exchange_json["token_type"], "DPoP");
    let exchanged_token = exchange_json["access_token"].as_str().unwrap();
    let claims = decode_claims(&state, exchanged_token);
    assert_eq!(claims.sub.as_deref(), Some("service:exchange-client"));
    assert_eq!(claims.aud_primary(), Some("exchange-client"));
    assert_eq!(claims.extra["client_id"], "exchange-client");
    assert_eq!(claims.extra["scope"], "payments");
    assert!(!claims.extra.contains_key("resource"));
    assert!(claims.extra["cnf"]["jkt"].is_string());
    assert_eq!(claims.extra["token_type"], "DPoP");
}

#[tokio::test]
async fn token_exchange_rejects_unowned_untargeted_access_token_subject() {
    let (app, token_path, _) = setup().await;
    // service-client's token names only that client as audience, so no
    // registered resource server allows exchange-client to present it.
    let subject_token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api",
    )
    .await;

    let response = post_form(
        app,
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&scope=api",
            urlencoding::encode(&subject_token)
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("not owned by the exchange client"),
        "{body}"
    );
}

#[tokio::test]
async fn token_exchange_rejects_foreign_realm_tokens() {
    // RFC 8693 section 2.1: grant enablement is not cross-realm trust. Local
    // subject and actor tokens must belong to the exchange client realm.
    let mut config = test_helpers::test_config();
    for (id, issuer, format) in [
        (
            "foreign-jwt",
            "https://foreign.example.com",
            TokenFormat::Jwt,
        ),
        (
            "foreign-opaque",
            "https://opaque.example.com",
            TokenFormat::Opaque,
        ),
    ] {
        let mut realm = config.realms[0].clone();
        realm.id = id.to_string();
        realm.issuer = issuer.to_string();
        realm.protocols.oauth.tokens.access_token_format = format;
        config.realms.push(realm);
    }
    let (app, token_path, state) = setup_with_config(config).await;
    for (realm_id, issuer) in [
        ("foreign-jwt", "https://foreign.example.com"),
        ("foreign-opaque", "https://opaque.example.com"),
    ] {
        state
            .repo
            .create_realm(&"tenant-1".into(), &realm_id.into(), issuer, None)
            .await
            .unwrap();
        let mut client =
            client_credentials_client(&format!("{realm_id}-service"), "client_secret_post");
        client.realm_id = realm_id.to_string();
        state.repo.create_client(&client).await.unwrap();
    }

    let foreign_jwt = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=foreign-jwt-service&client_secret=secret&scope=api",
    )
    .await;
    let foreign_opaque = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=foreign-opaque-service&client_secret=secret&scope=api",
    )
    .await;
    assert!(foreign_opaque.starts_with("oat_"));
    let own_token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=exchange-client&client_secret=secret&scope=api%20payments",
    )
    .await;

    // Foreign JWT and opaque subjects are rejected without issuing.
    for subject in [&foreign_jwt, &foreign_opaque] {
        let status = post_token_status(
            app.clone(),
            &token_path,
            format!(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&scope=payments",
                urlencoding::encode(subject)
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    // A same-realm subject with a foreign actor is rejected as well.
    let status = post_token_status(
        app.clone(),
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&actor_token_type=urn:ietf:params:oauth:token-type:access_token&actor_token={}&scope=delegated",
            urlencoding::encode(&own_token),
            urlencoding::encode(&foreign_jwt)
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Same-realm exchange of an owned subject still succeeds: the gate is a boundary, not a block.
    let status = post_token_status(
        app.clone(),
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&scope=payments",
            urlencoding::encode(&own_token)
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Rejected inputs stay live: neither foreign record was revoked.
    let foreign_jwt_jti = decode_claims(&state, &foreign_jwt).jti.unwrap();
    for jti in [
        foreign_jwt_jti,
        foreign_opaque.strip_prefix("oat_").unwrap().to_string(),
    ] {
        let record = state.repo.get_access_token(&jti).await.unwrap().unwrap();
        assert!(!record.revoked);
    }
}

#[tokio::test]
async fn token_exchange_rejects_unknown_subject_token() {
    let (app, token_path, _) = setup().await;

    let exchange_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token=oat_missing-jti",
        ))
        .unwrap();
    let response = app.oneshot(exchange_request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}
