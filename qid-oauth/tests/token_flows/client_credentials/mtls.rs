use super::super::common::*;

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
