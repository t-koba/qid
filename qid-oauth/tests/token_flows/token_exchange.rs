use super::common::*;

fn exchange_subject_form(subject_token: &str, scope: Option<&str>) -> String {
    let mut form = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}",
        urlencoding::encode(subject_token)
    );
    if let Some(scope) = scope {
        form.push_str(&format!("&scope={scope}"));
    }
    form
}

fn exchange_jwt_subject_form(assertion: &str) -> String {
    format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:jwt&subject_token={}",
        urlencoding::encode(assertion)
    )
}

async fn mint_dpop_bound_subject(app: Router, token_path: &str, proof: &str) -> String {
    let request = Request::builder()
        .method(Method::POST)
        .uri(token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", proof)
        .body(Body::from(
            "grant_type=client_credentials&client_id=exchange-client&client_secret=secret&scope=api%20payments",
        ))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await["access_token"]
        .as_str()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn token_exchange_rejects_dpop_bound_subject_without_proof() {
    let (app, token_path, _) = setup_with_oauth(|oauth| oauth.dpop.enabled = true).await;
    let subject = mint_dpop_bound_subject(
        app.clone(),
        &token_path,
        &build_dpop_proof("exchange-subject-noproof"),
    )
    .await;
    let response = post_form(
        app,
        &token_path,
        exchange_subject_form(&subject, Some("api")),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn token_exchange_rejects_dpop_bound_subject_with_different_key() {
    let (app, token_path, _) = setup_with_oauth(|oauth| oauth.dpop.enabled = true).await;
    let subject_proof = build_dpop_proof("exchange-subject-key");
    let subject = mint_dpop_bound_subject(app.clone(), &token_path, &subject_proof).await;
    let generated = generate_es256("exchange-other-key").unwrap();
    let other_key = (generated.private_pem, generated.public_jwk);
    let other_proof = sign_dpop_proof("exchange-other-key-proof", None, &other_key);
    assert_ne!(
        qid_oauth::dpop::dpop_jkt_from_proof(&other_proof).unwrap(),
        qid_oauth::dpop::dpop_jkt_from_proof(&subject_proof).unwrap()
    );

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", other_proof)
        .body(Body::from(exchange_subject_form(&subject, Some("api"))))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn token_exchange_with_matching_dpop_proof_preserves_binding() {
    let (app, token_path, state) = setup_with_oauth(|oauth| oauth.dpop.enabled = true).await;
    let subject_proof = build_dpop_proof("exchange-matching-subject");
    let subject = mint_dpop_bound_subject(app.clone(), &token_path, &subject_proof).await;
    let expected_jkt = qid_oauth::dpop::dpop_jkt_from_proof(&subject_proof).unwrap();

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", build_dpop_proof("exchange-matching-request"))
        .body(Body::from(exchange_subject_form(&subject, Some("api"))))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    assert_eq!(json["token_type"], "DPoP");
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(
        claims.extra["cnf"],
        serde_json::json!({"jkt": expected_jkt})
    );
    assert_eq!(claims.extra["scope"], "api");
}

#[tokio::test]
async fn token_exchange_allows_unconstrained_subject_to_bind_new_dpop_proof() {
    let (app, token_path, state) = setup_with_oauth(|oauth| oauth.dpop.enabled = true).await;
    let subject = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=exchange-client&client_secret=secret&scope=api",
    )
    .await;
    assert!(!decode_claims(&state, &subject).extra.contains_key("cnf"));
    let proof = build_dpop_proof("exchange-unconstrained-proof");
    let expected_jkt = qid_oauth::dpop::dpop_jkt_from_proof(&proof).unwrap();

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", proof)
        .body(Body::from(exchange_subject_form(&subject, Some("api"))))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    assert_eq!(json["token_type"], "DPoP");
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(
        claims.extra["cnf"],
        serde_json::json!({"jkt": expected_jkt})
    );
}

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
async fn token_exchange_uses_subject_scopes_as_ceiling_and_default() {
    let (app, token_path, state) = setup().await;
    let subject_token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=exchange-client&client_secret=secret&scope=read%20write",
    )
    .await;

    let json = post_token_json(
        app.clone(),
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&scope=read",
            urlencoding::encode(&subject_token)
        ),
    )
    .await;
    assert_eq!(json["scope"], "read");
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(claims.sub.as_deref(), Some("service:exchange-client"));
    assert_eq!(claims.extra["client_id"], "exchange-client");

    // An omitted scope inherits the subject token's scopes instead of the
    // realm default.
    let json = post_token_json(
        app,
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}",
            urlencoding::encode(&subject_token)
        ),
    )
    .await;
    assert_eq!(json["scope"], "read write");
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(claims.extra["scope"], "read write");
}

#[tokio::test]
async fn token_exchange_rejects_scope_outside_subject_token_scopes() {
    let (app, token_path, _) = setup().await;
    let subject_token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=exchange-client&client_secret=secret&scope=read",
    )
    .await;

    let response = post_form(
        app,
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&scope=read%20admin",
            urlencoding::encode(&subject_token)
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert_eq!(body["error"], "invalid_scope", "{body}");
    assert!(body.get("access_token").is_none());
}

#[tokio::test]
async fn token_exchange_accepts_subject_targeted_to_registered_resource_server() {
    let mut config = test_helpers::test_config();
    // Cross-client exchange requires an explicit requester grant on the
    // subject token's resource server, not just audience registration.
    let mut target = test_server(
        "api://exchange-target",
        &["read", "write"],
        "introspection-client",
    );
    target.token_exchange_requester_client_ids = vec!["exchange-client".to_string()];
    config.realms[0].protocols.oauth.resource_servers = vec![target];
    let (app, token_path, state) = setup_with_config(config).await;

    let subject_token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=read%20write&resource=https%3A%2F%2Fapi.example.com%2Fexchange-target",
    )
    .await;
    let subject_claims = decode_claims(&state, &subject_token);
    assert_eq!(subject_claims.aud_primary(), Some("api://exchange-target"));
    assert_eq!(subject_claims.extra["client_id"], "service-client");

    let json = post_token_json(
        app,
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&audience=api://exchange-target&scope=read",
            urlencoding::encode(&subject_token)
        ),
    )
    .await;
    assert_eq!(json["scope"], "read");
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(claims.sub.as_deref(), Some("service:service-client"));
    assert_eq!(claims.aud_primary(), Some("api://exchange-target"));
    assert_eq!(claims.extra["client_id"], "exchange-client");
}

#[tokio::test]
async fn token_exchange_cannot_widen_audience_on_a_second_hop() {
    let mut config = test_helpers::test_config();
    let mut first_server = test_server("api://exchange-target", &["read"], "introspection-client");
    first_server.token_exchange_requester_client_ids = vec!["exchange-client".to_string()];
    // The second audience is registered and usable by exchange-client, but it
    // does not allow cross-client exchange of another client's token.
    let second_server = test_server("api://second-target", &["read"], "introspection-client");
    config.realms[0].protocols.oauth.resource_servers = vec![first_server, second_server];
    let (app, token_path, state) = setup_with_config(config).await;

    let subject_token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=read&resource=https%3A%2F%2Fapi.example.com%2Fexchange-target",
    )
    .await;
    let subject_claims = decode_claims(&state, &subject_token);
    assert_eq!(subject_claims.aud_primary(), Some("api://exchange-target"));
    assert_eq!(subject_claims.extra["client_id"], "service-client");

    let first_hop = post_form(
        app.clone(),
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&audience=api://exchange-target&scope=read",
            urlencoding::encode(&subject_token)
        ),
    )
    .await;
    assert_eq!(first_hop.status(), StatusCode::OK);
    let delegated = json_body(first_hop).await["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let delegated_claims = decode_claims(&state, &delegated);
    assert_eq!(
        delegated_claims.sub.as_deref(),
        Some("service:service-client")
    );
    assert_eq!(
        delegated_claims.aud_primary(),
        Some("api://exchange-target")
    );
    // The delegated token is now owned by the requester, so the second hop
    // takes the self-exchange branch. It must still inherit the first token's
    // audience as its ceiling.
    assert_eq!(delegated_claims.extra["client_id"], "exchange-client");

    // Prove the second hop really targets a usable audience: exchange-client
    // can obtain a fresh token for it directly.
    assert_eq!(
        post_token_status(
            app.clone(),
            &token_path,
            "grant_type=client_credentials&client_id=exchange-client&client_secret=secret&scope=read&resource=https%3A%2F%2Fapi.example.com%2Fsecond-target".to_string(),
        )
        .await,
        StatusCode::OK
    );

    let second_hop = post_form(
        app,
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&audience=api://second-target&scope=read",
            urlencoding::encode(&delegated)
        ),
    )
    .await;
    assert_eq!(second_hop.status(), StatusCode::BAD_REQUEST);
    let body = json_body(second_hop).await;
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("requested audience is not authorized"),
        "{body}"
    );
    assert!(body.get("access_token").is_none());
}

#[tokio::test]
async fn token_exchange_bounds_multi_audience_subject_to_requester_authorized_audience() {
    let mut config = test_helpers::test_config();
    let mut authorized = test_server("api://exchange-target", &["read"], "introspection-client");
    authorized.token_exchange_requester_client_ids = vec!["exchange-client".to_string()];
    // The second audience is registered but does not authorize this requester.
    let unauthorized = test_server("api://second-target", &["read"], "introspection-client");
    config.realms[0].protocols.oauth.resource_servers = vec![authorized, unauthorized];
    let (app, token_path, state) = setup_with_config(config).await;

    // Mint one subject token that explicitly names both audiences.
    let subject_token = mint_access_token(
        app.clone(),
        &token_path,
        &format!(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=read&audience={}",
            urlencoding::encode("api://exchange-target api://second-target")
        ),
    )
    .await;
    let subject_claims = decode_claims(&state, &subject_token);
    assert_eq!(subject_claims.extra["client_id"], "service-client");
    assert_eq!(
        subject_claims.audiences(),
        ["api://exchange-target", "api://second-target"]
    );

    let exchange_body = |audience: &str| {
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&audience={}&scope=read",
            urlencoding::encode(&subject_token),
            urlencoding::encode(audience)
        )
    };

    let json = post_token_json(
        app.clone(),
        &token_path,
        exchange_body("api://exchange-target"),
    )
    .await;
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(claims.sub.as_deref(), Some("service:service-client"));
    assert_eq!(claims.aud_primary(), Some("api://exchange-target"));
    assert_eq!(claims.extra["client_id"], "exchange-client");

    // The same subject token cannot reach the audience whose resource server
    // does not authorize exchange-client, despite the broad subject `aud`.
    let response = post_form(app, &token_path, exchange_body("api://second-target")).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("requested audience is not authorized"),
        "{body}"
    );
    assert!(body.get("access_token").is_none());
}

#[tokio::test]
async fn token_exchange_requires_explicit_requester_grant_for_cross_client_subject() {
    let mut config = test_helpers::test_config();
    let mut target = test_server(
        "api://exchange-target",
        &["read", "write"],
        "introspection-client",
    );
    target.token_exchange_requester_client_ids = vec!["exchange-client".to_string()];
    config.realms[0].protocols.oauth.resource_servers = vec![target];
    let (app, token_path, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&token_exchange_client("unauthorized-exchange-client"))
        .await
        .unwrap();

    let subject_token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=read%20write&resource=https%3A%2F%2Fapi.example.com%2Fexchange-target",
    )
    .await;
    let subject_claims = decode_claims(&state, &subject_token);
    assert_eq!(subject_claims.aud_primary(), Some("api://exchange-target"));

    // The same subject token and audience: a client with the token-exchange
    // grant but no requester allowlist entry cannot use it.
    let response = post_form(
        app.clone(),
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=unauthorized-exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&audience=api://exchange-target&scope=read",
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
            .contains("authorizing this requester"),
        "{body}"
    );

    // The explicitly granted requester succeeds with the same input.
    let json = post_token_json(
        app,
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&audience=api://exchange-target&scope=read",
            urlencoding::encode(&subject_token)
        ),
    )
    .await;
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(claims.sub.as_deref(), Some("service:service-client"));
    assert_eq!(claims.aud_primary(), Some("api://exchange-target"));
}

#[tokio::test]
async fn token_exchange_rejects_audience_broadening_by_authorized_requester() {
    let mut config = test_helpers::test_config();
    let mut target = test_server("api://exchange-target", &["read"], "introspection-client");
    let mut other = test_server(
        "api://unauthorized-target",
        &["read"],
        "introspection-client",
    );
    for server in [&mut target, &mut other] {
        server.token_exchange_requester_client_ids = vec!["exchange-client".to_string()];
    }
    config.realms[0].protocols.oauth.resource_servers = vec![target, other];
    let (app, token_path, _) = setup_with_config(config).await;

    let subject_token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=read&resource=https%3A%2F%2Fapi.example.com%2Fexchange-target",
    )
    .await;

    // Requesting an audience not carried by the subject token fails even
    // though this requester is allowlisted for both resource servers.
    let response = post_form(
        app.clone(),
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&audience=api%3A%2F%2Funauthorized-target&scope=read",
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
            .contains("requested audience is not authorized"),
        "{body}"
    );

    // A resource indicator resolves to the extra audience after audience
    // resolution, so it must not widen the grant either.
    let response = post_form(
        app,
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&resource=https%3A%2F%2Fapi.example.com%2Funauthorized-target&scope=read",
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
            .contains("requested audience is not authorized"),
        "{body}"
    );
}

#[tokio::test]
async fn token_exchange_with_actor_token_emits_actor_claim() {
    let mut config = test_helpers::test_config();
    let mut delegated = test_server("api://delegated", &[], "introspection-client");
    // The subject token belongs to service-client; exchange-client needs an
    // explicit grant for this audience.
    delegated.token_exchange_requester_client_ids = vec!["exchange-client".to_string()];
    config.realms[0].protocols.oauth.resource_servers = vec![delegated];
    let (app, token_path, state) = setup_with_config(config).await;

    let subject_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api%20delegated&resource=https%3A%2F%2Fapi.example.com%2Fdelegated",
        ))
        .unwrap();
    let subject_response = app.clone().oneshot(subject_request).await.unwrap();
    assert_eq!(subject_response.status(), StatusCode::OK);
    let subject_json = json_body(subject_response).await;
    let subject_token = subject_json["access_token"].as_str().unwrap();

    let actor_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=introspection-client&client_secret=secret&scope=actor&resource=https%3A%2F%2Fapi.example.com%2Fdelegated",
        ))
        .unwrap();
    let actor_response = app.clone().oneshot(actor_request).await.unwrap();
    assert_eq!(actor_response.status(), StatusCode::OK);
    let actor_json = json_body(actor_response).await;
    let actor_token = actor_json["access_token"].as_str().unwrap();

    let exchange_body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&actor_token_type=urn:ietf:params:oauth:token-type:access_token&actor_token={}&audience=api://delegated&scope=delegated",
        urlencoding::encode(subject_token),
        urlencoding::encode(actor_token)
    );
    let exchange_response = post_form(app.clone(), &token_path, exchange_body).await;
    assert_eq!(exchange_response.status(), StatusCode::OK);
    let exchange_json = json_body(exchange_response).await;
    assert_eq!(
        exchange_json["issued_token_type"],
        "urn:ietf:params:oauth:token-type:access_token"
    );
    let exchanged_token = exchange_json["access_token"].as_str().unwrap();
    let claims = decode_claims(&state, exchanged_token);
    assert_eq!(claims.sub.as_deref(), Some("service:service-client"));
    assert_eq!(claims.extra["act"]["sub"], "service:introspection-client");
    assert_eq!(claims.extra["act"]["client_id"], "introspection-client");
    assert_eq!(claims.extra["act"]["scope"], "actor");

    let introspection = post_introspect(
        app,
        &state.paths.introspect,
        format!(
            "token={}&client_id=introspection-client&client_secret=secret",
            urlencoding::encode(exchanged_token)
        ),
    )
    .await;
    assert_eq!(introspection["act"]["sub"], "service:introspection-client");
    assert_eq!(introspection["act"]["client_id"], "introspection-client");
    assert_eq!(introspection["act"]["scope"], "actor");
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
