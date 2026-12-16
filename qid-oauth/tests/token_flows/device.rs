use super::common::*;

fn confidential_device_client(client_id: &str, auth_method: &str) -> Client {
    let mut client = base_test_client(
        client_id,
        ClientType::Confidential,
        auth_method,
        vec!["urn:ietf:params:oauth:grant-type:device_code".to_string()],
    );
    client.client_secret_hash = Some(util::client_secret_hash("secret"));
    client
}

fn device_test_client(id: &str, client_id: &str) -> Client {
    let mut client = base_test_client(
        client_id,
        ClientType::Public,
        "none",
        vec!["urn:ietf:params:oauth:grant-type:device_code".to_string()],
    );
    client.id = id.to_string();
    client
}

#[tokio::test]
async fn device_authorization_returns_codes_for_known_client() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    let (app, _, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&device_test_client("device-client-id", "device-client"))
        .await
        .unwrap();

    let response = post_form(
        app.clone(),
        &state.paths.device_authorization,
        "client_id=device-client&scope=api",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let device_code = json["device_code"].as_str().unwrap();
    let user_code = json["user_code"].as_str().unwrap();
    assert!(device_code.starts_with("dc_"));
    // 128-bit device secret (`dc_` + 22 base64url chars), independent of the user code.
    assert_eq!(device_code.len(), 3 + 22);
    let user_fragment = user_code.strip_prefix("QID-").unwrap();
    assert!(
        json["verification_uri"]
            .as_str()
            .unwrap()
            .ends_with("/oauth2/device")
    );

    // A second issuance draws fresh randomness: nothing repeats and neither
    // user code shares a fragment with either device secret.
    let second = json_body(
        post_form(
            app,
            &state.paths.device_authorization,
            "client_id=device-client&scope=api",
        )
        .await,
    )
    .await;
    let device_2 = second["device_code"].as_str().unwrap();
    let user_2 = second["user_code"].as_str().unwrap();
    assert_ne!(device_2, device_code);
    assert_ne!(user_2, user_code);
    let fragment_2 = user_2.strip_prefix("QID-").unwrap();
    assert!(!device_2.contains(user_fragment));
    assert!(!device_code.contains(fragment_2));
}

#[tokio::test]
async fn device_authorization_authenticates_confidential_clients_and_stores_authenticated_id() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    let (app, _, state) = setup_with_config(config).await;
    for client in [
        confidential_device_client("device-post", "client_secret_post"),
        confidential_device_client("device-basic", "client_secret_basic"),
        device_test_client("device-public-id", "device-public"),
    ] {
        state.repo.create_client(&client).await.unwrap();
    }

    let cases = [
        (
            "device-post",
            vec![],
            "client_id=device-post&client_secret=secret&scope=api",
        ),
        (
            "device-basic",
            vec![(
                "Authorization",
                format!("Basic {}", basic_auth_header("device-basic", "secret")),
            )],
            "client_id=device-basic&scope=api",
        ),
        ("device-public", vec![], "client_id=device-public&scope=api"),
    ];
    for (client_id, headers, body) in cases {
        let response = token_with_headers(
            app.clone(),
            &state.paths.device_authorization,
            headers,
            body.into(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "client {client_id}");
        let json = json_body(response).await;
        let grant = state
            .repo
            .get_device_authorization_grant(&util::sha256_base64url(
                json["device_code"].as_str().unwrap(),
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(grant.client_id, client_id);
    }
}

#[tokio::test]
async fn device_authorization_refuses_credentials_a_client_must_not_use() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    let (app, _, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&confidential_device_client(
            "device-secret",
            "client_secret_post",
        ))
        .await
        .unwrap();
    state
        .repo
        .create_client(&device_test_client("device-open-id", "device-open"))
        .await
        .unwrap();

    for body in [
        "client_id=device-secret&scope=api",
        "client_id=device-secret&client_secret=wrong&scope=api",
        "client_id=device-open&client_secret=secret&scope=api",
    ] {
        assert_eq!(
            post_form(app.clone(), &state.paths.device_authorization, body)
                .await
                .status(),
            StatusCode::UNAUTHORIZED,
            "refused request: {body}"
        );
    }
    // A public client must not authenticate with Basic either, and a Basic
    // identity cannot name a different client in the form.
    for (headers, body) in [
        (
            vec![(
                "Authorization",
                format!("Basic {}", basic_auth_header("device-open", "secret")),
            )],
            "client_id=device-open&scope=api".to_string(),
        ),
        (
            vec![(
                "Authorization",
                format!("Basic {}", basic_auth_header("device-secret", "secret")),
            )],
            "client_id=device-open&scope=api".to_string(),
        ),
    ] {
        let response = token_with_headers(
            app.clone(),
            &state.paths.device_authorization,
            headers,
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    // The refusals did not change either client's registration: the correct
    // credential and the bare public client_id still issue codes.
    assert_eq!(
        post_form(
            app.clone(),
            &state.paths.device_authorization,
            "client_id=device-secret&client_secret=secret&scope=api",
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        post_form(
            app,
            &state.paths.device_authorization,
            "client_id=device-open&scope=api",
        )
        .await
        .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn device_authorization_accepts_private_key_jwt_only_when_realm_enables_it() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    config.realms[0].protocols.oauth.private_key_jwt.enabled = true;
    let (app, _, state) = setup_with_config(config).await;
    let mut client = private_key_jwt_client("device-pkjwt");
    client.grant_types = vec!["urn:ietf:params:oauth:grant-type:device_code".to_string()];
    state.repo.create_client(&client).await.unwrap();

    let request_body = |assertion: String| {
        format!(
            "client_id=device-pkjwt&scope=api&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion={assertion}"
        )
    };
    for (i, aud) in [
        None,
        Some(serde_json::json!("https://id.example.com/oauth2/token")),
        Some(serde_json::json!([
            "https://id.example.com",
            "https://other.example"
        ])),
    ]
    .into_iter()
    .enumerate()
    {
        let assertion = build_audience_assertion("device-pkjwt", &format!("device-aud-{i}"), aud);
        let response = post_form(
            app.clone(),
            &state.paths.device_authorization,
            request_body(assertion),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "case {i}");
    }
    let body = request_body(build_client_assertion("device-pkjwt", "device-pkjwt-1"));
    let response = post_form(app.clone(), &state.paths.device_authorization, body.clone()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let grant = state
        .repo
        .get_device_authorization_grant(&util::sha256_base64url(
            json["device_code"].as_str().unwrap(),
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(grant.client_id, "device-pkjwt");
    // The shared assertion replay cache also covers device authorization.
    assert_eq!(
        post_form(app, &state.paths.device_authorization, body)
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );

    let mut disabled_config = test_helpers::test_config();
    disabled_config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    let disabled_state = Arc::new(
        SharedState::new(
            disabled_config,
            state.repo.clone(),
            state.signer.clone(),
            state.jwks.clone(),
        )
        .unwrap(),
    );
    let disabled_app = qid_oauth::routes(
        &disabled_state.paths,
        disabled_state.config.server.max_dcr_request_bytes,
    )
    .with_state(disabled_state);
    let assertion = build_client_assertion("device-pkjwt", "device-pkjwt-2");
    assert_eq!(
        post_form(
            disabled_app,
            &state.paths.device_authorization,
            format!(
                "client_id=device-pkjwt&scope=api&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion={assertion}"
            ),
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn device_authorization_authenticates_mtls_client() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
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
    let (app, _, state) = setup_with_config(config).await;
    let mut client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "mtls-client")
        .await
        .unwrap()
        .unwrap();
    client
        .grant_types
        .push("urn:ietf:params:oauth:grant-type:device_code".to_string());
    state.repo.update_client(&client).await.unwrap();

    let thumbprint = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    let adapter_auth =
        build_adapter_auth_token(&state, "egress-main", "qid-pep-adapter", thumbprint);
    let response = token_with_headers(
        app.clone(),
        &state.paths.device_authorization,
        vec![
            (
                "x-qid-pep-adapter-authorization",
                format!("Bearer {adapter_auth}"),
            ),
            ("x-qid-mtls-x5t-s256", thumbprint.to_string()),
        ],
        "client_id=mtls-client&scope=api".to_string(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let grant = state
        .repo
        .get_device_authorization_grant(&util::sha256_base64url(
            json["device_code"].as_str().unwrap(),
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(grant.client_id, "mtls-client");
}

#[tokio::test]
async fn device_verification_uri_reaches_interaction_page() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    let (app, _, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&device_test_client("device-verify-id", "device-verify"))
        .await
        .unwrap();

    let json = post_token_json(
        app.clone(),
        &state.paths.device_authorization,
        "client_id=device-verify&scope=api".to_string(),
    )
    .await;
    let user_code = json["user_code"].as_str().unwrap();
    let verification_uri = json["verification_uri"].as_str().unwrap();
    let complete_uri = json["verification_uri_complete"].as_str().unwrap();
    assert!(complete_uri.contains(user_code));

    // The bare URI serves code entry, not grant creation.
    let entry = get_response(app.clone(), verification_uri).await;
    assert_eq!(entry.status(), StatusCode::OK);
    assert_eq!(entry.headers()["content-type"], "text/html; charset=utf-8");

    // The complete URI reaches the approval interaction for the grant.
    let page = get_response(app.clone(), complete_uri).await;
    assert_eq!(page.status(), StatusCode::OK);
    let html = String::from_utf8(
        page.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains(user_code));
    assert!(html.contains("device-verify"));
    assert!(html.contains("approve"));

    // Unknown codes fail closed; the interaction path accepts no POSTs.
    let missing = get_response(app.clone(), "/oauth2/device?user_code=QID-UNKNOWN").await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    let post_to_page = post_form(app, verification_uri, "user_code=whatever").await;
    assert_eq!(post_to_page.status(), StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn device_authorization_is_disabled_by_default() {
    let (app, _, state) = setup().await;
    state
        .repo
        .create_client(&device_test_client(
            "device-disabled-client-id",
            "device-disabled-client",
        ))
        .await
        .unwrap();

    let response = post_form(
        app,
        &state.paths.device_authorization,
        "client_id=device-disabled-client&scope=api",
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn device_browser_verification_and_approval_use_grant_realm_feature_flag() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    let (app, _, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&device_test_client(
            "device-flag-client-id",
            "device-flag-client",
        ))
        .await
        .unwrap();

    let authorization = post_form(
        app.clone(),
        &state.paths.device_authorization,
        "client_id=device-flag-client&scope=api",
    )
    .await;
    assert_eq!(authorization.status(), StatusCode::OK);
    let authorization = json_body(authorization).await;
    let user_code = authorization["user_code"].as_str().unwrap();

    // Disable the grant realm while another realm keeps the feature on: an
    // any-realm check would still let the browser surfaces through.
    let mut disabled_config = test_helpers::test_config();
    disabled_config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = false;
    let mut other_realm = disabled_config.realms[0].clone();
    other_realm.id = "other".into();
    other_realm.issuer = "https://other.example.com".into();
    other_realm.protocols.oauth.device_authorization.enabled = true;
    disabled_config.realms.push(other_realm);
    let disabled_state = Arc::new(
        SharedState::new(
            disabled_config,
            state.repo.clone(),
            state.signer.clone(),
            state.jwks.clone(),
        )
        .unwrap(),
    );
    let disabled_app = qid_oauth::routes(
        &disabled_state.paths,
        disabled_state.config.server.max_dcr_request_bytes,
    )
    .with_state(disabled_state);

    // Code entry is unrelated to any particular grant and stays available.
    let entry = get_response(disabled_app.clone(), &state.paths.device_verification).await;
    assert_eq!(entry.status(), StatusCode::OK);
    let page = get_response(
        disabled_app.clone(),
        authorization["verification_uri_complete"].as_str().unwrap(),
    )
    .await;
    assert_eq!(page.status(), StatusCode::NOT_FOUND);

    state
        .repo
        .create_user(&verified_user(
            "device-flag-user",
            "device-flag@example.com",
        ))
        .await
        .unwrap();
    let sessions = SessionManager::new(state.repo.clone(), 60, 24);
    let session = sessions
        .create("test", "device-flag-user", "password", &[])
        .await
        .unwrap();
    let cookie_name = &state.config.realms[0].sessions.browser.cookie_name;
    let approve_path = format!("{}/approve", state.paths.device_authorization);
    let approval_body = format!(r#"{{"user_code":"{user_code}"}}"#);
    let disabled_approval = disabled_app
        .oneshot(
            Request::post(&approve_path)
                .header("Content-Type", "application/json")
                .header("Cookie", format!("{cookie_name}={}", session.id))
                .body(Body::from(approval_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(disabled_approval.status(), StatusCode::BAD_REQUEST);

    let grant = state
        .repo
        .get_device_authorization_grant_by_user_code(user_code)
        .await
        .unwrap()
        .expect("device grant must survive a disabled-feature approval attempt");
    assert!(grant.approved_at.is_none());
    assert!(grant.user_id.is_none());
    assert!(!grant.consumed);

    // The same grant is still approvable through the realm with the feature on.
    let approved = app
        .oneshot(
            Request::post(&approve_path)
                .header("Content-Type", "application/json")
                .header("Cookie", format!("{cookie_name}={}", session.id))
                .body(Body::from(approval_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(approved.status(), StatusCode::OK);
    let grant = state
        .repo
        .get_device_authorization_grant_by_user_code(user_code)
        .await
        .unwrap()
        .unwrap();
    assert!(grant.approved_at.is_some());
    assert_eq!(grant.user_id.as_deref(), Some("device-flag-user"));
    assert!(!grant.consumed);
}

#[tokio::test]
async fn device_approval_from_a_second_same_realm_session_conflicts() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    let (app, _, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&device_test_client(
            "device-approvers-id",
            "device-approvers",
        ))
        .await
        .unwrap();
    for (id, email) in [
        ("device-approver-one", "device-approver-one@example.com"),
        ("device-approver-two", "device-approver-two@example.com"),
    ] {
        state
            .repo
            .create_user(&verified_user(id, email))
            .await
            .unwrap();
    }

    let authorization = post_form(
        app.clone(),
        &state.paths.device_authorization,
        "client_id=device-approvers&scope=api",
    )
    .await;
    assert_eq!(authorization.status(), StatusCode::OK);
    let authorization = json_body(authorization).await;
    let user_code = authorization["user_code"].as_str().unwrap().to_string();

    let sessions = SessionManager::new(state.repo.clone(), 60, 24);
    let first = sessions
        .create("test", "device-approver-one", "password", &[])
        .await
        .unwrap();
    let second = sessions
        .create("test", "device-approver-two", "password", &[])
        .await
        .unwrap();
    assert!(state.repo.get_session(&second.id).await.unwrap().is_some());

    let cookie_name = &state.config.realms[0].sessions.browser.cookie_name;
    let approve_path = format!("{}/approve", state.paths.device_authorization);
    let approval_body = format!(r#"{{"user_code":"{user_code}"}}"#);
    let approval_request = |session_id: &str| {
        Request::post(&approve_path)
            .header("Content-Type", "application/json")
            .header("Cookie", format!("{cookie_name}={session_id}"))
            .body(Body::from(approval_body.clone()))
            .unwrap()
    };

    let first_response = app
        .clone()
        .oneshot(approval_request(&first.id))
        .await
        .unwrap();
    assert_eq!(first_response.status(), StatusCode::OK);
    let first_grant = state
        .repo
        .get_device_authorization_grant_by_user_code(&user_code)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first_grant.user_id.as_deref(), Some("device-approver-one"));

    let second_response = app
        .clone()
        .oneshot(approval_request(&second.id))
        .await
        .unwrap();
    assert_eq!(second_response.status(), StatusCode::CONFLICT);
    let error = json_body(second_response).await;
    assert!(
        error["error"]
            .as_str()
            .unwrap()
            .contains("device authorization grant is already approved"),
        "unexpected conflict body: {error}"
    );

    let stored = state
        .repo
        .get_device_authorization_grant_by_user_code(&user_code)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.device_code_hash, first_grant.device_code_hash);
    assert_eq!(stored.user_code, user_code);
    assert_eq!(stored.user_id.as_deref(), Some("device-approver-one"));
    assert_eq!(stored.approved_at, first_grant.approved_at);
    assert!(!stored.consumed);
}

#[tokio::test]
async fn device_code_grant_requires_approval_then_consumes_code() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    config.realms[0].protocols.oauth.dpop.enabled = true;
    let cookie_name = config.realms[0].sessions.browser.cookie_name.clone();
    let (app, token_path, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&device_test_client(
            "device-client-flow-id",
            "device-client-flow",
        ))
        .await
        .unwrap();
    state
        .repo
        .create_user(&User {
            display_name: Some("Device User".to_string()),
            ..verified_user("device-user", "device@example.com")
        })
        .await
        .unwrap();

    let authorize_response = post_form(
        app.clone(),
        &state.paths.device_authorization,
        "client_id=device-client-flow&scope=api",
    )
    .await;
    assert_eq!(authorize_response.status(), StatusCode::OK);
    let json = json_body(authorize_response).await;
    let device_code = json["device_code"].as_str().unwrap();
    let user_code = json["user_code"].as_str().unwrap();

    let pending_body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id=device-client-flow&device_code={device_code}"
    );
    let pending_response = post_form(app.clone(), &token_path, pending_body.clone()).await;
    assert_eq!(pending_response.status(), StatusCode::UNAUTHORIZED);
    let first_poll_grant = state
        .repo
        .get_device_authorization_grant(&util::sha256_base64url(device_code))
        .await
        .unwrap()
        .expect("device grant should exist after first poll");
    assert_eq!(first_poll_grant.poll_interval_seconds, 5);
    assert!(first_poll_grant.last_poll_at.is_some());

    let slow_down_response = post_form(app.clone(), &token_path, pending_body.clone()).await;
    assert_eq!(slow_down_response.status(), StatusCode::UNAUTHORIZED);
    let throttled_grant = state
        .repo
        .get_device_authorization_grant(&util::sha256_base64url(device_code))
        .await
        .unwrap()
        .expect("device grant should exist after slow_down");
    assert_eq!(throttled_grant.poll_interval_seconds, 10);

    let sessions = SessionManager::new(state.repo.clone(), 60, 24);
    let session = sessions
        .create("test", "device-user", "password", &["password".to_string()])
        .await
        .unwrap();

    let approve_path = format!("{}/approve", state.paths.device_authorization);
    let approve_request = Request::builder()
        .method(Method::POST)
        .uri(&approve_path)
        .header("Content-Type", "application/json")
        .header("Cookie", format!("{cookie_name}={}", session.id))
        .body(Body::from(format!(
            r#"{{"user_code":"{user_code}","user_id":"device-user"}}"#
        )))
        .unwrap();
    let approve_response = app.clone().oneshot(approve_request).await.unwrap();
    assert_eq!(approve_response.status(), StatusCode::OK);

    let token_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", build_dpop_proof("device-code-dpop-response"))
        .body(Body::from(pending_body.clone()))
        .unwrap();
    let token_response = app.clone().oneshot(token_request).await.unwrap();
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_json = json_body(token_response).await;
    assert_eq!(token_json["token_type"], "DPoP");
    let claims = decode_claims(&state, token_json["access_token"].as_str().unwrap());
    assert_eq!(
        claims.aud,
        Some(Audience::Single("device-client-flow".into()))
    );
    assert!(!claims.extra.contains_key("resource"));

    let replay_response = post_form(app, &token_path, pending_body).await;
    assert_eq!(replay_response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn ciba_flow_requires_approval_then_consumes_auth_req_id() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.ciba.enabled = true;
    config.realms[0].protocols.oauth.dpop.enabled = true;
    let (app, token_path, state) = setup_with_config(config).await;
    let user = User {
        display_name: Some("CIBA User".to_string()),
        ..verified_user("ciba-user", "ciba@example.com")
    };
    state.repo.create_user(&user).await.unwrap();

    let request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.backchannel_authentication)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "client_id=ciba-client&client_secret=secret&login_hint=ciba%40example.com&binding_message=login-123&scope=openid",
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let auth_req_id = json["auth_req_id"].as_str().unwrap();

    let pending_body = format!(
        "grant_type=urn:openid:params:grant-type:ciba&client_id=ciba-client&client_secret=secret&auth_req_id={auth_req_id}"
    );
    let pending_response = post_form(app.clone(), &token_path, pending_body.clone()).await;
    assert_eq!(pending_response.status(), StatusCode::UNAUTHORIZED);
    let first_poll_grant = state
        .repo
        .get_backchannel_authentication_grant(&util::sha256_base64url(auth_req_id))
        .await
        .unwrap()
        .expect("CIBA grant should exist after first poll");
    assert_eq!(first_poll_grant.poll_interval_seconds, 5);
    assert!(first_poll_grant.last_poll_at.is_some());

    let slow_down_response = post_form(app.clone(), &token_path, pending_body.clone()).await;
    assert_eq!(slow_down_response.status(), StatusCode::UNAUTHORIZED);
    let throttled_grant = state
        .repo
        .get_backchannel_authentication_grant(&util::sha256_base64url(auth_req_id))
        .await
        .unwrap()
        .expect("CIBA grant should exist after slow_down");
    assert_eq!(throttled_grant.poll_interval_seconds, 10);

    // Create a session so the CIBA approval can verify the user's identity.
    let cookie_name = &state.config.realms[0].sessions.browser.cookie_name.clone();
    let sessions = SessionManager::new(state.repo.clone(), 15, 1);
    let session = sessions
        .create("test", "ciba-user", "password", &[])
        .await
        .unwrap();
    let cookie_value = format!("{}={}", cookie_name, session.id);

    let approve_path = format!("{}/approve", state.paths.backchannel_authentication);
    // A repeated session cookie is ambiguous: never select the first value,
    // even when that value names a live session for the approving user.
    let duplicate_cookie = format!("{cookie_name}={}; {cookie_name}=other", session.id);
    let duplicate_request = Request::builder()
        .method(Method::POST)
        .uri(&approve_path)
        .header("Content-Type", "application/json")
        .header(axum::http::header::COOKIE, &duplicate_cookie)
        .body(Body::from(
            serde_json::json!({
                "auth_req_id": auth_req_id,
                "user_id": "ciba-user"
            })
            .to_string(),
        ))
        .unwrap();
    let duplicate_response = app.clone().oneshot(duplicate_request).await.unwrap();
    assert_eq!(duplicate_response.status(), StatusCode::UNAUTHORIZED);

    let approve_request = Request::builder()
        .method(Method::POST)
        .uri(&approve_path)
        .header("Content-Type", "application/json")
        .header(axum::http::header::COOKIE, &cookie_value)
        .body(Body::from(
            serde_json::json!({
                "auth_req_id": auth_req_id,
                "user_id": "ciba-user"
            })
            .to_string(),
        ))
        .unwrap();
    let approve_response = app.clone().oneshot(approve_request).await.unwrap();
    assert_eq!(approve_response.status(), StatusCode::OK);

    let token_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", build_dpop_proof("ciba-dpop-response"))
        .body(Body::from(pending_body.clone()))
        .unwrap();
    let token_response = app.clone().oneshot(token_request).await.unwrap();
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_json = json_body(token_response).await;
    assert_eq!(token_json["token_type"], "DPoP");
    let claims = decode_claims(&state, token_json["access_token"].as_str().unwrap());
    assert_eq!(claims.aud, Some(Audience::Single("ciba-client".into())));
    assert!(!claims.extra.contains_key("resource"));
    assert!(token_json["id_token"].as_str().unwrap().len() > 10);

    let replay_response = post_form(app, &token_path, pending_body).await;
    assert_eq!(replay_response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn ciba_ping_does_not_follow_redirect() {
    check_ciba_ping_delivery(true, true).await;
}

#[tokio::test]
async fn ciba_ping_posts_to_authorized_destination() {
    check_ciba_ping_delivery(true, false).await;
}

#[tokio::test]
async fn ciba_ping_denial_preserves_approval_without_delivery() {
    check_ciba_ping_delivery(false, false).await;
}

async fn check_ciba_ping_delivery(authorized: bool, redirect: bool) {
    let target_requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let target_capture = target_requests.clone();
    let target_app = Router::new().fallback(move || async move {
        target_capture.fetch_add(1, Ordering::SeqCst);
        StatusCode::OK
    });
    let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_origin = format!("http://{}", target.local_addr().unwrap());
    let target_uri = format!("http://{}/target", target.local_addr().unwrap());
    let target_task = tokio::spawn(async move { axum::serve(target, target_app).await.unwrap() });

    let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
    let capture = captured.clone();
    let redirect_app = Router::new().route(
        "/ping",
        axum::routing::post(
            move |axum::Json(payload): axum::Json<serde_json::Value>| async move {
                capture.lock().unwrap().push(payload);
                (
                    if redirect {
                        StatusCode::TEMPORARY_REDIRECT
                    } else {
                        StatusCode::OK
                    },
                    [("location", target_uri)],
                )
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/ping", listener.local_addr().unwrap());
    let endpoint_origin = format!("http://{}", listener.local_addr().unwrap());
    let redirect_task =
        tokio::spawn(async move { axum::serve(listener, redirect_app).await.unwrap() });

    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.ciba.enabled = true;
    config.realms[0].protocols.oauth.ciba.mode = qid_core::config::CibaMode::Ping;
    config.realms[0]
        .client_callback_destinations
        .ciba_notification
        .allowed_origins = vec![target_origin];
    if authorized {
        config.realms[0]
            .client_callback_destinations
            .ciba_notification
            .allowed_origins
            .push(endpoint_origin);
    } else {
        // An entry for the other callback purpose must not authorize CIBA.
        config.realms[0]
            .client_callback_destinations
            .backchannel_logout
            .allowed_origins
            .push(endpoint_origin);
    }
    let (app, _, state) = setup_with_config(config).await;
    let mut client = ciba_client("ciba-client");
    client.backchannel_client_notification_endpoint = Some(endpoint);
    state.repo.update_client(&client).await.unwrap();
    state
        .repo
        .create_user(&verified_user("ciba-ping-user", "ciba-ping@example.com"))
        .await
        .unwrap();
    let response = post_form(
        app.clone(),
        &state.paths.backchannel_authentication,
        "client_id=ciba-client&client_secret=secret&login_hint=ciba-ping%40example.com&scope=openid"
            .to_string(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let auth_req_id = json["auth_req_id"].as_str().unwrap();
    let sessions = SessionManager::new(state.repo.clone(), 15, 1);
    let session = sessions
        .create("test", "ciba-ping-user", "password", &[])
        .await
        .unwrap();
    let request = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "{}/approve",
            state.paths.backchannel_authentication
        ))
        .header("Content-Type", "application/json")
        .header(
            axum::http::header::COOKIE,
            format!(
                "{}={}",
                state.config.realms[0].sessions.browser.cookie_name, session.id
            ),
        )
        .body(Body::from(
            serde_json::json!({ "auth_req_id": auth_req_id, "user_id": "ciba-ping-user" })
                .to_string(),
        ))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let stored = state
        .repo
        .get_backchannel_authentication_grant(&util::sha256_base64url(auth_req_id))
        .await
        .unwrap()
        .unwrap();
    assert!(stored.approved_at.is_some());
    if authorized {
        // Require the actual POST before checking the redirect target.
        for _ in 0..100 {
            if !captured.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(captured.lock().unwrap().len(), 1);
        assert_eq!(captured.lock().unwrap()[0]["auth_req_id"], auth_req_id);
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(captured.lock().unwrap().len(), usize::from(authorized));
    assert_eq!(target_requests.load(Ordering::SeqCst), 0);
    redirect_task.abort();
    target_task.abort();
}

async fn resource_bound_polling_flow(ciba: bool, require_proof: bool) {
    let mut config = test_helpers::test_config();
    let oauth = &mut config.realms[0].protocols.oauth;
    oauth.device_authorization.enabled = true;
    oauth.ciba.enabled = true;
    oauth.dpop.enabled = true;
    let mut target = test_server("api://bound", &["read", "openid"], "unused");
    target.require_sender_constraint = require_proof;
    oauth.resource_servers = vec![target, test_server("api://other", &["read"], "unused")];
    let (app, token_path, state) = setup_with_config(config).await;
    let mut client = if ciba {
        ciba_client("ciba-client")
    } else {
        device_test_client("bound-device", "bound-device")
    };
    client.grant_types.push("refresh_token".into());
    if ciba {
        state.repo.update_client(&client).await.unwrap();
    } else {
        state.repo.create_client(&client).await.unwrap();
    }
    state
        .repo
        .create_user(&verified_user("bound-user", "bound@example.com"))
        .await
        .unwrap();
    let initiation_path = if ciba {
        &state.paths.backchannel_authentication
    } else {
        &state.paths.device_authorization
    };
    let client_form = if ciba {
        "client_id=ciba-client&client_secret=secret"
    } else {
        "client_id=bound-device"
    };
    let initiation = format!("{client_form}&login_hint=bound%40example.com");
    for suffix in [
        "scope=read",
        "scope=read&resource=https://api.example.com/unknown",
        "scope=admin&resource=https://api.example.com/bound",
    ] {
        let response = post_form(
            app.clone(),
            initiation_path,
            format!("{initiation}&{suffix}"),
        )
        .await;
        assert!(
            response.status().is_client_error(),
            "invalid initiation accepted: {suffix}"
        );
    }
    // Even a sender-constrained target is selectable without proof at initiation.
    let response = post_form(
        app.clone(),
        initiation_path,
        format!("{initiation}&scope=read%20openid&resource=https://api.example.com/bound"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let authorization = json_body(response).await;
    let secret = authorization[if ciba { "auth_req_id" } else { "device_code" }]
        .as_str()
        .unwrap();
    let secret_hash = util::sha256_base64url(secret);
    let poll = if ciba {
        format!("grant_type=urn:openid:params:grant-type:ciba&{client_form}&auth_req_id={secret}")
    } else {
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:device_code&{client_form}&device_code={secret}"
        )
    };
    assert_eq!(
        post_token_status(app.clone(), &token_path, poll.clone()).await,
        StatusCode::UNAUTHORIZED
    );
    if !ciba {
        let page = get_response(
            app.clone(),
            authorization["verification_uri_complete"].as_str().unwrap(),
        )
        .await;
        assert_eq!(page.status(), StatusCode::OK);
        let html = String::from_utf8(
            page.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(html.contains("Resource: https://api.example.com/bound"));
        assert!(html.contains("read openid"));
    }
    let session = SessionManager::new(state.repo.clone(), 15, 1)
        .create("test", "bound-user", "password", &[])
        .await
        .unwrap();
    let approval = if ciba {
        serde_json::json!({"auth_req_id": secret, "user_id": "bound-user", "resource": "https://api.example.com/other", "scope": "admin", "audience": "api://other"})
    } else {
        serde_json::json!({"user_code": authorization["user_code"], "resource": "https://api.example.com/other", "scope": "admin", "audience": "api://other"})
    };
    let request = Request::builder()
        .method(Method::POST)
        .uri(format!("{initiation_path}/approve"))
        .header("Content-Type", "application/json")
        .header(
            "Cookie",
            format!(
                "{}={}",
                state.config.realms[0].sessions.browser.cookie_name, session.id
            ),
        )
        .body(Body::from(approval.to_string()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(request).await.unwrap().status(),
        StatusCode::OK
    );
    for suffix in [
        "resource=https://api.example.com/other",
        "audience=api://other",
        "scope=admin",
        "scope=read%20openid%20admin",
    ] {
        assert!(
            post_token_status(app.clone(), &token_path, format!("{poll}&{suffix}"))
                .await
                .is_client_error()
        );
    }
    // Reopening the policy over the same durable grant must check the current
    // registration, audience, ceiling, and sender requirement before consumption.
    for mutation in 0..4 {
        let mut changed = state.config.clone();
        let servers = &mut changed.realms[0].protocols.oauth.resource_servers;
        match mutation {
            0 => servers.clear(),
            1 => servers[0].audience = "api://replacement".into(),
            2 => servers[0].scopes = vec!["unrelated".into()],
            _ => servers[0].require_sender_constraint = true,
        }
        let changed_state = Arc::new(
            SharedState::new(
                changed,
                state.repo.clone(),
                state.signer.clone(),
                state.jwks.clone(),
            )
            .unwrap(),
        );
        let changed_app = qid_oauth::routes(
            &changed_state.paths,
            changed_state.config.server.max_dcr_request_bytes,
        )
        .with_state(changed_state);
        assert!(
            post_token_status(changed_app, &token_path, poll.clone())
                .await
                .is_client_error()
        );
    }
    if require_proof {
        assert_eq!(
            post_token_status(app.clone(), &token_path, poll.clone()).await,
            StatusCode::UNAUTHORIZED
        );
        let forged = Request::builder()
            .method(Method::POST)
            .uri(&token_path)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("x-qid-mtls-x5t-s256", "forged-certificate")
            .body(Body::from(poll.clone()))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(forged).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }
    let (resource, audience, scopes, consumed) = if ciba {
        let grant = state
            .repo
            .get_backchannel_authentication_grant(&secret_hash)
            .await
            .unwrap()
            .unwrap();
        (grant.resource, grant.audience, grant.scopes, grant.consumed)
    } else {
        let grant = state
            .repo
            .get_device_authorization_grant(&secret_hash)
            .await
            .unwrap()
            .unwrap();
        (grant.resource, grant.audience, grant.scopes, grant.consumed)
    };
    assert_eq!(resource, ["https://api.example.com/bound"]);
    assert_eq!(audience, ["api://bound"]);
    assert_eq!(scopes, ["read", "openid"]);
    assert!(!consumed, "refusals consumed the approved grant");
    // Cover omitted and explicit matching target/audience, plus valid downscope.
    let token_body = if require_proof {
        format!("{poll}&scope=read&resource=https://api.example.com/bound&audience=api://bound")
    } else {
        poll.clone()
    };
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded");
    if require_proof {
        request = request.header("DPoP", build_dpop_proof("bound-poll-issue"));
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(token_body)).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let token = json_body(response).await;
    let claims = decode_claims(&state, token["access_token"].as_str().unwrap());
    assert_eq!(claims.aud, Some(Audience::Single("api://bound".into())));
    assert_eq!(
        claims.extra["resource"],
        serde_json::json!(["https://api.example.com/bound"])
    );
    assert_eq!(
        token["scope"],
        if require_proof { "read" } else { "read openid" }
    );
    if require_proof {
        assert!(claims.extra["cnf"]["jkt"].is_string());
    }
    if ciba {
        let id = decode_claims(&state, token["id_token"].as_str().unwrap());
        assert_eq!(id.aud, Some(Audience::Single("ciba-client".into())));
    }
    assert_eq!(
        post_token_status(app.clone(), &token_path, poll).await,
        StatusCode::UNAUTHORIZED
    );
    let refresh = format!(
        "grant_type=refresh_token&{client_form}&refresh_token={}",
        token["refresh_token"].as_str().unwrap()
    );
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded");
    if require_proof {
        request = request.header("DPoP", build_dpop_proof("bound-poll-refresh"));
    }
    let response = app
        .oneshot(request.body(Body::from(refresh)).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let refreshed = json_body(response).await;
    let claims = decode_claims(&state, refreshed["access_token"].as_str().unwrap());
    assert_eq!(claims.aud, Some(Audience::Single("api://bound".into())));
    assert_eq!(
        claims.extra["resource"],
        serde_json::json!(["https://api.example.com/bound"])
    );
}

#[tokio::test]
async fn ciba_approval_context_returns_bound_target_without_approving() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.ciba.enabled = true;
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://bound", &["read", "openid"], "unused")];
    let (app, token_path, state) = setup_with_config(config).await;
    state
        .repo
        .create_user(&verified_user("context-user", "context-user@example.com"))
        .await
        .unwrap();
    state
        .repo
        .create_user(&verified_user("context-other", "context-other@example.com"))
        .await
        .unwrap();
    let response = post_form(
        app.clone(),
        &state.paths.backchannel_authentication,
        "client_id=ciba-client&client_secret=secret&login_hint=context-user%40example.com&scope=read%20openid&resource=https://api.example.com/bound",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let auth_req_id = json_body(response).await["auth_req_id"]
        .as_str()
        .unwrap()
        .to_string();
    let sessions = SessionManager::new(state.repo.clone(), 15, 1);
    let session = sessions
        .create("test", "context-user", "password", &[])
        .await
        .unwrap();
    let cookie = format!(
        "{}={}",
        state.config.realms[0].sessions.browser.cookie_name, session.id
    );
    let other_session = sessions
        .create("test", "context-other", "password", &[])
        .await
        .unwrap();
    let other_cookie = format!(
        "{}={}",
        state.config.realms[0].sessions.browser.cookie_name, other_session.id
    );
    let context_path = format!(
        "{}/approve?auth_req_id={auth_req_id}",
        state.paths.backchannel_authentication
    );
    let context_request = Request::builder()
        .method(Method::GET)
        .uri(&context_path)
        .header(axum::http::header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let context_response = app.clone().oneshot(context_request).await.unwrap();
    assert_eq!(context_response.status(), StatusCode::OK);
    let context = json_body(context_response).await;
    assert_eq!(context["client_id"], "ciba-client");
    assert_eq!(context["scopes"], serde_json::json!(["read", "openid"]));
    assert_eq!(
        context["resource"],
        serde_json::json!(["https://api.example.com/bound"])
    );
    assert_eq!(context["audience"], serde_json::json!(["api://bound"]));
    // No session cookie fails closed, and another user learns nothing.
    let anonymous = Request::builder()
        .method(Method::GET)
        .uri(&context_path)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(anonymous).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let wrong_user = Request::builder()
        .method(Method::GET)
        .uri(&context_path)
        .header(axum::http::header::COOKIE, &other_cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(wrong_user).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let unknown = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "{}/approve?auth_req_id=ciba_unknown",
            state.paths.backchannel_authentication
        ))
        .header(axum::http::header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(unknown).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
    // The read-only context fetch approved and consumed nothing.
    let stored = state
        .repo
        .get_backchannel_authentication_grant(&util::sha256_base64url(&auth_req_id))
        .await
        .unwrap()
        .expect("context read must not remove the grant");
    assert!(stored.approved_at.is_none());
    assert!(!stored.consumed);
    // The existing approval path still completes the same grant.
    let approve = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "{}/approve",
            state.paths.backchannel_authentication
        ))
        .header("Content-Type", "application/json")
        .header(axum::http::header::COOKIE, &cookie)
        .body(Body::from(
            serde_json::json!({"auth_req_id": auth_req_id, "user_id": "context-user"}).to_string(),
        ))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(approve).await.unwrap().status(),
        StatusCode::OK
    );
    // After token redemption consumes the grant, the context is gone too.
    let redeemed = post_form(
        app.clone(),
        &token_path,
        format!(
            "grant_type=urn:openid:params:grant-type:ciba&client_id=ciba-client&client_secret=secret&auth_req_id={auth_req_id}"
        ),
    )
    .await;
    assert_eq!(redeemed.status(), StatusCode::OK);
    let consumed = Request::builder()
        .method(Method::GET)
        .uri(&context_path)
        .header(axum::http::header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(consumed).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
    // An expired grant is likewise invisible to the context reader.
    let expired_id = "ciba_expired_context";
    state
        .repo
        .store_backchannel_authentication_grant(&qid_core::models::BackchannelAuthenticationGrant {
            client_registration_id: Some("client-ciba-client".into()),
            auth_req_id_hash: util::sha256_base64url(expired_id),
            client_id: "ciba-client".to_string(),
            realm_id: "test".to_string(),
            login_hint: "context-user@example.com".to_string(),
            binding_message: None,
            scopes: vec!["read".to_string()],
            resource: vec!["https://api.example.com/bound".to_string()],
            audience: vec!["api://bound".to_string()],
            user_id: Some("context-user".to_string()),
            expires_at: util::now_seconds().saturating_sub(1),
            approved_at: None,
            consumed: false,
            last_poll_at: None,
            poll_interval_seconds: 5,
            created_at: util::now_seconds().saturating_sub(700),
        })
        .await
        .unwrap();
    let expired = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "{}/approve?auth_req_id={expired_id}",
            state.paths.backchannel_authentication
        ))
        .header(axum::http::header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(expired).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn ciba_approval_context_returns_stored_binding_message() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.ciba.enabled = true;
    let (app, _, state) = setup_with_config(config).await;
    state
        .repo
        .create_user(&verified_user("binding-user", "binding-user@example.com"))
        .await
        .unwrap();
    let sessions = SessionManager::new(state.repo.clone(), 15, 1);
    let session = sessions
        .create("test", "binding-user", "password", &[])
        .await
        .unwrap();
    let cookie = format!(
        "{}={}",
        state.config.realms[0].sessions.browser.cookie_name, session.id
    );
    let binding_message = "Approve payment of 42 EUR to Example Shop";
    let mut auth_req_ids = Vec::new();
    for message in [Some(binding_message), None] {
        let form = match message {
            Some(message) => format!(
                "client_id=ciba-client&client_secret=secret&login_hint=binding-user%40example.com&scope=openid&binding_message={}",
                urlencoding::encode(message)
            ),
            None => "client_id=ciba-client&client_secret=secret&login_hint=binding-user%40example.com&scope=openid".to_string(),
        };
        let response = post_form(app.clone(), &state.paths.backchannel_authentication, form).await;
        assert_eq!(response.status(), StatusCode::OK);
        auth_req_ids.push(
            json_body(response).await["auth_req_id"]
                .as_str()
                .unwrap()
                .to_string(),
        );
    }
    let mut contexts = Vec::new();
    for auth_req_id in auth_req_ids {
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!(
                "{}/approve?auth_req_id={auth_req_id}",
                state.paths.backchannel_authentication
            ))
            .header(axum::http::header::COOKIE, &cookie)
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        contexts.push(json_body(response).await);
    }
    assert_eq!(contexts[0]["binding_message"], binding_message);
    assert!(contexts[1].get("binding_message").is_none());
}

#[tokio::test]
async fn device_resource_binding_survives_approval_and_polling() {
    for require_proof in [false, true] {
        resource_bound_polling_flow(false, require_proof).await;
    }
}

#[tokio::test]
async fn ciba_resource_binding_survives_approval_and_polling() {
    for require_proof in [false, true] {
        resource_bound_polling_flow(true, require_proof).await;
    }
}

#[tokio::test]
async fn unconfigured_resource_targets_are_rejected_without_changing_default_grants() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    config.realms[0].protocols.oauth.ciba.enabled = true;
    let (app, _, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&device_test_client(
            "unconfigured-device",
            "unconfigured-device",
        ))
        .await
        .unwrap();
    state
        .repo
        .create_user(&verified_user(
            "unconfigured-resource-user",
            "unconfigured-resource@example.com",
        ))
        .await
        .unwrap();

    for (path, request, fallback) in [
        (
            state.paths.device_authorization.as_str(),
            "client_id=unconfigured-device&scope=read&resource=https://api.example.com/unknown",
            "client_id=unconfigured-device&scope=read",
        ),
        (
            state.paths.backchannel_authentication.as_str(),
            "client_id=ciba-client&client_secret=secret&login_hint=unconfigured-resource%40example.com&scope=openid&resource=https://api.example.com/unknown",
            "client_id=ciba-client&client_secret=secret&login_hint=unconfigured-resource%40example.com&scope=openid",
        ),
    ] {
        assert!(
            post_form(app.clone(), path, request)
                .await
                .status()
                .is_client_error()
        );
        assert_eq!(
            post_form(app.clone(), path, fallback).await.status(),
            StatusCode::OK
        );
    }
}

fn basic_auth_header(client_id: &str, secret: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{secret}").as_bytes())
}

async fn token_with_headers(
    app: Router,
    uri: &str,
    headers: Vec<(&str, String)>,
    form_body: String,
) -> axum::response::Response {
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header("Content-Type", "application/x-www-form-urlencoded");
    for (name, value) in headers {
        request = request.header(name, value);
    }
    app.oneshot(request.body(Body::from(form_body)).unwrap())
        .await
        .unwrap()
}

#[tokio::test]
async fn device_client_mismatch_cannot_redeem_bound_grant() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    config.realms[0].protocols.oauth.private_key_jwt.enabled = true;
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://bound", &["read", "openid"], "unused")];
    let (app, token_path, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&device_test_client("mismatch-b-id", "mismatch-b"))
        .await
        .unwrap();
    let mut attacker = base_test_client(
        "attacker-a",
        ClientType::Confidential,
        "client_secret_basic",
        vec!["urn:ietf:params:oauth:grant-type:device_code".to_string()],
    );
    attacker.client_secret_hash = Some(qid_core::util::client_secret_hash("secret"));
    state.repo.create_client(&attacker).await.unwrap();
    let mut pkjwt_attacker = private_key_jwt_client("mismatch-pkjwt");
    pkjwt_attacker
        .grant_types
        .push("urn:ietf:params:oauth:grant-type:device_code".to_string());
    state.repo.create_client(&pkjwt_attacker).await.unwrap();
    state
        .repo
        .create_user(&verified_user("mismatch-user", "mismatch@example.com"))
        .await
        .unwrap();

    let authorize = post_form(
        app.clone(),
        &state.paths.device_authorization,
        "client_id=mismatch-b&scope=read%20openid&resource=https%3A%2F%2Fapi.example.com%2Fbound",
    )
    .await;
    assert_eq!(authorize.status(), StatusCode::OK);
    let authorization = json_body(authorize).await;
    let device_code = authorization["device_code"].as_str().unwrap().to_string();
    let user_code = authorization["user_code"].as_str().unwrap().to_string();
    let device_code_hash = util::sha256_base64url(&device_code);

    let sessions = SessionManager::new(state.repo.clone(), 60, 24);
    let session = sessions
        .create(
            "test",
            "mismatch-user",
            "password",
            &["password".to_string()],
        )
        .await
        .unwrap();
    let approve = Request::builder()
        .method(Method::POST)
        .uri(format!("{}/approve", state.paths.device_authorization))
        .header("Content-Type", "application/json")
        .header(
            "Cookie",
            format!(
                "{}={}",
                state.config.realms[0].sessions.browser.cookie_name, session.id
            ),
        )
        .body(Body::from(format!(
            r#"{{"user_code":"{user_code}","user_id":"mismatch-user"}}"#
        )))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(approve).await.unwrap().status(),
        StatusCode::OK
    );

    // Confidential attacker A authenticates validly as itself but names B's
    // grant: both Basic and private_key_jwt attempts must fail unconsumed.
    let basic_poll = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id=mismatch-b&device_code={device_code}"
    );
    let basic_attack = token_with_headers(
        app.clone(),
        &token_path,
        vec![(
            "Authorization",
            format!("Basic {}", basic_auth_header("attacker-a", "secret")),
        )],
        basic_poll,
    )
    .await;
    assert_eq!(basic_attack.status(), StatusCode::UNAUTHORIZED);
    let assertion = build_client_assertion("mismatch-pkjwt", "mismatch-pkjwt-1");
    let pkjwt_attack = token_with_headers(
        app.clone(),
        &token_path,
        vec![],
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id=mismatch-b&device_code={device_code}&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion={assertion}"
        ),
    )
    .await;
    assert_eq!(pkjwt_attack.status(), StatusCode::UNAUTHORIZED);
    let grant = state
        .repo
        .get_device_authorization_grant(&device_code_hash)
        .await
        .unwrap()
        .expect("mismatched attempts must leave the grant stored");
    assert!(
        !grant.consumed,
        "client mismatch must not consume another client's grant"
    );

    // B's own public polling still redeems the approved, resource-bound grant.
    let token = post_token_json(
        app.clone(),
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id=mismatch-b&device_code={device_code}"
        ),
    )
    .await;
    assert_eq!(token["scope"], "read openid");
    let claims = decode_claims(&state, token["access_token"].as_str().unwrap());
    assert_eq!(claims.aud, Some(Audience::Single("api://bound".into())));
    assert_eq!(
        claims.extra["resource"],
        serde_json::json!(["https://api.example.com/bound"])
    );
}

#[tokio::test]
async fn ciba_client_mismatch_cannot_redeem_bound_grant() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.ciba.enabled = true;
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://bound", &["read", "openid"], "unused")];
    let (app, token_path, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&ciba_client("mismatch-ciba-b"))
        .await
        .unwrap();
    let mut attacker = base_test_client(
        "attacker-ciba-a",
        ClientType::Confidential,
        "client_secret_basic",
        vec!["urn:openid:params:grant-type:ciba".to_string()],
    );
    attacker.client_secret_hash = Some(qid_core::util::client_secret_hash("secret"));
    state.repo.create_client(&attacker).await.unwrap();
    state
        .repo
        .create_user(&verified_user(
            "mismatch-ciba-user",
            "mismatch-ciba@example.com",
        ))
        .await
        .unwrap();

    let initiate = post_form(
        app.clone(),
        &state.paths.backchannel_authentication,
        "client_id=mismatch-ciba-b&client_secret=secret&login_hint=mismatch-ciba%40example.com&scope=read%20openid&resource=https%3A%2F%2Fapi.example.com%2Fbound",
    )
    .await;
    assert_eq!(initiate.status(), StatusCode::OK);
    let auth_req_id = json_body(initiate).await["auth_req_id"]
        .as_str()
        .unwrap()
        .to_string();
    let auth_req_id_hash = util::sha256_base64url(&auth_req_id);

    let sessions = SessionManager::new(state.repo.clone(), 15, 1);
    let session = sessions
        .create("test", "mismatch-ciba-user", "password", &[])
        .await
        .unwrap();
    let approve = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "{}/approve",
            state.paths.backchannel_authentication
        ))
        .header("Content-Type", "application/json")
        .header(
            axum::http::header::COOKIE,
            format!(
                "{}={}",
                state.config.realms[0].sessions.browser.cookie_name, session.id
            ),
        )
        .body(Body::from(
            serde_json::json!({"auth_req_id": auth_req_id, "user_id": "mismatch-ciba-user"})
                .to_string(),
        ))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(approve).await.unwrap().status(),
        StatusCode::OK
    );

    let attack = token_with_headers(
        app.clone(),
        &token_path,
        vec![(
            "Authorization",
            format!("Basic {}", basic_auth_header("attacker-ciba-a", "secret")),
        )],
        format!(
            "grant_type=urn:openid:params:grant-type:ciba&client_id=mismatch-ciba-b&auth_req_id={auth_req_id}"
        ),
    )
    .await;
    assert_eq!(attack.status(), StatusCode::UNAUTHORIZED);
    let grant = state
        .repo
        .get_backchannel_authentication_grant(&auth_req_id_hash)
        .await
        .unwrap()
        .expect("mismatched attempts must leave the grant stored");
    assert!(
        !grant.consumed,
        "client mismatch must not consume another client's grant"
    );

    let token = post_token_json(
        app.clone(),
        &token_path,
        format!(
            "grant_type=urn:openid:params:grant-type:ciba&client_id=mismatch-ciba-b&client_secret=secret&auth_req_id={auth_req_id}"
        ),
    )
    .await;
    assert_eq!(token["scope"], "read openid");
    let claims = decode_claims(&state, token["access_token"].as_str().unwrap());
    assert_eq!(claims.aud, Some(Audience::Single("api://bound".into())));
    assert_eq!(
        claims.extra["resource"],
        serde_json::json!(["https://api.example.com/bound"])
    );
    let id_token = decode_claims(&state, token["id_token"].as_str().unwrap());
    assert_eq!(
        id_token.aud,
        Some(Audience::Single("mismatch-ciba-b".into()))
    );
}

async fn default_scope_tokenization_flow(ciba: bool) {
    let mut config = test_helpers::test_config();
    if ciba {
        config.realms[0].protocols.oauth.ciba.enabled = true;
        config.realms[0].protocols.oidc.default_scope = "read openid".to_string();
    } else {
        config.realms[0]
            .protocols
            .oauth
            .device_authorization
            .enabled = true;
        config.realms[0].protocols.oauth.default_scope = "read openid".to_string();
    }
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://bound", &["read", "openid"], "unused")];
    let (app, token_path, state) = setup_with_config(config).await;
    let client_id = if ciba {
        "default-scope-ciba"
    } else {
        "default-scope-device"
    };
    if ciba {
        let mut client = ciba_client(client_id);
        client.grant_types.push("refresh_token".into());
        state.repo.create_client(&client).await.unwrap();
    } else {
        let mut client = device_test_client("default-scope-device-id", client_id);
        client.grant_types.push("refresh_token".into());
        state.repo.create_client(&client).await.unwrap();
    }
    state
        .repo
        .create_user(&verified_user(
            &format!("{client_id}-user"),
            &format!("{client_id}-user@example.com"),
        ))
        .await
        .unwrap();

    // Omit scope at initiation: the configured "read openid" default must be
    // stored as two scopes so the resource ceiling still admits the target.
    let initiation_path = if ciba {
        state.paths.backchannel_authentication.clone()
    } else {
        state.paths.device_authorization.clone()
    };
    let initiation = if ciba {
        format!(
            "client_id={client_id}&client_secret=secret&login_hint={client_id}-user%40example.com&resource=https%3A%2F%2Fapi.example.com%2Fbound"
        )
    } else {
        format!("client_id={client_id}&resource=https%3A%2F%2Fapi.example.com%2Fbound")
    };
    let response = post_form(app.clone(), &initiation_path, initiation).await;
    assert_eq!(response.status(), StatusCode::OK);
    let authorization = json_body(response).await;
    let secret = authorization[if ciba { "auth_req_id" } else { "device_code" }]
        .as_str()
        .unwrap()
        .to_string();
    let secret_hash = util::sha256_base64url(&secret);
    let (stored_scopes, consumed) = if ciba {
        let grant = state
            .repo
            .get_backchannel_authentication_grant(&secret_hash)
            .await
            .unwrap()
            .unwrap();
        (grant.scopes, grant.consumed)
    } else {
        let grant = state
            .repo
            .get_device_authorization_grant(&secret_hash)
            .await
            .unwrap()
            .unwrap();
        (grant.scopes, grant.consumed)
    };
    assert_eq!(
        stored_scopes,
        vec!["read".to_string(), "openid".to_string()]
    );
    assert!(!consumed);

    let sessions = SessionManager::new(state.repo.clone(), 15, 1);
    let session = sessions
        .create("test", &format!("{client_id}-user"), "password", &[])
        .await
        .unwrap();
    let approval = if ciba {
        serde_json::json!({"auth_req_id": secret, "user_id": format!("{client_id}-user")})
    } else {
        serde_json::json!({"user_code": authorization["user_code"], "user_id": format!("{client_id}-user")})
    };
    let approve = Request::builder()
        .method(Method::POST)
        .uri(format!("{initiation_path}/approve"))
        .header("Content-Type", "application/json")
        .header(
            axum::http::header::COOKIE,
            format!(
                "{}={}",
                state.config.realms[0].sessions.browser.cookie_name, session.id
            ),
        )
        .body(Body::from(approval.to_string()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(approve).await.unwrap().status(),
        StatusCode::OK
    );

    // Narrower polling against the tokenized default issues a bound token.
    let client_form = if ciba {
        format!("client_id={client_id}&client_secret=secret")
    } else {
        format!("client_id={client_id}")
    };
    let poll = if ciba {
        format!(
            "grant_type=urn:openid:params:grant-type:ciba&{client_form}&auth_req_id={secret}&scope=read"
        )
    } else {
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:device_code&{client_form}&device_code={secret}&scope=read"
        )
    };
    let token = post_token_json(app.clone(), &token_path, poll).await;
    assert_eq!(token["scope"], "read");
    let claims = decode_claims(&state, token["access_token"].as_str().unwrap());
    assert_eq!(claims.aud, Some(Audience::Single("api://bound".into())));
    assert_eq!(
        claims.extra["resource"],
        serde_json::json!(["https://api.example.com/bound"])
    );
}

#[tokio::test]
async fn device_omitted_scope_tokenizes_configured_default() {
    default_scope_tokenization_flow(false).await;
}

#[tokio::test]
async fn ciba_omitted_scope_tokenizes_configured_default() {
    default_scope_tokenization_flow(true).await;
}

async fn mtls_bound_polling_flow(ciba: bool) {
    const THUMBPRINT_A: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    const THUMBPRINT_B: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB";
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    config.realms[0].protocols.oauth.ciba.enabled = true;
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
    let mut target = test_server("api://bound", &["read", "openid"], "unused");
    target.require_sender_constraint = true;
    config.realms[0].protocols.oauth.resource_servers = vec![target];
    let (app, token_path, state) = setup_with_config(config).await;
    let client_id = if ciba { "mtls-ciba" } else { "mtls-device" };
    let client = if ciba {
        let mut client = ciba_client(client_id);
        client.grant_types.push("refresh_token".to_string());
        client
    } else {
        let mut client = device_test_client(client_id, client_id);
        client.grant_types.push("refresh_token".to_string());
        client
    };
    state.repo.create_client(&client).await.unwrap();
    state
        .repo
        .create_user(&verified_user(
            &format!("{client_id}-user"),
            &format!("{client_id}-user@example.com"),
        ))
        .await
        .unwrap();

    let initiation_path = if ciba {
        state.paths.backchannel_authentication.clone()
    } else {
        state.paths.device_authorization.clone()
    };
    let initiation = if ciba {
        format!(
            "client_id={client_id}&client_secret=secret&login_hint={client_id}-user%40example.com&scope=read%20openid&resource=https%3A%2F%2Fapi.example.com%2Fbound"
        )
    } else {
        format!(
            "client_id={client_id}&scope=read%20openid&resource=https%3A%2F%2Fapi.example.com%2Fbound"
        )
    };
    let response = post_form(app.clone(), &initiation_path, initiation).await;
    assert_eq!(response.status(), StatusCode::OK);
    let authorization = json_body(response).await;
    let secret = authorization[if ciba { "auth_req_id" } else { "device_code" }]
        .as_str()
        .unwrap()
        .to_string();
    let secret_hash = util::sha256_base64url(&secret);

    let sessions = SessionManager::new(state.repo.clone(), 15, 1);
    let session = sessions
        .create("test", &format!("{client_id}-user"), "password", &[])
        .await
        .unwrap();
    let approval = if ciba {
        serde_json::json!({"auth_req_id": secret, "user_id": format!("{client_id}-user")})
    } else {
        serde_json::json!({"user_code": authorization["user_code"], "user_id": format!("{client_id}-user")})
    };
    let approve = Request::builder()
        .method(Method::POST)
        .uri(format!("{initiation_path}/approve"))
        .header("Content-Type", "application/json")
        .header(
            axum::http::header::COOKIE,
            format!(
                "{}={}",
                state.config.realms[0].sessions.browser.cookie_name, session.id
            ),
        )
        .body(Body::from(approval.to_string()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(approve).await.unwrap().status(),
        StatusCode::OK
    );

    let adapter_a =
        build_adapter_auth_token(&state, "egress-main", "qid-pep-adapter", THUMBPRINT_A);
    let adapter_b =
        build_adapter_auth_token(&state, "egress-main", "qid-pep-adapter", THUMBPRINT_B);
    let poll_secret = if ciba {
        format!("auth_req_id={secret}")
    } else {
        format!("device_code={secret}")
    };
    let poll_token_type = if ciba {
        "urn:openid:params:grant-type:ciba"
    } else {
        "urn:ietf:params:oauth:grant-type:device_code"
    };
    let client_form = if ciba {
        format!("client_id={client_id}&client_secret=secret")
    } else {
        format!("client_id={client_id}")
    };
    let poll = format!("grant_type={poll_token_type}&{client_form}&{poll_secret}");

    // Proof-free polling and forged adapter metadata both fail unconsumed.
    assert_eq!(
        post_token_status(app.clone(), &token_path, poll.clone()).await,
        StatusCode::UNAUTHORIZED
    );
    let forged = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("x-qid-mtls-x5t-s256", "forged-certificate")
        .body(Body::from(poll.clone()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(forged).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let consumed = if ciba {
        state
            .repo
            .get_backchannel_authentication_grant(&secret_hash)
            .await
            .unwrap()
            .unwrap()
            .consumed
    } else {
        state
            .repo
            .get_device_authorization_grant(&secret_hash)
            .await
            .unwrap()
            .unwrap()
            .consumed
    };
    assert!(!consumed, "refused mTLS proofs must not consume the grant");

    // The registered thumbprint issues the target-bound token with its cnf.
    let issued = token_with_headers(
        app.clone(),
        &token_path,
        vec![
            (
                "x-qid-pep-adapter-authorization",
                format!("Bearer {adapter_a}"),
            ),
            ("x-qid-mtls-x5t-s256", THUMBPRINT_A.to_string()),
        ],
        format!("{poll}&scope=read"),
    )
    .await;
    assert_eq!(issued.status(), StatusCode::OK);
    let token = json_body(issued).await;
    assert_eq!(token["token_type"], "Bearer");
    assert_eq!(token["scope"], "read");
    let claims = decode_claims(&state, token["access_token"].as_str().unwrap());
    assert_eq!(claims.aud, Some(Audience::Single("api://bound".into())));
    assert_eq!(
        claims.extra["resource"],
        serde_json::json!(["https://api.example.com/bound"])
    );
    assert_eq!(claims.extra["cnf"]["x5t#S256"], THUMBPRINT_A);
    let refresh_token = token["refresh_token"].as_str().unwrap().to_string();

    // A different registered thumbprint passes client auth but fails the
    // family binding without consuming it; the original proof still refreshes.
    let wrong = token_with_headers(
        app.clone(),
        &token_path,
        vec![
            (
                "x-qid-pep-adapter-authorization",
                format!("Bearer {adapter_b}"),
            ),
            ("x-qid-mtls-x5t-s256", THUMBPRINT_B.to_string()),
        ],
        format!("grant_type=refresh_token&{client_form}&refresh_token={refresh_token}"),
    )
    .await;
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
    let renewed = token_with_headers(
        app.clone(),
        &token_path,
        vec![
            (
                "x-qid-pep-adapter-authorization",
                format!("Bearer {adapter_a}"),
            ),
            ("x-qid-mtls-x5t-s256", THUMBPRINT_A.to_string()),
        ],
        format!("grant_type=refresh_token&{client_form}&refresh_token={refresh_token}"),
    )
    .await;
    assert_eq!(renewed.status(), StatusCode::OK);
    let refreshed = json_body(renewed).await;
    let claims = decode_claims(&state, refreshed["access_token"].as_str().unwrap());
    assert_eq!(claims.aud, Some(Audience::Single("api://bound".into())));
    assert_eq!(claims.extra["cnf"]["x5t#S256"], THUMBPRINT_A);
}

#[tokio::test]
async fn device_mtls_polling_binds_registered_thumbprint() {
    mtls_bound_polling_flow(false).await;
}

#[tokio::test]
async fn ciba_mtls_polling_binds_registered_thumbprint() {
    mtls_bound_polling_flow(true).await;
}
