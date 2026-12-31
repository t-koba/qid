use super::*;

#[tokio::test]
async fn device_authorization_issues_codes_bound_to_the_authenticated_client() {
    let mut config = test_helpers::test_config();
    enable_device_authorization(&mut config);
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

    // Codes carry the documented shape, and each issuance draws fresh
    // randomness: nothing repeats and neither user code shares a fragment
    // with either device secret.
    let mut issued = Vec::new();
    for _ in 0..2 {
        let json = post_token_json(
            app.clone(),
            &state.paths.device_authorization,
            "client_id=device-public&scope=api".to_string(),
        )
        .await;
        let device_code = json["device_code"].as_str().unwrap().to_string();
        let user_code = json["user_code"].as_str().unwrap().to_string();
        assert!(device_code.starts_with("dc_"));
        // 128-bit device secret (`dc_` + 22 base64url chars), independent of the user code.
        assert_eq!(device_code.len(), 3 + 22);
        assert!(user_code.starts_with("QID-"));
        assert!(
            json["verification_uri"]
                .as_str()
                .unwrap()
                .ends_with("/oauth2/device")
        );
        issued.push((device_code, user_code));
    }
    let (device_1, user_1) = &issued[0];
    let (device_2, user_2) = &issued[1];
    assert_ne!(device_2, device_1);
    assert_ne!(user_2, user_1);
    let fragment_1 = user_1.strip_prefix("QID-").unwrap();
    let fragment_2 = user_2.strip_prefix("QID-").unwrap();
    assert!(!device_2.contains(fragment_1));
    assert!(!device_1.contains(fragment_2));
}

#[tokio::test]
async fn device_authorization_refuses_credentials_a_client_must_not_use() {
    let mut config = test_helpers::test_config();
    enable_device_authorization(&mut config);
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
    enable_device_authorization(&mut config);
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
    let disabled_app = app_with_config(disabled_config, &state);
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
    enable_device_authorization(&mut config);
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
    enable_device_authorization(&mut config);
    let (app, _, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&device_test_client("device-verify-id", "device-verify"))
        .await
        .unwrap();

    let device_response = post_form(
        app.clone(),
        &state.paths.device_authorization,
        "client_id=device-verify&scope=api",
    )
    .await;
    assert_eq!(device_response.headers()["cache-control"], "no-store");
    let json = json_body(device_response).await;
    let user_code = json["user_code"].as_str().unwrap();
    let verification_uri = json["verification_uri"].as_str().unwrap();
    let complete_uri = json["verification_uri_complete"].as_str().unwrap();
    assert!(complete_uri.contains(user_code));

    // The bare URI serves code entry, not grant creation.
    let entry = get_response(app.clone(), verification_uri).await;
    assert_eq!(entry.status(), StatusCode::OK);
    assert_eq!(entry.headers()["cache-control"], "no-store");
    assert_eq!(entry.headers()["content-type"], "text/html; charset=utf-8");

    // The complete URI reaches the approval interaction for the grant.
    let page = get_response(app.clone(), complete_uri).await;
    assert_eq!(page.status(), StatusCode::OK);
    assert_eq!(page.headers()["cache-control"], "no-store");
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
    assert_eq!(missing.headers()["cache-control"], "no-store");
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
    enable_device_authorization(&mut config);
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
    let disabled_app = app_with_config(disabled_config, &state);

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
    let session = create_session(&state, "device-flag-user", (60, 24), &[]).await;
    let cookie_name = &state.config.realms[0].sessions.browser.cookie_name;
    let approval_body = device_decision(&authorization);
    let disabled_approval = approve(
        disabled_app,
        &state.paths.device_authorization,
        cookie_name,
        &session.id,
        approval_body.clone(),
    )
    .await;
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
    let approved = approve(
        app,
        &state.paths.device_authorization,
        cookie_name,
        &session.id,
        approval_body,
    )
    .await;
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
    enable_device_authorization(&mut config);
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

    let first = create_session(&state, "device-approver-one", (60, 24), &[]).await;
    let second = create_session(&state, "device-approver-two", (60, 24), &[]).await;
    assert!(state.repo.get_session(&second.id).await.unwrap().is_some());

    let cookie_name = &state.config.realms[0].sessions.browser.cookie_name;
    let approval_body = device_decision(&authorization);

    let first_response = approve(
        app.clone(),
        &state.paths.device_authorization,
        cookie_name,
        &first.id,
        approval_body.clone(),
    )
    .await;
    assert_eq!(first_response.status(), StatusCode::OK);
    let first_grant = state
        .repo
        .get_device_authorization_grant_by_user_code(&user_code)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first_grant.user_id.as_deref(), Some("device-approver-one"));

    let second_response = approve(
        app.clone(),
        &state.paths.device_authorization,
        cookie_name,
        &second.id,
        approval_body,
    )
    .await;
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
