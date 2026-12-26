use super::common::*;

fn device_decision(authorization: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "grant_id": qid_core::util::sha256_base64url(authorization["device_code"].as_str().unwrap()),
        "user_code": authorization["user_code"]
    })
}

async fn create_session(
    state: &SharedState<SqlRepository>,
    user_id: &str,
    lifetime: (u64, u64),
    amr: &[String],
) -> qid_core::models::Session {
    SessionManager::new(state.repo.clone(), lifetime.0, lifetime.1)
        .create("test", user_id, "password", amr)
        .await
        .unwrap()
}

fn app_with_config(config: QidConfig, state: &SharedState<SqlRepository>) -> Router {
    let state = Arc::new(
        SharedState::new(
            config,
            state.repo.clone(),
            state.signer.clone(),
            state.jwks.clone(),
        )
        .unwrap(),
    );
    qid_oauth::routes(&state.paths, state.config.server.max_dcr_request_bytes).with_state(state)
}

async fn approve(
    app: Router,
    path: &str,
    cookie_name: &str,
    session_id: &str,
    body: serde_json::Value,
) -> axum::response::Response {
    decide(app, path, "approve", cookie_name, session_id, body).await
}

async fn deny(
    app: Router,
    path: &str,
    cookie_name: &str,
    session_id: &str,
    body: serde_json::Value,
) -> axum::response::Response {
    decide(app, path, "deny", cookie_name, session_id, body).await
}

async fn decide(
    app: Router,
    path: &str,
    decision: &str,
    cookie_name: &str,
    session_id: &str,
    body: serde_json::Value,
) -> axum::response::Response {
    app.oneshot(
        Request::builder()
            .method(Method::POST)
            .uri(format!("{path}/{decision}"))
            .header("Content-Type", "application/json")
            .header("Cookie", format!("{cookie_name}={session_id}"))
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
    .unwrap()
}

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

fn enable_device_authorization(config: &mut QidConfig) {
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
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

mod authorization;
mod binding;
mod ciba;
mod polling;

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

async fn bound_grant_client_mismatch(ciba: bool) {
    let mut config = test_helpers::test_config();
    enable_device_authorization(&mut config);
    config.realms[0].protocols.oauth.ciba.enabled = true;
    config.realms[0].protocols.oauth.private_key_jwt.enabled = true;
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://bound", &["read", "openid"], "unused")];
    let (app, token_path, state) = setup_with_config(config).await;
    let client_b_id = if ciba {
        "mismatch-ciba-b"
    } else {
        "mismatch-b"
    };
    let client_b = if ciba {
        ciba_client(client_b_id)
    } else {
        device_test_client("mismatch-b-id", client_b_id)
    };
    state.repo.create_client(&client_b).await.unwrap();
    let grant_type = if ciba {
        "urn:openid:params:grant-type:ciba"
    } else {
        "urn:ietf:params:oauth:grant-type:device_code"
    };
    let mut attacker = base_test_client(
        "attacker-a",
        ClientType::Confidential,
        "client_secret_basic",
        vec![grant_type.to_string()],
    );
    attacker.client_secret_hash = Some(qid_core::util::client_secret_hash("secret"));
    state.repo.create_client(&attacker).await.unwrap();
    if !ciba {
        let mut pkjwt_attacker = private_key_jwt_client("mismatch-pkjwt");
        pkjwt_attacker.grant_types.push(grant_type.to_string());
        state.repo.create_client(&pkjwt_attacker).await.unwrap();
    }
    let (user_id, email) = if ciba {
        ("mismatch-ciba-user", "mismatch-ciba@example.com")
    } else {
        ("mismatch-user", "mismatch@example.com")
    };
    state
        .repo
        .create_user(&verified_user(user_id, email))
        .await
        .unwrap();

    let (initiation_path, initiation) = if ciba {
        (
            &state.paths.backchannel_authentication,
            format!(
                "client_id={client_b_id}&client_secret=secret&login_hint={}&scope=read%20openid&resource=https%3A%2F%2Fapi.example.com%2Fbound",
                urlencoding::encode(email)
            ),
        )
    } else {
        (
            &state.paths.device_authorization,
            format!(
                "client_id={client_b_id}&scope=read%20openid&resource=https%3A%2F%2Fapi.example.com%2Fbound"
            ),
        )
    };
    let authorize = post_form(app.clone(), initiation_path, initiation).await;
    assert_eq!(authorize.status(), StatusCode::OK);
    let authorization = json_body(authorize).await;
    let secret = authorization[if ciba { "auth_req_id" } else { "device_code" }]
        .as_str()
        .unwrap()
        .to_string();
    let secret_hash = util::sha256_base64url(&secret);

    let lifetime = if ciba { (15, 1) } else { (60, 24) };
    let amr = if ciba {
        Vec::new()
    } else {
        vec!["password".to_string()]
    };
    let session = create_session(&state, user_id, lifetime, &amr).await;
    let approval = if ciba {
        serde_json::json!({ "auth_req_id": secret, "user_id": user_id })
    } else {
        device_decision(&authorization)
    };
    assert_eq!(
        approve(
            app.clone(),
            initiation_path,
            &state.config.realms[0].sessions.browser.cookie_name,
            &session.id,
            approval,
        )
        .await
        .status(),
        StatusCode::OK
    );

    // Confidential attacker A authenticates validly as itself but names B's
    // grant: both Basic and private_key_jwt attempts must fail unconsumed.
    let poll = if ciba {
        format!("grant_type={grant_type}&client_id={client_b_id}&auth_req_id={secret}")
    } else {
        format!("grant_type={grant_type}&client_id={client_b_id}&device_code={secret}")
    };
    let basic_attack = token_with_headers(
        app.clone(),
        &token_path,
        vec![(
            "Authorization",
            format!("Basic {}", basic_auth_header("attacker-a", "secret")),
        )],
        poll.clone(),
    )
    .await;
    assert_eq!(basic_attack.status(), StatusCode::UNAUTHORIZED);
    if !ciba {
        let assertion = build_client_assertion("mismatch-pkjwt", "mismatch-pkjwt-1");
        let pkjwt_attack = token_with_headers(
            app.clone(),
            &token_path,
            vec![],
            format!(
                "{poll}&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion={assertion}"
            ),
        )
        .await;
        assert_eq!(pkjwt_attack.status(), StatusCode::UNAUTHORIZED);
    }
    let consumed = if ciba {
        state
            .repo
            .get_backchannel_authentication_grant(&secret_hash)
            .await
            .unwrap()
            .expect("mismatched attempts must leave the grant stored")
            .consumed
    } else {
        state
            .repo
            .get_device_authorization_grant(&secret_hash)
            .await
            .unwrap()
            .expect("mismatched attempts must leave the grant stored")
            .consumed
    };
    assert!(
        !consumed,
        "client mismatch must not consume another client's grant"
    );

    // B's own polling still redeems the approved, resource-bound grant.
    let redemption = if ciba {
        format!(
            "grant_type={grant_type}&client_id={client_b_id}&client_secret=secret&auth_req_id={secret}"
        )
    } else {
        format!("grant_type={grant_type}&client_id={client_b_id}&device_code={secret}")
    };
    let token = post_token_json(app.clone(), &token_path, redemption).await;
    assert_eq!(token["scope"], "read openid");
    let claims = decode_claims(&state, token["access_token"].as_str().unwrap());
    assert_eq!(claims.aud, Some(Audience::Single("api://bound".into())));
    assert_eq!(
        claims.extra["resource"],
        serde_json::json!(["https://api.example.com/bound"])
    );
    if ciba {
        let id_token = decode_claims(&state, token["id_token"].as_str().unwrap());
        assert_eq!(id_token.aud, Some(Audience::Single(client_b_id.into())));
    }
}

#[tokio::test]
async fn client_mismatch_cannot_redeem_bound_grant() {
    for ciba in [false, true] {
        bound_grant_client_mismatch(ciba).await;
    }
}

async fn default_scope_tokenization_flow(ciba: bool) {
    let mut config = test_helpers::test_config();
    if ciba {
        config.realms[0].protocols.oauth.ciba.enabled = true;
        config.realms[0].protocols.oidc.default_scope = "read openid".to_string();
    } else {
        enable_device_authorization(&mut config);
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

    let session = create_session(&state, &format!("{client_id}-user"), (15, 1), &[]).await;
    let approval = if ciba {
        serde_json::json!({"auth_req_id": secret, "user_id": format!("{client_id}-user")})
    } else {
        device_decision(&authorization)
    };
    assert_eq!(
        approve(
            app.clone(),
            &initiation_path,
            &state.config.realms[0].sessions.browser.cookie_name,
            &session.id,
            approval,
        )
        .await
        .status(),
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
async fn omitted_scope_tokenizes_configured_default_for_both_grant_types() {
    for ciba in [false, true] {
        default_scope_tokenization_flow(ciba).await;
    }
}

async fn mtls_bound_polling_flow(ciba: bool) {
    const THUMBPRINT_A: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    const THUMBPRINT_B: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB";
    let mut config = test_helpers::test_config();
    enable_device_authorization(&mut config);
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

    let session = create_session(&state, &format!("{client_id}-user"), (15, 1), &[]).await;
    let approval = if ciba {
        serde_json::json!({"auth_req_id": secret, "user_id": format!("{client_id}-user")})
    } else {
        device_decision(&authorization)
    };
    assert_eq!(
        approve(
            app.clone(),
            &initiation_path,
            &state.config.realms[0].sessions.browser.cookie_name,
            &session.id,
            approval,
        )
        .await
        .status(),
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
async fn mtls_polling_binds_registered_thumbprint_for_both_grant_types() {
    for ciba in [false, true] {
        mtls_bound_polling_flow(ciba).await;
    }
}
