use super::*;

#[tokio::test]
async fn shared_signal_shutdown_releases_repository_before_close() {
    use qid_crypto::LocalSigner;

    let (_state_dir, repo) = test_repo("shared-signal-shutdown").await;
    let mut config = minimal_config();
    config.profile = DeploymentProfile::EdgePep;
    assert!(optional_protocol_route_surfaces(&config).ssf);
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret"));
    let state: AppState = Arc::new(
        SharedState::new(config.clone(), repo.clone(), signer, json!({}))
            .expect("state should initialize"),
    );
    let publishers = install_shared_signal_publishers(&config, &state);
    assert_eq!(publishers.len(), 2);
    drop(state);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(RUNTIME_SHUTDOWN_TIMEOUT_SECS);
    for publisher in publishers {
        publisher.shutdown_until(deadline).await;
    }

    assert_eq!(
        Arc::strong_count(&repo),
        1,
        "publishers must release AppState"
    );
    let repo = Arc::try_unwrap(repo).unwrap_or_else(|_| panic!("repository is still referenced"));
    repo.close().await.expect("storage should close cleanly");
}

#[tokio::test]
async fn discovered_par_endpoint_preserves_authorize_parameters() {
    use axum::{
        Form,
        body::Body,
        http::{Request, StatusCode, Uri, header},
    };
    use qid_core::{
        models::{PasswordCredential, Session},
        util::{now_seconds, sha256_base64url},
    };
    use tower::ServiceExt;

    const SECRET: &str = "par-client-fixture";
    const VERIFIER: &str = "par-test-pkce-verifier-123456789012345678901";
    const NONCE: &str = "café + tea";
    const RESOURCE: &str = "https://api.example.com/orders";
    const PASSWORD_ACR: &str = "urn:qid:acr:password";
    const OTHER_ACR: &str = "urn:qid:acr:phishing-resistant";
    const FORM: &str = "application/x-www-form-urlencoded";

    let mut config = minimal_config();
    config.server.paths.par = "/test/pushed-request".into();
    config.realms[0].protocols.oauth.par.enabled = true;
    config.realms[0].protocols.oauth.resource_servers.push(
        qid_core::config::OAuthResourceServerConfig {
            audience: "orders-api".into(),
            resources: vec![RESOURCE.into()],
            scopes: Vec::new(),
            introspection_client_ids: Vec::new(),
            token_exchange_requester_client_ids: Vec::new(),
            require_sender_constraint: false,
            high_risk: false,
        },
    );
    config.realms[0].clients.push(StaticClientConfig {
        client_id: "web".into(),
        id: None,
        client_type: ClientType::Confidential,
        token_endpoint_auth_method: "client_secret_post".into(),
        client_secret: Some(SECRET.into()),
        client_secret_hash: None,
        mtls_certificate_thumbprints: Vec::new(),
        jwks: qid_core::models::default_client_jwks(),
        redirect_uris: vec!["https://app.example.com/callback".into()],
        grant_types: vec!["authorization_code".into()],
    });
    let (state_dir, repo) = test_repo("par-authorize").await;
    seed_configured_realms_and_clients(&repo, &config, &state_dir.path().join("qid.yaml"))
        .await
        .unwrap();
    repo.create_user(&User {
        id: "par-user".into(),
        realm_id: "corp".into(),
        email: Some("par@example.com".into()),
        email_verified: true,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    repo.store_password_credential(&PasswordCredential {
        user_id: "par-user".into(),
        hash: qid_crypto::hash_password_with_params(
            "par-test-password",
            &qid_crypto::Argon2idParams::new(8, 1, 1),
        )
        .unwrap(),
        algorithm: "argon2id".into(),
    })
    .await
    .unwrap();
    let now = now_seconds();
    repo.create_session(&Session {
        id: "par-browser-session".into(),
        realm_id: "corp".into(),
        user_id: "par-user".into(),
        auth_time: now - 60,
        acr: Some(PASSWORD_ACR.into()),
        amr: vec!["pwd".into()],
        idle_expires_at: now + 3600,
        absolute_expires_at: now + 3600,
        revoked: false,
        created_at: now - 60,
        cnf: None,
    })
    .await
    .unwrap();
    let signer = Arc::new(qid_crypto::LocalSigner::from_secret(
        "test",
        b"test-secret-for-tests",
    ));
    let state = Arc::new(SharedState::new(config.clone(), repo, signer, json!({})).unwrap());
    let paths = &state.paths;
    let routes =
        qid_oidc::routes(paths).merge(oauth_routes(paths, config.server.max_dcr_request_bytes));
    let app = merge_optional_protocol_routes(routes, &config, &state).with_state(state.clone());
    let metadata = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-authorization-server/realms/corp")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(metadata.status(), StatusCode::OK);
    let metadata = response_json(metadata).await;
    let par_endpoint = metadata["pushed_authorization_request_endpoint"]
        .as_str()
        .unwrap();
    let authorize_endpoint = metadata["authorization_endpoint"].as_str().unwrap();
    let cookie = format!(
        "{}=par-browser-session",
        state.realm("corp").unwrap().browser_session.cookie_name,
    );
    let essential_acr =
        |acr| json!({"id_token":{"acr":{"essential":true,"value":acr}}}).to_string();
    let push = async |form: bool, overrides: serde_json::Value| {
        let mut params = json!({
            "client_id":"web", "client_secret":SECRET, "response_type":"code",
            "redirect_uri":"https://app.example.com/callback", "scope":"openid profile",
            "nonce":NONCE, "state":NONCE, "code_challenge":sha256_base64url(VERIFIER),
            "code_challenge_method":"S256", "resource":RESOURCE,
            "max_age":u64::MAX, "acr_values":OTHER_ACR, "claims":essential_acr(PASSWORD_ACR)
        });
        params
            .as_object_mut()
            .unwrap()
            .extend(overrides.as_object().unwrap().clone());
        let (content_type, body) = if form {
            let fields: BTreeMap<_, _> = params
                .as_object()
                .unwrap()
                .iter()
                .map(|(name, value)| {
                    (
                        name,
                        value
                            .as_str()
                            .map_or_else(|| value.to_string(), str::to_owned),
                    )
                })
                .collect();
            (
                "application/x-www-form-urlencoded; charset=UTF-8",
                Form(fields).into_response().into_body(),
            )
        } else {
            ("application/json", Body::from(params.to_string()))
        };
        let pushed = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(par_endpoint)
                    .header(header::CONTENT_TYPE, content_type)
                    .body(body)
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = pushed.status();
        let pushed = response_json(pushed).await;
        assert_eq!(status, StatusCode::CREATED, "{pushed}");
        assert!(pushed["expires_in"].as_u64().is_some_and(|ttl| ttl > 0));
        let reference = pushed["request_uri"].as_str().unwrap();
        let stored = state
            .repo
            .get_par_request(reference)
            .await
            .unwrap()
            .unwrap();
        assert!(stored.params_json.get("client_secret").is_none());
        assert!(stored.params_json.get("request_uri").is_none());
        format!("{authorize_endpoint}?client_id=web&request_uri={reference}")
    };
    let authorize = async |uri: String, login: bool| {
        let mut request = Request::builder().uri(uri).header(header::COOKIE, &cookie);
        let body = if login {
            request = request.method("POST").header(header::CONTENT_TYPE, FORM);
            Body::from("email=par%40example.com&password=par-test-password")
        } else {
            Body::empty()
        };
        app.clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap()
    };

    for form in [false, true] {
        // The essential claim matches the session. Voluntary acr_values do not block reuse.
        let authorized = authorize(push(form, json!({})).await, false).await;
        assert_eq!(authorized.status(), StatusCode::TEMPORARY_REDIRECT);
        let location: Uri = authorized.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        let code = location
            .query()
            .unwrap()
            .split('&')
            .find_map(|field| field.strip_prefix("code="))
            .unwrap();
        let tokens = app.clone().oneshot(Request::builder().method("POST").uri(&paths.token)
                .header(header::CONTENT_TYPE, FORM).body(Body::from(format!(
                    "grant_type=authorization_code&client_id=web&client_secret={SECRET}&code={code}&code_verifier={VERIFIER}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback"
                ))).unwrap()).await.unwrap();
        let status = tokens.status();
        let tokens = response_json(tokens).await;
        assert_eq!(status, StatusCode::OK, "{tokens}");
        assert_eq!(jwt_payload(&tokens["id_token"])["nonce"], NONCE);
        assert_eq!(jwt_payload(&tokens["access_token"])["aud"], "orders-api");

        // Each parameter independently prevents reuse of the same active session.
        for overrides in [
            json!({"prompt":"login"}),
            json!({"max_age":0}),
            json!({"claims":essential_acr(OTHER_ACR)}),
        ] {
            let challenged = authorize(push(form, overrides.clone()).await, false).await;
            assert_eq!(challenged.status(), StatusCode::OK, "{overrides}");
            let login = response_json(challenged).await;
            assert_eq!(login["challenge"], "login_required");
            assert_eq!(login["state"], NONCE);
        }

        // Unlike session reuse, the password flow rejects a mismatched acr_values list.
        let denied = authorize(push(form, json!({})).await, true).await;
        assert_eq!(denied.status(), StatusCode::TEMPORARY_REDIRECT);
        let location = denied.headers()[header::LOCATION].to_str().unwrap();
        assert!(
            location.contains("error=unmet_authentication_requirements"),
            "{location}"
        );
    }
}

/// The `oid4vci-jwt-vc-json` sample's public `wallet-app` completes a
/// PAR-pushed signed request object through authorize to an
/// authorization-code outcome.
///
/// The sample keeps `require_signed_request_object` and
/// `require_pushed_authorization_requests` on, and `wallet-app` stays a
/// public client with no secret: the test provisions an ephemeral ES256
/// wallet key in memory (only its public JWK reaches the seeded client
/// record, mirroring the inline-`jwks` provisioning documented in the
/// sample). The wallet's private key never leaves this test. This covers
/// the PAR/authorize/code path for the sample's flow only; it claims no
/// broader OIDC or OID4VCI conformance.
#[tokio::test]
async fn oid4vci_wallet_app_par_signed_request_object_issues_code() {
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode, Uri, header},
    };
    use qid_core::{
        models::{Session, User},
        tenant::RealmId,
        util::{now_seconds, sha256_base64url},
    };
    use qid_crypto::jwt::sign_es256_jwt_with_jwk_header;
    use tower::ServiceExt;

    const VERIFIER: &str = "wallet-test-pkce-verifier-1234567890123456789";
    const STATE: &str = "wallet-state-123";
    const NONCE: &str = "wallet-nonce-456";
    const FORM: &str = "application/x-www-form-urlencoded";
    const ISSUER: &str = "https://id.example.com/realms/wallet";
    const REDIRECT_URI: &str = "https://wallet.example.com/callback";

    // Load the shipped sample unchanged: the regression must follow the
    // realm policies the sample declares, not a weakened copy.
    let sample_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../config/usecases/08-verifiable-credentials/oid4vci-jwt-vc-json.yaml");
    let mut config =
        QidConfig::from_files([&sample_path]).expect("OID4VCI sample config must load");
    let realm_index = config
        .realms
        .iter()
        .position(|realm| realm.id == "wallet")
        .expect("sample must declare the wallet realm");
    let realm = &config.realms[realm_index];
    assert!(
        realm
            .protocols
            .oidc
            .authorization_code
            .require_signed_request_object,
        "sample must keep signed request objects required"
    );
    assert!(
        realm.protocols.oauth.require_pushed_authorization_requests,
        "sample must keep pushed authorization requests required"
    );
    assert!(
        realm.protocols.oauth.par.enabled,
        "sample must keep the PAR endpoint enabled"
    );
    let wallet_index = realm
        .clients
        .iter()
        .position(|client| client.client_id == "wallet-app")
        .expect("sample must declare wallet-app");
    let wallet = &realm.clients[wallet_index];
    assert_eq!(wallet.client_type, ClientType::Public);
    assert_eq!(wallet.token_endpoint_auth_method, "none");
    let sample_keys = wallet.jwks["keys"]
        .as_array()
        .expect("sample wallet must declare its public JWK set");
    assert!(
        !sample_keys.is_empty(),
        "sample wallet JWKS placeholder must be replaced with the wallet's public key"
    );
    assert!(
        sample_keys.iter().all(|key| key.get("d").is_none()),
        "sample wallet JWKS must not contain private key material"
    );

    // Provision the ephemeral wallet key in an in-memory sample config
    // before seeding, matching the documented replacement of the public
    // JWK placeholder. Only the public key is configured; the private key
    // stays in this function's memory.
    let wallet_key = generate_es256("wallet-app-test-key").expect("wallet key");
    config.realms[realm_index].clients[wallet_index].jwks = serde_json::json!({
        "keys": [serde_json::to_value(&wallet_key.public_jwk).unwrap()]
    });

    let (_state_dir, repo) = test_repo("oid4vci-wallet-par").await;
    seed_configured_realms_and_clients(&repo, &config, &sample_path)
        .await
        .expect("sample realms and clients must seed");

    let stored = repo
        .get_client_by_client_id(&RealmId::from("wallet"), "wallet-app")
        .await
        .expect("seeded wallet-app lookup")
        .expect("seeded wallet-app must exist");
    assert_eq!(
        stored.jwks["keys"][0]["kid"], "wallet-app-test-key",
        "seeded record must carry the provisioned wallet key"
    );

    repo.create_user(&User {
        id: "wallet-user".into(),
        realm_id: "wallet".into(),
        email: Some("wallet@example.com".into()),
        email_verified: true,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .expect("wallet user must create");
    let now = now_seconds();
    repo.create_session(&Session {
        id: "wallet-browser-session".into(),
        realm_id: "wallet".into(),
        user_id: "wallet-user".into(),
        auth_time: now - 60,
        acr: Some("urn:qid:acr:password".into()),
        amr: vec!["pwd".into()],
        idle_expires_at: now + 3600,
        absolute_expires_at: now + 3600,
        revoked: false,
        created_at: now - 60,
        cnf: None,
    })
    .await
    .expect("wallet session must create");

    let signer = Arc::new(qid_crypto::LocalSigner::from_secret(
        "test",
        b"test-secret-for-tests",
    ));
    let state = Arc::new(SharedState::new(config.clone(), repo, signer, json!({})).unwrap());
    let paths = &state.paths;
    let routes =
        qid_oidc::routes(paths).merge(oauth_routes(paths, config.server.max_dcr_request_bytes));
    let app = merge_optional_protocol_routes(routes, &config, &state).with_state(state.clone());
    let cookie = format!(
        "{}=wallet-browser-session",
        state.realm("wallet").unwrap().browser_session.cookie_name,
    );

    // A public client pushes with `client_id` alone: any confidential
    // credential must fail.
    let secret_push = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(&state.paths.par)
                .header(header::CONTENT_TYPE, FORM)
                .body(Body::from(
                    "client_id=wallet-app&client_secret=not-a-secret&response_type=code",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        secret_push.status(),
        StatusCode::UNAUTHORIZED,
        "{}",
        String::from_utf8_lossy(&to_bytes(secret_push.into_body(), 64 * 1024).await.unwrap())
    );

    // Without the signed request object the realm policy must refuse to
    // push, even for the known public client.
    let bare_push = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(&state.paths.par)
                .header(header::CONTENT_TYPE, FORM)
                .body(Body::from(concat!(
                    "client_id=wallet-app&response_type=code",
                    "&redirect_uri=https%3A%2F%2Fwallet.example.com%2Fcallback",
                    "&scope=openid",
                    "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                    "&code_challenge_method=S256",
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bare_push.status(), StatusCode::BAD_REQUEST);
    assert!(
        String::from_utf8_lossy(&to_bytes(bare_push.into_body(), 64 * 1024).await.unwrap())
            .contains("signed request object is required for PAR")
    );

    // The wallet signs its authorization request with the ephemeral key.
    let request_object = sign_es256_jwt_with_jwk_header(
        wallet_key.private_pem.as_bytes(),
        &wallet_key.public_jwk,
        "oauth-authz-req+jwt",
        &serde_json::json!({
            "iss": "wallet-app",
            "sub": "wallet-app",
            "client_id": "wallet-app",
            "aud": ISSUER,
            "exp": now_seconds() + 300,
            "nbf": now_seconds(),
            "iat": now_seconds(),
            "jti": "wallet-request-1",
            "response_type": "code",
            "response_mode": "jwt",
            "redirect_uri": REDIRECT_URI,
            "scope": "openid",
            "resource": "https://id.example.com/vc/v1",
            "state": STATE,
            "nonce": NONCE,
            "code_challenge": sha256_base64url(VERIFIER),
            "code_challenge_method": "S256",
        }),
    )
    .expect("wallet request object must sign");
    let pushed = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(&state.paths.par)
                .header(header::CONTENT_TYPE, FORM)
                .body(Body::from(format!(
                    "client_id=wallet-app&request={request_object}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = pushed.status();
    let pushed = response_json(pushed).await;
    assert_eq!(status, StatusCode::CREATED, "{pushed}");
    assert!(pushed["expires_in"].as_u64().is_some_and(|ttl| ttl > 0));
    let request_uri = pushed["request_uri"].as_str().unwrap();
    let stored = state
        .repo
        .get_par_request(request_uri)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.client_id, "wallet-app");
    assert!(stored.params_json.get("client_secret").is_none());
    assert!(
        stored.params_json["request"]
            .as_str()
            .is_some_and(|request| !request.is_empty())
    );

    // Authorize the pushed request with the wallet's session: the flow
    // must complete with an authorization code.
    let authorized = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "{}?client_id=wallet-app&request_uri={request_uri}",
                    state.paths.authorize
                ))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(authorized.status(), StatusCode::TEMPORARY_REDIRECT);
    let location: Uri = authorized.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    // The sample enables JARM, so the authorization response (including
    // the code) arrives as a signed `response` JWT, not a plain query
    // `code` parameter. The JWT uses unreserved characters only, so the
    // raw query field decodes without URL-unescaping.
    let response = location
        .query()
        .unwrap()
        .split('&')
        .find_map(|field| field.strip_prefix("response="))
        .expect("authorize must issue a JARM response");
    let response_payload = jwt_payload(&serde_json::Value::String(response.to_string()));
    let code = response_payload["code"]
        .as_str()
        .expect("JARM response must carry a code");
    assert!(!code.is_empty());
    assert_eq!(response_payload["state"], STATE);
    assert_eq!(response_payload["iss"], ISSUER);

    // Redeem the code with PKCE as the public client (no secret). The
    // sample's VC resource servers are sender-constrained, so the token
    // request carries a DPoP proof from an ephemeral wallet key; the
    // private key stays in this test.
    let dpop_key = generate_es256("wallet-dpop-key").expect("DPoP key");
    let token_htu = format!(
        "{}{}",
        state.plan.public_base_url.trim_end_matches('/'),
        state.paths.token
    );
    let dpop_proof = |jti: &str, nonce: Option<&str>| {
        let mut claims = serde_json::json!({
            "jti": jti,
            "htm": "POST",
            "htu": token_htu,
            "iat": now_seconds(),
        });
        if let Some(nonce) = nonce {
            claims["nonce"] = serde_json::Value::String(nonce.to_string());
        }
        sign_es256_jwt_with_jwk_header(
            dpop_key.private_pem.as_bytes(),
            &dpop_key.public_jwk,
            "dpop+jwt",
            &claims,
        )
        .expect("DPoP proof must sign")
    };
    let token_body = format!(
        "grant_type=authorization_code&client_id=wallet-app&code={code}&redirect_uri=https%3A%2F%2Fwallet.example.com%2Fcallback&code_verifier={VERIFIER}"
    );
    let redeem = |proof: String| {
        let app = app.clone();
        let token_body = token_body.clone();
        async move {
            app.oneshot(
                Request::builder()
                    .method("POST")
                    .uri(&paths.token)
                    .header(header::CONTENT_TYPE, FORM)
                    .header("DPoP", proof)
                    .body(Body::from(token_body))
                    .unwrap(),
            )
            .await
            .unwrap()
        }
    };
    // The sample requires DPoP nonces, so the first proof draws the
    // `use_dpop_nonce` challenge and the retry answers it. Neither
    // attempt may consume the authorization code before proof succeeds.
    let challenged = redeem(dpop_proof("wallet-dpop-1", None)).await;
    assert_eq!(challenged.status(), StatusCode::BAD_REQUEST);
    let nonce = challenged
        .headers()
        .get("DPoP-Nonce")
        .and_then(|value| value.to_str().ok())
        .expect("DPoP nonce challenge header should be present")
        .to_string();
    let tokens = redeem(dpop_proof("wallet-dpop-2", Some(&nonce))).await;
    let status = tokens.status();
    let tokens = response_json(tokens).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    assert!(
        tokens["access_token"]
            .as_str()
            .is_some_and(|token| !token.is_empty())
    );
    assert_eq!(tokens["token_type"], "DPoP");
    assert_eq!(jwt_payload(&tokens["id_token"])["nonce"], NONCE);
    assert_eq!(jwt_payload(&tokens["id_token"])["iss"], ISSUER);
}
