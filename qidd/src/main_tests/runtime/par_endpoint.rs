use super::*;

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
