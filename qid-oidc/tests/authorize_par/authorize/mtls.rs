use super::super::*;

#[tokio::test]
async fn mtls_qid_side_assertion_contract_round_trip_and_mismatch_reject() {
    // Qid-side RFC 8705 assertion contract for a non-browser client:
    // `tls_client_auth` against the `mtls_certificate_thumbprints` allowlist
    // issues a `cnf.x5t#S256`-bound token; introspection returns the
    // confirmation value without a certificate; UserInfo accepts the
    // matching asserted thumbprint and rejects a mismatch for the same token.
    // This hermetic Axum-oneshot test constructs the PEP-adapter assertion
    // with qid's own test signer and sends its headers directly. It proves
    // qid behavior after adapter metadata is supplied, not certificate
    // extraction at a TLS terminator or external-adapter interoperability.
    const REGISTERED_THUMBPRINT: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    const OTHER_THUMBPRINT: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";

    fn adapter_auth(state: &SharedState<SqlRepository>, thumbprint: &str, label: &str) -> String {
        let now = util::now_seconds();
        let mut extra = HashMap::new();
        extra.insert(
            "x5t#S256".to_string(),
            serde_json::Value::String(thumbprint.to_string()),
        );
        state
            .signer
            .sign(&JwtClaims {
                iss: Some("https://id.example.com".to_string()),
                sub: Some("egress-main".to_string()),
                aud: Some(Audience::single("qid-pep-adapter".to_string())),
                exp: Some((now + 60) as usize),
                nbf: Some((now - 5) as usize),
                iat: Some(now as usize),
                jti: Some(format!("mtls-generic-{label}-{now}")),
                extra,
            })
            .unwrap()
    }

    let userinfo_url = format!(
        "{}{}",
        "https://id.example.com",
        qid_core::config::ServerPaths::default().userinfo
    );
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.mtls.enabled = true;
    config.realms[0].protocols.oauth.resource_servers = vec![OAuthResourceServerConfig {
        audience: "api://userinfo".to_string(),
        resources: vec![userinfo_url.clone()],
        scopes: Vec::new(),
        introspection_client_ids: vec!["introspection-client".to_string()],
        token_exchange_requester_client_ids: Vec::new(),
        require_sender_constraint: false,
        high_risk: false,
    }];
    config.realms[0].pep_registrations.enabled = true;
    config.realms[0].pep_registrations.registrations = vec![PepRegistrationConfig {
        name: "egress-main".to_string(),
        audience: Some("qid-pep-adapter".to_string()),
        capabilities: Vec::new(),
        assertion: Default::default(),
        decision: Default::default(),
        auth: Default::default(),
    }];
    let (app, state) = setup_with_config(config).await;
    for (id, client_id, auth_method, secret, thumbprints) in [
        (
            "mtls-client-id",
            "mtls-client",
            "tls_client_auth",
            None::<&str>,
            vec![REGISTERED_THUMBPRINT.to_string()],
        ),
        (
            "introspection-client-id",
            "introspection-client",
            "client_secret_post",
            Some("secret"),
            Vec::<String>::new(),
        ),
    ] {
        state
            .repo
            .create_client(&Client {
                id: id.to_string(),
                client_id: client_id.to_string(),
                client_type: ClientType::Confidential,
                token_endpoint_auth_method: auth_method.to_string(),
                client_secret_hash: secret.map(qid_core::util::client_secret_hash),
                mtls_certificate_thumbprints: thumbprints,
                redirect_uris: Vec::new(),
                grant_types: vec!["client_credentials".to_string()],
                post_logout_redirect_uris: Vec::new(),
                ..test_client()
            })
            .await
            .unwrap();
    }

    let token_form = format!(
        "grant_type=client_credentials&client_id=mtls-client&scope=openid%20profile%20email&resource={}",
        urlencoding::encode(&userinfo_url)
    );
    let token_request = |auth: String, thumbprint: &str| {
        Request::builder()
            .method(Method::POST)
            .uri(state.paths.token.clone())
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("x-qid-pep-adapter-authorization", format!("Bearer {auth}"))
            .header("x-qid-mtls-x5t-s256", thumbprint)
            .body(Body::from(token_form.clone()))
            .unwrap()
    };

    // Round-trip: the allowlisted thumbprint issues a `cnf`-bound token.
    let response = app
        .clone()
        .oneshot(token_request(
            adapter_auth(&state, REGISTERED_THUMBPRINT, "issue"),
            REGISTERED_THUMBPRINT,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    assert_eq!(json["token_type"], "Bearer");
    let access_token = json["access_token"].as_str().unwrap().to_string();
    let issued = state
        .signer
        .decode_signature_only(&access_token)
        .unwrap()
        .claims;
    assert_eq!(
        issued.extra["cnf"]["x5t#S256"],
        serde_json::Value::String(REGISTERED_THUMBPRINT.to_string())
    );
    assert!(issued.extra["cnf"].get("jkt").is_none());

    // A thumbprint outside the allowlist is rejected with the current
    // client-authentication error.
    let rejected = app
        .clone()
        .oneshot(token_request(
            adapter_auth(&state, OTHER_THUMBPRINT, "issue-reject"),
            OTHER_THUMBPRINT,
        ))
        .await
        .unwrap();
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);

    // Introspection authenticates as the resource server and returns the
    // confirmation value without the token certificate.
    let introspection = post_form(
        app.clone(),
        state.paths.introspect.clone(),
        &format!(
            "token={}&client_id=introspection-client&client_secret=secret",
            urlencoding::encode(&access_token)
        ),
    )
    .await;
    assert_eq!(introspection.status(), StatusCode::OK);
    let inspected = json_body(introspection).await;
    assert_eq!(inspected["active"], true);
    assert_eq!(inspected["client_id"], "mtls-client");
    assert_eq!(
        inspected["cnf"]["x5t#S256"],
        serde_json::Value::String(REGISTERED_THUMBPRINT.to_string())
    );

    // Consumption: the same bound token at UserInfo with Bearer presentation.
    let userinfo_request = |auth: String, thumbprint: &str| {
        Request::builder()
            .method(Method::GET)
            .uri(state.paths.userinfo.clone())
            .header("Authorization", format!("Bearer {access_token}"))
            .header("x-qid-pep-adapter-authorization", format!("Bearer {auth}"))
            .header("x-qid-mtls-x5t-s256", thumbprint)
            .body(Body::empty())
            .unwrap()
    };
    let matched = app
        .clone()
        .oneshot(userinfo_request(
            adapter_auth(&state, REGISTERED_THUMBPRINT, "userinfo-match"),
            REGISTERED_THUMBPRINT,
        ))
        .await
        .unwrap();
    assert_eq!(matched.status(), StatusCode::OK);
    assert_eq!(json_body(matched).await["sub"], "service:mtls-client");

    // The same token with a mismatched asserted peer thumbprint is rejected.
    let mismatched = app
        .clone()
        .oneshot(userinfo_request(
            adapter_auth(&state, OTHER_THUMBPRINT, "userinfo-mismatch"),
            OTHER_THUMBPRINT,
        ))
        .await
        .unwrap();
    assert_eq!(mismatched.status(), StatusCode::UNAUTHORIZED);
    let denied = json_body(mismatched).await;
    assert_eq!(denied["error"], "invalid_token");
    assert!(denied.get("sub").is_none());
}
