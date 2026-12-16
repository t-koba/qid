use super::*;

#[tokio::test]
async fn discovery_metadata_advertises_refresh_token_expiration_types() {
    // draft-ietf-oauth-refresh-token-expiration-03 (work in progress): both
    // expiration types are always returned with every refresh token, so the
    // authorization-server metadata unconditionally advertises both.
    let (app, state) = setup().await;
    let metadata = get_json(
        app,
        state.paths.well_known_oauth_authorization_server.clone(),
        None,
    )
    .await;
    assert_eq!(
        metadata["refresh_token_expiration_types_supported"],
        serde_json::json!(["authorization", "token_timeout"])
    );
}

#[tokio::test]
async fn discovery_metadata_advertises_implemented_bearer_grants() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.federation.enabled = true;
    let (app, state) = setup_with_config(config).await;
    let metadata = get_json(
        app,
        state.paths.well_known_oauth_authorization_server.clone(),
        None,
    )
    .await;
    assert!(
        metadata
            .get("client_id_metadata_document_supported")
            .is_none()
    );
    let grant_types = metadata["grant_types_supported"].as_array().unwrap();
    assert!(grant_types.contains(&serde_json::json!(
        "urn:ietf:params:oauth:grant-type:token-exchange"
    )));
    assert!(grant_types.contains(&serde_json::json!(
        "urn:ietf:params:oauth:grant-type:jwt-bearer"
    )));
    assert!(grant_types.contains(&serde_json::json!(
        "urn:ietf:params:oauth:grant-type:saml2-bearer"
    )));
    let subject_token_types = metadata["subject_token_types_supported"]
        .as_array()
        .unwrap();
    assert!(
        subject_token_types.contains(&serde_json::json!("urn:ietf:params:oauth:token-type:jwt"))
    );
    assert!(
        subject_token_types.contains(&serde_json::json!("urn:ietf:params:oauth:token-type:saml2"))
    );
}

#[tokio::test]
async fn discovery_metadata_advertises_issued_acr_values() {
    let (app, state) = setup().await;
    let expected = serde_json::json!([
        "phr",
        "urn:qid:acr:password",
        "urn:qid:acr:totp",
        "urn:qid:acr:email_magic_link",
        "urn:qid:acr:ciba"
    ]);
    let root = get_json(
        app.clone(),
        state.paths.well_known_openid_configuration.clone(),
        None,
    )
    .await;
    assert_eq!(root["acr_values_supported"], expected);
    let realm = get_json(app, "/realms/test/.well-known/openid-configuration", None).await;
    assert_eq!(realm["acr_values_supported"], expected);
}

#[tokio::test]
async fn discovery_metadata_hides_disabled_oauth_endpoints() {
    let (app, state) = setup().await;
    let metadata = get_json(
        app.clone(),
        state.paths.well_known_oauth_authorization_server.clone(),
        None,
    )
    .await;
    assert!(
        metadata
            .get("pushed_authorization_request_endpoint")
            .is_none()
    );
    assert!(metadata.get("device_authorization_endpoint").is_none());
    assert!(
        metadata
            .get("backchannel_authentication_endpoint")
            .is_none()
    );
    assert!(metadata.get("registration_endpoint").is_none());
    assert!(metadata.get("registration_management_endpoint").is_none());
    assert!(metadata.get("introspection_endpoint").is_some());
    assert!(metadata.get("revocation_endpoint").is_some());

    let openid = get_json(app, &state.paths.well_known_openid_configuration, None).await;
    assert!(openid.get("device_authorization_endpoint").is_none());
    assert!(openid.get("registration_endpoint").is_none());
    assert_eq!(openid["backchannel_logout_supported"], true);
    assert_eq!(openid["frontchannel_logout_supported"], true);
}

#[tokio::test]
async fn discovery_advertises_only_the_enabled_introspection_signing_algorithm() {
    let (_, template) = setup().await;
    let key = generate_es256("introspection-discovery-test").unwrap();
    let signer = Arc::new(LocalSigner::from_ec_pem(&key.kid, key.private_pem.as_bytes()).unwrap());
    let jwks = serde_json::json!({"keys": [key.public_jwk]});
    for (enabled, signed_response_alg, expected) in [
        (false, IntrospectionSigningAlgorithm::Es256, None),
        (true, IntrospectionSigningAlgorithm::Rs256, None),
        (
            true,
            IntrospectionSigningAlgorithm::Es256,
            Some(serde_json::json!(["ES256"])),
        ),
    ] {
        let mut config = template.config.clone();
        let introspection = &mut config.realms[0].protocols.oauth.introspection;
        introspection.jwt_response = enabled;
        introspection.signed_response_alg = signed_response_alg;
        let state = Arc::new(
            SharedState::new(config, template.repo.clone(), signer.clone(), jwks.clone()).unwrap(),
        );
        let app = qid_oidc::routes(&state.paths).with_state(state.clone());
        let metadata = get_json(
            app,
            &state.paths.well_known_oauth_authorization_server,
            None,
        )
        .await;
        assert_eq!(
            metadata.get("introspection_signing_alg_values_supported"),
            expected.as_ref()
        );
        assert!(
            metadata
                .get("introspection_encryption_alg_values_supported")
                .is_none()
        );
        assert!(
            metadata
                .get("introspection_encryption_enc_values_supported")
                .is_none()
        );
    }
}

#[tokio::test]
async fn discovery_metadata_advertises_enabled_oauth_endpoints() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.par.enabled = true;
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    config.realms[0].protocols.oauth.ciba.enabled = true;
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .enabled = true;
    let (app, state) = setup_with_config(config).await;
    let metadata = get_json(
        app.clone(),
        state.paths.well_known_oauth_authorization_server.clone(),
        None,
    )
    .await;
    assert_eq!(
        metadata["pushed_authorization_request_endpoint"],
        "https://id.example.com/oauth2/par"
    );
    assert_eq!(
        metadata["device_authorization_endpoint"],
        "https://id.example.com/oauth2/device_authorization"
    );
    assert_eq!(
        metadata["backchannel_authentication_endpoint"],
        "https://id.example.com/oauth2/backchannel-authentication"
    );
    assert_eq!(
        metadata["registration_endpoint"],
        "https://id.example.com/oauth2/register"
    );
    assert_eq!(
        metadata["registration_management_endpoint"],
        "https://id.example.com/oauth2/register/:client_id"
    );
    let grant_types = metadata["grant_types_supported"].as_array().unwrap();
    assert!(grant_types.contains(&serde_json::json!(
        "urn:ietf:params:oauth:grant-type:device_code"
    )));
    assert!(grant_types.contains(&serde_json::json!("urn:openid:params:grant-type:ciba")));
}

#[tokio::test]
async fn discovery_metadata_omits_saml_bearer_when_federation_disabled() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.federation.enabled = false;
    let (app, state) = setup_with_config(config).await;
    let metadata = get_json(
        app,
        state.paths.well_known_oauth_authorization_server.clone(),
        None,
    )
    .await;
    let grant_types = metadata["grant_types_supported"].as_array().unwrap();
    assert!(!grant_types.contains(&serde_json::json!(
        "urn:ietf:params:oauth:grant-type:saml2-bearer"
    )));
    assert!(grant_types.contains(&serde_json::json!(
        "urn:ietf:params:oauth:grant-type:token-exchange"
    )));
    assert!(grant_types.contains(&serde_json::json!(
        "urn:ietf:params:oauth:grant-type:jwt-bearer"
    )));
    let subject_token_types = metadata["subject_token_types_supported"]
        .as_array()
        .unwrap();
    assert!(
        !subject_token_types.contains(&serde_json::json!("urn:ietf:params:oauth:token-type:saml2"))
    );
    assert!(
        subject_token_types.contains(&serde_json::json!("urn:ietf:params:oauth:token-type:jwt"))
    );
}

#[tokio::test]
async fn discovery_metadata_reflects_disabled_oidc_logout_channels() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oidc.logout.backchannel = false;
    config.realms[0].protocols.oidc.logout.frontchannel = false;
    let (app, state) = setup_with_config(config).await;
    let metadata = get_json(
        app.clone(),
        state.paths.well_known_openid_configuration.clone(),
        None,
    )
    .await;
    assert_eq!(metadata["backchannel_logout_supported"], false);
    assert_eq!(metadata["frontchannel_logout_supported"], false);

    let logout_request = Request::builder()
        .method(Method::GET)
        .uri(&state.paths.frontchannel_logout)
        .body(Body::empty())
        .unwrap();
    let logout_response = app.oneshot(logout_request).await.unwrap();
    assert_eq!(logout_response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn oidc_disabled_hides_openid_metadata_and_rejects_oidc_handlers() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oidc.enabled = false;
    let (app, state) = setup_with_config(config).await;

    let metadata_request = Request::builder()
        .method(Method::GET)
        .uri(&state.paths.well_known_openid_configuration)
        .body(Body::empty())
        .unwrap();
    let metadata_response = app.clone().oneshot(metadata_request).await.unwrap();
    assert_eq!(metadata_response.status(), StatusCode::BAD_REQUEST);

    let authorize_request = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            urlencoding::encode("https://app.example.com/callback"),
            util::sha256_base64url(PKCE_VERIFIER)
        ))
        .body(Body::empty())
        .unwrap();
    let authorize_response = app.clone().oneshot(authorize_request).await.unwrap();
    assert_eq!(authorize_response.status(), StatusCode::BAD_REQUEST);

    let userinfo_request = Request::builder()
        .method(Method::GET)
        .uri(&state.paths.userinfo)
        .body(Body::empty())
        .unwrap();
    let userinfo_response = app.clone().oneshot(userinfo_request).await.unwrap();
    assert_eq!(userinfo_response.status(), StatusCode::BAD_REQUEST);

    let logout_response = post_form(app, &state.paths.logout, "").await;
    assert_eq!(logout_response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn oidc_authorization_code_disabled_hides_authorize_metadata_and_rejects_authorize() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oidc.authorization_code.enabled = false;
    let (app, state) = setup_with_config(config).await;

    let metadata_request = Request::builder()
        .method(Method::GET)
        .uri(&state.paths.well_known_openid_configuration)
        .body(Body::empty())
        .unwrap();
    let metadata_response = app.clone().oneshot(metadata_request).await.unwrap();
    assert_eq!(metadata_response.status(), StatusCode::OK);
    let metadata = json_body(metadata_response).await;
    assert!(metadata.get("authorization_endpoint").is_none());
    assert!(
        !metadata["grant_types_supported"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("authorization_code"))
    );
    assert_eq!(metadata["response_types_supported"], serde_json::json!([]));

    let authorize_request = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            urlencoding::encode("https://app.example.com/callback"),
            util::sha256_base64url(PKCE_VERIFIER)
        ))
        .body(Body::empty())
        .unwrap();
    let authorize_response = app.oneshot(authorize_request).await.unwrap();
    assert_eq!(authorize_response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn discovery_metadata_advertises_mtls_auth_only_when_enabled() {
    let (_, state_disabled) = setup().await;
    let disabled_request = Request::builder()
        .method(Method::GET)
        .uri(&state_disabled.paths.well_known_oauth_authorization_server)
        .body(Body::empty())
        .unwrap();
    let disabled_response = qid_oidc::routes(&state_disabled.paths)
        .with_state(state_disabled.clone())
        .oneshot(disabled_request)
        .await
        .unwrap();
    let disabled_metadata = json_body(disabled_response).await;
    assert!(
        !disabled_metadata["token_endpoint_auth_methods_supported"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("tls_client_auth"))
    );

    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.mtls.enabled = true;
    let (app, state) = setup_with_config(config).await;
    let metadata = get_json(
        app,
        state.paths.well_known_oauth_authorization_server.clone(),
        None,
    )
    .await;
    let methods = metadata["token_endpoint_auth_methods_supported"]
        .as_array()
        .unwrap();
    assert!(methods.contains(&serde_json::json!("tls_client_auth")));
    assert!(methods.contains(&serde_json::json!("self_signed_tls_client_auth")));
}

#[tokio::test]
async fn cimd_code_round_trip_checks_current_metadata_and_exact_resource() {
    use qid_oauth::client_metadata::{MetadataError, with_document};
    const ID: &str = "https://app.example.com/client.json";
    const URI: &str = "https://app.example.com/callback";
    const RESOURCE: &str = "https://api.example.com/profile";
    const DOC: &[u8] = br#"{"client_id":"https://app.example.com/client.json","redirect_uris":["https://app.example.com/callback"]}"#;
    const CHANGED: &[u8] = br#"{"client_id":"https://app.example.com/client.json","redirect_uris":["https://app.example.com/new"]}"#;
    let mut config = test_helpers::test_config();
    let oauth = &mut config.realms[0].protocols.oauth;
    oauth.resource_servers.push(
        serde_json::from_value(serde_json::json!({
            "audience":"api://profile", "resources":[RESOURCE], "scopes":["read"]
        }))
        .unwrap(),
    );
    oauth.cimd_clients.push(
        serde_json::from_value(serde_json::json!({
            "client_id":ID,"resource":RESOURCE,"allowed_scopes":["read"],
            "address":"8.8.8.8","timeout_seconds":1,"max_bytes":1024
        }))
        .unwrap(),
    );
    let (app, state) = setup_with_config(config).await;
    let metadata = get_json(
        app.clone(),
        &state.paths.well_known_oauth_authorization_server,
        None,
    )
    .await;
    assert_eq!(metadata["client_id_metadata_document_supported"], true);
    create_browser_session(&state, "sid-cimd").await;
    let client = urlencoding::encode(ID);
    let redirect = urlencoding::encode(URI);
    let resource = urlencoding::encode(RESOURCE);
    let query = format!(
        "{}?client_id={client}&response_type=code&redirect_uri={redirect}&scope=read&resource={resource}&code_challenge={}&code_challenge_method=S256",
        state.paths.authorize,
        util::sha256_base64url(PKCE_VERIFIER)
    );
    let response = with_document(
        state.clone(),
        ID,
        Ok(DOC),
        get_uri(app.clone(), query, Some("__Host-qid=sid-cimd")),
    )
    .await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&response);
    assert!(location.starts_with(&format!("{URI}?")));
    let code = extract_query_param(&location, "code").unwrap();
    let redeem = async |doc, target: &str| {
        let body = format!(
            "grant_type=authorization_code&client_id={client}&code={}&redirect_uri={redirect}&code_verifier={PKCE_VERIFIER}&resource={}",
            urlencoding::encode(&code),
            urlencoding::encode(target)
        );
        with_document(
            state.clone(),
            ID,
            doc,
            post_form(app.clone(), &state.paths.token, &body),
        )
        .await
    };
    assert_eq!(
        redeem(Err(MetadataError::Transient), RESOURCE)
            .await
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        redeem(Ok(b"{}"), RESOURCE).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        redeem(Ok(CHANGED), RESOURCE).await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        redeem(Ok(DOC), &format!("{RESOURCE}/")).await.status(),
        StatusCode::BAD_REQUEST
    );
    let response = redeem(Ok(DOC), RESOURCE).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["scope"], "read");
    assert!(body.get("refresh_token").is_none() && body.get("id_token").is_none());
    let access =
        qid_oauth::endpoints::decode_access_token(&state, body["access_token"].as_str().unwrap())
            .await
            .unwrap();
    assert_eq!(access.client_id, ID);
    assert_eq!(access.user_id, "par-user");
    assert_eq!(access.aud, ["api://profile"]);
    assert_eq!(access.resource, [RESOURCE]);
    let replay = redeem(Ok(DOC), RESOURCE).await;
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(replay).await["error"], "invalid_grant");
}

#[tokio::test]
async fn cimd_boundary_only_round_trip_for_two_admitted_clients() {
    use qid_oauth::client_metadata::with_document;
    const RESOURCE: &str = "https://api.example.com/profile";
    const ID_A: &str = "https://a.example.com/client.json";
    const URI_A: &str = "https://a.example.com/callback";
    const DOC_A: &[u8] = br#"{"client_id":"https://a.example.com/client.json","redirect_uris":["https://a.example.com/callback"]}"#;
    const ID_B: &str = "https://b.example.com/client.json";
    const URI_B: &str = "https://b.example.com/callback";
    const DOC_B: &[u8] = br#"{"client_id":"https://b.example.com/client.json","redirect_uris":["https://b.example.com/callback"]}"#;
    let mut config = test_helpers::test_config();
    let oauth = &mut config.realms[0].protocols.oauth;
    oauth.resource_servers.push(
        serde_json::from_value(serde_json::json!({
            "audience": "api://profile", "resources": [RESOURCE], "scopes": ["read"]
        }))
        .unwrap(),
    );
    oauth.cimd_boundary = Some(
        serde_json::from_value(serde_json::json!({
            "allowed_host_suffixes": ["example.com"],
            "timeout_seconds": 1, "max_bytes": 4096,
            "resource": RESOURCE, "allowed_scopes": ["read"]
        }))
        .unwrap(),
    );
    assert!(
        oauth.cimd_clients.is_empty(),
        "boundary-only trust must not configure exact CIMD entries"
    );
    let (app, state) = setup_with_config(config).await;
    let metadata = get_json(
        app.clone(),
        &state.paths.well_known_oauth_authorization_server,
        None,
    )
    .await;
    assert_eq!(metadata["client_id_metadata_document_supported"], true);
    create_browser_session(&state, "sid-cimd-boundary").await;
    for (id, uri, doc) in [(ID_A, URI_A, DOC_A), (ID_B, URI_B, DOC_B)] {
        let client = urlencoding::encode(id);
        let redirect = urlencoding::encode(uri);
        let resource = urlencoding::encode(RESOURCE);
        let query = format!(
            "{}?client_id={client}&response_type=code&redirect_uri={redirect}&scope=read&resource={resource}&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            util::sha256_base64url(PKCE_VERIFIER)
        );
        let response = with_document(
            state.clone(),
            id,
            Ok(doc),
            get_uri(app.clone(), query, Some("__Host-qid=sid-cimd-boundary")),
        )
        .await;
        assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
        let location = redirect_location(&response);
        assert!(location.starts_with(&format!("{uri}?")), "{id}: {location}");
        let code = extract_query_param(&location, "code").unwrap();
        let redeem = async |target: &str| {
            let body = format!(
                "grant_type=authorization_code&client_id={client}&code={}&redirect_uri={redirect}&code_verifier={PKCE_VERIFIER}&resource={}",
                urlencoding::encode(&code),
                urlencoding::encode(target)
            );
            with_document(
                state.clone(),
                id,
                Ok(doc),
                post_form(app.clone(), &state.paths.token, &body),
            )
            .await
        };
        assert_eq!(
            redeem(&format!("{RESOURCE}/")).await.status(),
            StatusCode::BAD_REQUEST,
            "{id} must require the exact boundary resource"
        );
        let response = redeem(RESOURCE).await;
        assert_eq!(response.status(), StatusCode::OK, "{id}");
        let body = json_body(response).await;
        assert_eq!(body["scope"], "read");
        assert!(body.get("refresh_token").is_none() && body.get("id_token").is_none());
        let access = qid_oauth::endpoints::decode_access_token(
            &state,
            body["access_token"].as_str().unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(access.client_id, id);
        assert_eq!(access.user_id, "par-user");
        assert_eq!(access.aud, ["api://profile"]);
        assert_eq!(access.resource, [RESOURCE]);
        let replay = redeem(RESOURCE).await;
        assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(replay).await["error"], "invalid_grant");
    }
}

#[tokio::test]
async fn discovery_metadata_advertises_configured_protected_resources() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    config.realms[0].protocols.oauth.mtls.enabled = true;
    config.realms[0].protocols.oauth.resource_servers = vec![
        OAuthResourceServerConfig {
            audience: "api://payments".to_string(),
            resources: vec!["https://api.example.com/payments".to_string()],
            scopes: vec!["payments".to_string()],
            introspection_client_ids: Vec::new(),
            token_exchange_requester_client_ids: Vec::new(),
            require_sender_constraint: true,
            high_risk: true,
        },
        OAuthResourceServerConfig {
            audience: "api://profile".to_string(),
            resources: vec!["https://api.example.com/profile".to_string()],
            scopes: vec!["profile".to_string()],
            introspection_client_ids: Vec::new(),
            token_exchange_requester_client_ids: Vec::new(),
            require_sender_constraint: false,
            high_risk: false,
        },
    ];
    let (app, state) = setup_with_config(config).await;

    let metadata = get_json(
        app.clone(),
        &state.paths.well_known_oauth_authorization_server,
        None,
    )
    .await;
    let protected_resources = metadata["protected_resources"].as_array().unwrap();
    assert!(protected_resources.contains(&serde_json::json!("api://payments")));
    assert!(protected_resources.contains(&serde_json::json!("https://api.example.com/payments")));

    let metadata = get_json(
        app.clone(),
        format!(
            "{}?resource={}",
            state.paths.well_known_oauth_protected_resource,
            urlencoding::encode("https://api.example.com/payments")
        ),
        None,
    )
    .await;
    assert_eq!(metadata["resource"], "https://api.example.com/payments");
    assert_eq!(metadata["audience"], "api://payments");
    assert_eq!(
        metadata["scopes_supported"],
        serde_json::json!(["payments"])
    );
    assert_eq!(metadata["sender_constrained_access_tokens"], true);
    assert_eq!(
        metadata["dpop_signing_alg_values_supported"],
        serde_json::json!(["ES256", "EdDSA", "RS256"])
    );
    assert_eq!(metadata["mtls_endpoint_aliases_supported"], true);

    let metadata = get_json(
        app.clone(),
        format!(
            "{}?audience={}",
            state.paths.well_known_oauth_protected_resource,
            urlencoding::encode("api://profile")
        ),
        None,
    )
    .await;
    assert_eq!(metadata["resource"], "https://api.example.com/profile");
    assert_eq!(metadata["sender_constrained_access_tokens"], false);

    let missing_response =
        get_uri(app, &state.paths.well_known_oauth_protected_resource, None).await;
    assert_eq!(missing_response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn path_issuer_single_realm_requires_scoped_discovery_metadata() {
    let mut config = test_helpers::test_config();
    config.realms[0].issuer = "https://id.example.com/realms/test".to_string();
    let (app, _state) = setup_with_config(config).await;

    let global_oidc_response =
        get_uri(app.clone(), "/.well-known/openid-configuration", None).await;
    assert_eq!(global_oidc_response.status(), StatusCode::BAD_REQUEST);

    let global_oauth_response =
        get_uri(app.clone(), "/.well-known/oauth-authorization-server", None).await;
    assert_eq!(global_oauth_response.status(), StatusCode::BAD_REQUEST);

    let metadata = get_json(
        app.clone(),
        "/realms/test/.well-known/openid-configuration",
        None,
    )
    .await;
    assert_eq!(metadata["issuer"], "https://id.example.com/realms/test");

    let metadata = get_json(
        app,
        "/.well-known/oauth-authorization-server/realms/test",
        None,
    )
    .await;
    assert_eq!(metadata["issuer"], "https://id.example.com/realms/test");
}

#[tokio::test]
async fn realm_scoped_discovery_metadata_supports_multi_realm() {
    let mut config = test_helpers::test_config();
    config.realms[0].issuer = "https://id.example.com/realms/test".to_string();
    let mut realm_b = config.realms[0].clone();
    realm_b.id = "realm-b".to_string();
    realm_b.issuer = "https://id.example.com/realms/realm-b".to_string();
    realm_b.protocols.oidc.session_management = true;
    realm_b.sessions.browser.cookie_name = "__Host-qid-realm-b".to_string();
    config.realms.push(realm_b);
    let (app, _state) = setup_with_config(config).await;

    let global_response = get_uri(app.clone(), "/.well-known/openid-configuration", None).await;
    assert_eq!(global_response.status(), StatusCode::BAD_REQUEST);

    let metadata = get_json(
        app.clone(),
        "/realms/realm-b/.well-known/openid-configuration",
        None,
    )
    .await;
    assert_eq!(metadata["issuer"], "https://id.example.com/realms/realm-b");
    assert_eq!(
        metadata["check_session_iframe"],
        "https://id.example.com/realms/realm-b/session/check"
    );

    let oauth_metadata = get_json(
        app.clone(),
        "/.well-known/oauth-authorization-server/realms/realm-b",
        None,
    )
    .await;
    assert_eq!(
        oauth_metadata["issuer"],
        "https://id.example.com/realms/realm-b"
    );

    let iframe_response = get_uri(app, "/realms/realm-b/session/check", None).await;
    assert_eq!(iframe_response.status(), StatusCode::OK);
    let iframe = iframe_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let iframe = String::from_utf8(iframe.to_vec()).unwrap();
    assert!(iframe.contains(r#"readCookie("__Host-qid-realm-b")"#));
}

#[tokio::test]
async fn ssf_requires_scoped_metadata_and_signed_set_events() {
    let mut config = test_helpers::test_config();
    config.realms[0].issuer = "https://id.example.com/realms/test".to_string();
    let (_base_app, state) = setup_with_config(config).await;
    let app = qid_oidc::shared_signals::ssf_routes::<SqlRepository>().with_state(state.clone());

    let global_response = get_uri(app.clone(), "/.well-known/ssf-configuration", None).await;
    assert_eq!(global_response.status(), StatusCode::BAD_REQUEST);

    let metadata = get_json(
        app.clone(),
        "/realms/test/.well-known/ssf-configuration",
        None,
    )
    .await;
    assert_eq!(metadata["issuer"], "https://id.example.com/realms/test");
    assert_eq!(
        metadata["delivery_methods_supported"][0]["url"],
        "https://id.example.com/realms/test/ssf/events"
    );

    let unsigned_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/realms/test/ssf/events")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "iss": "https://id.example.com/realms/test",
                        "jti": "unsigned-set",
                        "iat": util::now_seconds(),
                        "events": {
                            "https://schemas.openid.net/secevent/caep/event-type/session-revoked": {}
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unsigned_response.status(), StatusCode::BAD_REQUEST);

    let transmitter_key = generate_es256("ssf-transmitter").unwrap();
    let stream_id = format!("stream-{}", ulid::Ulid::new());
    let stream_request = serde_json::json!({
        "stream_id": stream_id,
        "delivery": {
            "delivery_method": "http_post",
            "url": "http://receiver.example.com/ssf"
        },
        "events_requested": [
            "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
        ],
        "transmitter_issuer": "https://transmitter.example.com",
        "transmitter_jwks": {
            "keys": [transmitter_key.public_jwk.clone()]
        },
        "transmitter_alg": "ES256",
        "audience": "qid-ssf"
    });
    let unauthenticated_create = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/realms/test/ssf/stream")
                .header("content-type", "application/json")
                .body(Body::from(stream_request.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauthenticated_create.status(), StatusCode::UNAUTHORIZED);

    let admin_now = util::now_seconds();
    seed_ssf_source(&state.repo, "test", "admin@example.com", "ssf-source").await;
    state
        .repo
        .upsert_admin(&Admin {
            id: "ssf-admin".to_string(),
            tenant_id: "tenant-1".to_string(),
            subject: "admin@example.com".to_string(),
            roles: vec!["security.admin".to_string()],
            created_at: admin_now,
        })
        .await
        .unwrap();
    state
        .repo
        .store_admin_elevation(&AdminElevation {
            id: "ssf-elevation".to_string(),
            tenant_id: "tenant-1".to_string(),
            admin_id: "ssf-admin".to_string(),
            source_session_id: Some("ssf-source".into()),
            acr: Some(state.config.admin.security.required_acr.clone()),
            amr: vec![state.config.admin.security.required_amr[0].clone()],
            elevation_expires_at: admin_now + 300,
            created_at: admin_now,
        })
        .await
        .unwrap();
    let mut admin_extra = HashMap::new();
    admin_extra.insert("scope".to_string(), serde_json::json!("ssf.manage"));
    admin_extra.insert("realm_id".to_string(), serde_json::json!("test"));
    let admin_token_jti = format!("ssf-admin-{}", ulid::Ulid::new());
    let admin_token = state
        .signer
        .sign(&JwtClaims {
            iss: Some("https://id.example.com/realms/test".to_string()),
            sub: Some("ssf-admin".to_string()),
            aud: Some(Audience::single("qid-ssf-admin")),
            exp: Some((admin_now + 300) as usize),
            nbf: None,
            iat: Some(admin_now as usize),
            jti: Some(admin_token_jti.clone()),
            extra: admin_extra,
        })
        .unwrap();
    state
        .repo
        .create_access_token(&AccessToken {
            jti: admin_token_jti,
            family_id: None,
            user_id: "ssf-admin".to_string(),
            client_id: "ssf-admin-client".to_string(),
            client_registration_id: None,
            realm_id: "test".to_string(),
            pairwise_subject: None,
            scopes: vec!["ssf.manage".to_string()],
            audience: vec!["qid-ssf-admin".to_string()],
            resource: Vec::new(),
            authorization_details: None,
            cnf: None,
            auth_time: Some(admin_now),
            acr: Some(state.config.admin.security.required_acr.clone()),
            amr: vec![state.config.admin.security.required_amr[0].clone()],
            nonce: None,
            sender_constraint: None,
            token_format: TokenFormat::Jwt,
            expires_at: admin_now + 300,
            revoked: false,
            issued_at: admin_now,
        })
        .await
        .unwrap();
    let baseline = state
        .repo
        .get_admin_elevation("ssf-elevation")
        .await
        .unwrap()
        .unwrap();
    let source = state.repo.get_session("ssf-source").await.unwrap().unwrap();
    for case in [
        "unbound", "empty", "missing", "foreign", "revoked", "idle", "absolute",
    ] {
        let mut elevation = baseline.clone();
        elevation.id = format!("elevation-{case}");
        let mut invalid = source.clone();
        invalid.id = format!("source-{case}");
        match case {
            "unbound" => elevation.source_session_id = None,
            "empty" => elevation.source_session_id = Some(String::new()),
            "missing" => elevation.source_session_id = Some("not-stored".into()),
            _ => {
                match case {
                    "foreign" => invalid.user_id = "ssf-other-user".into(),
                    "revoked" => invalid.revoked = true,
                    "idle" => invalid.idle_expires_at = 0,
                    "absolute" => invalid.absolute_expires_at = 0,
                    _ => unreachable!(),
                }
                if case == "foreign" {
                    seed_ssf_source(&state.repo, "test", "ssf-other-user", "ssf-other-source")
                        .await;
                }
                state.repo.create_session(&invalid).await.unwrap();
                elevation.source_session_id = Some(invalid.id);
            }
        }
        state.repo.store_admin_elevation(&elevation).await.unwrap();
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/realms/test/ssf/stream")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {admin_token}"))
                    .header("x-qid-admin-session-id", &elevation.id)
                    .body(Body::from(stream_request.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{case}");
        assert!(
            state
                .repo
                .get_ssf_stream("test", &stream_id)
                .await
                .unwrap()
                .is_none()
        );
    }
    let mut outbound = stream_request.clone();
    outbound["outbound_transmission"] = true.into();
    for (payload, expected) in [
        (&outbound, StatusCode::BAD_REQUEST),
        (&stream_request, StatusCode::CREATED),
    ] {
        let authenticated_create = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/realms/test/ssf/stream")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {admin_token}"))
                    .header("x-qid-admin-session-id", "ssf-elevation")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authenticated_create.status(), expected);
        if expected == StatusCode::CREATED {
            assert_eq!(
                json_body(authenticated_create).await["outbound_transmission"],
                false
            );
        }
    }

    state
        .repo
        .revoke_session("ssf-source", Some("test"))
        .await
        .unwrap();
    let revoked_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/realms/test/ssf/stream")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {admin_token}"))
                .header("x-qid-admin-session-id", "ssf-elevation")
                .body(Body::from(stream_request.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoked_response.status(), StatusCode::UNAUTHORIZED);

    let now = util::now_seconds();
    let token = qid_oidc::shared_signals::encode_security_event_token(
        transmitter_key.private_pem.as_bytes(),
        &transmitter_key.public_jwk,
        &qid_oidc::shared_signals::SecurityEventToken {
            iss: "https://transmitter.example.com".to_string(),
            jti: "signed-set-1".to_string(),
            iat: now,
            aud: Some("qid-ssf".to_string()),
            exp: Some(now + 300),
            stream_id: Some(stream_request["stream_id"].as_str().unwrap().to_string()),
            events: serde_json::from_value(serde_json::json!({
                "https://schemas.openid.net/secevent/caep/event-type/session-revoked": {
                    "subject": {
                        "format": "iss_sub",
                        "iss": "https://transmitter.example.com",
                        "sub": "alice"
                    }
                }
            }))
            .unwrap(),
        },
    )
    .unwrap();

    // Duplicate members in the SET header and payload are rejected at the
    // intake boundary. A permissive last-wins payload decoder would select the
    // unregistered stream ID, so compare its lookup error with the intake error
    // and the explicit unregistered-stream control. The signed token remains
    // valid and is accepted below.
    let parts: Vec<&str> = token.split('.').collect();
    let payload =
        serde_json::to_string(&qid_core::jwt::decode_jwt_json_part(parts[1]).unwrap()).unwrap();
    let needle = format!("\"stream_id\":\"{}\"", stream_id);
    let duplicate_payload = payload.replacen(
        &needle,
        &format!("{needle},\"stream_id\":\"attacker-stream\""),
        1,
    );
    assert_ne!(payload, duplicate_payload, "stream_id must be present once");
    let signing_key = SigningKey::from_pkcs8_pem(transmitter_key.private_pem.as_str()).unwrap();
    let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let mut duplicate_tokens = Vec::new();
    for (header, body) in [
        (parts[0].to_string(), encode(duplicate_payload.as_bytes())),
        (
            encode(br#"{"alg":"ES256","typ":"secevent+jwt","alg":"none"}"#),
            parts[1].to_string(),
        ),
    ] {
        let input = format!("{header}.{body}");
        let signature: Signature = signing_key.sign(input.as_bytes());
        duplicate_tokens.push(format!("{input}.{}", encode(&signature.to_bytes())));
    }

    // A signed, structurally valid token with one unknown stream ID must reach
    // stream lookup. This control distinguishes the lookup response from the
    // boundary rejection returned for a duplicate stream_id below.
    let mut unregistered_payload: serde_json::Value = serde_json::from_str(&payload).unwrap();
    unregistered_payload["stream_id"] =
        serde_json::Value::String("unregistered-stream".to_string());
    let unregistered_body = encode(&serde_json::to_vec(&unregistered_payload).unwrap());
    let unregistered_input = format!("{}.{}", parts[0], unregistered_body);
    let unregistered_signature: Signature = signing_key.sign(unregistered_input.as_bytes());
    let unregistered_token = format!(
        "{unregistered_input}.{}",
        encode(&unregistered_signature.to_bytes())
    );
    let unregistered_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/realms/test/ssf/events")
                .header("content-type", "application/secevent+jwt")
                .body(Body::from(unregistered_token))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unregistered_response.status(), StatusCode::UNAUTHORIZED);
    let unregistered_body = unregistered_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let unregistered_error: serde_json::Value = serde_json::from_slice(&unregistered_body).unwrap();
    assert_eq!(
        unregistered_error["error"],
        "unauthorized: SET stream is not registered for realm"
    );

    for (index, duplicate_token) in duplicate_tokens.into_iter().enumerate() {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/realms/test/ssf/events")
                    .header("content-type", "application/secevent+jwt")
                    .body(Body::from(duplicate_token))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        if index == 0 {
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(error["error"], "unauthorized: SET stream_id is required");
            assert_ne!(error["error"], unregistered_error["error"]);
        }
    }

    // Ambiguous Content-Type is rejected before the SET is decoded: the very
    // same token is still accepted below, and only the next use is a replay.
    let duplicate_content_type = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/realms/test/ssf/events")
                .header("content-type", "application/secevent+jwt")
                .header("content-type", "application/secevent+jwt")
                .body(Body::from(token.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(duplicate_content_type.status(), StatusCode::BAD_REQUEST);
    let bytes = duplicate_content_type
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let body = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(
        body.contains("SSF events require Content-Type application/secevent+jwt"),
        "unexpected response body: {body}"
    );

    let accepted = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/realms/test/ssf/events")
                .header("content-type", "application/secevent+jwt")
                .body(Body::from(token.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(accepted.status(), StatusCode::ACCEPTED);

    let replay = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/realms/test/ssf/events")
                .header("content-type", "application/secevent+jwt")
                .body(Body::from(token))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn protected_resource_path_inserted_and_401_pointer() {
    let mut config = test_helpers::test_config();
    let userinfo_url = format!(
        "{}{}",
        "https://id.example.com",
        qid_core::config::ServerPaths::default().userinfo
    );
    config.realms[0].protocols.oauth.resource_servers = vec![
        OAuthResourceServerConfig {
            audience: "api://mcp".to_string(),
            resources: vec!["https://id.example.com/mcp".to_string()],
            scopes: vec!["mcp".to_string()],
            introspection_client_ids: Vec::new(),
            token_exchange_requester_client_ids: Vec::new(),
            require_sender_constraint: false,
            high_risk: false,
        },
        OAuthResourceServerConfig {
            audience: "api://userinfo".to_string(),
            resources: vec![userinfo_url.clone()],
            scopes: vec!["openid".to_string()],
            introspection_client_ids: Vec::new(),
            token_exchange_requester_client_ids: Vec::new(),
            require_sender_constraint: false,
            high_risk: false,
        },
    ];
    let (app, state) = setup_with_config(config).await;
    assert_eq!(state.paths.userinfo, "/oidc/userinfo");

    // Exact RFC 9728 §3.1 derivation resolves.
    let response = get_uri(
        app.clone(),
        format!("{}/mcp", state.paths.well_known_oauth_protected_resource),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let metadata = json_body(response).await;
    assert_eq!(metadata["resource"], "https://id.example.com/mcp");
    assert_eq!(metadata["audience"], "api://mcp");

    // Query identifiers on the path-inserted URL are ignored: exact wins.
    let metadata = get_json(
        app.clone(),
        format!(
            "{}/mcp?resource={}",
            state.paths.well_known_oauth_protected_resource,
            urlencoding::encode(&userinfo_url)
        ),
        None,
    )
    .await;
    assert_eq!(metadata["resource"], "https://id.example.com/mcp");

    // Bare trailing-segment fallback is gone: `/userinfo` does not select
    // `/oidc/userinfo`, and the full inserted path does.
    let trailing_response = get_uri(
        app.clone(),
        format!(
            "{}/userinfo",
            state.paths.well_known_oauth_protected_resource
        ),
        None,
    )
    .await;
    assert_eq!(trailing_response.status(), StatusCode::BAD_REQUEST);

    let metadata = get_json(
        app.clone(),
        format!(
            "{}/oidc/userinfo",
            state.paths.well_known_oauth_protected_resource
        ),
        None,
    )
    .await;
    assert_eq!(metadata["resource"], userinfo_url);

    // Bare base without an identifier is ambiguous with two servers.
    let bare_response = get_uri(
        app.clone(),
        &state.paths.well_known_oauth_protected_resource,
        None,
    )
    .await;
    assert_eq!(bare_response.status(), StatusCode::BAD_REQUEST);

    let unknown_response = get_uri(
        app.clone(),
        format!(
            "{}/unknown-resource",
            state.paths.well_known_oauth_protected_resource
        ),
        None,
    )
    .await;
    assert_eq!(unknown_response.status(), StatusCode::BAD_REQUEST);

    // The 401 pointer identifies the userinfo resource and resolves.
    let userinfo_response = get_uri(app.clone(), &state.paths.userinfo, None).await;
    assert_eq!(userinfo_response.status(), StatusCode::UNAUTHORIZED);
    let challenge = userinfo_response
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let expected_pointer = format!(
        "{}{}?resource={}",
        state.plan.public_base_url.trim_end_matches('/'),
        state.paths.well_known_oauth_protected_resource,
        urlencoding::encode(&userinfo_url)
    );
    assert!(
        challenge.contains(&format!("resource_metadata=\"{expected_pointer}\"")),
        "unexpected challenge: {challenge}"
    );
    let metadata = get_json(app, &expected_pointer, None).await;
    assert_eq!(metadata["resource"], userinfo_url);
}

#[tokio::test]
async fn rs_to_as_discovery_authorize_chain_binds_audience_and_iss() {
    // End-to-end RS-to-AS fixture (RFC 9728 section 5 pointer, section 3
    // metadata, RFC 8707 resource authorize, RFC 9207 iss): unauthenticated
    // UserInfo 401 pointer, protected-resource metadata at that pointer,
    // authorize with resource carrying iss, and a resource-bound token aud.
    // In-process app/router calls only, no network or DNS.
    let userinfo_url = format!(
        "{}{}",
        "https://id.example.com",
        qid_core::config::ServerPaths::default().userinfo
    );
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers = vec![OAuthResourceServerConfig {
        audience: "api://userinfo".to_string(),
        resources: vec![userinfo_url.clone()],
        scopes: vec!["openid".to_string()],
        introspection_client_ids: Vec::new(),
        token_exchange_requester_client_ids: Vec::new(),
        require_sender_constraint: false,
        high_risk: false,
    }];
    let (app, state) = setup_with_config(config).await;

    // Discovery issuer anchors the iss checks below.
    let discovery = get_json(
        app.clone(),
        &state.paths.well_known_oauth_authorization_server,
        None,
    )
    .await;
    assert_eq!(
        discovery["authorization_response_iss_parameter_supported"],
        true
    );
    let issuer = discovery["issuer"].as_str().unwrap().to_string();
    assert_eq!(issuer, state.realm("test").unwrap().issuer);

    // 1. Unauthenticated UserInfo: 401 plus the section 5 pointer, no claims.
    let userinfo_response = get_uri(app.clone(), &state.paths.userinfo, None).await;
    assert_eq!(userinfo_response.status(), StatusCode::UNAUTHORIZED);
    let challenge = userinfo_response
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let expected_pointer = format!(
        "{}{}?resource={}",
        state.plan.public_base_url.trim_end_matches('/'),
        state.paths.well_known_oauth_protected_resource,
        urlencoding::encode(&userinfo_url)
    );
    assert!(
        challenge.contains(&format!("resource_metadata=\"{expected_pointer}\"")),
        "unexpected challenge: {challenge}"
    );
    let body = json_body(userinfo_response).await;
    assert_eq!(body["error"], "invalid_token");
    for claim in ["sub", "email", "name"] {
        assert!(
            body.get(claim).is_none(),
            "401 must carry no user claims: {body}"
        );
    }

    // 2. Metadata at the exact pointer identifier; mismatch fails closed.
    let metadata = get_json(app.clone(), &expected_pointer, None).await;
    assert_eq!(metadata["resource"], userinfo_url);
    assert_eq!(metadata["audience"], "api://userinfo");
    assert!(
        metadata["authorization_servers"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!(issuer))
    );
    let jwks_uri = metadata["jwks_uri"].as_str().unwrap();
    assert!(!jwks_uri.is_empty(), "{metadata}");
    assert_eq!(
        metadata["bearer_methods_supported"],
        serde_json::json!(["header"])
    );
    assert_eq!(metadata["scopes_supported"], serde_json::json!(["openid"]));
    let mismatch = get_uri(
        app.clone(),
        format!(
            "{}?resource={}",
            state.paths.well_known_oauth_protected_resource,
            urlencoding::encode("https://api.example.com/unknown")
        ),
        None,
    )
    .await;
    assert_eq!(mismatch.status(), StatusCode::BAD_REQUEST);

    // 3. Authorize with resource=<identifier>: success carries iss == issuer.
    create_browser_session(&state, "sid-rs-to-as").await;
    let query = format!(
        "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&state=rs-state&nonce=rs-nonce&resource={}&code_challenge={}&code_challenge_method=S256",
        state.paths.authorize,
        urlencoding::encode("https://app.example.com/callback"),
        urlencoding::encode(&userinfo_url),
        util::sha256_base64url(PKCE_VERIFIER)
    );
    let response = get_uri(app.clone(), query, Some("__Host-qid=sid-rs-to-as")).await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&response);
    assert!(
        location.starts_with("https://app.example.com/callback?"),
        "{location}"
    );
    let code = extract_query_param(&location, "code").expect("redirect should include code");
    assert_eq!(
        extract_query_param(&location, "iss").as_deref(),
        Some(issuer.as_str()),
        "{location}"
    );
    assert_eq!(
        extract_query_param(&location, "state").as_deref(),
        Some("rs-state"),
        "{location}"
    );

    // 4. Redeem: the access token aud is bound to the requested resource.
    let token_body = format!(
        "grant_type=authorization_code&client_id=par-client&code={}&redirect_uri={}&code_verifier={PKCE_VERIFIER}&resource={}",
        urlencoding::encode(&code),
        urlencoding::encode("https://app.example.com/callback"),
        urlencoding::encode(&userinfo_url)
    );
    let token_response = post_form(app.clone(), &state.paths.token, &token_body).await;
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_json = json_body(token_response).await;
    assert_eq!(token_json["scope"], "openid");
    let access = qid_oauth::endpoints::decode_access_token(
        &state,
        token_json["access_token"].as_str().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(access.client_id, "par-client");
    assert_eq!(access.user_id, "par-user");
    assert_eq!(access.aud, ["api://userinfo"]);
    assert_eq!(access.resource, [userinfo_url]);
}
