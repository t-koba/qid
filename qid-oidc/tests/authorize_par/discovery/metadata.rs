use super::super::*;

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
async fn discovery_metadata_advertises_identity_chaining_only_when_issuance_is_configured() {
    let (app, state) = setup().await;
    let metadata = get_json(
        app,
        state.paths.well_known_oauth_authorization_server.clone(),
        None,
    )
    .await;
    assert!(
        metadata
            .get("identity_chaining_requested_token_types_supported")
            .is_none()
    );

    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.identity_chaining.enabled = true;
    config.realms[0]
        .protocols
        .oauth
        .identity_chaining
        .destinations = vec![qid_core::config::IdentityChainingDestination {
        issuer: "https://as.destination.example".to_string(),
        scopes: vec!["read".to_string()],
        requester_client_ids: vec!["exchange-client".to_string()],
    }];
    let (app, state) = setup_with_config(config).await;
    let metadata = get_json(
        app,
        state.paths.well_known_oauth_authorization_server.clone(),
        None,
    )
    .await;
    assert_eq!(
        metadata["identity_chaining_requested_token_types_supported"],
        serde_json::json!(["urn:ietf:params:oauth:token-type:jwt"])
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
