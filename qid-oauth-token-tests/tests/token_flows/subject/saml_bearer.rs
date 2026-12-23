use super::super::*;

#[tokio::test]
async fn saml_bearer_grant_validates_assertion_and_uses_subject() {
    let mut config = config_with_saml_trust(
        "https://saml-idp.example.com",
        include_str!("../../../../qid-oauth/tests/data/test-sp.crt"),
    );
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://saml", &["saml"], "introspection-client")];
    let (app, token_path, state, db) = setup_with_config(config).await;
    let token_url = format!("https://id.example.com{token_path}");
    let assertion =
        build_saml_bearer_assertion("saml-subject-123", &token_url, util::now_seconds() + 300);

    let body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:saml2-bearer&client_id=saml-bearer-client&client_secret=secret&assertion={}&audience=api://saml&scope=saml",
        urlencoding::encode(&assertion)
    );
    let response = post_form(app, &token_path, body).await;
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let access_token = json["access_token"].as_str().unwrap();
    let claims = decode_claims(&state, access_token);
    assert!(
        claims
            .sub
            .as_deref()
            .is_some_and(|sub| sub.starts_with("saml2:v2:"))
    );
    assert_eq!(claims.aud_primary(), Some("api://saml"));
    assert_eq!(claims.extra["client_id"], "saml-bearer-client");
    assert_eq!(claims.extra["scope"], "saml");
    assert_eq!(claims.extra["amr"], serde_json::json!(["saml"]));
    db.close().await;
}

#[tokio::test]
async fn saml_bearer_grant_rejects_assertion_replay() {
    let issuer = "https://saml-idp.example.com";
    let mut config = config_with_saml_trust(
        issuer,
        include_str!("../../../../qid-oauth/tests/data/test-sp.crt"),
    );
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://saml", &["saml"], "introspection-client")];
    let (app, token_path, _, db) = setup_with_config(config).await;
    let audience = format!("https://id.example.com{token_path}");
    let assertion = build_saml_bearer_assertion_with_id(
        "saml-replay-subject",
        &audience,
        util::now_seconds() + 300,
        issuer,
        include_str!("../../../../qid-oauth/tests/data/test-sp.crt"),
        include_str!("../../../../qid-oauth/tests/data/test-sp.key"),
        "saml-bearer-replay-control",
    );
    let body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:saml2-bearer&client_id=saml-bearer-client&client_secret=secret&assertion={}&audience=api://saml&scope=saml",
        urlencoding::encode(&assertion)
    );

    let first = post_form(app.clone(), &token_path, body.clone()).await;
    let first_status = first.status();
    let first_json = json_body(first).await;
    assert_eq!(
        first_status,
        StatusCode::OK,
        "first use of the signed assertion must be accepted: {first_json}"
    );
    assert!(first_json["access_token"].as_str().is_some());

    let second = post_form(app.clone(), &token_path, body).await;
    assert_saml_invalid_grant(second).await;

    // Replay state is scoped to the assertion ID: a different signed assertion
    // from the same issuer must still be accepted.
    let fresh_assertion = build_saml_bearer_assertion_with_id(
        "saml-replay-subject",
        &audience,
        util::now_seconds() + 300,
        issuer,
        include_str!("../../../../qid-oauth/tests/data/test-sp.crt"),
        include_str!("../../../../qid-oauth/tests/data/test-sp.key"),
        "saml-bearer-replay-fresh",
    );
    let fresh_body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:saml2-bearer&client_id=saml-bearer-client&client_secret=secret&assertion={}&audience=api://saml&scope=saml",
        urlencoding::encode(&fresh_assertion)
    );
    let fresh = post_form(app, &token_path, fresh_body).await;
    let fresh_status = fresh.status();
    let fresh_json = json_body(fresh).await;
    assert_eq!(
        fresh_status,
        StatusCode::OK,
        "a fresh assertion ID must still be accepted: {fresh_json}"
    );
    assert!(fresh_json["access_token"].as_str().is_some());
    db.close().await;
}

#[tokio::test]
async fn saml_replay_store_failure_returns_generic_server_error_without_token() {
    let issuer = "https://saml-idp.example.com";
    let cert = include_str!("../../../../qid-oauth/tests/data/test-sp.crt");
    let key = include_str!("../../../../qid-oauth/tests/data/test-sp.key");
    let mut config = config_with_saml_trust(issuer, cert);
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://saml", &["saml"], "introspection-client")];
    let (app, token_path, _, db) =
        setup_with_config_and_shared_cache(config, Some(Arc::new(FailingSamlReplayCache::new())))
            .await;
    let assertion = build_saml_bearer_assertion_with_id(
        "replay-store-outage",
        &format!("https://id.example.com{token_path}"),
        util::now_seconds() + 300,
        issuer,
        cert,
        key,
        "replay-store-outage-control",
    );
    let form = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:saml2-bearer&client_id=saml-bearer-client&client_secret=secret&assertion={}&audience=api://saml&scope=saml",
        urlencoding::encode(&assertion)
    );

    let response = post_form(app, &token_path, form).await;
    let body = assert_saml_server_error(response).await;
    assert!(
        !body
            .to_string()
            .contains("private replay backend diagnostic")
    );

    db.close().await;
}

#[tokio::test]
async fn saml_decryption_key_configuration_failures_are_generic() {
    let issuer = "https://saml-idp.example.com";
    let cert = include_str!("../../../../qid-oauth/tests/data/test-sp.crt");
    let key_dir = tempfile::tempdir().unwrap();
    let missing_key = key_dir.path().join("missing-idp-key.pem");
    let non_utf8_key = key_dir.path().join("invalid-encoding-idp-key.pem");
    std::fs::write(&non_utf8_key, [0xff, 0xfe]).unwrap();
    let malformed_key = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../qid-oauth/tests/data/test-sp.crt");

    // An absent key rejects encrypted assertions as caller error; a configured
    // key that cannot be used is a server error whose path must not leak.
    for (label, key_path, server_error) in [
        ("not configured", None, false),
        ("missing file", Some(missing_key), true),
        ("not a private key", Some(malformed_key), true),
        ("non-utf8", Some(non_utf8_key), true),
    ] {
        let mut config = config_with_saml_trust(issuer, cert);
        config.realms[0].protocols.saml.idp_encryption_key_pem_path = key_path
            .as_ref()
            .map(|path| path.to_string_lossy().into_owned());
        config.realms[0].protocols.oauth.resource_servers =
            vec![test_server("api://saml", &["saml"], "introspection-client")];
        let (app, token_path, _, db) = setup_with_config(config).await;
        let encrypted_assertion = r#"<samlp:Response><saml:EncryptedAssertion><xenc:EncryptedData><xenc:IV>AAAAAAAAAAAAAAAA</xenc:IV><xenc:EncryptedKey><xenc:CipherValue>AQ==</xenc:CipherValue></xenc:EncryptedKey><xenc:CipherValue>AQ==</xenc:CipherValue></xenc:EncryptedData></saml:EncryptedAssertion></samlp:Response>"#;
        let form = format!(
            "grant_type=urn:ietf:params:oauth:grant-type:saml2-bearer&client_id=saml-bearer-client&client_secret=secret&assertion={}&audience=api://saml&scope=saml",
            urlencoding::encode(encrypted_assertion)
        );

        let response = post_form(app, &token_path, form).await;
        if server_error {
            let body = assert_saml_server_error(response).await;
            let key_path = key_path.unwrap();
            assert!(
                !body
                    .to_string()
                    .contains(key_path.to_string_lossy().as_ref()),
                "{label}"
            );
        } else {
            assert_saml_invalid_grant(response).await;
        }
        db.close().await;
    }
}

#[tokio::test]
async fn saml_bearer_grant_rejects_untrusted_providers() {
    let issuer = "https://saml-idp.example.com";
    let sp_cert = include_str!("../../../../qid-oauth/tests/data/test-sp.crt");
    let sp_key = include_str!("../../../../qid-oauth/tests/data/test-sp.key");
    let untrusted_cert = include_str!("../../../../qid-oauth/tests/data/test-untrusted-saml.crt");
    let untrusted_key = include_str!("../../../../qid-oauth/tests/data/test-untrusted-saml.key");

    let trusted = config_with_saml_trust(issuer, sp_cert);
    let mut cross_issuer = config_with_saml_trust("https://saml-idp-a.example.com", sp_cert);
    cross_issuer.realms[0]
        .protocols
        .federation
        .inbound_providers
        .push(saml_inbound_provider(
            "https://saml-idp-b.example.com",
            untrusted_cert,
        ));
    let mut federation_disabled = config_with_saml_trust(issuer, sp_cert);
    federation_disabled.realms[0].protocols.federation.enabled = false;

    for (_case, config, assertion_issuer, cert, key) in [
        (
            "no inbound trust",
            test_helpers::test_config(),
            issuer,
            sp_cert,
            sp_key,
        ),
        (
            "unconfigured issuer",
            trusted.clone(),
            "https://unknown-saml-idp.example.com",
            sp_cert,
            sp_key,
        ),
        (
            "untrusted signing key",
            trusted.clone(),
            issuer,
            untrusted_cert,
            untrusted_key,
        ),
        (
            "key trusted for another issuer",
            cross_issuer,
            "https://saml-idp-b.example.com",
            sp_cert,
            sp_key,
        ),
        (
            "federation disabled",
            federation_disabled,
            issuer,
            sp_cert,
            sp_key,
        ),
    ] {
        let (app, token_path, _, db) = setup_with_config(config).await;
        let assertion = build_saml_bearer_assertion_with(
            "saml-untrusted-subject",
            &format!("https://id.example.com{token_path}"),
            util::now_seconds() + 300,
            assertion_issuer,
            cert,
            key,
        );
        let body = format!(
            "grant_type=urn:ietf:params:oauth:grant-type:saml2-bearer&client_id=saml-bearer-client&client_secret=secret&assertion={}",
            urlencoding::encode(&assertion)
        );
        let response = post_form(app, &token_path, body).await;
        assert_saml_invalid_grant(response).await;
        db.close().await;
    }
}

#[tokio::test]
async fn saml_bearer_grant_requires_issuer_or_token_audience_and_token_endpoint_recipient() {
    let issuer = "https://saml-idp.example.com";
    let cert = include_str!("../../../../qid-oauth/tests/data/test-sp.crt");
    let key = include_str!("../../../../qid-oauth/tests/data/test-sp.key");
    let (app, token_path, _, db) = setup_with_saml_trust(issuer, cert).await;
    let token_url = format!("https://id.example.com{token_path}");
    let expires_at = util::now_seconds() + 300;
    let cases = [
        (
            "issuer audience",
            "https://id.example.com",
            token_url.as_str(),
            StatusCode::OK,
        ),
        (
            "wrong recipient",
            "https://id.example.com",
            "https://id.example.com/not-token",
            StatusCode::BAD_REQUEST,
        ),
        (
            "wrong audience",
            "https://wrong.example.com/oauth2/token",
            token_url.as_str(),
            StatusCode::BAD_REQUEST,
        ),
    ];
    for (index, (case, audience, recipient, expected)) in cases.into_iter().enumerate() {
        let assertion = build_saml_bearer_assertion_with_audience_and_recipient(
            "saml-subject-audience-recipient",
            audience,
            recipient,
            expires_at,
            issuer,
            (cert, key),
            &format!("assert-saml-audience-recipient-{index}"),
        );
        let body = format!(
            "grant_type=urn:ietf:params:oauth:grant-type:saml2-bearer&client_id=saml-bearer-client&client_secret=secret&assertion={}",
            urlencoding::encode(&assertion)
        );
        let response = post_form(app.clone(), &token_path, body).await;
        assert_eq!(response.status(), expected, "{case}");
    }
    db.close().await;
}
