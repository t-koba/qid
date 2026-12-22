use super::*;

#[tokio::test]
async fn jwt_oauth_subjects_are_issuer_scoped_and_stable_across_grants() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers = vec![
        test_server("api://jwt-bearer", &["jwt-bearer"], "introspection-client"),
        test_server(
            "api://jwt-exchange",
            &["jwt-exchange"],
            "introspection-client",
        ),
    ];
    let (app, token_path, state, db) = setup_with_config(config).await;
    let key_a = generate_es256("jwt-subject-a").unwrap();
    let key_b = generate_es256("jwt-subject-b").unwrap();
    for (client_id, key) in [
        ("jwt-subject-a", &key_a.public_jwk),
        ("jwt-subject-b", &key_b.public_jwk),
    ] {
        state
            .repo
            .create_client(&jwt_identity_client(client_id, key))
            .await
            .unwrap();
    }
    let audience = format!("https://id.example.com{token_path}");
    let issuer_audience = "https://id.example.com";
    let subject = "same-external-subject";
    let assertion_a_bearer = build_jwt_subject_assertion(
        "jwt-subject-a",
        subject,
        issuer_audience,
        "jwt-subject-a-bearer",
        &key_a.private_pem,
        &key_a.public_jwk,
    );
    let assertion_a_exchange = build_jwt_subject_assertion(
        "jwt-subject-a",
        subject,
        &audience,
        "jwt-subject-a-exchange",
        &key_a.private_pem,
        &key_a.public_jwk,
    );
    let assertion_b_bearer = build_jwt_subject_assertion(
        "jwt-subject-b",
        subject,
        &audience,
        "jwt-subject-b-bearer",
        &key_b.private_pem,
        &key_b.public_jwk,
    );
    let assertion_b_exchange = build_jwt_subject_assertion(
        "jwt-subject-b",
        subject,
        &audience,
        "jwt-subject-b-exchange",
        &key_b.private_pem,
        &key_b.public_jwk,
    );
    let a_bearer = jwt_oauth_subject(
        app.clone(),
        &token_path,
        &state,
        "jwt-subject-a",
        &assertion_a_bearer,
        false,
    )
    .await;
    let a_exchange = jwt_oauth_subject(
        app.clone(),
        &token_path,
        &state,
        "jwt-subject-a",
        &assertion_a_exchange,
        true,
    )
    .await;
    let b_bearer = jwt_oauth_subject(
        app.clone(),
        &token_path,
        &state,
        "jwt-subject-b",
        &assertion_b_bearer,
        false,
    )
    .await;
    let b_exchange = jwt_oauth_subject(
        app.clone(),
        &token_path,
        &state,
        "jwt-subject-b",
        &assertion_b_exchange,
        true,
    )
    .await;

    assert!(a_bearer.starts_with("jwt:v1:"));
    assert_ne!(a_bearer, subject);
    assert_eq!(a_bearer, a_exchange);
    assert_eq!(b_bearer, b_exchange);
    assert_ne!(a_bearer, b_bearer);

    let issuer_only_exchange = build_jwt_subject_assertion(
        "jwt-subject-a",
        subject,
        issuer_audience,
        "jwt-subject-a-exchange-issuer-only",
        &key_a.private_pem,
        &key_a.public_jwk,
    );
    let body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=jwt-subject-a&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:jwt&subject_token={}&audience=api://jwt-exchange&scope=jwt-exchange",
        urlencoding::encode(&issuer_only_exchange)
    );
    let response = post_form(app, &token_path, body).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(response).await["error"], "invalid_grant");
    db.close().await;
}

#[tokio::test]
async fn saml_oauth_subject_mapping_accounts_for_name_id_attributes() {
    let issuer = "https://saml-idp.example.com";
    let mut config = config_with_saml_trust(
        issuer,
        include_str!("../../../qid-oauth/tests/data/test-sp.crt"),
    );
    config.realms[0].protocols.oauth.resource_servers = vec![
        test_server("api://saml", &["saml"], "introspection-client"),
        test_server("api://delegated", &["delegated"], "introspection-client"),
    ];
    let (app, token_path, state, db) = setup_with_config(config).await;
    let audience = format!("https://id.example.com{token_path}");
    let expires_at = util::now_seconds() + 300;
    let cert = include_str!("../../../qid-oauth/tests/data/test-sp.crt");
    let key = include_str!("../../../qid-oauth/tests/data/test-sp.key");
    let attributes = [
        r#" Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified" NameQualifier="https://tenant.example" SPNameQualifier="https://sp.example" SPProvidedID="same&amp;alias""#,
        r#" SPProvidedID="same&#38;alias" SPNameQualifier="https://sp.example" NameQualifier="https://tenant.example" Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified""#,
        r#" NameQualifier="https://tenant.example" SPNameQualifier="https://sp.example" SPProvidedID="same&amp;alias""#,
        r#" xmlns:spoof="urn:wrong" spoof:Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" NameQualifier="https://tenant.example" SPNameQualifier="https://sp.example" SPProvidedID="same&amp;alias""#,
        r#" Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" NameQualifier="https://tenant.example" SPNameQualifier="https://sp.example" SPProvidedID="same&amp;alias""#,
        r#" Format="urn:oasis:names:tc:SAML:1.0:nameid-format:unspecified" NameQualifier="https://tenant.example" SPNameQualifier="https://sp.example" SPProvidedID="same&amp;alias""#,
        r#" Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified" NameQualifier="https://other-tenant.example" SPNameQualifier="https://sp.example" SPProvidedID="same&amp;alias""#,
        r#" Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified" NameQualifier="https://tenant.example" SPNameQualifier="https://other-sp.example" SPProvidedID="same&amp;alias""#,
        r#" Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified" NameQualifier="https://tenant.example" SPNameQualifier="https://sp.example" SPProvidedID="other-alias""#,
        r#" Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified" SPNameQualifier="https://sp.example" SPProvidedID="same&amp;alias""#,
        r#" Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified" NameQualifier="" SPNameQualifier="https://sp.example" SPProvidedID="same&amp;alias""#,
    ];
    let mut subjects = Vec::new();
    for (index, name_id_attributes) in attributes.iter().enumerate() {
        let assertion = build_saml_bearer_assertion_with_name_id_attributes(
            "shared-nameid",
            &audience,
            expires_at,
            issuer,
            (cert, key),
            &format!("assert-name-id-attributes-{index}"),
            name_id_attributes,
        );
        let body = format!(
            "grant_type=urn:ietf:params:oauth:grant-type:saml2-bearer&client_id=saml-bearer-client&client_secret=secret&assertion={}&audience=api://saml&scope=saml",
            urlencoding::encode(&assertion)
        );
        let json = post_token_json(app.clone(), &token_path, body).await;
        let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
        subjects.push(claims.sub.unwrap());
    }

    assert_eq!(subjects[0], subjects[1]);
    assert_eq!(subjects[0], subjects[2]);
    for subject in &subjects[1..4] {
        assert_eq!(subjects[0], *subject);
    }
    for subject in &subjects[4..] {
        assert_ne!(subjects[0], *subject);
    }

    let mut exchange_subjects = Vec::new();
    for (index, name_id_attributes) in [attributes[0], attributes[5]].iter().enumerate() {
        let assertion = build_saml_bearer_assertion_with_name_id_attributes(
            "shared-nameid",
            &audience,
            expires_at,
            issuer,
            (cert, key),
            &format!("assert-name-id-exchange-{index}"),
            name_id_attributes,
        );
        let body = format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:saml2&subject_token={}&audience=api://delegated&scope=delegated",
            urlencoding::encode(&assertion)
        );
        let json = post_token_json(app.clone(), &token_path, body).await;
        let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
        exchange_subjects.push(claims.sub.unwrap());
    }
    assert_eq!(subjects[0], exchange_subjects[0]);
    assert_ne!(exchange_subjects[0], exchange_subjects[1]);

    let signed_assertion = build_saml_bearer_assertion_with_name_id_attributes(
        "shared-nameid",
        &audience,
        expires_at,
        issuer,
        (cert, key),
        "assert-name-id-attribute-tampered",
        attributes[0],
    );
    let tampered_assertion = signed_assertion.replace(
        "NameQualifier=\"https://tenant.example\"",
        "NameQualifier=\"https://tampered.example\"",
    );
    let body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:saml2-bearer&client_id=saml-bearer-client&client_secret=secret&assertion={}&audience=api://saml&scope=saml",
        urlencoding::encode(&tampered_assertion)
    );
    let response = post_form(app, &token_path, body).await;
    assert_saml_invalid_grant(response).await;
    db.close().await;
}

#[tokio::test]
async fn saml_grant_errors_are_uniform_at_the_token_http_boundary() {
    let issuer = "https://saml-idp.example.com";
    let cert = include_str!("../../../qid-oauth/tests/data/test-sp.crt");
    let key = include_str!("../../../qid-oauth/tests/data/test-sp.key");
    let mut config = config_with_saml_trust(issuer, cert);
    config.realms[0].protocols.oauth.resource_servers = vec![
        test_server("api://saml", &["saml"], "introspection-client"),
        test_server("api://delegated", &["delegated"], "introspection-client"),
    ];
    config.realms[0].protocols.saml.idp_encryption_key_pem_path = Some(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../qid-oauth/tests/data/test-sp.key"
        )
        .to_string(),
    );
    let (app, token_path, _, db) = setup_with_config(config).await;
    let token_audience = format!("https://id.example.com{token_path}");
    let expires_at = util::now_seconds() + 300;
    let malformed_encrypted = "<samlp:Response><saml:EncryptedAssertion><xenc:EncryptedData></xenc:EncryptedData></saml:EncryptedAssertion></samlp:Response>";
    let signed = |id: &str, audience: &str| {
        build_saml_bearer_assertion_with_id("alice", audience, expires_at, issuer, cert, key, id)
    };
    let direct_form = |assertion: &str| {
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:saml2-bearer&client_id=saml-bearer-client&client_secret=secret&assertion={}&audience=api://saml&scope=saml",
            urlencoding::encode(assertion)
        )
    };
    let exchange_form = |subject: &str, actor: Option<&str>| {
        let actor_fields = actor
            .map(|actor| {
                format!(
                    "&actor_token_type=urn:ietf:params:oauth:token-type:saml2&actor_token={}",
                    urlencoding::encode(actor)
                )
            })
            .unwrap_or_default();
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:saml2&subject_token={}&audience=api://delegated&scope=delegated{}",
            urlencoding::encode(subject),
            actor_fields
        )
    };

    // The encrypted-input branch reaches the configured decryptor; the second
    // credential is signed but has the wrong recipient/audience and reaches
    // later SAML validation. A real signed token is the success control.
    let direct_decryption =
        post_form(app.clone(), &token_path, direct_form(malformed_encrypted)).await;
    let direct_validation = post_form(
        app.clone(),
        &token_path,
        direct_form(&signed(
            "direct-wrong-audience",
            "https://wrong.example/token",
        )),
    )
    .await;
    assert_identical_saml_invalid_grant_responses(direct_decryption, direct_validation).await;
    let direct_valid = post_form(
        app.clone(),
        &token_path,
        direct_form(&signed("direct-valid", &token_audience)),
    )
    .await;
    assert_eq!(direct_valid.status(), StatusCode::OK);
    assert_no_store_headers(&direct_valid);
    assert!(json_body(direct_valid).await["access_token"].is_string());

    // Exercise the distinct token-exchange subject_token call site as well.
    let exchange_decryption = post_form(
        app.clone(),
        &token_path,
        exchange_form(malformed_encrypted, None),
    )
    .await;
    let exchange_validation = post_form(
        app.clone(),
        &token_path,
        exchange_form(
            &signed(
                "exchange-subject-wrong-audience",
                "https://wrong.example/token",
            ),
            None,
        ),
    )
    .await;
    assert_identical_saml_invalid_grant_responses(exchange_decryption, exchange_validation).await;
    let exchange_valid = post_form(
        app.clone(),
        &token_path,
        exchange_form(&signed("exchange-subject-valid", &token_audience), None),
    )
    .await;
    assert_eq!(exchange_valid.status(), StatusCode::OK);
    assert_no_store_headers(&exchange_valid);
    assert!(json_body(exchange_valid).await["access_token"].is_string());

    // A valid subject reaches actor processing, so these paired failures cover
    // the token-exchange actor decrypt/validation call sites and the accepted
    // signed-actor control.
    let actor_decryption = post_form(
        app.clone(),
        &token_path,
        exchange_form(
            &signed("actor-subject-decrypt", &token_audience),
            Some(malformed_encrypted),
        ),
    )
    .await;
    let actor_validation = post_form(
        app.clone(),
        &token_path,
        exchange_form(
            &signed("actor-subject-validation", &token_audience),
            Some(&signed(
                "actor-wrong-audience",
                "https://wrong.example/token",
            )),
        ),
    )
    .await;
    assert_identical_saml_invalid_grant_responses(actor_decryption, actor_validation).await;
    let actor_valid = post_form(
        app.clone(),
        &token_path,
        exchange_form(
            &signed("actor-subject-valid", &token_audience),
            Some(&signed("actor-valid", &token_audience)),
        ),
    )
    .await;
    assert_eq!(actor_valid.status(), StatusCode::OK);
    assert_no_store_headers(&actor_valid);
    assert!(json_body(actor_valid).await["access_token"].is_string());

    db.close().await;
}

#[tokio::test]
async fn saml_oauth_subject_is_scoped_to_trusted_issuer_and_stable_across_paths() {
    let mut config = config_with_saml_trust(
        "https://saml-idp-a.example.com",
        include_str!("../../../qid-oauth/tests/data/test-sp.crt"),
    );
    config.realms[0].protocols.federation.inbound_providers[0]
        .saml_signing_certificates
        .push(include_str!("../../../qid-oauth/tests/data/test-untrusted-saml.crt").to_string());
    let mut second_provider = saml_inbound_provider(
        "https://saml-idp-b.example.com",
        include_str!("../../../qid-oauth/tests/data/test-untrusted-saml.crt"),
    );
    second_provider.id = "synthetic-saml-idp-b".to_string();
    config.realms[0]
        .protocols
        .federation
        .inbound_providers
        .push(second_provider);
    config.realms[0].protocols.oauth.resource_servers = vec![
        test_server("api://saml", &["saml"], "introspection-client"),
        test_server("api://delegated", &["delegated"], "introspection-client"),
    ];
    let (app, token_path, state, db) = setup_with_config(config).await;
    let audience = format!("https://id.example.com{token_path}");
    let now = util::now_seconds();
    let assertion_a1 = build_saml_bearer_assertion_with_id(
        "shared-nameid",
        &audience,
        now + 300,
        "https://saml-idp-a.example.com",
        include_str!("../../../qid-oauth/tests/data/test-sp.crt"),
        include_str!("../../../qid-oauth/tests/data/test-sp.key"),
        "assert-a-original-key",
    );
    let assertion_a2 = build_saml_bearer_assertion_with_id(
        "shared-nameid",
        &audience,
        now + 301,
        "https://saml-idp-a.example.com",
        include_str!("../../../qid-oauth/tests/data/test-untrusted-saml.crt"),
        include_str!("../../../qid-oauth/tests/data/test-untrusted-saml.key"),
        "assert-a-rotated-key",
    );
    let assertion_b = build_saml_bearer_assertion_with_id(
        "shared-nameid",
        &audience,
        now + 302,
        "https://saml-idp-b.example.com",
        include_str!("../../../qid-oauth/tests/data/test-untrusted-saml.crt"),
        include_str!("../../../qid-oauth/tests/data/test-untrusted-saml.key"),
        "assert-b",
    );
    let issue_bearer = |assertion: &str| {
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:saml2-bearer&client_id=saml-bearer-client&client_secret=secret&assertion={}&audience=api://saml&scope=saml",
            urlencoding::encode(assertion)
        )
    };
    let bearer_a1 = post_token_json(app.clone(), &token_path, issue_bearer(&assertion_a1)).await;
    let bearer_a2 = post_token_json(app.clone(), &token_path, issue_bearer(&assertion_a2)).await;
    let bearer_b = post_token_json(app.clone(), &token_path, issue_bearer(&assertion_b)).await;
    let bearer_a1_claims = decode_claims(&state, bearer_a1["access_token"].as_str().unwrap());
    let bearer_a2_claims = decode_claims(&state, bearer_a2["access_token"].as_str().unwrap());
    let bearer_b_claims = decode_claims(&state, bearer_b["access_token"].as_str().unwrap());
    assert_eq!(bearer_a1_claims.sub, bearer_a2_claims.sub);
    assert_ne!(bearer_a1_claims.sub, bearer_b_claims.sub);

    let assertion_a_exchange = build_saml_bearer_assertion_with_id(
        "shared-nameid",
        &audience,
        now + 303,
        "https://saml-idp-a.example.com",
        include_str!("../../../qid-oauth/tests/data/test-untrusted-saml.crt"),
        include_str!("../../../qid-oauth/tests/data/test-untrusted-saml.key"),
        "assert-a-exchange",
    );
    let assertion_b_exchange = build_saml_bearer_assertion_with_id(
        "shared-nameid",
        &audience,
        now + 304,
        "https://saml-idp-b.example.com",
        include_str!("../../../qid-oauth/tests/data/test-untrusted-saml.crt"),
        include_str!("../../../qid-oauth/tests/data/test-untrusted-saml.key"),
        "assert-b-exchange",
    );
    let actor_assertion = build_saml_bearer_assertion_with_id(
        "raw-actor-nameid",
        &audience,
        now + 305,
        "https://saml-idp-b.example.com",
        include_str!("../../../qid-oauth/tests/data/test-untrusted-saml.crt"),
        include_str!("../../../qid-oauth/tests/data/test-untrusted-saml.key"),
        "assert-actor",
    );
    let exchange = |subject: &str, actor: Option<&str>| {
        let actor_fields = actor
            .map(|actor| {
                format!(
                    "&actor_token_type=urn:ietf:params:oauth:token-type:saml2&actor_token={}",
                    urlencoding::encode(actor)
                )
            })
            .unwrap_or_default();
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:saml2&subject_token={}{}&audience=api://delegated&scope=delegated",
            urlencoding::encode(subject),
            actor_fields
        )
    };
    let exchange_a = post_token_json(
        app.clone(),
        &token_path,
        exchange(&assertion_a_exchange, Some(&actor_assertion)),
    )
    .await;
    let exchange_b = post_token_json(app, &token_path, exchange(&assertion_b_exchange, None)).await;
    let exchange_a_claims = decode_claims(&state, exchange_a["access_token"].as_str().unwrap());
    let exchange_b_claims = decode_claims(&state, exchange_b["access_token"].as_str().unwrap());
    assert_eq!(exchange_a_claims.sub, bearer_a1_claims.sub);
    assert_eq!(exchange_b_claims.sub, bearer_b_claims.sub);
    assert_ne!(exchange_a_claims.sub, exchange_b_claims.sub);
    assert_eq!(
        exchange_a_claims.extra["act"]["iss"],
        "https://saml-idp-b.example.com"
    );
    let actor_subject = exchange_a_claims.extra["act"]["sub"].as_str().unwrap();
    assert!(actor_subject.starts_with("saml2:v2:"));
    assert_ne!(actor_subject, "raw-actor-nameid");
    db.close().await;
}

#[tokio::test]
async fn saml_bearer_grant_validates_assertion_and_uses_subject() {
    let mut config = config_with_saml_trust(
        "https://saml-idp.example.com",
        include_str!("../../../qid-oauth/tests/data/test-sp.crt"),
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
        include_str!("../../../qid-oauth/tests/data/test-sp.crt"),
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
        include_str!("../../../qid-oauth/tests/data/test-sp.crt"),
        include_str!("../../../qid-oauth/tests/data/test-sp.key"),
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
        include_str!("../../../qid-oauth/tests/data/test-sp.crt"),
        include_str!("../../../qid-oauth/tests/data/test-sp.key"),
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
    let cert = include_str!("../../../qid-oauth/tests/data/test-sp.crt");
    let key = include_str!("../../../qid-oauth/tests/data/test-sp.key");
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
    let cert = include_str!("../../../qid-oauth/tests/data/test-sp.crt");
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
    let sp_cert = include_str!("../../../qid-oauth/tests/data/test-sp.crt");
    let sp_key = include_str!("../../../qid-oauth/tests/data/test-sp.key");
    let untrusted_cert = include_str!("../../../qid-oauth/tests/data/test-untrusted-saml.crt");
    let untrusted_key = include_str!("../../../qid-oauth/tests/data/test-untrusted-saml.key");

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
async fn token_exchange_saml_subject_and_actor_reject_without_inbound_trust() {
    let (app, token_path, _, db) = setup().await;
    let audience = format!("https://id.example.com{token_path}");
    let expires_at = util::now_seconds() + 300;
    let subject_assertion =
        build_saml_bearer_assertion("saml-exchange-subject", &audience, expires_at);
    let actor_assertion = build_saml_bearer_assertion("saml-exchange-actor", &audience, expires_at);
    let access_token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=exchange-client&client_secret=secret&scope=delegated",
    )
    .await;
    for form in [
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:saml2&subject_token={}&audience=api://delegated&scope=delegated",
            urlencoding::encode(&subject_assertion)
        ),
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&actor_token_type=urn:ietf:params:oauth:token-type:saml2&actor_token={}&scope=delegated",
            urlencoding::encode(&access_token),
            urlencoding::encode(&actor_assertion)
        ),
    ] {
        let response = post_form(app.clone(), &token_path, form).await;
        assert_saml_invalid_grant(response).await;
    }
    db.close().await;
}

#[tokio::test]
async fn token_exchange_saml_subject_and_actor_use_configured_trust() {
    let mut config = config_with_saml_trust(
        "https://saml-idp.example.com",
        include_str!("../../../qid-oauth/tests/data/test-sp.crt"),
    );
    config.realms[0].protocols.oauth.resource_servers = vec![test_server(
        "api://delegated",
        &["delegated"],
        "introspection-client",
    )];
    let (app, token_path, state, db) = setup_with_config(config).await;
    let audience = format!("https://id.example.com{token_path}");
    let subject_assertion = build_saml_bearer_assertion_with_id(
        "saml-exchange-subject",
        &audience,
        util::now_seconds() + 300,
        "https://saml-idp.example.com",
        include_str!("../../../qid-oauth/tests/data/test-sp.crt"),
        include_str!("../../../qid-oauth/tests/data/test-sp.key"),
        "assert-saml-exchange-subject-1",
    );
    let actor_attributes = r#" NameQualifier="https://tenant.example" SPNameQualifier="https://sp.example" SPProvidedID="actor-alias""#;
    let actor_assertion = build_saml_bearer_assertion_with_name_id_attributes(
        "saml-exchange-actor",
        &audience,
        util::now_seconds() + 300,
        "https://saml-idp.example.com",
        (
            include_str!("../../../qid-oauth/tests/data/test-sp.crt"),
            include_str!("../../../qid-oauth/tests/data/test-sp.key"),
        ),
        "assert-saml-exchange-actor-1",
        actor_attributes,
    );
    let body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:saml2&subject_token={}&actor_token_type=urn:ietf:params:oauth:token-type:saml2&actor_token={}&audience=api://delegated&scope=delegated",
        urlencoding::encode(&subject_assertion),
        urlencoding::encode(&actor_assertion)
    );
    let response = post_form(app.clone(), &token_path, body).await;
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert!(
        claims
            .sub
            .as_deref()
            .is_some_and(|sub| sub.starts_with("saml2:v2:"))
    );
    assert_eq!(claims.extra["act"]["iss"], "https://saml-idp.example.com");
    let actor_id = claims.extra["act"]["sub"].as_str().unwrap();
    assert!(actor_id.starts_with("saml2:v2:"));
    assert_ne!(actor_id, "saml-exchange-actor");

    let actor_variant = build_saml_bearer_assertion_with_name_id_attributes(
        "saml-exchange-actor",
        &audience,
        util::now_seconds() + 301,
        "https://saml-idp.example.com",
        (
            include_str!("../../../qid-oauth/tests/data/test-sp.crt"),
            include_str!("../../../qid-oauth/tests/data/test-sp.key"),
        ),
        "assert-saml-exchange-actor-2",
        r#" NameQualifier="https://other-tenant.example" SPNameQualifier="https://sp.example" SPProvidedID="actor-alias""#,
    );
    let subject_variant = build_saml_bearer_assertion_with_id(
        "saml-exchange-subject",
        &audience,
        util::now_seconds() + 301,
        "https://saml-idp.example.com",
        include_str!("../../../qid-oauth/tests/data/test-sp.crt"),
        include_str!("../../../qid-oauth/tests/data/test-sp.key"),
        "assert-saml-exchange-subject-2",
    );
    let variant_body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:saml2&subject_token={}&actor_token_type=urn:ietf:params:oauth:token-type:saml2&actor_token={}&audience=api://delegated&scope=delegated",
        urlencoding::encode(&subject_variant),
        urlencoding::encode(&actor_variant)
    );
    let variant_response = post_form(app, &token_path, variant_body).await;
    assert_eq!(variant_response.status(), StatusCode::OK);
    let variant_json = json_body(variant_response).await;
    let variant_claims = decode_claims(&state, variant_json["access_token"].as_str().unwrap());
    assert_eq!(claims.sub, variant_claims.sub);
    assert_ne!(actor_id, variant_claims.extra["act"]["sub"]);
    db.close().await;
}

#[tokio::test]
async fn token_exchange_saml_subject_and_actor_remain_token_endpoint_only() {
    let issuer = "https://saml-idp.example.com";
    let cert = include_str!("../../../qid-oauth/tests/data/test-sp.crt");
    let key = include_str!("../../../qid-oauth/tests/data/test-sp.key");
    let mut config = config_with_saml_trust(issuer, cert);
    config.realms[0].protocols.oauth.resource_servers = vec![test_server(
        "api://delegated",
        &["delegated"],
        "introspection-client",
    )];
    let (app, token_path, _, db) = setup_with_config(config).await;
    let token_url = format!("https://id.example.com{token_path}");
    let expires_at = util::now_seconds() + 300;

    let subject_assertion = build_saml_bearer_assertion_with_audience_and_recipient(
        "saml-exchange-issuer-subject",
        issuer,
        &token_url,
        expires_at,
        issuer,
        (cert, key),
        "assert-saml-exchange-issuer-subject",
    );
    let subject_body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:saml2&subject_token={}&audience=api://delegated&scope=delegated",
        urlencoding::encode(&subject_assertion)
    );
    assert_saml_invalid_grant(post_form(app.clone(), &token_path, subject_body).await).await;

    let subject_token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=exchange-client&client_secret=secret&audience=api://delegated&scope=delegated",
    )
    .await;
    let actor_assertion = build_saml_bearer_assertion_with_audience_and_recipient(
        "saml-exchange-issuer-actor",
        issuer,
        &token_url,
        expires_at,
        issuer,
        (cert, key),
        "assert-saml-exchange-issuer-actor",
    );
    let actor_body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&actor_token_type=urn:ietf:params:oauth:token-type:saml2&actor_token={}&audience=api://delegated&scope=delegated",
        urlencoding::encode(&subject_token),
        urlencoding::encode(&actor_assertion)
    );
    assert_saml_invalid_grant(post_form(app, &token_path, actor_body).await).await;
    db.close().await;
}

#[tokio::test]
async fn saml_bearer_grant_requires_issuer_or_token_audience_and_token_endpoint_recipient() {
    let issuer = "https://saml-idp.example.com";
    let cert = include_str!("../../../qid-oauth/tests/data/test-sp.crt");
    let key = include_str!("../../../qid-oauth/tests/data/test-sp.key");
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
