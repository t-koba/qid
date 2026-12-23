use super::super::*;

#[tokio::test]
async fn saml_oauth_subject_mapping_accounts_for_name_id_attributes() {
    let issuer = "https://saml-idp.example.com";
    let mut config = config_with_saml_trust(
        issuer,
        include_str!("../../../../qid-oauth/tests/data/test-sp.crt"),
    );
    config.realms[0].protocols.oauth.resource_servers = vec![
        test_server("api://saml", &["saml"], "introspection-client"),
        test_server("api://delegated", &["delegated"], "introspection-client"),
    ];
    let (app, token_path, state, db) = setup_with_config(config).await;
    let audience = format!("https://id.example.com{token_path}");
    let expires_at = util::now_seconds() + 300;
    let cert = include_str!("../../../../qid-oauth/tests/data/test-sp.crt");
    let key = include_str!("../../../../qid-oauth/tests/data/test-sp.key");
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
async fn saml_oauth_subject_is_scoped_to_trusted_issuer_and_stable_across_paths() {
    let mut config = config_with_saml_trust(
        "https://saml-idp-a.example.com",
        include_str!("../../../../qid-oauth/tests/data/test-sp.crt"),
    );
    config.realms[0].protocols.federation.inbound_providers[0]
        .saml_signing_certificates
        .push(include_str!("../../../../qid-oauth/tests/data/test-untrusted-saml.crt").to_string());
    let mut second_provider = saml_inbound_provider(
        "https://saml-idp-b.example.com",
        include_str!("../../../../qid-oauth/tests/data/test-untrusted-saml.crt"),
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
        include_str!("../../../../qid-oauth/tests/data/test-sp.crt"),
        include_str!("../../../../qid-oauth/tests/data/test-sp.key"),
        "assert-a-original-key",
    );
    let assertion_a2 = build_saml_bearer_assertion_with_id(
        "shared-nameid",
        &audience,
        now + 301,
        "https://saml-idp-a.example.com",
        include_str!("../../../../qid-oauth/tests/data/test-untrusted-saml.crt"),
        include_str!("../../../../qid-oauth/tests/data/test-untrusted-saml.key"),
        "assert-a-rotated-key",
    );
    let assertion_b = build_saml_bearer_assertion_with_id(
        "shared-nameid",
        &audience,
        now + 302,
        "https://saml-idp-b.example.com",
        include_str!("../../../../qid-oauth/tests/data/test-untrusted-saml.crt"),
        include_str!("../../../../qid-oauth/tests/data/test-untrusted-saml.key"),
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
        include_str!("../../../../qid-oauth/tests/data/test-untrusted-saml.crt"),
        include_str!("../../../../qid-oauth/tests/data/test-untrusted-saml.key"),
        "assert-a-exchange",
    );
    let assertion_b_exchange = build_saml_bearer_assertion_with_id(
        "shared-nameid",
        &audience,
        now + 304,
        "https://saml-idp-b.example.com",
        include_str!("../../../../qid-oauth/tests/data/test-untrusted-saml.crt"),
        include_str!("../../../../qid-oauth/tests/data/test-untrusted-saml.key"),
        "assert-b-exchange",
    );
    let actor_assertion = build_saml_bearer_assertion_with_id(
        "raw-actor-nameid",
        &audience,
        now + 305,
        "https://saml-idp-b.example.com",
        include_str!("../../../../qid-oauth/tests/data/test-untrusted-saml.crt"),
        include_str!("../../../../qid-oauth/tests/data/test-untrusted-saml.key"),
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
