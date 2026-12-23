use super::super::*;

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
        include_str!("../../../../qid-oauth/tests/data/test-sp.crt"),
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
        include_str!("../../../../qid-oauth/tests/data/test-sp.crt"),
        include_str!("../../../../qid-oauth/tests/data/test-sp.key"),
        "assert-saml-exchange-subject-1",
    );
    let actor_attributes = r#" NameQualifier="https://tenant.example" SPNameQualifier="https://sp.example" SPProvidedID="actor-alias""#;
    let actor_assertion = build_saml_bearer_assertion_with_name_id_attributes(
        "saml-exchange-actor",
        &audience,
        util::now_seconds() + 300,
        "https://saml-idp.example.com",
        (
            include_str!("../../../../qid-oauth/tests/data/test-sp.crt"),
            include_str!("../../../../qid-oauth/tests/data/test-sp.key"),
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
            include_str!("../../../../qid-oauth/tests/data/test-sp.crt"),
            include_str!("../../../../qid-oauth/tests/data/test-sp.key"),
        ),
        "assert-saml-exchange-actor-2",
        r#" NameQualifier="https://other-tenant.example" SPNameQualifier="https://sp.example" SPProvidedID="actor-alias""#,
    );
    let subject_variant = build_saml_bearer_assertion_with_id(
        "saml-exchange-subject",
        &audience,
        util::now_seconds() + 301,
        "https://saml-idp.example.com",
        include_str!("../../../../qid-oauth/tests/data/test-sp.crt"),
        include_str!("../../../../qid-oauth/tests/data/test-sp.key"),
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
    let cert = include_str!("../../../../qid-oauth/tests/data/test-sp.crt");
    let key = include_str!("../../../../qid-oauth/tests/data/test-sp.key");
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
