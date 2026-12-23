use super::super::*;

#[tokio::test]
async fn saml_grant_errors_are_uniform_at_the_token_http_boundary() {
    let issuer = "https://saml-idp.example.com";
    let cert = include_str!("../../../../qid-oauth/tests/data/test-sp.crt");
    let key = include_str!("../../../../qid-oauth/tests/data/test-sp.key");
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
