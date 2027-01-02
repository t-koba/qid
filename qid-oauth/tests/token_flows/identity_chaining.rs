use super::common::*;
use qid_core::config::{
    IdentityChainingConfig, IdentityChainingDestination, PairwiseSubjectSecret,
    TrustedJwtAuthorizationGrantIssuer,
};

fn chaining_request(subject_token: &str, audience: &str) -> String {
    format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&requested_token_type=urn:ietf:params:oauth:token-type:jwt&audience={audience}&scope=read",
        urlencoding::encode(subject_token)
    )
}

fn signed_identity_grant(
    state: &Arc<SharedState<SqlRepository>>,
    issuer: &str,
    audience: &str,
    jti: &str,
    marked: bool,
) -> String {
    let now = util::now_seconds();
    let mut extra = HashMap::from([("scope".to_string(), serde_json::json!("read"))]);
    if marked {
        extra.insert(
            "urn:qid:identity-chaining".to_string(),
            serde_json::json!("v1"),
        );
    }
    state
        .signer
        .sign(&JwtClaims {
            iss: Some(issuer.to_string()),
            sub: Some("pseudonymous-subject".to_string()),
            aud: Some(Audience::single(audience.to_string())),
            exp: Some((now + 30) as usize),
            nbf: None,
            iat: Some(now as usize),
            jti: Some(jti.to_string()),
            extra,
        })
        .unwrap()
}

fn jwt_bearer_request(client_id: &str, grant: &str) -> String {
    format!(
        "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&client_id={client_id}&client_secret=secret&assertion={}&audience=api://chain-api&scope=read",
        urlencoding::encode(grant)
    )
}

async fn post_form_with_dpop(
    app: Router,
    uri: &str,
    body: String,
    proof: &str,
) -> axum::response::Response {
    let request = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", proof)
        .body(Body::from(body))
        .unwrap();
    app.oneshot(request).await.unwrap()
}

#[tokio::test]
async fn identity_chaining_requires_explicit_enablement_and_destination_policy() {
    let (app, token_path, _) = setup().await;
    let response = post_form(
        app,
        &token_path,
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&requested_token_type=urn:ietf:params:oauth:token-type:jwt",
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert!(body.get("access_token").is_none());
}

#[tokio::test]
async fn identity_chaining_issues_and_redeems_a_scoped_single_use_grant() {
    let source_issuer = "https://as.source.example";
    let destination_issuer = "https://as.destination.example";
    let generated = generate_es256("identity-chain-source").unwrap();
    let source_signer =
        LocalSigner::from_ec_pem("identity-chain-source", generated.private_pem.as_bytes())
            .unwrap();
    let source_jwks = serde_json::json!({"keys": [generated.public_jwk]});

    let mut source_config = test_helpers::test_config();
    source_config.realms[0].issuer = source_issuer.to_string();
    source_config.realms[0].protocols.oauth.dpop.enabled = true;
    source_config.realms[0].pairwise_subject_secret = Some(PairwiseSubjectSecret::new(
        "identity-chaining-source-test-secret-with-over-32-bytes",
    ));
    source_config.realms[0].protocols.oauth.identity_chaining = IdentityChainingConfig {
        enabled: true,
        grant_ttl_seconds: 60,
        destinations: vec![IdentityChainingDestination {
            issuer: destination_issuer.to_string(),
            scopes: vec!["read".to_string()],
            requester_client_ids: vec!["exchange-client".to_string()],
        }],
        trusted_issuers: Vec::new(),
    };
    let (source_app, source_path, source_state) =
        setup_with_signer_and_jwks(source_config, source_signer, source_jwks.clone()).await;
    let source_dpop = build_dpop_proof("identity-chain-source-token");
    let subject_response = post_form_with_dpop(
        source_app.clone(),
        &source_path,
        "grant_type=client_credentials&client_id=exchange-client&client_secret=secret&scope=read%20write".to_string(),
        &source_dpop,
    )
    .await;
    assert_eq!(subject_response.status(), StatusCode::OK);
    let subject_token = json_body(subject_response).await["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    let unknown_destination_proof = build_dpop_proof("identity-chain-unknown-destination");
    let unknown_destination = post_form_with_dpop(
        source_app.clone(),
        &source_path,
        chaining_request(&subject_token, "https://as.unknown.example"),
        &unknown_destination_proof,
    )
    .await;
    assert_eq!(unknown_destination.status(), StatusCode::UNAUTHORIZED);

    let excessive_source_scope_proof = build_dpop_proof("identity-chain-source-scope");
    let excessive_source_scope = post_form_with_dpop(
        source_app.clone(),
        &source_path,
        chaining_request(&subject_token, destination_issuer).replace("&scope=read", "&scope=write"),
        &excessive_source_scope_proof,
    )
    .await;
    assert_eq!(excessive_source_scope.status(), StatusCode::BAD_REQUEST);

    let source_exchange_proof = build_dpop_proof("identity-chain-source-exchange");
    let grant_response = json_body(
        post_form_with_dpop(
            source_app,
            &source_path,
            chaining_request(&subject_token, destination_issuer),
            &source_exchange_proof,
        )
        .await,
    )
    .await;
    assert_eq!(
        grant_response["issued_token_type"],
        "urn:ietf:params:oauth:token-type:jwt"
    );
    assert_eq!(grant_response["token_type"], "N_A");
    assert!(grant_response.get("refresh_token").is_none());
    assert_eq!(grant_response["scope"], "read");
    let grant = grant_response["access_token"].as_str().unwrap();
    let claims = decode_claims(&source_state, grant);
    assert_eq!(claims.iss.as_deref(), Some(source_issuer));
    assert!(
        claims
            .aud
            .as_ref()
            .is_some_and(|aud| aud.contains(destination_issuer))
    );
    assert_eq!(claims.extra["scope"], "read");
    assert_eq!(claims.extra["urn:qid:identity-chaining"], "v1");
    assert!(claims.extra["cnf"]["jkt"].is_string());
    assert!(claims.exp.unwrap() - claims.iat.unwrap() <= 60);
    assert_ne!(claims.sub.as_deref(), Some("service:exchange-client"));

    let mut destination_config = test_helpers::test_config();
    destination_config.realms[0].issuer = destination_issuer.to_string();
    destination_config.realms[0].protocols.oauth.dpop.enabled = true;
    destination_config.realms[0]
        .protocols
        .oauth
        .resource_servers = vec![test_server(
        "api://chain-api",
        &["read"],
        "introspection-client",
    )];
    destination_config.realms[0]
        .protocols
        .oauth
        .identity_chaining = IdentityChainingConfig {
        enabled: true,
        grant_ttl_seconds: 60,
        destinations: Vec::new(),
        trusted_issuers: vec![TrustedJwtAuthorizationGrantIssuer {
            issuer: source_issuer.to_string(),
            jwks: source_jwks,
            requester_client_ids: vec!["jwt-bearer-client".to_string()],
        }],
    };
    let destination_signer =
        LocalSigner::from_secret("destination-test", b"destination-signing-secret");
    let (destination_app, destination_path, destination_state) =
        setup_with_signer(destination_config, destination_signer).await;
    destination_state
        .repo
        .create_client(&jwt_bearer_client("untrusted-redeemer"))
        .await
        .unwrap();

    let wrong_audience = signed_identity_grant(
        &source_state,
        source_issuer,
        "https://as.other.example",
        "identity-chain-wrong-audience",
        true,
    );
    let rejected = post_form(
        destination_app.clone(),
        &destination_path,
        jwt_bearer_request("jwt-bearer-client", &wrong_audience),
    )
    .await;
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);

    let wrong_issuer = signed_identity_grant(
        &source_state,
        "https://as.untrusted.example",
        destination_issuer,
        "identity-chain-wrong-issuer",
        true,
    );
    let rejected = post_form(
        destination_app.clone(),
        &destination_path,
        jwt_bearer_request("jwt-bearer-client", &wrong_issuer),
    )
    .await;
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);

    let unmarked_grant = signed_identity_grant(
        &source_state,
        source_issuer,
        destination_issuer,
        "identity-chain-unmarked",
        false,
    );
    let rejected = post_form(
        destination_app.clone(),
        &destination_path,
        jwt_bearer_request("jwt-bearer-client", &unmarked_grant),
    )
    .await;
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);

    let token_endpoint_audience = signed_identity_grant(
        &source_state,
        source_issuer,
        &format!("{destination_issuer}{destination_path}"),
        "identity-chain-token-endpoint-audience",
        true,
    );
    let endpoint_audience_response = post_token_json(
        destination_app.clone(),
        &destination_path,
        jwt_bearer_request("jwt-bearer-client", &token_endpoint_audience),
    )
    .await;
    assert_eq!(endpoint_audience_response["scope"], "read");
    assert!(endpoint_audience_response.get("refresh_token").is_none());

    let scope_proof = build_dpop_proof("identity-chain-destination-scope");
    let overbroad_scope = post_form_with_dpop(
        destination_app.clone(),
        &destination_path,
        jwt_bearer_request("jwt-bearer-client", grant).replace("&scope=read", "&scope=write"),
        &scope_proof,
    )
    .await;
    assert_eq!(overbroad_scope.status(), StatusCode::BAD_REQUEST);

    let wrong_sender_key = generate_es256("identity-chain-wrong-dpop").unwrap();
    let wrong_sender = sign_dpop_proof(
        "identity-chain-wrong-dpop-proof",
        None,
        &(wrong_sender_key.private_pem, wrong_sender_key.public_jwk),
    );
    let rejected_sender = post_form_with_dpop(
        destination_app.clone(),
        &destination_path,
        jwt_bearer_request("jwt-bearer-client", grant),
        &wrong_sender,
    )
    .await;
    assert_eq!(rejected_sender.status(), StatusCode::UNAUTHORIZED);

    let unauthorized_redeemer = post_form(
        destination_app.clone(),
        &destination_path,
        jwt_bearer_request("untrusted-redeemer", grant),
    )
    .await;
    assert_eq!(unauthorized_redeemer.status(), StatusCode::UNAUTHORIZED);

    let destination_proof = build_dpop_proof("identity-chain-destination-redeem");
    let redeemed = json_body(
        post_form_with_dpop(
            destination_app.clone(),
            &destination_path,
            jwt_bearer_request("jwt-bearer-client", grant),
            &destination_proof,
        )
        .await,
    )
    .await;
    assert_eq!(redeemed["scope"], "read");
    assert_eq!(redeemed["token_type"], "DPoP");
    assert!(redeemed.get("refresh_token").is_none());
    let destination_claims = decode_claims(
        &destination_state,
        redeemed["access_token"].as_str().unwrap(),
    );
    assert!(destination_claims.extra["cnf"]["jkt"].is_string());

    let replay_proof = build_dpop_proof("identity-chain-destination-replay");
    let replay = post_form_with_dpop(
        destination_app,
        &destination_path,
        jwt_bearer_request("jwt-bearer-client", grant),
        &replay_proof,
    )
    .await;
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
}
