use super::super::common::*;

const INTROSPECTION_JWT: &str = "application/token-introspection+jwt";

async fn verified_introspection_jwt(
    response: axum::response::Response,
    key: &Jwk,
    issuer: &str,
    audience: &str,
) -> serde_json::Value {
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], INTROSPECTION_JWT);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let compact = std::str::from_utf8(&bytes).unwrap();
    qid_crypto::jwt::verify_jwt_signature_with_jwk(compact, key, "ES256").unwrap();
    let mut parts = compact.split('.');
    let header = qid_core::jwt::decode_jwt_json_part(parts.next().unwrap()).unwrap();
    assert_eq!(header["typ"], "token-introspection+jwt");
    let mut payload = qid_core::jwt::decode_jwt_json_part(parts.next().unwrap()).unwrap();
    assert_eq!(payload["iss"], issuer);
    assert_eq!(payload["aud"], audience);
    assert!(payload["iat"].as_u64().is_some());
    let claims = payload.as_object_mut().unwrap();
    assert!(claims.contains_key("iss"));
    assert!(claims.contains_key("aud"));
    assert!(claims.contains_key("iat"));
    assert!(!claims.contains_key("sub"));
    assert!(!claims.contains_key("exp"));
    claims.remove("token_introspection").unwrap()
}

async fn verify_with_pinned_pyjwt(fixture: serde_json::Value) -> std::process::Output {
    use std::{
        io::Write,
        process::{Command, Stdio},
        time::Duration,
    };

    tokio::task::spawn_blocking(move || {
        let mut child = Command::new("python3")
            .args([
                "-c",
                include_str!("../../../../ci/rfc9701-introspection/verify.py"),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start pinned PyJWT resource-server verifier");
        let input = serde_json::to_vec(&fixture).expect("encode verifier fixture");
        child
            .stdin
            .take()
            .expect("verifier stdin")
            .write_all(&input)
            .expect("write verifier fixture");
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                result => {
                    let kill = child.kill();
                    let reap = child.wait_with_output();
                    panic!("PyJWT verifier wait/timeout: {result:?}; kill={kill:?}; reap={reap:?}");
                }
            }
        }
        child.wait_with_output().expect("collect verifier output")
    })
    .await
    .expect("join PyJWT verifier")
}

#[tokio::test]
async fn rfc9701_introspection_signs_only_claims_for_the_selected_resource_server() {
    let mut config = test_helpers::test_config();
    let realm = &mut config.realms[0];
    let issuer = realm.issuer.clone();
    let oauth = &mut realm.protocols.oauth;
    oauth.introspection.jwt_response = true;
    oauth.introspection.signed_response_alg = IntrospectionSigningAlgorithm::Es256;
    let mut bound_server = test_server("api://bound", &[], "introspection-client");
    bound_server.require_sender_constraint = true;
    oauth.resource_servers = vec![
        test_server("api://profile", &["api"], "introspection-jwt-client"),
        test_server("api://payments", &[], "introspection-client"),
        bound_server,
    ];
    oauth.resource_servers[0]
        .introspection_client_ids
        .push("introspection-client".into());
    let key = generate_es256("introspection-test").unwrap();
    let signer = LocalSigner::from_ec_pem(&key.kid, key.private_pem.as_bytes()).unwrap();
    let (app, _, state) = setup_with_signer(config, signer).await;

    let now = util::now_seconds();
    let mut record = AccessToken {
        jti: "introspection-active".into(),
        family_id: None,
        user_id: "service:service-client".into(),
        client_id: "service-client".into(),
        client_registration_id: Some("client-service-client".into()),
        realm_id: "test".into(),
        scopes: vec!["api".into(), "internal".into()],
        audience: vec!["api://profile".into(), "api://bound".into()],
        resource: vec![
            "https://api.example.com/profile".into(),
            "https://api.example.com/bound".into(),
        ],
        authorization_details: None,
        cnf: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        nonce: None,
        sender_constraint: None,
        pairwise_subject: None,
        token_format: TokenFormat::Opaque,
        expires_at: now + 300,
        revoked: false,
        issued_at: now,
    };
    state.repo.create_access_token(&record).await.unwrap();
    record.jti = "introspection-bound-active".into();
    record.cnf = Some(serde_json::json!({ "jkt": "bound-key-thumbprint" }));
    state.repo.create_access_token(&record).await.unwrap();
    record.cnf = None;
    record.jti = "introspection-expired".into();
    record.expires_at = now - 1;
    record.issued_at = record.expires_at - 300;
    state.repo.create_access_token(&record).await.unwrap();

    let send = |token: &str, credentials: &str, params: &str| {
        post_form_with_accept(
            app.clone(),
            &state.paths.introspect,
            format!("token={token}&{credentials}{params}"),
            Some("application/json, application/token-introspection+jwt;q=0.5"),
        )
    };
    let single = "client_id=introspection-jwt-client&client_secret=secret";
    let multiple = "client_id=introspection-client&client_secret=secret";
    let active = "oat_introspection-active";
    let invalid = "invalid-token-value";
    let unauthenticated = post_form_with_accept(
        app.clone(),
        &state.paths.introspect,
        format!("token={active}"),
        Some(INTROSPECTION_JWT),
    )
    .await;
    assert_eq!(unauthenticated.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(unauthenticated).await["error"], "invalid_client");
    let profile = "&audience=api://profile&resource=https://api.example.com/profile";
    let payments = "&resource=https://api.example.com/payments";

    for (credentials, params) in [(single, ""), (multiple, profile)] {
        let response = send(active, credentials, params).await;
        let payload =
            verified_introspection_jwt(response, &key.public_jwk, &issuer, "api://profile").await;
        assert_eq!(
            payload,
            serde_json::json!({
                "active": true,
                "sub": "service:service-client",
                "client_id": "service-client",
                "exp": now + 300,
                "scope": "api",
                "aud": ["api://profile"],
                "resource": ["https://api.example.com/profile"],
                "token_format": "opaque",
            })
        );
    }
    for (selection, audience) in [
        (payments, "api://payments"),
        ("&audience=api://bound", "api://bound"),
    ] {
        let response = send(active, multiple, selection).await;
        assert_eq!(
            verified_introspection_jwt(response, &key.public_jwk, &issuer, audience).await,
            serde_json::json!({"active": false}),
        );
    }
    let bound = "&audience=api://bound";
    for format in ["", "&response_format=jwt"] {
        let response = post_form(
            app.clone(),
            &state.paths.introspect,
            format!("token={active}&{multiple}{bound}{format}"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let payload = json_body(response).await;
        assert_eq!(payload["active"], false, "{format}");
        assert!(payload.get("token_introspection").is_none(), "{format}");
    }
    let response = send("oat_introspection-bound-active", multiple, bound).await;
    let payload =
        verified_introspection_jwt(response, &key.public_jwk, &issuer, "api://bound").await;
    assert_eq!(payload["active"], true);
    assert_eq!(payload["cnf"]["jkt"], "bound-key-thumbprint");
    for format in ["", "&response_format=jwt"] {
        let response = post_form(
            app.clone(),
            &state.paths.introspect,
            format!("token=oat_introspection-bound-active&{multiple}{bound}{format}"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let payload = json_body(response).await;
        assert_eq!(payload["active"], true, "{format}");
        assert_eq!(payload["cnf"]["jkt"], "bound-key-thumbprint", "{format}");
    }
    for token in [active, invalid] {
        let response = send(
            token,
            "client_id=introspection-client&client_secret=wrong",
            "",
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(response).await["error"], "invalid_client");
    }
    for (credentials, params) in [
        (multiple, ""),
        (single, payments),
        (
            multiple,
            "&audience=api://profile&resource=https://api.example.com/payments",
        ),
        (single, "&response_format=json"),
        (single, "&response_format=jwt"),
    ] {
        let response = send(active, credentials, params).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{params}");
        assert!(json_body(response).await.get("active").is_none());
    }
    state
        .repo
        .revoke_access_token("introspection-active", "test")
        .await
        .unwrap();
    for token in [invalid, active, "oat_introspection-expired"] {
        let response = send(token, single, "").await;
        assert_eq!(
            verified_introspection_jwt(response, &key.public_jwk, &issuer, "api://profile").await,
            serde_json::json!({"active": false}),
        );
    }
}

#[tokio::test]
#[ignore = "requires the pinned Python PyJWT resource-server verifier installed by CI"]
async fn rfc9701_pinned_pyjwt_resource_server() {
    let mut config = test_helpers::test_config();
    let realm = &mut config.realms[0];
    let issuer = realm.issuer.clone();
    realm.protocols.oauth.introspection.jwt_response = true;
    realm.protocols.oauth.introspection.signed_response_alg = IntrospectionSigningAlgorithm::Es256;
    realm.protocols.oauth.resource_servers = vec![test_server(
        "api://resource",
        &[],
        "introspection-jwt-client",
    )];
    let key = generate_es256("rfc9701-pyjwt-test").unwrap();
    let signer = LocalSigner::from_ec_pem(&key.kid, key.private_pem.as_bytes()).unwrap();
    let public_jwk = serde_json::to_value(&key.public_jwk).unwrap();
    let jwks = serde_json::json!({"keys": [public_jwk.clone()]});
    let (app, _, state) = setup_with_signer_and_jwks(config, signer, jwks).await;
    let public_jwk = state.jwks["keys"][0].clone();
    let now = util::now_seconds();
    let expires_at = now + 300;
    state
        .repo
        .create_access_token(&AccessToken {
            jti: "rfc9701-pyjwt-active".into(),
            family_id: None,
            user_id: "service:service-client".into(),
            client_id: "service-client".into(),
            client_registration_id: Some("client-service-client".into()),
            realm_id: "test".into(),
            scopes: vec!["api".into()],
            audience: vec!["api://resource".into()],
            resource: Vec::new(),
            authorization_details: None,
            cnf: None,
            auth_time: None,
            acr: None,
            amr: Vec::new(),
            nonce: None,
            sender_constraint: None,
            pairwise_subject: None,
            token_format: TokenFormat::Opaque,
            expires_at,
            revoked: false,
            issued_at: now,
        })
        .await
        .unwrap();

    for (token, active) in [("oat_rfc9701-pyjwt-active", true), ("invalid-token", false)] {
        let response = post_form_with_accept(
            app.clone(),
            &state.paths.introspect,
            format!("token={token}&client_id=introspection-jwt-client&client_secret=secret"),
            Some(INTROSPECTION_JWT),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["content-type"], INTROSPECTION_JWT);
        assert_eq!(response.headers()["cache-control"], "no-store");
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let compact = std::str::from_utf8(&bytes).unwrap().to_string();
        let output = verify_with_pinned_pyjwt(serde_json::json!({
            "jwt": compact,
            "jwk": public_jwk.clone(),
            "issuer": issuer.clone(),
            "audience": "api://resource",
            "active": active,
            "subject": "service:service-client",
            "expires_at": expires_at,
        }))
        .await;
        assert!(
            output.status.success(),
            "PyJWT verifier failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    state.repo.as_ref().clone().close().await;
}

struct FailingIntrospectionSigner {
    inner: LocalSigner,
}

impl qid_core::jwt::Signer for FailingIntrospectionSigner {
    fn sign(&self, _claims: &JwtClaims) -> anyhow::Result<String> {
        anyhow::bail!("introspection signing unavailable")
    }
    fn sign_with_typ(&self, _claims: &JwtClaims, _typ: &str) -> anyhow::Result<String> {
        anyhow::bail!("introspection signing unavailable")
    }
    fn decode_signature_only(
        &self,
        token: &str,
    ) -> anyhow::Result<qid_core::jwt::TokenData<JwtClaims>> {
        self.inner.decode_signature_only(token)
    }
    fn decode_with_aud(
        &self,
        token: &str,
        expected_audience: &str,
    ) -> anyhow::Result<qid_core::jwt::TokenData<JwtClaims>> {
        self.inner.decode_with_aud(token, expected_audience)
    }
    fn algorithm(&self) -> &'static str {
        self.inner.algorithm()
    }
}

#[tokio::test]
async fn jwt_introspection_signing_failure_fails_closed_without_disclosure() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.introspection.jwt_response = true;
    config.realms[0].protocols.oauth.resource_servers = vec![test_server(
        "api://default",
        &[],
        "introspection-jwt-client",
    )];
    let key = generate_es256("introspection-failure-test").unwrap();
    let signer = || LocalSigner::from_ec_pem(&key.kid, key.private_pem.as_bytes()).unwrap();
    let (app, token_path, state) = setup_with_signer(config.clone(), signer()).await;
    let token = mint_access_token(app.clone(), &token_path,
        "grant_type=client_credentials&client_id=introspection-jwt-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault",
    ).await;
    let form = format!("token={token}&client_id=introspection-jwt-client&client_secret=secret");

    // An omitted algorithm means RS256, even when a different public signer is present.
    let response =
        post_form_with_accept(app, &state.paths.introspect, &form, Some(INTROSPECTION_JWT)).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        json_body(response).await["error"]
            .as_str()
            .unwrap()
            .contains("algorithm is unavailable")
    );

    // With a matching algorithm, simulate a backend signing failure instead.
    config.realms[0]
        .protocols
        .oauth
        .introspection
        .signed_response_alg = IntrospectionSigningAlgorithm::Es256;
    let failing_state = Arc::new(
        SharedState::new(
            config,
            state.repo.clone(),
            Arc::new(FailingIntrospectionSigner { inner: signer() }),
            serde_json::json!({"keys": []}),
        )
        .unwrap(),
    );
    let failing_app = qid_oauth::routes(
        &failing_state.paths,
        failing_state.config.server.max_dcr_request_bytes,
    )
    .with_state(failing_state.clone());
    for (body, accept, status, error) in [
        (
            form.clone(),
            Some(INTROSPECTION_JWT),
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to sign JWT introspection response",
        ),
        (
            format!("{form}&response_format=jwt"),
            None,
            StatusCode::BAD_REQUEST,
            "crypto_error",
        ),
    ] {
        let response =
            post_form_with_accept(failing_app.clone(), &state.paths.introspect, body, accept).await;
        assert_eq!(response.status(), status);
        let body = json_body(response).await;
        assert!(body["error"].as_str().unwrap().contains(error));
        assert!(
            !body
                .to_string()
                .contains("introspection signing unavailable"),
            "signer diagnostics must not be exposed: {body}"
        );
        assert_eq!(
            body.as_object().unwrap().len(),
            1,
            "must not disclose token metadata: {body}"
        );
    }

    let json_response = post_form(failing_app, &state.paths.introspect, form).await;
    assert_eq!(json_response.status(), StatusCode::OK);
    let json = json_body(json_response).await;
    assert_eq!(json["active"], true);
    assert!(json.get("token_introspection").is_none());
}
